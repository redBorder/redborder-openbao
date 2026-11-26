package bao

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

// Redis on the managers (cookbook-redis): server on 26379, Sentinel on 26380 (cluster only), master "mymaster".
var (
	redisLocal      = "127.0.0.1:26379"
	sentinelLocal   = "127.0.0.1:26380"
	redisFinishWait = 3 * time.Minute
	redisPoll       = 5 * time.Second
)

const sentinelMaster = "mymaster"

type redisConn struct {
	net.Conn
	r *bufio.Reader
}

type redisError string

func (e redisError) Error() string { return "redis: " + string(e) }

func redisDial(ctx context.Context, addr, pass string) (*redisConn, error) {
	d := net.Dialer{Timeout: 5 * time.Second}
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	rc := &redisConn{c, bufio.NewReader(c)}
	if pass != "" {
		if _, err := rc.do("AUTH", pass); err != nil {
			c.Close()
			return nil, fmt.Errorf("%s: %w", addr, err)
		}
	}
	return rc, nil
}

// do sends one command (RESP array of bulk strings) and reads the reply. Replies never echo the arguments.
func (c *redisConn) do(args ...string) (interface{}, error) {
	var b strings.Builder
	fmt.Fprintf(&b, "*%d\r\n", len(args))
	for _, a := range args {
		fmt.Fprintf(&b, "$%d\r\n%s\r\n", len(a), a)
	}
	if _, err := io.WriteString(c.Conn, b.String()); err != nil {
		return nil, err
	}
	v, err := readReply(c.r)
	var re redisError
	if errors.As(err, &re) { // some errors quote the arguments (CONFIG SET): never pass a value on
		msg := string(re)
		for _, a := range args[1:] {
			if len(a) >= 8 {
				msg = strings.ReplaceAll(msg, a, "<redacted>")
			}
		}
		err = redisError(msg)
	}
	return v, err
}

func readReply(r *bufio.Reader) (interface{}, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return nil, err
	}
	line = strings.TrimRight(line, "\r\n")
	if line == "" {
		return nil, errors.New("redis: empty reply")
	}
	switch line[0] {
	case '+':
		return line[1:], nil
	case '-':
		return nil, redisError(line[1:])
	case ':':
		return strconv.ParseInt(line[1:], 10, 64)
	case '$', '*':
		n, err := strconv.Atoi(line[1:])
		if err != nil || n < 0 {
			return nil, err
		}
		if line[0] == '$' {
			buf := make([]byte, n+2)
			if _, err := io.ReadFull(r, buf); err != nil {
				return nil, err
			}
			return string(buf[:n]), nil
		}
		arr := make([]interface{}, n)
		for i := range arr {
			if arr[i], err = readReply(r); err != nil {
				return nil, err
			}
		}
		return arr, nil
	}
	return nil, fmt.Errorf("redis: unexpected reply type %q", line[0])
}

// sentinelEntry reads ip, port and flags from Sentinel's flat field/value list.
func sentinelEntry(v interface{}) (addr, flags string) {
	a, _ := v.([]interface{})
	m := map[string]string{}
	for i := 0; i+1 < len(a); i += 2 {
		k, _ := a[i].(string)
		m[k], _ = a[i+1].(string)
	}
	return net.JoinHostPort(m["ip"], m["port"]), m["flags"]
}

// redisTopology lists every Redis server and Sentinel through the local Sentinel; anything down: refuse.
func redisTopology(ctx context.Context, pass string) (servers, sentinels []string, err error) {
	s, err := redisDial(ctx, sentinelLocal, "")
	if err != nil {
		r, err := redisDial(ctx, redisLocal, pass)
		if err != nil {
			return nil, nil, err
		}
		defer r.Close()
		role, err := r.do("ROLE")
		if err != nil {
			return nil, nil, err
		}
		a, _ := role.([]interface{})
		if len(a) < 3 || a[0] != "master" {
			return nil, nil, errors.New("no Sentinel answers and the local Redis is not a master")
		}
		if reps, _ := a[2].([]interface{}); len(reps) > 0 {
			return nil, nil, errors.New("the local Redis has replicas but no Sentinel answers on " + sentinelLocal)
		}
		return []string{redisLocal}, nil, nil
	}
	defer s.Close()
	m, err := s.do("SENTINEL", "MASTER", sentinelMaster)
	if err != nil {
		return nil, nil, err
	}
	addr, flags := sentinelEntry(m)
	if strings.Contains(flags, "down") {
		return nil, nil, fmt.Errorf("redis master %s is down (%s)", addr, flags)
	}
	servers, sentinels = []string{addr}, []string{sentinelLocal}
	for _, q := range []struct {
		cmd  string
		list *[]string
	}{{"REPLICAS", &servers}, {"SENTINELS", &sentinels}} {
		v, err := s.do("SENTINEL", q.cmd, sentinelMaster)
		if err != nil {
			return nil, nil, err
		}
		a, _ := v.([]interface{})
		for _, e := range a {
			addr, flags := sentinelEntry(e)
			if q.cmd == "SENTINELS" && strings.HasSuffix(addr, ":0") {
				continue // stale entry of a restarted sentinel, kept until SENTINEL RESET
			}
			if strings.Contains(flags, "down") || strings.Contains(flags, "disconnected") {
				return nil, nil, fmt.Errorf("redis %s %s is not healthy (%s): fix it first", strings.ToLower(q.cmd), addr, flags)
			}
			*q.list = append(*q.list, addr)
		}
	}
	return servers, sentinels, nil
}

func sha256Hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// redisRun runs one command per address (AUTH with pass when set) and returns the joined errors.
func redisRun(ctx context.Context, addrs []string, pass string, args ...string) error {
	var errs []error
	for _, a := range addrs {
		c, err := redisDial(ctx, a, pass)
		if err == nil {
			_, err = c.do(args...)
			c.Close()
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s %s: %w", a, args[0], err))
		}
	}
	return errors.Join(errs...)
}

// RedisRotation adds the new password next to the old one (Redis ACL) and drops the old one once every
// server restarted with the new one.
func RedisRotation() Rotation {
	var servers, sentinels []string
	revert := func(ctx context.Context, old, nv string) error {
		var errs []error
		for _, a := range servers {
			// "does not exist": a partial Apply never added it there
			if err := redisRun(ctx, []string{a}, old, "ACL", "SETUSER", "default", "!"+sha256Hex(nv)); err != nil && !strings.Contains(err.Error(), "does not exist") {
				errs = append(errs, err)
			}
		}
		return errors.Join(errors.Join(errs...),
			redisRun(ctx, servers, old, "CONFIG", "SET", "masterauth", old),
			redisRun(ctx, sentinels, "", "SENTINEL", "SET", sentinelMaster, "auth-pass", old))
	}
	return Rotation{
		Path: "redis", Field: "pass",
		Apply: func(ctx context.Context, old, nv string) error {
			var err error
			if servers, sentinels, err = redisTopology(ctx, old); err != nil {
				return err
			}
			err = errors.Join(
				redisRun(ctx, servers, old, "ACL", "SETUSER", "default", "#"+sha256Hex(nv)),
				redisRun(ctx, servers, old, "CONFIG", "SET", "masterauth", nv),
				redisRun(ctx, sentinels, "", "SENTINEL", "SET", sentinelMaster, "auth-pass", nv))
			if err != nil {
				if rerr := revert(ctx, old, nv); rerr != nil {
					return fmt.Errorf("%w; undo failed: %v", err, rerr)
				}
			}
			return err
		},
		Revert: revert,
		Finish: func(ctx context.Context, old, nv string) error {
			deadline := time.Now().Add(redisFinishWait)
			pending := servers
			for len(pending) > 0 && time.Now().Before(deadline) {
				var still []string
				for _, a := range pending {
					c, err := redisDial(ctx, a, old)
					if err == nil {
						c.Close()
					}
					var re redisError
					if !errors.As(err, &re) || !strings.HasPrefix(string(re), "WRONGPASS") {
						still = append(still, a) // old still accepted, or restarting
					}
				}
				if pending = still; len(pending) > 0 {
					select {
					case <-ctx.Done():
						return ctx.Err()
					case <-time.After(redisPoll):
					}
				}
			}
			if len(pending) == 0 {
				return nil
			}
			fmt.Printf("  redis: not restarted by its agent in time on %s: dropping the old password there\n", strings.Join(pending, ", "))
			return redisRun(ctx, pending, nv, "ACL", "SETUSER", "default", "!"+sha256Hex(old))
		},
	}
}
