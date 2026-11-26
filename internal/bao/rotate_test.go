package bao

import (
	"bufio"
	"context"
	"errors"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openbao/openbao/api/v2"
)

// rootServer: a real bao server, initialised, unsealed, root token set, Setup done.
func rootServer(t *testing.T) *api.Client {
	t.Helper()
	c := startServer(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	resp, err := c.Sys().InitWithContext(ctx, &api.InitRequest{SecretShares: 1, SecretThreshold: 1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Sys().UnsealWithContext(ctx, resp.Keys[0]); err != nil {
		t.Fatal(err)
	}
	if err := WaitActive(ctx, c); err != nil {
		t.Fatal(err)
	}
	c.SetToken(resp.RootToken)
	if err := Setup(ctx, c); err != nil {
		t.Fatal(err)
	}
	return c
}

func kvField(t *testing.T, c *api.Client, path, field string) string {
	t.Helper()
	s, err := c.KVv2(KVMount).Get(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	v, _ := s.Data[field].(string)
	return v
}

func TestRotate(t *testing.T) {
	c := rootServer(t)
	ctx := context.Background()
	if _, err := c.KVv2(KVMount).Put(ctx, "db_x", map[string]interface{}{"pass": "oldpass1", "other": "keep"}); err != nil {
		t.Fatal(err)
	}

	// Apply fails: KV untouched, no revert
	reverted := false
	err := Rotate(ctx, c, Rotation{Path: "db_x", Field: "pass",
		Apply:  func(context.Context, string, string) error { return errors.New("server down") },
		Revert: func(context.Context, string, string) error { reverted = true; return nil }})
	if err == nil || reverted || kvField(t, c, "db_x", "pass") != "oldpass1" {
		t.Fatalf("apply failure: err=%v reverted=%v", err, reverted)
	}

	// Success: Apply gets old+new, KV holds new, other fields kept, Finish sees the same pair
	var applied, finished [2]string
	err = Rotate(ctx, c, Rotation{Path: "db_x", Field: "pass",
		Apply:  func(_ context.Context, o, n string) error { applied = [2]string{o, n}; return nil },
		Finish: func(_ context.Context, o, n string) error { finished = [2]string{o, n}; return nil }})
	if err != nil {
		t.Fatal(err)
	}
	nv := kvField(t, c, "db_x", "pass")
	if applied[0] != "oldpass1" || applied[1] != nv || finished != applied || len(nv) != 64 {
		t.Fatalf("applied=%v finished=%v kv len=%d", applied != [2]string{}, finished == applied, len(nv))
	}
	if kvField(t, c, "db_x", "other") != "keep" {
		t.Fatal("other field lost")
	}

	// KV write fails (the agent's read-only policy): Revert undoes Apply with the same pair
	s, err := c.Auth().Token().CreateWithContext(ctx, &api.TokenCreateRequest{Policies: []string{managerPolicyName}})
	if err != nil {
		t.Fatal(err)
	}
	ro, _ := c.Clone()
	ro.SetToken(s.Auth.ClientToken)
	var rev [2]string
	err = Rotate(ctx, ro, Rotation{Path: "db_x", Field: "pass",
		Apply:  func(_ context.Context, o, n string) error { applied = [2]string{o, n}; return nil },
		Revert: func(_ context.Context, o, n string) error { rev = [2]string{o, n}; return nil }})
	if err == nil || rev != applied || rev[0] != nv || kvField(t, c, "db_x", "pass") != nv {
		t.Fatalf("write failure: err=%v reverted=%v", err, rev == applied)
	}

	// Missing field: refused before anything happens
	if err := Rotate(ctx, c, Rotation{Path: "db_x", Field: "nope"}); err == nil {
		t.Fatal("missing field accepted")
	}
}

func TestPgRotation(t *testing.T) {
	// reference value computed independently (python hashlib.pbkdf2_hmac + hmac)
	if v := scramVerifier("secretpass", []byte("0123456789abcdef")); v != "SCRAM-SHA-256$4096:MDEyMzQ1Njc4OWFiY2RlZg==$1asHMbH2my37rP6NwUFN+2R8TdQH62n1sUt37vYmrdg=:NzWfkwfUXAEhu4qk7VI4+OobFAOX1J1vq5shICwNaKc=" {
		t.Fatalf("verifier %s", v)
	}
	if pgVerifier("x") == pgVerifier("x") {
		t.Fatal("salt not random")
	}
	var sqls []string
	exists := "1"
	orig := psql
	defer func() { psql = orig }()
	psql = func(_ context.Context, host, sql string) (string, error) {
		if host != "10.0.0.1" {
			t.Fatalf("host %s", host)
		}
		sqls = append(sqls, sql)
		if strings.HasPrefix(sql, "SELECT 1") {
			return exists, nil
		}
		return "", nil
	}
	r := PgRotation("db_redborder", "redborder", "10.0.0.1")
	ctx := context.Background()
	if err := r.Apply(ctx, "oldpassword", "newpassword"); err != nil {
		t.Fatal(err)
	}
	if err := r.Revert(ctx, "oldpassword", "newpassword"); err != nil {
		t.Fatal(err)
	}
	all := strings.Join(sqls, "")
	if strings.Contains(all, "newpassword") || strings.Contains(all, "oldpassword") {
		t.Fatal("plain password sent to PostgreSQL")
	}
	if !strings.Contains(sqls[1], `ALTER ROLE "redborder" PASSWORD 'SCRAM-SHA-256$4096:`) ||
		!strings.Contains(sqls[2], `ALTER ROLE "redborder" PASSWORD 'SCRAM-SHA-256$4096:`) {
		t.Fatalf("unexpected SQL: %q", sqls)
	}
	exists = ""
	if err := r.Apply(ctx, "a", "b"); err == nil {
		t.Fatal("missing role accepted")
	}
}

// fakeRedis speaks enough RESP for RedisRotation: a Redis server (hashed passwords, masterauth) or a Sentinel.
type fakeRedis struct {
	mu         sync.Mutex
	addr       string
	pass       map[string]bool // sha256 hex
	masterauth string
	authPass   string // sentinel
	sentinel   map[string][]interface{}
}

func newFakeRedis(t *testing.T, pass string) *fakeRedis {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	f := &fakeRedis{addr: l.Addr().String(), pass: map[string]bool{}, masterauth: pass, authPass: pass}
	if pass != "" {
		f.pass[sha256Hex(pass)] = true
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go f.serve(c)
		}
	}()
	return f
}

func (f *fakeRedis) serve(c net.Conn) {
	defer c.Close()
	r := bufio.NewReader(c)
	f.mu.Lock()
	authed := len(f.pass) == 0
	f.mu.Unlock()
	for {
		v, err := readReply(r)
		if err != nil {
			return
		}
		a := v.([]interface{})
		args := make([]string, len(a))
		for i := range a {
			args[i] = a[i].(string)
		}
		f.mu.Lock()
		reply := "+OK\r\n"
		switch cmd := strings.ToUpper(args[0]); {
		case cmd == "AUTH":
			if authed = f.pass[sha256Hex(args[1])]; !authed {
				reply = "-WRONGPASS invalid username-password pair\r\n"
			}
		case !authed:
			reply = "-NOAUTH Authentication required.\r\n"
		case cmd == "ACL" && strings.HasPrefix(args[3], "#"):
			f.pass[args[3][1:]] = true
		case cmd == "ACL" && strings.HasPrefix(args[3], "!"):
			if !f.pass[args[3][1:]] {
				reply = "-ERR The password you are trying to remove from the user does not exist\r\n"
			}
			delete(f.pass, args[3][1:])
		case cmd == "CONFIG":
			f.masterauth = args[3]
		case cmd == "ROLE":
			reply = "*3\r\n$6\r\nmaster\r\n:0\r\n*0\r\n"
		case cmd == "SENTINEL" && args[1] == "SET":
			f.authPass = args[4]
		case cmd == "SENTINEL":
			reply = encodeResp(f.sentinel[args[1]])
		}
		f.mu.Unlock()
		if _, err := c.Write([]byte(reply)); err != nil {
			return
		}
	}
}

func encodeResp(v interface{}) string {
	switch x := v.(type) {
	case string:
		return "$" + strconv.Itoa(len(x)) + "\r\n" + x + "\r\n"
	case []interface{}:
		s := "*" + strconv.Itoa(len(x)) + "\r\n"
		for _, e := range x {
			s += encodeResp(e)
		}
		return s
	}
	return "*0\r\n"
}

// state reads a fake's fields under its lock (the fakes serve from goroutines)
func (f *fakeRedis) state() (pass map[string]bool, masterauth, authPass string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	pass = map[string]bool{}
	for k, v := range f.pass {
		pass[k] = v
	}
	return pass, f.masterauth, f.authPass
}

func entry(addr, flags string) []interface{} {
	h, p, _ := net.SplitHostPort(addr)
	return []interface{}{"name", addr, "ip", h, "port", p, "flags", flags}
}

func TestRedisRotation(t *testing.T) {
	const old, nv = "oldredispass", "newredispass"
	master, replica := newFakeRedis(t, old), newFakeRedis(t, old)
	sen, peer := newFakeRedis(t, ""), newFakeRedis(t, "")
	sen.sentinel = map[string][]interface{}{
		"MASTER":    entry(master.addr, "master"),
		"REPLICAS":  {entry(replica.addr, "slave")},
		"SENTINELS": {entry(peer.addr, "sentinel"), entry("10.0.0.9:0", "s_down,sentinel,disconnected")},
	}
	defer func(a, b string, w, p time.Duration) {
		sentinelLocal, redisLocal, redisFinishWait, redisPoll = a, b, w, p
	}(sentinelLocal, redisLocal, redisFinishWait, redisPoll)
	sentinelLocal, redisFinishWait, redisPoll = sen.addr, 300*time.Millisecond, 50*time.Millisecond
	ctx := context.Background()

	r := RedisRotation()
	if err := r.Apply(ctx, old, nv); err != nil {
		t.Fatal(err)
	}
	for _, f := range []*fakeRedis{master, replica} {
		if p, ma, _ := f.state(); !p[sha256Hex(old)] || !p[sha256Hex(nv)] || ma != nv {
			t.Fatalf("%s after apply: both passwords valid and masterauth new expected", f.addr)
		}
	}
	if _, _, a := sen.state(); a != nv {
		t.Fatal("sentinel not switched")
	}
	if _, _, a := peer.state(); a != nv {
		t.Fatal("sentinels not switched")
	}

	// Revert: back to old only
	if err := r.Revert(ctx, old, nv); err != nil {
		t.Fatal(err)
	}
	mp, ma, _ := master.state()
	if _, _, pa := peer.state(); mp[sha256Hex(nv)] || ma != old || pa != old {
		t.Fatal("revert incomplete")
	}

	// Apply again; the "agent" restarts the master with the new password only, the replica never: Finish
	// drops the old password on the replica by hand
	if err := r.Apply(ctx, old, nv); err != nil {
		t.Fatal(err)
	}
	master.mu.Lock()
	master.pass = map[string]bool{sha256Hex(nv): true}
	master.mu.Unlock()
	if err := r.Finish(ctx, old, nv); err != nil {
		t.Fatal(err)
	}
	if rp, _, _ := replica.state(); rp[sha256Hex(old)] || !rp[sha256Hex(nv)] {
		t.Fatal("old password still valid on the replica")
	}

	// A replica that is down: refused before any change
	sen.mu.Lock()
	sen.sentinel["REPLICAS"] = []interface{}{entry(replica.addr, "slave,s_down")}
	sen.mu.Unlock()
	err := RedisRotation().Apply(ctx, nv, "another-pass")
	if _, ma, _ := replica.state(); err == nil || ma != nv {
		t.Fatalf("down replica: err=%v", err)
	}

	// Single manager (no sentinel): only the local Redis
	sentinelLocal, redisLocal = "127.0.0.1:1", master.addr
	err = RedisRotation().Apply(ctx, nv, "third-pass")
	if mp, _, _ := master.state(); err != nil || !mp[sha256Hex("third-pass")] {
		t.Fatalf("single node: %v", err)
	}
}

func TestRedisErrorRedacted(t *testing.T) {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	defer l.Close()
	go func() {
		c, _ := l.Accept()
		_, _ = readReply(bufio.NewReader(c))
		_, _ = c.Write([]byte("-ERR Invalid argument 'supersecretvalue' for CONFIG SET 'masterauth'\r\n"))
		c.Close()
	}()
	rc, err := redisDial(context.Background(), l.Addr().String(), "")
	if err != nil {
		t.Fatal(err)
	}
	_, err = rc.do("CONFIG", "SET", "masterauth", "supersecretvalue")
	if err == nil || strings.Contains(err.Error(), "supersecretvalue") {
		t.Fatalf("error not redacted: %v", err)
	}
}

func TestPgPrimaryOnlyLocal(t *testing.T) {
	orig := psql
	defer func() { psql = orig }()
	recovery := "f"
	psql = func(_ context.Context, host, sql string) (string, error) {
		if host != "127.0.0.1" {
			t.Fatalf("remote psql to %s: postgres has no password on the sync network", host)
		}
		if strings.Contains(sql, "pg_is_in_recovery") {
			return recovery, nil
		}
		return "192.0.2.40", nil
	}
	if h, err := PgPrimary(context.Background()); err != nil || h != "127.0.0.1" {
		t.Fatalf("primary: %q %v", h, err)
	}
	recovery = "t"
	if _, err := PgPrimary(context.Background()); err == nil || !strings.Contains(err.Error(), "192.0.2.40") {
		t.Fatalf("replica: %v", err)
	}
	if PgRoles["db_rep"] != "rep" || generatedPasswords["db_rep"] != "pass" {
		t.Fatal("db_rep not generated or not rotatable")
	}
}
