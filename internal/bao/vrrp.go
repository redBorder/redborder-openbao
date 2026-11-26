package bao

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	keepalivedConf = "/run/rb-secrets/keepalived/keepalived.conf"
	systemctl      = func(ctx context.Context, args ...string) (string, error) {
		out, err := exec.CommandContext(ctx, "systemctl", args...).Output()
		return strings.TrimSpace(string(out)), err
	}
	localAddrs = func() ([]net.Addr, error) { return net.InterfaceAddrs() }
)

var (
	pgSyncGroup = regexp.MustCompile(`(?m)^\s*vrrp_sync_group\s+vg_([0-9.]+)_\S*postgresql`)
	authPass    = regexp.MustCompile(`(?m)^\s*auth_pass\s+(\S+)`)
)

// VrrpState (node side): "active", "off" or "broken", plus " pg" when this node holds the PostgreSQL VIP.
func VrrpState(ctx context.Context) (string, error) {
	active, _ := systemctl(ctx, "is-active", "keepalived")
	enabled, _ := systemctl(ctx, "is-enabled", "keepalived")
	st := "off"
	switch {
	case active == "active":
		st = "active"
	case enabled == "enabled":
		st = "broken"
	}
	conf, err := os.ReadFile(keepalivedConf)
	if err != nil {
		return st, nil
	}
	m := pgSyncGroup.FindSubmatch(conf)
	if m == nil {
		return st, nil
	}
	addrs, err := localAddrs()
	if err != nil {
		return "", err
	}
	for _, a := range addrs {
		if ip, ok := a.(*net.IPNet); ok && ip.IP.String() == string(m[1]) {
			return st + " pg", nil
		}
	}
	return st, nil
}

// VrrpHold (node side) stops keepalived until VrrpRelease; the runtime mask keeps the agent's re-render from starting it.
func VrrpHold(ctx context.Context) error {
	if _, err := systemctl(ctx, "mask", "--runtime", "keepalived"); err != nil {
		return fmt.Errorf("mask keepalived: %w", err)
	}
	if _, err := systemctl(ctx, "stop", "keepalived"); err != nil {
		return fmt.Errorf("stop keepalived: %w", err)
	}
	return nil
}

func VrrpRelease(ctx context.Context) error {
	if _, err := systemctl(ctx, "unmask", "--runtime", "keepalived"); err != nil {
		return fmt.Errorf("unmask keepalived: %w", err)
	}
	if _, err := systemctl(ctx, "start", "keepalived"); err != nil {
		return fmt.Errorf("start keepalived: %w", err)
	}
	return nil
}

// VrrpReady (node side): keepalived.conf has pass and keepalived was (re)started after it was written.
// A stopped keepalived is ready only when !mustRun (held by the rotation).
func VrrpReady(ctx context.Context, pass string, mustRun bool) error {
	fi, err := os.Stat(keepalivedConf)
	if err != nil {
		return err
	}
	conf, err := os.ReadFile(keepalivedConf)
	if err != nil {
		return err
	}
	ms := authPass.FindAllSubmatch(conf, -1)
	if len(ms) == 0 {
		return errors.New("no auth_pass in " + keepalivedConf)
	}
	for _, m := range ms {
		if string(m[1]) != pass {
			return errors.New("keepalived.conf not re-rendered yet")
		}
	}
	if a, _ := systemctl(ctx, "is-active", "keepalived"); a != "active" {
		if mustRun {
			return fmt.Errorf("keepalived is %s", a)
		}
		return nil
	}
	ts, err := systemctl(ctx, "show", "--timestamp=unix", "-P", "ActiveEnterTimestamp", "keepalived")
	if err != nil {
		return err
	}
	sec, err := strconv.ParseInt(strings.TrimPrefix(ts, "@"), 10, 64)
	if err != nil {
		return fmt.Errorf("keepalived start time %q: %w", ts, err)
	}
	if sec < fi.ModTime().Unix() {
		return errors.New("keepalived not restarted since the re-render")
	}
	return nil
}

// VrrpRotation stops keepalived on all managers but one meanwhile: keepalived has one auth_pass, so managers
// with different passwords would each take the virtual IPs.
func VrrpRotation(nodes []string, run NodeExec) Rotation {
	var keeper string
	var active, held []string
	release := func(ctx context.Context) error {
		var errs []error
		for _, n := range held {
			if _, err := run(ctx, n, "", "vrrp-release"); err != nil {
				errs = append(errs, fmt.Errorf("%s: %w (start it by hand: systemctl unmask --runtime keepalived; systemctl start keepalived)", nodeName(n), err))
			}
		}
		held = nil
		return errors.Join(errs...)
	}
	return Rotation{Path: "vrrp", Field: "pass",
		New: func() (string, error) { return randomAlnum(8) }, // PASS auth: keepalived uses 8 characters
		Apply: func(ctx context.Context, _, _ string) error {
			keeper, active, held = "", nil, nil
			for _, n := range nodes {
				out, err := run(ctx, n, "", "vrrp-state")
				if err != nil {
					return fmt.Errorf("keepalived state on %s: %w", nodeName(n), err)
				}
				st, pg := strings.CutSuffix(strings.TrimSpace(out), " pg")
				switch st {
				case "broken":
					return fmt.Errorf("keepalived on %s is enabled but not running: fix it first", nodeName(n))
				case "active":
					active = append(active, n)
					if pg {
						keeper = n
					}
				}
			}
			if len(active) == 0 {
				return nil // no keepalived anywhere: KV only
			}
			if keeper == "" {
				keeper = active[0] // nodes[0] is this manager
			}
			for _, n := range active {
				if n == keeper {
					continue
				}
				if _, err := run(ctx, n, "", "vrrp-hold"); err != nil {
					held = append(held, n) // a failed hold may have masked it
					return errors.Join(fmt.Errorf("stop keepalived on %s: %w", nodeName(n), err), release(ctx))
				}
				held = append(held, n)
			}
			return nil
		},
		Revert: func(ctx context.Context, _, _ string) error { return release(ctx) },
		Finish: func(ctx context.Context, _, nv string) error {
			if len(active) == 0 {
				return nil
			}
			wait := append([]string{keeper}, held...)
			if left := waitAll(ctx, wait, 3*time.Minute, func(n string) bool {
				op := "vrrp-ready"
				if n == keeper {
					op = "vrrp-ready-active"
				}
				_, err := run(ctx, n, nv+"\n", op)
				return err == nil
			}); len(left) > 0 {
				names := make([]string, len(left))
				for i, n := range left {
					names[i] = nodeName(n)
				}
				hn := make([]string, len(held))
				for i, n := range held {
					hn[i] = nodeName(n)
				}
				return fmt.Errorf("keepalived not re-rendered/restarted after 3 min on %s; keepalived stays stopped (masked until reboot) on %s: when %s runs the new config, run there 'systemctl unmask --runtime keepalived; systemctl start keepalived'",
					strings.Join(names, ", "), strings.Join(hn, ", "), nodeName(keeper))
			}
			return release(ctx)
		},
	}
}
