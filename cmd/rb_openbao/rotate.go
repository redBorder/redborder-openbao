package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/openbao/openbao/api/v2"

	"redborder-openbao/internal/bao"
)

// rotatable, in --all order; vrrp only by name, because it stops keepalived on all managers but one.
var rotatable = []string{"redis", "db_redborder", "db_druid", "db_radius", "db_airflow", "db_rep", "webui_secret", "s3_malware", "s3"}

func cmdRotate(args []string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute) // Redis waits for the agent of every manager
	defer cancel()
	all := len(args) == 1 && args[0] == "--all"
	names := args
	if all {
		names = rotatable
	}
	if len(names) == 0 {
		return fmt.Errorf("usage: rb_openbao rotate --all | <name>... (%s)", strings.Join(rotatable, ", "))
	}
	for _, n := range names {
		if !slices.Contains(rotatable, n) && n != "vrrp" {
			return fmt.Errorf("%s cannot be rotated by rb_openbao (rotatable: %s, vrrp)", n, strings.Join(rotatable, ", "))
		}
	}
	if err := bao.ManagersReady(ctx); err != nil {
		return fmt.Errorf("not rotating: %w", err)
	}
	c, st, err := localClient(ctx)
	if err != nil {
		return err
	}
	if st.Sealed {
		return errSealed
	}
	active, err := bao.WaitActiveClient(ctx, c)
	if err != nil {
		return err
	}
	key, err := readKey()
	if err != nil {
		return err
	}
	logout, err := loginRoot(ctx, active, key)
	if err != nil {
		return err
	}
	defer logout()

	nodes, err := rotateNodes()
	if err != nil {
		return err
	}
	var failed []string
	pgPrimary := ""
	for _, n := range names {
		if all { // only what this install has
			if _, err := active.KVv2(bao.KVMount).Get(ctx, n); errors.Is(err, api.ErrSecretNotFound) {
				fmt.Printf("%s: not in OpenBao, skipped\n", n)
				continue
			} else if err != nil {
				fmt.Printf("%s: %v\n", n, err)
				failed = append(failed, n)
				continue
			}
		}
		var r bao.Rotation
		switch role, isPg := bao.PgRoles[n]; {
		case n == "redis":
			r = bao.RedisRotation()
		case n == "vrrp":
			r = bao.VrrpRotation(nodes, runNode)
		case n == "s3":
			r = bao.S3RootRotation(nodes, runNode)
		case n == "s3_malware":
			access := ""
			if s, err := active.KVv2(bao.KVMount).Get(ctx, n); err == nil {
				access, _ = s.Data["s3_malware_access_key_id"].(string)
			}
			if access == "" {
				fmt.Printf("%s: no access key in OpenBao\n", n)
				failed = append(failed, n)
				continue
			}
			r = bao.S3MalwareRotation(access, nodes, runNode)
		case isPg:
			if pgPrimary == "" {
				if pgPrimary, err = bao.PgPrimary(ctx); err != nil {
					fmt.Printf("%s: %v\n", n, err)
					failed = append(failed, n)
					continue
				}
			}
			r = bao.PgRotation(n, role, pgPrimary)
		default:
			r = bao.Rotation{Path: n, Field: "secret"}
		}
		fmt.Printf("%s: rotating\n", n)
		if err := bao.Rotate(ctx, active, r); err != nil {
			fmt.Printf("%s: failed: %v\n", n, err)
			failed = append(failed, n)
			continue
		}
		fmt.Printf("%s: rotated\n", n)
	}
	if len(failed) > 0 {
		return fmt.Errorf("not rotated: %s", strings.Join(failed, ", "))
	}
	fmt.Println("Done. The agents re-render within a minute and restart the services that use these passwords.")
	return nil
}

// rotateNodes returns this manager ("") and the sync IPs of the others.
func rotateNodes() ([]string, error) {
	conf, err := os.ReadFile(openbaoConf)
	if err != nil {
		return nil, err
	}
	return append([]string{""}, peersFromConf(string(conf))...), nil
}

// runNode is the bao.NodeExec of rotate: 'rb_openbao internal rotate-node <op>' here or on another manager.
func runNode(ctx context.Context, node, stdin string, op ...string) (string, error) {
	args := append([]string{"internal", "rotate-node"}, op...)
	var cmd *exec.Cmd
	if node == "" {
		cmd = exec.CommandContext(ctx, "/usr/bin/rb_openbao", args...)
	} else {
		cmd = exec.CommandContext(ctx, "ssh", sshArgs(node, args...)...)
	}
	cmd.Stdin = strings.NewReader(stdin)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return string(out), fmt.Errorf("%v: %s", err, strings.TrimSpace(stderr.String()))
	}
	return string(out), nil
}
