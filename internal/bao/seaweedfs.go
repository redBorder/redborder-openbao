package bao

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// seaweedS3JSON holds the S3 identities, rendered by the agent; seaweedfs-filer (S3 gateway) restarts when it changes.
var seaweedS3JSON = "/run/rb-secrets/seaweedfs/s3.json"

// runDir is where temporary files with a value go (tmpfs).
var runDir = "/run"

// s3cmdCheck lists the buckets with root's agent-rendered s3cmd config (the cluster's S3 through nginx).
var s3cmdCheck = func(ctx context.Context) error {
	cmd := exec.CommandContext(ctx, "s3cmd", "-c", "/root/.s3cfg_initial", "ls")
	cmd.Dir = "/"
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("s3cmd ls failed (%v): %s", err, firstLine(string(out)))
	}
	return nil
}

// malwareVault updates the chef-vault item the IPS sensors read the malware keys from (JSON on stdin).
var malwareVault = func(ctx context.Context, keys string) error {
	cmd := exec.CommandContext(ctx, "/usr/lib/redborder/bin/rb_malware_vault.sh", "create")
	cmd.Stdin = strings.NewReader(keys)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("rb_malware_vault.sh create failed (%v): %s", err, firstLine(string(out)))
	}
	return nil
}

func firstLine(s string) string { l, _, _ := strings.Cut(strings.TrimSpace(s), "\n"); return l }

// S3Ready (node side): no S3 gateway here, or s3.json has key and seaweedfs-filer was (re)started after it was written.
func S3Ready(ctx context.Context, key string) error {
	if e, _ := systemctl(ctx, "is-enabled", "seaweedfs-filer"); e != "enabled" {
		return nil
	}
	fi, err := os.Stat(seaweedS3JSON)
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(seaweedS3JSON)
	if err != nil {
		return err
	}
	if key == "" || !strings.Contains(string(raw), `"`+key+`"`) {
		return errors.New("s3.json not re-rendered yet")
	}
	if a, _ := systemctl(ctx, "is-active", "seaweedfs-filer"); a != "active" {
		return fmt.Errorf("seaweedfs-filer is %s", a)
	}
	ts, err := systemctl(ctx, "show", "--timestamp=unix", "-P", "ActiveEnterTimestamp", "seaweedfs-filer")
	if err != nil {
		return err
	}
	sec, err := strconv.ParseInt(strings.TrimPrefix(ts, "@"), 10, 64)
	if err != nil {
		return fmt.Errorf("seaweedfs-filer start time %q: %w", ts, err)
	}
	if sec < fi.ModTime().Unix() {
		return errors.New("seaweedfs-filer not restarted since the re-render")
	}
	return nil
}

// s3Rotation: SeaweedFS reads the keys only from s3.json, so OpenBao is the store; Apply checks that every
// S3 gateway runs the current key, Finish waits until every one runs the new key.
func s3Rotation(path, field string, nodes []string, run NodeExec, then func(ctx context.Context, nv string) error) Rotation {
	ready := func(ctx context.Context, n, key string) error {
		_, err := run(ctx, n, key+"\n", "s3-ready")
		return err
	}
	return Rotation{Path: path, Field: field,
		New: func() (string, error) { return randomAlnum(40) },
		Apply: func(ctx context.Context, old, _ string) error {
			for _, n := range nodes {
				if err := ready(ctx, n, old); err != nil {
					return fmt.Errorf("SeaweedFS on %s does not run the current key (fix it first): %w", nodeName(n), err)
				}
			}
			return nil
		},
		Finish: func(ctx context.Context, _, nv string) error {
			if left := waitAll(ctx, nodes, 3*time.Minute, func(n string) bool { return ready(ctx, n, nv) == nil }); len(left) > 0 {
				names := make([]string, len(left))
				for i, n := range left {
					names[i] = nodeName(n)
				}
				return fmt.Errorf("SeaweedFS on %s does not run the new key after 3 min (check 'systemctl status seaweedfs-filer openbao-agent' there)", strings.Join(names, ", "))
			}
			return then(ctx, nv)
		},
	}
}

// S3RootRotation changes the S3 admin key (the access key stays), then the copy in the Chef server.
func S3RootRotation(nodes []string, run NodeExec) Rotation {
	return s3Rotation("s3", "s3_secret_key_id", nodes, run, func(ctx context.Context, nv string) error {
		var errs []error
		if left := waitAll(ctx, []string{""}, time.Minute, func(string) bool { return s3cmdCheck(ctx) == nil }); len(left) > 0 {
			errs = append(errs, fmt.Errorf("S3 does not answer with the new key: %w", s3cmdCheck(ctx)))
		}
		op := "chef-s3" // once; the other managers get it through OpenBao
		for _, n := range nodes {
			out, err := run(ctx, n, nv+"\n", op)
			if err != nil {
				errs = append(errs, fmt.Errorf("chef server on %s: %w", nodeName(n), err))
			} else if strings.Contains(out, "chef server updated") {
				op = "chef-s3-restart"
			}
		}
		if op == "chef-s3" && len(errs) == 0 {
			errs = append(errs, fmt.Errorf("no manager updated the Chef server (cookbook downloads fail): run 'rb_openbao internal rotate-node chef-s3' on the Chef server manager"))
		}
		if len(errs) > 0 {
			return errors.Join(errs...)
		}
		// the secrets file can change again after an erchef restart above (seen during rotate --all): erchef
		// then signs cookbook downloads with the old key. Restart it once more, after the final file is rendered.
		for _, n := range nodes {
			if _, err := run(ctx, n, nv+"\n", "chef-s3-restart"); err != nil {
				errs = append(errs, fmt.Errorf("chef server on %s: %w", nodeName(n), err))
			}
		}
		return errors.Join(errs...)
	})
}

// S3MalwareRotation: secret of the S3 identity that holds the malware bucket; the IPS sensors get it through chef-vault.
func S3MalwareRotation(access string, nodes []string, run NodeExec) Rotation {
	return s3Rotation("s3_malware", "s3_malware_secret_key_id", nodes, run, func(ctx context.Context, nv string) error {
		keys, _ := json.Marshal(map[string]string{"s3_malware_access_key_id": access, "s3_malware_secret_key_id": nv})
		if err := malwareVault(ctx, string(keys)); err != nil {
			return fmt.Errorf("IPS sensors keep the old key: %w", err)
		}
		return nil
	})
}
