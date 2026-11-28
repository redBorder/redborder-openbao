package bao

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// mcliConfigDir holds the agent-rendered mcli config: "local", one alias per manager (MinIO root) and "malware".
var mcliConfigDir = "/root/.mcli"

// runDir is where temporary files with a value go (tmpfs).
var runDir = "/run"

// mcli runs mcli with that config dir; values on stdin, output never in the error (it could echo a value).
var mcli = func(ctx context.Context, configDir, stdin string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "mcli", append([]string{"--config-dir", configDir, "--no-color"}, args...)...)
	cmd.Dir = "/"
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("mcli %s %s failed (%v)", args[0], args[1], err)
	}
	return string(out), nil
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

type mcliConfig struct {
	Version string                       `json:"version"`
	Aliases map[string]map[string]string `json:"aliases"`
}

func readMcliConfig() (*mcliConfig, error) {
	raw, err := os.ReadFile(filepath.Join(mcliConfigDir, "config.json"))
	if err != nil {
		return nil, err
	}
	var c mcliConfig
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil, fmt.Errorf("%s/config.json is not valid JSON", mcliConfigDir)
	}
	return &c, nil
}

// rootAliases: one per manager running MinIO ("local" is one of them again, "malware" is the IAM user).
func (c *mcliConfig) rootAliases() []string {
	var a []string
	for k := range c.Aliases {
		if k != "local" && k != "malware" {
			a = append(a, k)
		}
	}
	slices.Sort(a)
	return a
}

// S3RootRotation changes the MinIO root password (the root user stays), then the copy in the Chef server.
func S3RootRotation(nodes []string, run NodeExec) Rotation {
	var aliases []string
	var cfg *mcliConfig
	return Rotation{Path: "s3", Field: "s3_secret_key_id",
		New: func() (string, error) { return randomAlnum(40) },
		Apply: func(ctx context.Context, _, _ string) error {
			var err error
			if cfg, err = readMcliConfig(); err != nil {
				return err
			}
			if aliases = cfg.rootAliases(); len(aliases) == 0 {
				return fmt.Errorf("no MinIO alias in %s/config.json", mcliConfigDir)
			}
			for _, a := range aliases {
				if out, err := mcli(ctx, mcliConfigDir, "", "admin", "info", a); err != nil {
					return fmt.Errorf("MinIO %s does not answer (fix it first): %v: %s", a, err, firstLine(out))
				}
			}
			return nil
		},
		Finish: func(ctx context.Context, _, nv string) error {
			dir, err := os.MkdirTemp(runDir, "rb_openbao-mcli-")
			if err != nil {
				return err
			}
			defer os.RemoveAll(dir)
			check := mcliConfig{Version: cfg.Version, Aliases: map[string]map[string]string{}}
			for _, a := range aliases {
				e := map[string]string{}
				for k, v := range cfg.Aliases[a] {
					e[k] = v
				}
				e["secretKey"] = nv
				check.Aliases[a] = e
			}
			raw, _ := json.Marshal(check)
			if err := os.WriteFile(filepath.Join(dir, "config.json"), raw, 0o600); err != nil {
				return err
			}
			if left := waitAll(ctx, aliases, 3*time.Minute, func(a string) bool {
				_, err := mcli(ctx, dir, "", "admin", "info", a)
				return err == nil
			}); len(left) > 0 {
				return fmt.Errorf("MinIO %s does not accept the new key after 3 min (agent not re-rendered? check 'systemctl status minio openbao-agent' there); the Chef server was not updated: when MinIO works again, run 'rb_openbao internal rotate-node chef-s3' on one manager, then 'rb_openbao internal rotate-node chef-s3-restart' on the others", strings.Join(left, ", "))
			}
			var errs []error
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
		},
	}
}

// S3MalwareRotation: secret of the MinIO IAM user that holds the malware bucket.
func S3MalwareRotation(access string) Rotation {
	var alias string
	set := func(ctx context.Context, secret string) error {
		_, err := mcli(ctx, mcliConfigDir, access+"\n"+secret+"\n", "admin", "user", "add", alias)
		return err
	}
	return Rotation{Path: "s3_malware", Field: "s3_malware_secret_key_id",
		New: func() (string, error) { return randomAlnum(40) },
		Apply: func(ctx context.Context, _, nv string) error {
			cfg, err := readMcliConfig()
			if err != nil {
				return err
			}
			a := cfg.rootAliases()
			if len(a) == 0 {
				return fmt.Errorf("no MinIO alias in %s/config.json", mcliConfigDir)
			}
			alias = a[0]
			out, err := mcli(ctx, mcliConfigDir, "", "--json", "admin", "user", "list", alias)
			if err != nil {
				return err
			}
			if !mcliHasUser(out, access) {
				// 'user add' would create a user without policy
				return fmt.Errorf("the s3_malware user is not in MinIO %s", alias)
			}
			return set(ctx, nv)
		},
		Revert: func(ctx context.Context, old, _ string) error { return set(ctx, old) },
		Finish: func(ctx context.Context, _, nv string) error {
			keys, _ := json.Marshal(map[string]string{"s3_malware_access_key_id": access, "s3_malware_secret_key_id": nv})
			if err := malwareVault(ctx, string(keys)); err != nil {
				return fmt.Errorf("IPS sensors keep the old key: %w", err)
			}
			return nil
		},
	}
}

// mcliHasUser: 'mcli --json admin user list' prints one JSON object per user.
func mcliHasUser(out, access string) bool {
	d := json.NewDecoder(strings.NewReader(out))
	for {
		var u struct{ AccessKey string }
		if d.Decode(&u) != nil {
			return false
		}
		if u.AccessKey == access {
			return true
		}
	}
}
