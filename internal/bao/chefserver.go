package bao

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/openbao/openbao/api/v2"
)

// chefServerPath/chefServerField hold the Chef server's veil secrets file verbatim (the cipher key is inside).
const chefServerPath, chefServerField = "chef_server", "secrets_json"

// PutChefServerSecrets stores the Chef server secrets file after cinc-server-ctl changed it. rendered is this
// manager's agent copy, the base of the change: when OpenBao already holds something else, the change is refused.
func PutChefServerSecrets(ctx context.Context, c *api.Client, raw, rendered []byte) error {
	var f struct {
		Veil map[string]json.RawMessage `json:"veil"`
	}
	if json.Unmarshal(raw, &f) != nil {
		return errors.New("chef server secrets: not a veil secrets file") // no detail: it could quote the content
	}
	for _, k := range []string{"type", "cipher", "credentials"} {
		if v := f.Veil[k]; len(v) == 0 || string(v) == "null" {
			return errors.New("chef server secrets: not a veil secrets file")
		}
	}
	cas := 0
	cur, err := c.KVv2(KVMount).Get(ctx, chefServerPath)
	switch {
	case err == nil:
		if old, _ := cur.Data[chefServerField].(string); old != string(rendered) {
			return errors.New("chef server secrets: OpenBao holds a newer version than this manager's copy " +
				"(openbao-agent not re-rendered yet): wait a minute and run the cinc-server-ctl command again")
		}
		cas = cur.VersionMetadata.Version
	case !errors.Is(err, api.ErrSecretNotFound):
		return fmt.Errorf("read %s: %w", chefServerPath, err)
	}
	if _, err := c.KVv2(KVMount).Put(ctx, chefServerPath, map[string]interface{}{chefServerField: string(raw)},
		api.WithCheckAndSet(cas)); err != nil {
		return fmt.Errorf("write %s: %w", chefServerPath, err)
	}
	return nil
}

var (
	s3RootJSON       = "/run/rb-secrets/root/s3.json"
	chefSecretsEtc   = "/etc/cinc-project/private-cinc-secrets.json"
	ChefSecretsRun   = "/run/rb-secrets/cinc-server/private-cinc-secrets.json"
	chefServerCtl    = "/usr/lib/redborder/bin/rb_cinc_server_ctl"
	chefServerCtlBin = "/usr/bin/cinc-server-ctl"
)

// ChefS3 (node side) puts the new MinIO root password into the Chef server's secrets store.
func ChefS3(ctx context.Context, pass string) (string, error) {
	ctl, err := chefCtl()
	if err != nil || ctl == "" {
		return "no chef server here", err
	}
	if pass, err = s3RootPass(pass); err != nil {
		return "", err
	}
	if strings.ContainsAny(pass, "\r\n") {
		return "", errors.New("the S3 root password contains a line break")
	}
	// set-secret reads the value twice from its prompt, here stdin. No --with-restart: bookshelf crashes on a
	// follower and its crash report shows the secret.
	out, err := chefCmd(ctx, ctl, pass+"\n"+pass+"\n", "set-secret", "bookshelf", "secret_access_key").CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("cinc-server-ctl set-secret failed (%v): %s", err, firstLine(strings.ReplaceAll(string(out), pass, "<redacted>")))
	}
	// the agent may still be re-rendering the secrets file show-secret reads
	for i := 0; ; i++ {
		got, err := chefCmd(ctx, ctl, "", "show-secret", "bookshelf", "secret_access_key").Output()
		if err == nil && strings.TrimSpace(string(got)) == pass {
			break
		}
		if i == 10 {
			return "", fmt.Errorf("set-secret did not store the new bookshelf secret (read back differs)")
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(3 * time.Second):
		}
	}
	return restartErchef(ctx, "chef server updated")
}

// ChefS3Restart (node side, after ChefS3 ran on another manager): with OpenBao, wait until the agent rendered
// the new password here and restart erchef; without OpenBao every manager needs its own ChefS3.
func ChefS3Restart(ctx context.Context, pass string) (string, error) {
	ctl, err := chefCtl()
	if err != nil || ctl == "" {
		return "no chef server here", err
	}
	if _, err := os.Stat(ChefSecretsRun); err != nil {
		return ChefS3(ctx, pass)
	}
	if pass, err = s3RootPass(pass); err != nil {
		return "", err
	}
	if left := waitAll(ctx, []string{ctl}, chefRenderWait, func(string) bool {
		out, err := chefCmd(ctx, ctl, "", "show-secret", "bookshelf", "secret_access_key").Output()
		return err == nil && strings.TrimSpace(string(out)) == pass
	}); len(left) > 0 {
		return "", fmt.Errorf("%s does not have the new password after %s (openbao-agent running?)", ChefSecretsRun, chefRenderWait)
	}
	return restartErchef(ctx, "chef server restarted with the new password")
}

// chefRenderWait: how long ChefS3Restart waits for the agent's re-render.
var chefRenderWait = 3 * time.Minute

// chefCtl: the cinc-server-ctl to use here, "" when this manager has no Chef server.
func chefCtl() (string, error) {
	if _, err := os.Stat(chefServerCtlBin); err != nil {
		return "", nil
	}
	_, errEtc := os.Stat(chefSecretsEtc)
	_, errRun := os.Stat(ChefSecretsRun)
	if errEtc != nil && errRun != nil {
		return "", nil
	}
	if _, err := os.Stat(chefServerCtl); err == nil {
		return chefServerCtl, nil
	}
	if errRun == nil {
		return "", fmt.Errorf("%s is missing: cinc-server-ctl alone would not store the change in OpenBao", chefServerCtl)
	}
	return chefServerCtlBin, nil
}

func s3RootPass(pass string) (string, error) {
	if pass != "" {
		return pass, nil
	}
	raw, err := os.ReadFile(s3RootJSON)
	if err != nil {
		return "", err
	}
	var s map[string]string
	if err := json.Unmarshal(raw, &s); err != nil || s["s3_secret_key_id"] == "" {
		return "", fmt.Errorf("no s3_secret_key_id in %s", s3RootJSON)
	}
	return s["s3_secret_key_id"], nil
}

func chefCmd(ctx context.Context, ctl, stdin string, args ...string) *exec.Cmd {
	tmp := filepath.Join(runDir, "cinc-server-ctl")
	_ = os.MkdirAll(tmp, 0o700)
	cmd := exec.CommandContext(ctx, ctl, args...)
	cmd.Dir = "/"
	cmd.Env = append(cleanEnv(), "TMPDIR="+tmp)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	return cmd
}

// restartErchef: try-restart, so only where erchef runs (the node with the active Chef server)
func restartErchef(ctx context.Context, msg string) (string, error) {
	if out, err := systemctl(ctx, "try-restart", "opscode-erchef.service"); err != nil {
		return "", fmt.Errorf("restart opscode-erchef: %v %s", err, firstLine(out))
	}
	return msg, nil
}

// cleanEnv: the environment without Ruby variables (cinc-server-ctl brings its own embedded Ruby)
func cleanEnv() []string {
	var env []string
	for _, e := range os.Environ() {
		k, _, _ := strings.Cut(e, "=")
		switch k {
		case "GEM_HOME", "GEM_PATH", "GEM_ROOT", "RUBYOPT", "RUBYLIB", "BUNDLE_GEMFILE":
			continue
		}
		env = append(env, e)
	}
	return env
}
