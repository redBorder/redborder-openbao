package bao

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/openbao/openbao/api/v2"
)

// startServer runs a real `bao server` (raft + unix socket) in a temp dir. Skips if bao is not installed.
func startServer(t *testing.T) *api.Client {
	t.Helper()
	bin, err := exec.LookPath("bao")
	if err != nil {
		t.Skip("bao binary not in PATH")
	}
	dir := t.TempDir()
	sock := filepath.Join(dir, "bao.sock")
	if err := os.Mkdir(filepath.Join(dir, "raft"), 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := fmt.Sprintf(`
disable_mlock = true
storage "raft" {
  path    = %q
  node_id = "t1"
}
listener "unix" {
  address     = %q
  tls_disable = true
  disable_unauthed_generate_root_endpoints = false
}
listener "tcp" {
  address     = "127.0.0.1:0"
  tls_disable = true
}
api_addr     = "http://127.0.0.1:8200"
cluster_addr = "http://127.0.0.1:8201"
`, filepath.Join(dir, "raft"), sock)
	if err := os.WriteFile(filepath.Join(dir, "cfg.hcl"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "server", "-config="+filepath.Join(dir, "cfg.hcl"))
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })

	c, err := NewClient("unix://" + sock)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err := WaitReachable(ctx, c); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestProdFlow(t *testing.T) {
	c := startServer(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	resp, err := c.Sys().InitWithContext(ctx, &api.InitRequest{SecretShares: 1, SecretThreshold: 1})
	if err != nil {
		t.Fatal(err)
	}
	key := resp.Keys[0]
	if _, err := c.Sys().UnsealWithContext(ctx, key); err != nil {
		t.Fatal(err)
	}
	if err := WaitActive(ctx, c); err != nil {
		t.Fatal(err)
	}
	c.SetToken(resp.RootToken)
	if err := Setup(ctx, c); err != nil {
		t.Fatal(err)
	}
	first, err := c.KVv2(KVMount).Get(ctx, "redis")
	if err != nil || len(first.Data["pass"].(string)) != 64 {
		t.Fatalf("generated redis pass: %v", err)
	}
	seed := t.TempDir()
	_ = os.WriteFile(filepath.Join(seed, "db_redborder.json"), []byte(`{"id":"db_redborder","username":"redborder","pass":"FromInstaller1"}`), 0o600)
	if n, err := ImportSeeds(ctx, c, seed); err != nil || n != 1 {
		t.Fatalf("ImportSeeds = %d, %v", n, err)
	}
	if left, _ := filepath.Glob(filepath.Join(seed, "*")); len(left) != 0 {
		t.Fatalf("seed files not wiped: %v", left)
	}
	if s, _ := c.KVv2(KVMount).Get(ctx, "db_redborder"); s.Data["pass"] != "FromInstaller1" || s.Data["id"] != nil {
		t.Fatalf("seed data = %v", s.Data)
	}
	_ = os.WriteFile(filepath.Join(seed, "db_redborder.json"), []byte(`{"pass":"Other"}`), 0o600)
	if n, _ := ImportSeeds(ctx, c, seed); n != 0 {
		t.Fatal("a second import must not overwrite an existing secret")
	}
	// Migration import replaces the generated value with the one the services already use
	if n, err := Import(ctx, c, map[string]map[string]interface{}{"redis": {"pass": "FromDataBag"}}); err != nil || n != 1 {
		t.Fatalf("Import = %d, %v", n, err)
	}
	if s, _ := c.KVv2(KVMount).Get(ctx, "redis"); s.Data["pass"] != "FromDataBag" {
		t.Fatal("Import must overwrite")
	}
	if _, err := Import(ctx, c, map[string]map[string]interface{}{"../sys": {"x": "y"}}); err == nil {
		t.Fatal("Import must refuse odd paths")
	}
	_, _ = c.KVv2(KVMount).Put(ctx, "redis", map[string]interface{}{"pass": first.Data["pass"]})
	if err := Setup(ctx, c); err != nil { // idempotent
		t.Fatalf("second Setup: %v", err)
	}
	if again, _ := c.KVv2(KVMount).Get(ctx, "redis"); again.Data["pass"] != first.Data["pass"] {
		t.Fatal("second Setup changed the redis password")
	}
	if err := c.Auth().Token().RevokeSelfWithContext(ctx, ""); err != nil {
		t.Fatal(err)
	}

	// After the initial root token is gone, the unseal key alone must give us a working token again.
	c.ClearToken()
	root, err := RootFromUnsealKey(ctx, c, key)
	if err != nil {
		t.Fatal(err)
	}
	c.SetToken(root)

	// managers asking at the same time cancel each other's attempt: each must still get a token
	errs := make(chan error, 3)
	for range 3 {
		go func() {
			cc, err := c.Clone()
			if err == nil {
				_, err = RootFromUnsealKey(ctx, cc, key)
			}
			errs <- err
		}()
	}
	for range 3 {
		if err := <-errs; err != nil {
			t.Fatalf("concurrent generate-root: %v", err)
		}
	}
	start := time.Now()
	if _, err := RootFromUnsealKey(ctx, c, strings.Repeat("0", 64)); err == nil || time.Since(start) > 2*time.Second {
		t.Fatalf("a wrong key must fail at once: %v after %s", err, time.Since(start))
	}
	if _, err := c.KVv2(KVMount).Put(ctx, "s3", map[string]interface{}{"s3_access_key_id": "AKID", "s3_secret_key_id": "SecretValue123"}); err != nil {
		t.Fatal(err)
	}
	agentDir := t.TempDir()
	if err := AgentLogin(ctx, c, "node2", agentDir); err != nil {
		t.Fatal(err)
	}
	if err := c.Auth().Token().RevokeSelfWithContext(ctx, ""); err != nil {
		t.Fatal(err)
	}

	// The agent credentials must log in and read secrets, nothing more.
	roleID, _ := os.ReadFile(filepath.Join(agentDir, "role_id"))
	secretID, _ := os.ReadFile(filepath.Join(agentDir, "secret_id"))
	if string(roleID) != "manager-node2" {
		t.Fatalf("role_id = %q", roleID)
	}
	if fi, _ := os.Stat(filepath.Join(agentDir, "secret_id")); fi.Mode().Perm() != 0o600 {
		t.Fatalf("secret_id mode = %v", fi.Mode().Perm())
	}
	c.ClearToken()
	login, err := c.Logical().WriteWithContext(ctx, "auth/approle/login", map[string]interface{}{
		"role_id": string(roleID), "secret_id": string(secretID),
	})
	if err != nil {
		t.Fatal(err)
	}
	c.SetToken(login.Auth.ClientToken)
	ac, err := c.Clone() // same unix socket, no token
	if err != nil {
		t.Fatal(err)
	}
	ac.ClearToken()
	if err := AppRoleLogin(ctx, ac, agentDir); err != nil {
		t.Fatal(err)
	}
	// The manager login may create a TLS key once, but not overwrite it or write anything else
	cs := t.TempDir()
	_ = os.WriteFile(filepath.Join(cs, "cert_webui.json"), []byte(`{"key":"-----BEGIN KEY-----"}`), 0o600)
	_ = os.WriteFile(filepath.Join(cs, "db_other.json"), []byte(`{"pass":"x"}`), 0o600)
	if n, err := ImportCertSeeds(ctx, ac, cs); err != nil || n != 1 {
		t.Fatalf("ImportCertSeeds = %d, %v", n, err)
	}
	if _, err := os.Stat(filepath.Join(cs, "db_other.json")); err != nil {
		t.Fatal("a non-cert seed must be left for init")
	}
	if _, err := ac.KVv2(KVMount).Put(ctx, "cert_webui", map[string]interface{}{"key": "replaced"}); err == nil {
		t.Fatal("manager login must not overwrite an existing cert key")
	}
	if _, err := ac.KVv2(KVMount).Put(ctx, "redis", map[string]interface{}{"pass": "x"}); err == nil {
		t.Fatal("manager login must not write other secrets")
	}
	// ...except the Chef server secrets file, which cinc-server-ctl changes on the node (create, then update)
	veil := "{\n  \"veil\": {\"type\": \"chef_secrets_file\", \"version\": 2, \"cipher\": {}, \"credentials\": \"c\"}\n}\n"
	veil2 := strings.Replace(veil, `"c"`, `"c2"`, 1)
	if err := PutChefServerSecrets(ctx, ac, []byte(veil), nil); err != nil {
		t.Fatalf("PutChefServerSecrets create: %v", err)
	}
	if err := PutChefServerSecrets(ctx, ac, []byte(veil2), []byte(veil)); err != nil {
		t.Fatalf("PutChefServerSecrets update: %v", err)
	}
	if err := PutChefServerSecrets(ctx, ac, []byte(veil), []byte(veil)); err == nil {
		t.Fatal("a change based on a stale copy must be refused")
	}
	if s, _ := c.KVv2(KVMount).Get(ctx, chefServerPath); s == nil || s.Data[chefServerField] != veil2 {
		t.Fatal("chef server secrets must be stored verbatim (the agent renders them back byte for byte)")
	}
	for _, bad := range []string{`{"other":1}`, `{"veil":null}`, `{"veil":{"type":"x"}}`} {
		if err := PutChefServerSecrets(ctx, ac, []byte(bad), []byte(veil2)); err == nil || strings.Contains(err.Error(), "other") {
			t.Fatalf("non-veil input %s must be refused without quoting it: %v", bad, err)
		}
	}
	// recover: the agent login exports every field of every secret (also non-secret fields like access key IDs)
	if exp, err := ExportAll(ctx, ac); err != nil || exp["s3"]["s3_access_key_id"] != "AKID" || exp["redis"]["pass"] == nil {
		t.Fatalf("ExportAll = %v keys, %v", len(exp), err)
	}
	if all, err := CollectSecrets(ctx, ac); err != nil || all["redis/pass"] == nil {
		t.Fatalf("agent credentials must list and read secrets for scan: %v %v", err, len(all))
	}
	kv, err := c.KVv2(KVMount).Get(ctx, "redis")
	if err != nil || kv.Data["pass"] == nil {
		t.Fatalf("secret read: %v %v", kv, err)
	}
	if err := c.Sys().PutPolicyWithContext(ctx, "x", `path "*" { capabilities = ["read"] }`); err == nil {
		t.Fatal("manager token must not write policies")
	}
}

func TestDecodeRootTokenRejectsMismatch(t *testing.T) {
	if _, err := decodeRootToken("AAAA", "toolongotp"); err == nil || !strings.Contains(err.Error(), "length") {
		t.Fatalf("want length error, got %v", err)
	}
}

func TestNodeAddress(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/catalog/node/m2":
			fmt.Fprint(w, `{"Node":{"Node":"m2","Address":"192.0.2.41"}}`)
		case "/v1/catalog/node/evil":
			fmt.Fprint(w, `{"Node":{"Node":"evil","Address":"-oProxyCommand=x"}}`)
		default:
			fmt.Fprint(w, `null`) // consul answers 200 + null for an unknown node
		}
	}))
	defer srv.Close()
	old := consulAPI
	consulAPI = srv.URL + "/v1/"
	defer func() { consulAPI = old }()

	if ip, err := NodeAddress(context.Background(), "m2"); err != nil || ip != "192.0.2.41" {
		t.Fatalf("m2: %q %v", ip, err)
	}
	for _, n := range []string{"unknown", "evil"} {
		if _, err := NodeAddress(context.Background(), n); err == nil {
			t.Errorf("%s: want an error", n)
		}
	}
}

func TestAgentLoginKeepsOneSecretID(t *testing.T) {
	c := rootServer(t)
	ctx := context.Background()
	dir := t.TempDir()
	if err := c.Sys().PutPolicyWithContext(ctx, managerPolicyName, `path "secret/data/*" { capabilities = ["read"] }`); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if err := AgentLogin(ctx, c, "m1", dir); err != nil {
			t.Fatal(err)
		}
	}
	l, err := c.Logical().ListWithContext(ctx, "auth/approle/role/manager-m1/secret-id")
	if err != nil || l == nil {
		t.Fatalf("list: %v", err)
	}
	if keys, _ := l.Data["keys"].([]interface{}); len(keys) != 1 {
		t.Fatalf("%d secret-ids, want 1", len(keys))
	}
	if p, _ := c.Sys().GetPolicyWithContext(ctx, managerPolicyName); p != managerPolicy {
		t.Fatal("manager policy not refreshed")
	}
	ac, _ := c.Clone()
	ac.ClearToken()
	if err := AppRoleLogin(ctx, ac, dir); err != nil {
		t.Fatalf("login with the kept secret-id: %v", err)
	}
	// recover: a soft-deleted secret has no data and is left out (Import refuses empty entries)
	if _, err := c.KVv2(KVMount).Put(ctx, "gone", map[string]interface{}{"pass": "x"}); err != nil {
		t.Fatal(err)
	}
	if err := c.KVv2(KVMount).Delete(ctx, "gone"); err != nil {
		t.Fatal(err)
	}
	exp, err := ExportAll(ctx, ac)
	if _, ok := exp["gone"]; err != nil || ok {
		t.Fatalf("soft-deleted secret exported: %v", err)
	}
}

func TestSecretFiles(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "minio.service.d"), 0o755)
	os.WriteFile(filepath.Join(dir, "minio.service.d", "50-openbao-minio-env.conf"),
		[]byte("[Service]\nExecStartPre=/bin/sh -c 'for i in $(seq 90); do [ -s /run/rb-secrets/minio/env ] && exit 0; sleep 1; done; exit 1'\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "minio.service.d", "10-other.conf"), []byte("[ -s /not/this ]"), 0o644)
	if f := SecretFiles(dir); len(f) != 1 || f[0] != "/run/rb-secrets/minio/env" {
		t.Fatalf("files %v", f)
	}
}

func TestKeyMarker(t *testing.T) {
	kv := map[string]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		k := strings.TrimPrefix(r.URL.Path, "/")
		switch r.Method {
		case http.MethodPut:
			b, _ := io.ReadAll(r.Body)
			kv[k] = string(b)
		case http.MethodDelete:
			delete(kv, k)
		default:
			v, ok := kv[k]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			io.WriteString(w, v)
		}
	}))
	defer srv.Close()
	orig := consulAPI
	consulAPI = srv.URL + "/"
	defer func() { consulAPI = orig }()
	ctx := context.Background()
	if m, err := KeyMarker(ctx, "n1"); err != nil || m != "" {
		t.Fatalf("missing marker: %q %v", m, err)
	}
	SetKeyPending(ctx, "n1", true)
	if m, _ := KeyMarker(ctx, "n1"); m != "1" {
		t.Fatalf("pending marker %q", m)
	}
	SetKeyMarker(ctx, "n1", "lost")
	if m, _ := KeyMarker(ctx, "n1"); m != "lost" {
		t.Fatalf("lost marker %q", m)
	}
	SetKeyPending(ctx, "n1", false)
	if m, _ := KeyMarker(ctx, "n1"); m != "" {
		t.Fatalf("cleared marker %q", m)
	}
}
