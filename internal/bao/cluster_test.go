package bao

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/openbao/openbao/api/v2"
)

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// startNode runs one manager-like OpenBao (the cookbook's listeners) that retry_joins join if set.
func startNode(t *testing.T, id, join string) (*api.Client, string) {
	t.Helper()
	bin, err := exec.LookPath("bao")
	if err != nil {
		t.Skip("bao binary not in PATH")
	}
	dir := t.TempDir()
	sock := filepath.Join(dir, "bao.sock")
	_ = os.Mkdir(filepath.Join(dir, "raft"), 0o700)
	port, cport := freePort(t), freePort(t) // the default cluster port (API + 1) may already be taken
	api := fmt.Sprintf("127.0.0.1:%d", port)
	retry := ""
	if join != "" {
		retry = fmt.Sprintf("retry_join {\n leader_api_addr = %q\n}", join)
	}
	cfg := fmt.Sprintf(`
disable_mlock = true
storage "raft" {
  path    = %q
  node_id = %q
  %s
}
listener "unix" {
  address     = %q
  tls_disable = true
  disable_unauthed_generate_root_endpoints = false
}
listener "tcp" {
  address     = %q
  tls_disable = true
  disable_unauthed_generate_root_endpoints = false
  cluster_address = "127.0.0.1:%d"
}
api_addr     = "http://%s"
cluster_addr = "https://127.0.0.1:%d"
`, filepath.Join(dir, "raft"), id, retry, sock, api, cport, api, cport)
	_ = os.WriteFile(filepath.Join(dir, "cfg.hcl"), []byte(cfg), 0o600)
	cmd := exec.Command(bin, "server", "-config="+filepath.Join(dir, "cfg.hcl"))
	if os.Getenv("BAO_TEST_LOG") != "" {
		cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	}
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
	return c, "http://" + api
}

// The follower flow of 'rb_openbao unseal'.
func TestJoinFollower(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	n1, addr1 := startNode(t, "n1", "")
	resp, err := n1.Sys().InitWithContext(ctx, &api.InitRequest{SecretShares: 1, SecretThreshold: 1})
	if err != nil {
		t.Fatal(err)
	}
	key := resp.Keys[0]
	if _, err := n1.Sys().UnsealWithContext(ctx, key); err != nil {
		t.Fatal(err)
	}
	if err := WaitActive(ctx, n1); err != nil {
		t.Fatal(err)
	}
	n1.SetToken(resp.RootToken)
	if err := Setup(ctx, n1); err != nil {
		t.Fatal(err)
	}
	if err := n1.Auth().Token().RevokeSelfWithContext(ctx, ""); err != nil {
		t.Fatal(err)
	}

	n2, _ := startNode(t, "n2", addr1)
	if _, err := n2.Sys().UnsealWithContext(ctx, key); err != nil {
		t.Fatal(err)
	}
	if err := WaitUnsealed(ctx, n2); err != nil {
		t.Fatal(err)
	}
	active, err := activeClient(ctx, n2)
	if err != nil {
		t.Fatal(err)
	}
	if active == n2 || active.Address() != addr1 {
		t.Fatalf("active client = %s, want the first node %s", active.Address(), addr1)
	}
	token, err := RootFromUnsealKey(ctx, active, key)
	if err != nil {
		t.Fatal(err)
	}
	active.SetToken(token)
	agentDir := t.TempDir()
	if err := AgentLogin(ctx, active, "n2", agentDir); err != nil {
		t.Fatal(err)
	}
	if err := active.Auth().Token().RevokeSelfWithContext(ctx, ""); err != nil {
		t.Fatal(err)
	}

	// the agent on n2 talks to its own (standby) socket
	if err := loginRetry(ctx, n2, agentDir); err != nil {
		t.Fatal(err)
	}
	s, err := n2.KVv2(KVMount).Get(ctx, "redis")
	if err != nil || s.Data["pass"] == nil {
		t.Fatalf("secret read through the standby: %v %v", s, err)
	}
}

// The standby may not have replicated a fresh secret_id yet: retry like the agent does.
func loginRetry(ctx context.Context, c *api.Client, dir string) error {
	var err error
	for i := 0; i < 20; i++ {
		if err = AppRoleLogin(ctx, c, dir); err == nil {
			return nil
		}
		time.Sleep(500 * time.Millisecond)
	}
	return err
}

func TestActiveClientStaleLeader(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, `{"ha_enabled":true,"is_self":false,"leader_address":"http://127.0.0.1:%d"}`, freePort(t))
	}))
	defer srv.Close()
	c, err := NewClient(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := activeClient(context.Background(), c); err == nil {
		t.Fatal("unreachable leader accepted")
	}
}
