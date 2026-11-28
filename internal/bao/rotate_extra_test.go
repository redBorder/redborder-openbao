package bao

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestRandomAlnum(t *testing.T) {
	v, err := randomAlnum(40)
	if err != nil || !regexp.MustCompile(`^[A-Za-z0-9]{40}$`).MatchString(v) {
		t.Fatalf("%d %v", len(v), err)
	}
}

// fakeNodes is a NodeExec that records every call; argv never carries values, stdin does.
type fakeNodes struct {
	mu    sync.Mutex
	state map[string]string
	ready func(node, stdin string) bool
	calls []string
	stdin map[string]string
}

func (f *fakeNodes) run(_ context.Context, node, stdin string, op ...string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, node+":"+op[0])
	if f.stdin == nil {
		f.stdin = map[string]string{}
	}
	f.stdin[node+":"+op[0]] = stdin
	switch op[0] {
	case "vrrp-state":
		return f.state[node] + "\n", nil
	case "vrrp-ready", "vrrp-ready-active":
		if f.ready(node, strings.TrimSpace(stdin)) {
			return "", nil
		}
		return "", errors.New("not yet")
	case "chef-s3":
		return "chef server updated\n", nil
	}
	return "", nil
}

func (f *fakeNodes) called(s string) bool {
	for _, c := range f.calls {
		if c == s {
			return true
		}
	}
	return false
}

func TestVrrpRotation(t *testing.T) {
	pollInterval = 10 * time.Millisecond
	c := rootServer(t)
	ctx := context.Background()
	if _, err := c.KVv2(KVMount).Put(ctx, "vrrp", map[string]interface{}{"pass": "oldpass1", "start_id": "111"}); err != nil {
		t.Fatal(err)
	}
	nodes := []string{"", "192.0.2.41", "192.0.2.42"}

	// a node with keepalived enabled but not running: refused before anything is stopped
	f := &fakeNodes{state: map[string]string{"": "active", "192.0.2.41": "broken", "192.0.2.42": "off"}}
	if err := Rotate(ctx, c, VrrpRotation(nodes, f.run)); err == nil || f.called(":vrrp-hold") || kvField(t, c, "vrrp", "pass") != "oldpass1" {
		t.Fatalf("broken node: err=%v calls=%v", err, f.calls)
	}

	// keeper = the PostgreSQL VIP holder (.41); this node is held until every node has the new file
	readyCalls := 0
	f = &fakeNodes{state: map[string]string{"": "active", "192.0.2.41": "active pg", "192.0.2.42": "off"}}
	f.ready = func(node, v string) bool {
		readyCalls++
		if !f.called(":vrrp-hold") || f.called(":vrrp-release") {
			t.Errorf("ready check outside the hold: %v", f.calls)
		}
		return v == kvField(t, c, "vrrp", "pass") && readyCalls > 2 // first checks: agent not re-rendered yet
	}
	if err := Rotate(ctx, c, VrrpRotation(nodes, f.run)); err != nil {
		t.Fatal(err)
	}
	nv := kvField(t, c, "vrrp", "pass")
	if len(nv) != 8 || kvField(t, c, "vrrp", "start_id") != "111" {
		t.Fatalf("kv: len %d", len(nv))
	}
	if f.called("192.0.2.41:vrrp-hold") || f.called("192.0.2.42:vrrp-hold") || !f.called(":vrrp-release") {
		t.Fatalf("calls %v", f.calls)
	}
	if !f.called("192.0.2.41:vrrp-ready-active") || !f.called(":vrrp-ready") {
		t.Fatalf("keeper must be checked as running: %v", f.calls)
	}
	if f.stdin[":vrrp-hold"] != "" || f.stdin["192.0.2.41:vrrp-ready-active"] != nv+"\n" {
		t.Fatal("value not (only) on stdin of vrrp-ready")
	}

	// Revert (KV write failed) releases the held node
	f = &fakeNodes{state: map[string]string{"": "active pg", "192.0.2.41": "active"}}
	r := VrrpRotation(nodes[:2], f.run)
	if err := r.Apply(ctx, "a", "b"); err != nil || !f.called("192.0.2.41:vrrp-hold") || f.called(":vrrp-hold") {
		t.Fatalf("apply: %v %v", err, f.calls)
	}
	if err := r.Revert(ctx, "a", "b"); err != nil || !f.called("192.0.2.41:vrrp-release") {
		t.Fatalf("revert: %v %v", err, f.calls)
	}

	// no keepalived anywhere: KV only
	f = &fakeNodes{state: map[string]string{"": "off"}}
	if err := Rotate(ctx, c, VrrpRotation(nodes[:1], f.run)); err != nil || len(f.calls) != 1 {
		t.Fatalf("no keepalived: %v %v", err, f.calls)
	}
}

func TestVrrpNodeSide(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	keepalivedConf = filepath.Join(dir, "keepalived.conf")
	conf := "vrrp_sync_group vg_192.0.2.50_postgresql {\n}\nvrrp_instance vi_192.0.2.50 {\n    authentication {\n        auth_pass newpass1\n    }\n}\nvrrp_instance vi_192.0.2.51 {\n        auth_pass newpass1\n}\n"
	if err := os.WriteFile(keepalivedConf, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	active, started := "active", time.Now().Add(time.Minute).Unix()
	systemctl = func(_ context.Context, a ...string) (string, error) {
		switch a[0] {
		case "is-active":
			return active, nil
		case "is-enabled":
			return "enabled", nil
		case "show":
			return "@" + strconv.FormatInt(started, 10), nil
		}
		return "", nil
	}
	_, vip, _ := net.ParseCIDR("192.0.2.50/32")
	localAddrs = func() ([]net.Addr, error) { return []net.Addr{&net.IPNet{IP: vip.IP, Mask: vip.Mask}}, nil }

	if st, _ := VrrpState(ctx); st != "active pg" {
		t.Fatalf("state %q", st)
	}
	localAddrs = func() ([]net.Addr, error) { return nil, nil }
	active = "inactive"
	if st, _ := VrrpState(ctx); st != "broken" {
		t.Fatalf("state %q", st)
	}
	if err := VrrpReady(ctx, "newpass1", false); err != nil { // stopped (held): the file is enough
		t.Fatal(err)
	}
	if err := VrrpReady(ctx, "newpass1", true); err == nil {
		t.Fatal("stopped keeper accepted")
	}
	if err := VrrpReady(ctx, "otherpw1", false); err == nil {
		t.Fatal("old file accepted")
	}
	active = "active"
	if err := VrrpReady(ctx, "newpass1", true); err != nil {
		t.Fatal(err)
	}
	started = time.Now().Add(-time.Hour).Unix() // running since before the render
	if err := VrrpReady(ctx, "newpass1", true); err == nil {
		t.Fatal("keepalived not restarted but ready")
	}
}

// mcli fixture: config dir with root aliases for two managers, "local" and "malware"
func fakeMcliConfig(t *testing.T) {
	t.Helper()
	mcliConfigDir, runDir = t.TempDir(), t.TempDir()
	alias := func(url, ak, sk string) map[string]string {
		return map[string]string{"url": url, "accessKey": ak, "secretKey": sk, "api": "s3v4", "path": "auto"}
	}
	cfg := mcliConfig{Version: "10", Aliases: map[string]map[string]string{
		"local":   alias("http://localhost:9000", "rootuser", "oldroot"),
		"malware": alias("http://malware.s3.service:9000", "malwareuser", "oldmal"),
		"rb-a":    alias("http://rb-a.cluster:9000", "rootuser", "oldroot"),
		"rb-b":    alias("http://rb-b.cluster:9000", "rootuser", "oldroot"),
	}}
	raw, _ := json.Marshal(cfg)
	if err := os.WriteFile(filepath.Join(mcliConfigDir, "config.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestS3MalwareRotation(t *testing.T) {
	c := rootServer(t)
	ctx := context.Background()
	fakeMcliConfig(t)
	if _, err := c.KVv2(KVMount).Put(ctx, "s3_malware", map[string]interface{}{
		"s3_malware_access_key_id": "malwareuser", "s3_malware_secret_key_id": "oldmal"}); err != nil {
		t.Fatal(err)
	}
	users := `{"status":"success","accessKey":"other","policyName":"x"}` + "\n" +
		`{"status":"success","accessKey":"malwareuser","policyName":"malware-policy","userStatus":"enabled"}` + "\n"
	var adds []string
	var argv []string
	mcli = func(_ context.Context, dir, stdin string, args ...string) (string, error) {
		argv = append(argv, args...)
		if dir != mcliConfigDir {
			t.Errorf("config dir %s", dir)
		}
		if strings.Join(args, " ") == "--json admin user list rb-a" {
			return users, nil
		}
		if strings.Join(args, " ") == "admin user add rb-a" {
			adds = append(adds, stdin)
			return "", nil
		}
		return "", errors.New("unexpected")
	}
	var vault string
	malwareVault = func(_ context.Context, keys string) error { vault = keys; return nil }

	if err := Rotate(ctx, c, S3MalwareRotation("malwareuser")); err != nil {
		t.Fatal(err)
	}
	nv := kvField(t, c, "s3_malware", "s3_malware_secret_key_id")
	if len(nv) != 40 || len(adds) != 1 || adds[0] != "malwareuser\n"+nv+"\n" {
		t.Fatalf("adds %d, kv len %d", len(adds), len(nv))
	}
	var v map[string]string
	if json.Unmarshal([]byte(vault), &v) != nil || v["s3_malware_access_key_id"] != "malwareuser" || v["s3_malware_secret_key_id"] != nv {
		t.Fatal("vault not updated with the new key")
	}
	if strings.Contains(strings.Join(argv, " "), nv) || strings.Contains(strings.Join(argv, " "), "malwareuser") {
		t.Fatal("value in argv")
	}

	// user missing: 'user add' would create one without policy -> refused, KV unchanged
	users = `{"status":"success","accessKey":"other"}`
	adds = nil
	if err := Rotate(ctx, c, S3MalwareRotation("malwareuser")); err == nil || len(adds) != 0 || kvField(t, c, "s3_malware", "s3_malware_secret_key_id") != nv {
		t.Fatalf("missing user: %v", err)
	}
}

func TestS3RootRotation(t *testing.T) {
	pollInterval = 10 * time.Millisecond
	c := rootServer(t)
	ctx := context.Background()
	fakeMcliConfig(t)
	if _, err := c.KVv2(KVMount).Put(ctx, "s3", map[string]interface{}{
		"s3_access_key_id": "rootuser", "s3_secret_key_id": "oldroot"}); err != nil {
		t.Fatal(err)
	}
	down := map[string]bool{}
	var tmp string
	checks := 0
	var argv []string
	mcli = func(_ context.Context, dir, _ string, args ...string) (string, error) {
		argv = append(argv, args...)
		a := args[len(args)-1]
		if strings.Join(args[:2], " ") != "admin info" || a == "local" || a == "malware" {
			t.Errorf("unexpected mcli %v", args)
		}
		if dir == mcliConfigDir { // current key
			if down[a] {
				return "", errors.New("down")
			}
			return "ok", nil
		}
		tmp = dir
		fi, err := os.Stat(filepath.Join(dir, "config.json"))
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("temp config: %v", err)
		}
		raw, _ := os.ReadFile(filepath.Join(dir, "config.json"))
		var cfg mcliConfig
		_ = json.Unmarshal(raw, &cfg)
		if cfg.Aliases[a]["accessKey"] != "rootuser" || cfg.Aliases[a]["secretKey"] != kvField(t, c, "s3", "s3_secret_key_id") {
			return "", errors.New("access denied")
		}
		checks++
		if checks < 3 { // MinIO not restarted yet
			return "", errors.New("access denied")
		}
		return "ok", nil
	}

	// one MinIO down: refused, KV unchanged, Chef untouched
	down["rb-b"] = true
	f := &fakeNodes{}
	if err := Rotate(ctx, c, S3RootRotation([]string{"", "192.0.2.41"}, f.run)); err == nil || len(f.calls) != 0 || kvField(t, c, "s3", "s3_secret_key_id") != "oldroot" {
		t.Fatalf("down: %v", err)
	}
	down["rb-b"] = false
	if err := Rotate(ctx, c, S3RootRotation([]string{"", "192.0.2.41"}, f.run)); err != nil {
		t.Fatal(err)
	}
	nv := kvField(t, c, "s3", "s3_secret_key_id")
	if len(nv) != 40 || kvField(t, c, "s3", "s3_access_key_id") != "rootuser" {
		t.Fatalf("kv len %d", len(nv))
	}
	if !f.called(":chef-s3") || f.called("192.0.2.41:chef-s3") || f.stdin["192.0.2.41:chef-s3-restart"] != nv+"\n" {
		t.Fatalf("chef calls %v", f.calls)
	}
	// erchef restarts once more on every manager, after the update: the secrets file may change after the first one
	if last := f.calls[len(f.calls)-2:]; last[0] != ":chef-s3-restart" || last[1] != "192.0.2.41:chef-s3-restart" {
		t.Fatalf("final erchef restarts missing: %v", f.calls)
	}
	if _, err := os.Stat(tmp); !os.IsNotExist(err) {
		t.Fatal("temp mcli config left behind")
	}
	if strings.Contains(strings.Join(argv, " "), nv) {
		t.Fatal("value in argv")
	}
}

func TestMcliHasUser(t *testing.T) {
	if mcliHasUser("not json", "a") || !mcliHasUser(`{"accessKey":"b"}{"accessKey":"a"}`, "a") {
		t.Fatal()
	}
}

func TestChefS3NodeSide(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	runDir, chefRenderWait, pollInterval = dir, 200*time.Millisecond, 10*time.Millisecond
	chefServerCtlBin = filepath.Join(dir, "cinc-server-ctl")
	chefServerCtl = filepath.Join(dir, "rb_cinc_server_ctl")
	chefSecretsEtc = filepath.Join(dir, "etc-secrets.json")
	ChefSecretsRun = filepath.Join(dir, "run-secrets.json")
	store := filepath.Join(dir, "store")
	var restarts int
	systemctl = func(_ context.Context, a ...string) (string, error) {
		if a[0] == "try-restart" {
			restarts++
		}
		return "", nil
	}
	ctl := "#!/bin/sh\nif [ \"$1\" = show-secret ]; then cat " + store + "; else read a; read b; [ \"$a\" = \"$b\" ] && [ -z \"$BOOKSHELF_SECRET_ACCESS_KEY\" ] && printf %s \"$b\" > " + store + "; fi\n"

	// no cinc-server-ctl: no Chef server, even with an agent-rendered secrets file
	_ = os.WriteFile(ChefSecretsRun, []byte("{}"), 0o600)
	if msg, err := ChefS3(ctx, "newpass"); err != nil || msg != "no chef server here" {
		t.Fatalf("%q %v", msg, err)
	}
	// OpenBao mode without rb_cinc_server_ctl: fail, plain cinc-server-ctl would not store it in OpenBao
	_ = os.WriteFile(chefServerCtlBin, []byte(ctl), 0o700)
	if _, err := ChefS3(ctx, "newpass"); err == nil {
		t.Fatal("raw cinc-server-ctl used in OpenBao mode")
	}
	_ = os.WriteFile(chefServerCtl, []byte(ctl), 0o700)
	if msg, err := ChefS3(ctx, "newpass"); err != nil || msg != "chef server updated" || restarts != 1 {
		t.Fatalf("%q %v %d", msg, err, restarts)
	}
	// another manager: waits for the render, never sets the secret itself
	_ = os.WriteFile(store, []byte("oldpass\n"), 0o600)
	if _, err := ChefS3Restart(ctx, "newpass"); err == nil || restarts != 1 {
		t.Fatalf("restarted before the render: %v", err)
	}
	if b, _ := os.ReadFile(store); string(b) != "oldpass\n" {
		t.Fatal("chef-s3-restart changed the secret")
	}
	_ = os.WriteFile(store, []byte("newpass\n"), 0o600)
	if msg, err := ChefS3Restart(ctx, "newpass"); err != nil || restarts != 2 || strings.Contains(msg, "updated") {
		t.Fatalf("%q %v %d", msg, err, restarts)
	}
}
