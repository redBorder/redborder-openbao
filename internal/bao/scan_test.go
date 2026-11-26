package bao

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestScanFindsOnlyPersistentCopies(t *testing.T) {
	root := t.TempDir()
	mem := filepath.Join(root, "run")
	for _, d := range []string{"etc/redis", "run/rb-secrets"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write := func(rel, s string) {
		if err := os.WriteFile(filepath.Join(root, rel), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("etc/redis/redis-base.conf", "port 26379\nrequirepass S3cretValue\n")
	write("etc/redis/clean.conf", "include /run/rb-secrets/redis/auth.conf\n")
	write("run/rb-secrets/auth.conf", "requirepass S3cretValue\n")
	_ = os.Symlink(filepath.Join(root, "run/rb-secrets/auth.conf"), filepath.Join(root, "etc/redis/link.conf"))

	got, err := Scan([]string{root}, []string{mem}, map[string][]byte{"redis/pass": []byte("S3cretValue")})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].File != filepath.Join(root, "etc/redis/redis-base.conf") || got[0].Secret != "redis/pass" {
		t.Fatalf("findings: %+v", got)
	}
}

func TestMemoryMountsIncludesRun(t *testing.T) {
	m, err := MemoryMounts()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range m {
		if p == "/run" || p == "/dev/shm" {
			return
		}
	}
	t.Fatalf("no /run or /dev/shm tmpfs in %v", m)
}

func TestAccessKeyIDsAreNotSecret(t *testing.T) {
	if isSecretField("s3_access_key_id") || isSecretField("s3_malware_access_key_id") {
		t.Fatal("access key IDs must not be scanned")
	}
	if !isSecretField("s3_secret_key_id") || !isSecretField("pass") || !isSecretField("key") {
		t.Fatal("secret fields must be scanned")
	}
	if isSecretValue("vault", "hash_key", "yourenterprisekey") {
		t.Fatal("default vault hash_key placeholder must not be scanned")
	}
	if !isSecretValue("vault", "hash_key", "customHashKey123") {
		t.Fatal("custom vault hash_key must be scanned")
	}
}

func TestExceptions(t *testing.T) {
	f := filepath.Join(t.TempDir(), "exc")
	_ = os.WriteFile(f, []byte("# known\n/etc/cinc-project/cinc-server.rb\n/opt/cinc-project/embedded/nodes/*.json  # per node\n/var/minio/data/.minio.sys/**\n\n"), 0o644)
	p, err := ReadExceptions(f)
	if err != nil || len(p) != 3 {
		t.Fatalf("ReadExceptions = %v, %v", p, err)
	}
	for file, want := range map[string]bool{
		"/etc/cinc-project/cinc-server.rb":                      true,
		"/opt/cinc-project/embedded/nodes/manager-1.json":       true,
		"/opt/cinc-project/embedded/nodes/sub/x.json":           false,
		"/var/minio/data/.minio.sys/config/iam/users/x/xl.meta": true,
		"/var/minio/data/bucket/x":                              false,
		"/etc/redis/redis-base.conf":                            false,
	} {
		if got := IsException(file, p); got != want {
			t.Errorf("IsException(%s) = %v, want %v", file, got, want)
		}
	}
	if p, err := ReadExceptions(filepath.Join(t.TempDir(), "missing")); err != nil || p != nil {
		t.Fatal("a missing file means no exceptions")
	}
}

func TestSetKeyPending(t *testing.T) {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.Method+" "+r.URL.Path)
	}))
	defer srv.Close()
	old := consulAPI
	consulAPI = srv.URL + "/v1/"
	defer func() { consulAPI = old }()
	if err := SetKeyPending(context.Background(), "rb-node1", true); err != nil {
		t.Fatal(err)
	}
	if err := SetKeyPending(context.Background(), "rb-node1", false); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != "PUT /v1/kv/openbao/unseal_key_pending/rb-node1" || got[1] != "DELETE /v1/kv/openbao/unseal_key_pending/rb-node1" {
		t.Fatalf("requests: %v", got)
	}
}

func TestSecretUnits(t *testing.T) {
	d := t.TempDir()
	for _, f := range []string{"webui.service.d/50-openbao-webui-aws.conf", "webui.service.d/50-openbao-webui-db.conf",
		"redis.service.d/50-openbao-redis-auth.conf", "redis.service.d/10-other.conf", "nginx.service.d/60-x.conf"} {
		_ = os.MkdirAll(filepath.Join(d, filepath.Dir(f)), 0o755)
		_ = os.WriteFile(filepath.Join(d, f), nil, 0o644)
	}
	got := SecretUnits(d)
	if len(got) != 2 || got[0] != "redis.service" || got[1] != "webui.service" {
		t.Fatalf("SecretUnits = %v", got)
	}
}
