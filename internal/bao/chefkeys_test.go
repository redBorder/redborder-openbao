package bao

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStoreChefKeys(t *testing.T) {
	c := rootServer(t)
	ctx := context.Background()
	d := t.TempDir()
	old := []string{chefClientRB, chefClientKeyEtc, chefClientKeyRun, chefDataBagKeyEtc, chefDataBagKeyRun}
	defer func() {
		chefClientRB, chefClientKeyEtc, chefClientKeyRun, chefDataBagKeyEtc, chefDataBagKeyRun = old[0], old[1], old[2], old[3], old[4]
	}()
	chefClientRB, chefClientKeyEtc, chefDataBagKeyEtc = filepath.Join(d, "client.rb"), filepath.Join(d, "client.pem"), filepath.Join(d, "databag")
	chefClientKeyRun, chefDataBagKeyRun = filepath.Join(d, "run/cc/client.pem"), filepath.Join(d, "run/db/databag")
	for f, v := range map[string]string{chefClientRB: "log_level :info\nclient_key \"/etc/chef/client.pem\"\n", chefClientKeyEtc: "PEM", chefDataBagKeyEtc: "DBK"} {
		if err := os.WriteFile(f, []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// a migrated manager: both keys still files in /etc
	for i := 0; i < 2; i++ { // the second run must change nothing
		if err := StoreChefKeys(ctx, c, "m1"); err != nil {
			t.Fatal(err)
		}
	}
	for name, want := range map[string]string{"cert_chef_client_m1": "PEM", "cert_data_bag_secret": "DBK"} {
		if s, err := c.KVv2(KVMount).Get(ctx, name); err != nil || s.Data["key"] != want {
			t.Fatalf("kv %s: %v %v", name, err, s)
		}
	}
	for etc, run := range map[string]string{chefClientKeyEtc: chefClientKeyRun, chefDataBagKeyEtc: chefDataBagKeyRun} {
		if to, err := os.Readlink(etc); err != nil || to != run {
			t.Fatalf("%s is not a link to %s: %v", etc, run, err)
		}
	}
	if rb, _ := os.ReadFile(chefClientRB); !strings.Contains(string(rb), `client_key       "`+chefClientKeyRun+`"`) || !strings.Contains(string(rb), "log_level") {
		t.Fatalf("client.rb: %s", rb)
	}

	// keys already moved to /run but missing in OpenBao (an earlier version only stored the client key)
	if err := c.KVv2(KVMount).DeleteMetadata(ctx, "cert_data_bag_secret"); err != nil {
		t.Fatal(err)
	}
	if err := StoreChefKeys(ctx, c, "m1"); err != nil {
		t.Fatal(err)
	}
	if s, err := c.KVv2(KVMount).Get(ctx, "cert_data_bag_secret"); err != nil || s.Data["key"] != "DBK" {
		t.Fatalf("data bag key from /run: %v %v", err, s)
	}
}
