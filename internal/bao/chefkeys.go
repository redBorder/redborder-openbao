package bao

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"

	"github.com/openbao/openbao/api/v2"
)

// The Chef client key and the data bag key: in OpenBao and /run only, /etc/chef keeps links.
var (
	chefClientRB      = "/etc/chef/client.rb"
	chefClientKeyEtc  = "/etc/chef/client.pem"
	chefClientKeyRun  = "/run/rb-secrets/chef-client/client.pem"
	chefDataBagKeyEtc = "/etc/chef/encrypted_data_bag_secret"
	chefDataBagKeyRun = "/run/rb-secrets/chef-databag/encrypted_data_bag_secret"
)

var clientKeyLine = regexp.MustCompile(`(?m)^client_key .*$`)

// StoreChefKeys runs once OpenBao is usable on this node (init, unseal): the node's Chef client key and the data
// bag key go into OpenBao if they are not there yet, and keys still in /etc/chef move to /run (a migration, or a
// manager joined during one). Both are stored before the move: /run alone is lost at the next reboot.
func StoreChefKeys(ctx context.Context, c *api.Client, host string) error {
	if err := storeKeyOnce(ctx, c, certSeedPrefix+"chef_client_"+host, chefClientKeyEtc, chefClientKeyRun); err != nil {
		return fmt.Errorf("store the Chef client key: %w", err)
	}
	if err := storeKeyOnce(ctx, c, certSeedPrefix+"data_bag_secret", chefDataBagKeyEtc, chefDataBagKeyRun); err != nil {
		return fmt.Errorf("store the data bag key: %w", err)
	}
	for _, k := range [][2]string{{chefClientKeyEtc, chefClientKeyRun}, {chefDataBagKeyEtc, chefDataBagKeyRun}} {
		if err := moveToRun(k[0], k[1]); err != nil {
			return err
		}
	}
	rb, err := os.ReadFile(chefClientRB)
	if err != nil || !clientKeyLine.Match(rb) {
		return nil
	}
	// chef-client refuses to read its key through a symlink
	return os.WriteFile(chefClientRB, clientKeyLine.ReplaceAll(rb, []byte(`client_key       "`+chefClientKeyRun+`"`)), 0o644)
}

// storeKeyOnce puts the key file (still in /etc, or already in /run) into KV name unless OpenBao has it.
func storeKeyOnce(ctx context.Context, c *api.Client, name, etc, run string) error {
	if _, err := c.KVv2(KVMount).Get(ctx, name); !errors.Is(err, api.ErrSecretNotFound) {
		return err
	}
	src := run
	if isRegular(etc) {
		src = etc
	}
	key, err := os.ReadFile(src)
	if err != nil {
		return nil // not there yet (e.g. not registered with the Chef server): the next unseal stores it
	}
	_, err = c.KVv2(KVMount).Put(ctx, name, map[string]interface{}{"key": string(key)})
	return err
}

func isRegular(path string) bool {
	fi, err := os.Lstat(path)
	return err == nil && fi.Mode().IsRegular()
}

// moveToRun: a key still as a file in /etc goes to /run (root:webui 0640, as the agent renders it), then shred + link.
func moveToRun(etc, run string) error {
	if !isRegular(etc) {
		return nil
	}
	gid := 0
	if g, err := user.LookupGroup("webui"); err == nil {
		gid, _ = strconv.Atoi(g.Gid)
	}
	b, err := os.ReadFile(etc)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(run), 0o750); err != nil {
		return err
	}
	if err := os.WriteFile(run, b, 0o640); err != nil {
		return err
	}
	if os.Geteuid() == 0 { // tests run unprivileged
		for _, p := range []string{filepath.Dir(run), run} {
			if err := os.Chown(p, 0, gid); err != nil {
				return err
			}
		}
	}
	if out, err := exec.Command("shred", "-u", etc).CombinedOutput(); err != nil {
		return fmt.Errorf("shred %s: %v %s", etc, err, out)
	}
	return os.Symlink(run, etc)
}
