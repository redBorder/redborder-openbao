package bao

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/openbao/openbao/api/v2"
)

// SeedDir holds passwords the installer generated before OpenBao existed (tmpfs).
const SeedDir = KeyDir + "/seed"

// ImportSeeds stores each <name>.json in dir at KV path <name> unless it exists, and wipes the file.
func ImportSeeds(ctx context.Context, c *api.Client, dir string) (int, error) {
	return importSeeds(ctx, c, dir, "")
}

// certSeedPrefix names the seeds a manager may import itself (policy: create only on secret/cert_*).
const certSeedPrefix = "cert_"

// ImportCertSeeds imports only cert_*.json, with the agent's (non-root) login.
func ImportCertSeeds(ctx context.Context, c *api.Client, dir string) (int, error) {
	return importSeeds(ctx, c, dir, certSeedPrefix)
}

func importSeeds(ctx context.Context, c *api.Client, dir, prefix string) (int, error) {
	files, err := filepath.Glob(filepath.Join(dir, prefix+"*.json"))
	if err != nil || len(files) == 0 {
		return 0, err
	}
	n := 0
	for _, f := range files {
		name := strings.TrimSuffix(filepath.Base(f), ".json")
		raw, err := os.ReadFile(f)
		if err != nil {
			return n, err
		}
		var data map[string]interface{}
		if err := json.Unmarshal(raw, &data); err != nil {
			return n, fmt.Errorf("seed %s: not valid JSON", name) // no detail: the error could quote the content
		}
		delete(data, "id")
		if _, err := c.KVv2(KVMount).Get(ctx, name); err == nil {
			// already imported: keep what services use
		} else if errors.Is(err, api.ErrSecretNotFound) {
			if _, err := c.KVv2(KVMount).Put(ctx, name, data); err != nil {
				return n, fmt.Errorf("seed %s: %w", name, err)
			}
			n++
		} else {
			return n, fmt.Errorf("seed %s: %w", name, err)
		}
		if err := Wipe(f); err != nil {
			return n, err
		}
	}
	return n, nil
}

// Import writes secrets ({path: {field: value}}) into KV, replacing what is there (migration).
func Import(ctx context.Context, c *api.Client, secrets map[string]map[string]interface{}) (int, error) {
	n := 0
	for path, data := range secrets {
		if strings.Contains(path, "..") || strings.HasPrefix(path, "/") || len(data) == 0 {
			return n, fmt.Errorf("import: invalid entry %q", path)
		}
		if _, err := c.KVv2(KVMount).Put(ctx, path, data); err != nil {
			return n, fmt.Errorf("import %s: %w", path, err)
		}
		n++
	}
	return n, nil
}

// ExportAll returns every field of every secret in the KV mount (for rb_openbao recover).
func ExportAll(ctx context.Context, c *api.Client) (map[string]map[string]interface{}, error) {
	out := map[string]map[string]interface{}{}
	var walk func(prefix string) error
	walk = func(prefix string) error {
		l, err := c.Logical().ListWithContext(ctx, KVMount+"/metadata/"+prefix)
		if err != nil {
			return fmt.Errorf("list %s: %w", prefix, err)
		}
		if l == nil {
			return nil
		}
		keys, _ := l.Data["keys"].([]interface{})
		for _, k := range keys {
			key, _ := k.(string)
			if strings.HasSuffix(key, "/") {
				if err := walk(prefix + key); err != nil {
					return err
				}
				continue
			}
			s, err := c.KVv2(KVMount).Get(ctx, prefix+key)
			if err != nil {
				return fmt.Errorf("read %s: %w", prefix+key, err)
			}
			if len(s.Data) > 0 { // soft-deleted: Import would reject it
				out[prefix+key] = s.Data
			}
		}
		return nil
	}
	return out, walk("")
}
