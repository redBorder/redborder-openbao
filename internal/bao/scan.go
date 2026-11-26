package bao

import (
	"bufio"
	"bytes"
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/openbao/openbao/api/v2"
)

// ScanRoots are the on-disk trees searched for secret values.
var ScanRoots = []string{"/etc", "/root", "/home", "/var", "/opt", "/srv", "/tmp", "/usr/lib/redborder"}

const maxScanFile = 64 << 20 // larger files are data (Druid segments, Kafka logs), not config

// Finding is a file on persistent storage that contains a secret value. It never holds the value.
type Finding struct {
	File   string
	Secret string // KV path/field
}

// CollectSecrets returns every string value of at least 8 bytes in the KV mount, keyed by "path/field".
func CollectSecrets(ctx context.Context, c *api.Client) (map[string][]byte, error) {
	all, err := ExportAll(ctx, c)
	if err != nil {
		return nil, err
	}
	out := map[string][]byte{}
	for path, data := range all {
		for f, v := range data {
			if str, ok := v.(string); ok && len(str) >= 8 && isSecretValue(path, f, str) {
				out[path+"/"+f] = []byte(str)
			}
		}
	}
	return out, nil
}

// MemoryMounts lists tmpfs/ramfs mount points (from /proc/self/mountinfo): secrets may live there.
func MemoryMounts() ([]string, error) {
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		// "<id> <parent> <maj:min> <root> <mountpoint> <opts> [optional...] - <fstype> <source> <superopts>"
		pre, post, ok := strings.Cut(sc.Text(), " - ")
		if !ok {
			continue
		}
		fields, fstype := strings.Fields(pre), strings.Fields(post)
		if len(fields) > 4 && len(fstype) > 0 && (fstype[0] == "tmpfs" || fstype[0] == "ramfs") {
			out = append(out, fields[4])
		}
	}
	return out, sc.Err()
}

// Scan searches regular files under roots for any secret value, except under skip.
func Scan(roots, skip []string, secrets map[string][]byte) ([]Finding, error) {
	skipSet := map[string]bool{}
	for _, s := range skip {
		skipSet[s] = true
	}
	var found []Finding
	for _, root := range roots {
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil // unreadable or vanished: nothing to report
			}
			if d.IsDir() {
				if skipSet[p] && p != "/" {
					return filepath.SkipDir
				}
				return nil
			}
			if !d.Type().IsRegular() {
				return nil
			}
			if fi, err := d.Info(); err != nil || fi.Size() > maxScanFile || fi.Size() == 0 {
				return nil
			}
			data, err := os.ReadFile(p)
			if err != nil {
				return nil
			}
			for name, val := range secrets {
				if bytes.Contains(data, val) {
					found = append(found, Finding{File: p, Secret: name})
				}
			}
			return nil
		})
		if err != nil && !os.IsNotExist(err) {
			return found, err
		}
	}
	return found, nil
}

// isSecretField: S3 access key IDs are user names (they show up in access logs), not secrets.
func isSecretField(name string) bool {
	return !strings.Contains(name, "access_key")
}

// isSecretValue excludes non-secret placeholders shipped in public RPM files.
func isSecretValue(path, field, val string) bool {
	if !isSecretField(field) {
		return false
	}
	// default placeholder from cookbook-rsyslog / rb_configure_leader.sh
	return !(path == "vault" && field == "hash_key" && val == "yourenterprisekey")
}

// ExceptionsFile lists known files that still hold a secret value (path or glob per line).
const ExceptionsFile = "/etc/rb_openbao/scan-exceptions"

// ReadExceptions returns the patterns in path; a missing file means no exceptions.
func ReadExceptions(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	for _, l := range strings.Split(string(data), "\n") {
		if i := strings.Index(l, "#"); i >= 0 {
			l = l[:i]
		}
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out, nil
}

// IsException reports whether file matches one of the patterns.
func IsException(file string, patterns []string) bool {
	for _, p := range patterns {
		if dir, ok := strings.CutSuffix(p, "/**"); ok {
			if strings.HasPrefix(file, dir+"/") {
				return true
			}
			continue
		}
		if ok, _ := filepath.Match(p, file); ok {
			return true
		}
	}
	return false
}
