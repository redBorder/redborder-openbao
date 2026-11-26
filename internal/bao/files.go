package bao

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// WriteFileAtomic writes via a temp file in the same dir and renames it into place.
func WriteFileAtomic(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// Wipe overwrites a file with zeros and removes it.
func Wipe(path string) error {
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	if f, err := os.OpenFile(path, os.O_WRONLY, 0); err == nil {
		_, _ = f.Write(make([]byte, fi.Size()))
		_ = f.Sync()
		f.Close()
	}
	return os.Remove(path)
}

// SecretFiles lists the files the openbao_secret_file drop-ins (<unit>.d/50-openbao-*.conf) under dir wait for.
func SecretFiles(dir string) []string {
	m, _ := filepath.Glob(filepath.Join(dir, "*.d", "50-openbao-*.conf"))
	seen := map[string]bool{}
	var files []string
	for _, f := range m {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		for _, x := range regexp.MustCompile(`\[ -s ([^ \]]+) \]`).FindAllSubmatch(b, -1) {
			if p := string(x[1]); !seen[p] {
				seen[p] = true
				files = append(files, p)
			}
		}
	}
	sort.Strings(files)
	return files
}

// SecretUnits lists the units with an openbao_secret_file drop-in under dir.
func SecretUnits(dir string) []string {
	m, _ := filepath.Glob(filepath.Join(dir, "*.d", "50-openbao-*.conf"))
	seen := map[string]bool{}
	var units []string
	for _, f := range m {
		u := strings.TrimSuffix(filepath.Base(filepath.Dir(f)), ".d")
		if !seen[u] {
			seen[u] = true
			units = append(units, u)
		}
	}
	sort.Strings(units)
	return units
}
