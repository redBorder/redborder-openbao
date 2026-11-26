package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"redborder-openbao/internal/bao"
)

// cmdSetup brings the policies and generated passwords of a newer rb_openbao to an initialised OpenBao.
func cmdSetup(ctx context.Context) error {
	c, st, err := localClient(ctx)
	if err != nil {
		return err
	}
	if st.Sealed {
		return errSealed
	}
	key, err := readKey()
	if err != nil {
		return err
	}
	ctx, cancel := afterPrompt()
	defer cancel()
	logout, err := loginRoot(ctx, c, key)
	if err != nil {
		return err
	}
	defer logout()
	if err := bao.Setup(ctx, c); err != nil {
		return err
	}
	if _, err := bao.ImportSeeds(ctx, c, bao.SeedDir); err != nil {
		return err
	}
	fmt.Println("OpenBao mounts, policies and generated passwords are up to date.")
	return nil
}

// cmdImport reads the secrets from stdin, so without a key line the key is asked on the terminal itself.
func cmdImport(ctx context.Context) error {
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, 16<<20))
	if err != nil {
		return err
	}
	var key string
	if first, rest, ok := strings.Cut(string(raw), "\n"); ok && keyFormat.MatchString(normalizeKey(first)) {
		key, raw = normalizeKey(first), []byte(rest)
	}
	var secrets map[string]map[string]interface{}
	if err := json.Unmarshal(raw, &secrets); err != nil {
		return errors.New("import: stdin is not a JSON object of secrets") // no detail: it could quote a value
	}
	c, st, err := localClient(ctx)
	if err != nil {
		return err
	}
	if st.Sealed {
		return errSealed
	}
	if key == "" {
		tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
		if err != nil {
			return fmt.Errorf("import needs a terminal for the unseal key: %w", err)
		}
		defer tty.Close()
		if key, err = askKey(tty, tty); err != nil {
			return err
		}
	}
	ctx, cancel := afterPrompt()
	defer cancel()
	logout, err := loginRoot(ctx, c, key)
	if err != nil {
		return err
	}
	defer logout()
	n, err := bao.Import(ctx, c, secrets)
	if err != nil {
		return err
	}
	fmt.Printf("Imported %d secrets into OpenBao\n", n)
	return nil
}

func cmdScan(ctx context.Context) error {
	c, logout, err := agentClient(ctx, false)
	if err != nil {
		return err
	}
	defer logout()
	secrets, err := bao.CollectSecrets(ctx, c)
	if err != nil {
		return err
	}
	skip, err := bao.MemoryMounts()
	if err != nil {
		return err
	}
	skip = append(skip, "/var/lib/openbao") // raft storage, encrypted by OpenBao
	found, err := bao.Scan(bao.ScanRoots, skip, secrets)
	if err != nil {
		return err
	}
	exceptions, err := bao.ReadExceptions(bao.ExceptionsFile)
	if err != nil {
		return err
	}
	var bad, known int
	for _, f := range found {
		if bao.IsException(f.File, exceptions) {
			fmt.Printf("known: %s: contains %s\n", f.File, f.Secret)
			known++
			continue
		}
		fmt.Printf("%s: contains %s\n", f.File, f.Secret)
		bad++
	}
	if bad > 0 {
		return fmt.Errorf("%d file(s) on disk contain a secret value (%d secrets checked, %d known exceptions in %s)", bad, len(secrets), known, bao.ExceptionsFile)
	}
	fmt.Printf("OK: none of %d secret values found on disk (%d known exceptions in %s)\n", len(secrets), known, bao.ExceptionsFile)
	return nil
}
