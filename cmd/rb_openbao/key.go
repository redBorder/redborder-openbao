package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/openbao/openbao/api/v2"
	"golang.org/x/term"

	"redborder-openbao/internal/bao"
)

var errNoKey = errors.New("no unseal key pending: it was already saved, or lost by a reboot")

// cmdInit never prints a key or token: the installer logs its output.
func cmdInit(ctx context.Context) error {
	c, _, err := localClient(ctx)
	if err != nil {
		return err
	}
	inited, err := c.Sys().InitStatusWithContext(ctx)
	if err != nil {
		return err
	}
	if inited {
		return resumeInit(ctx, c)
	}

	resp, err := c.Sys().InitWithContext(ctx, &api.InitRequest{SecretShares: 1, SecretThreshold: 1})
	if err != nil {
		return fmt.Errorf("init: %w", err)
	}
	// stored first, so a failure below does not lose the key
	if err := os.MkdirAll(bao.KeyDir, 0o700); err != nil {
		return err
	}
	if err := bao.WriteFileAtomic(bao.KeyFile, []byte(resp.Keys[0]), 0o400); err != nil {
		return err
	}
	if _, err := c.Sys().UnsealWithContext(ctx, resp.Keys[0]); err != nil {
		return fmt.Errorf("unseal: %w", err)
	}
	writeMotd("OpenBao unseal key not saved yet: run 'rb_openbao show-key' now. It is lost if this node reboots first.")
	if err := bao.SetKeyPending(ctx, hostname(), true); err != nil {
		fmt.Fprintf(os.Stderr, "warning: could not set the 'key not saved' marker in Consul: %v\n", err)
	}

	if err := bao.WaitActive(ctx, c); err != nil {
		return err
	}
	c.SetToken(resp.RootToken)
	defer revokeToken(c)
	if err := finishInit(ctx, c); err != nil {
		return err
	}
	fmt.Println("OpenBao initialised. Run 'rb_openbao show-key' to save the unseal key.")
	return nil
}

// resumeInit: init ran before. When it failed after the unseal (agent not logged in yet), the steps after
// it are done again with the stored key; otherwise there is nothing to do.
func resumeInit(ctx context.Context, c *api.Client) error {
	st, err := c.Sys().SealStatusWithContext(ctx)
	if err != nil {
		return err
	}
	_, agentErr := os.Stat(filepath.Join(bao.AgentDir, "secret_id"))
	key, keyErr := os.ReadFile(bao.KeyFile)
	if st.Sealed || !os.IsNotExist(agentErr) {
		fmt.Println("OpenBao already initialised, nothing to do")
		return nil
	}
	if keyErr != nil {
		return errors.New("OpenBao is initialised but this manager's agent is not logged in: run 'rb_openbao unseal' and 'rb_openbao setup'")
	}
	if err := bao.WaitActive(ctx, c); err != nil {
		return err
	}
	logout, err := loginRoot(ctx, c, string(key))
	if err != nil {
		return err
	}
	defer logout()
	if err := finishInit(ctx, c); err != nil {
		return err
	}
	fmt.Println("OpenBao initialisation completed. Run 'rb_openbao show-key' to save the unseal key.")
	return nil
}

// finishInit: the idempotent steps after the first unseal, with a root token in c.
func finishInit(ctx context.Context, c *api.Client) error {
	if err := bao.Setup(ctx, c); err != nil {
		return err
	}
	n, err := bao.ImportSeeds(ctx, c, bao.SeedDir)
	if err != nil {
		return err
	}
	if n > 0 {
		fmt.Printf("Imported %d installer-generated secrets into OpenBao\n", n)
	}
	if err := bao.AgentLogin(ctx, c, hostname(), bao.AgentDir); err != nil {
		return err
	}
	storeChefKeys(ctx, c)
	startAgent()
	return nil
}

func cmdShowKey(ctx context.Context) error {
	key, err := os.ReadFile(bao.KeyFile)
	if os.IsNotExist(err) {
		return errNoKey
	}
	if err != nil {
		return err
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) || !term.IsTerminal(int(os.Stdout.Fd())) {
		return errors.New("show-key needs an interactive terminal (output must not end up in a log)")
	}
	// Ctrl+C during the no-echo prompt would leave the shell without echo
	if st, err := term.GetState(int(os.Stdin.Fd())); err == nil {
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, os.Interrupt)
		go func() {
			<-sig
			_ = term.Restore(int(os.Stdin.Fd()), st)
			clearScreen()
			fmt.Println("Unseal key not confirmed. It remains available on this node until the next restart; run 'rb_openbao show-key' to try again.")
			os.Exit(130)
		}()
	}
	fmt.Printf("\nOpenBao unseal key (displayed once; store it in a secure location, such as a password manager):\n\n    %s\n\n", string(key))
	for {
		fmt.Print("Enter the key to confirm it has been stored (spaces are ignored): ")
		in, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Println()
		if err != nil {
			return err
		}
		if normalizeKey(string(in)) == string(key) {
			break
		}
		fmt.Printf("The key does not match (%d of %d characters entered). Try again, or press Ctrl+C to keep the key for later.\n",
			len(normalizeKey(string(in))), len(key))
	}
	clearScreen()
	ctx, cancel := afterPrompt()
	defer cancel()
	return keySaved(ctx)
}

// clearScreen also clears the scrollback, so the key does not stay in the terminal.
func clearScreen() { fmt.Print("\033[H\033[2J\033[3J") }

// keySaved deletes the confirmed unseal key from this manager.
func keySaved(ctx context.Context) error {
	if err := bao.Wipe(bao.KeyFile); err != nil {
		return err
	}
	_ = os.Remove(bao.MotdFile)
	if err := bao.SetKeyPending(ctx, hostname(), false); err != nil {
		fmt.Fprintf(os.Stderr, "warning: could not clear the 'key not saved' marker in Consul: %v\n", err)
	}
	fmt.Println("Unseal key confirmed and removed from this node.")
	return nil
}

// cmdUnseal also completes the raft join of a new manager (retry_join).
func cmdUnseal(ctx context.Context) error {
	c, _, err := localClient(ctx)
	if err != nil {
		return err
	}
	key, err := readKey()
	if err != nil {
		return err
	}
	ctx, cancel := afterPrompt()
	defer cancel()
	return unsealWithKey(ctx, c, key)
}

func unsealWithKey(ctx context.Context, c *api.Client, key string) error {
	if _, err := c.Sys().UnsealWithContext(ctx, key); err != nil {
		return fmt.Errorf("unseal: %w", err)
	}
	if err := bao.WaitUnsealed(ctx, c); err != nil {
		return err
	}
	active, err := bao.WaitActiveClient(ctx, c)
	if err != nil {
		return err
	}
	logout, err := loginRoot(ctx, active, key)
	if err != nil {
		return err
	}
	defer logout()
	if err := bao.AgentLogin(ctx, active, hostname(), bao.AgentDir); err != nil {
		return err
	}
	storeChefKeys(ctx, active)
	startAgent()
	startWaitingUnits()
	// the 'key not saved' line stays while that key is still waiting
	if _, err := os.Stat(bao.KeyFile); os.IsNotExist(err) {
		_ = os.Remove(bao.MotdFile)
		if m, _ := bao.KeyMarker(ctx, hostname()); m == "1" {
			_ = bao.SetKeyMarker(ctx, hostname(), "lost")
			fmt.Println("Warning: this manager was restarted before its unseal key was stored; the key is no longer available.")
			fmt.Println("Run 'rb_openbao recover' while OpenBao is unsealed to generate a new unseal key.")
		}
	}
	fmt.Println("OpenBao unsealed; local agent logged in.")
	return nil
}

func storeChefKeys(ctx context.Context, c *api.Client) {
	if err := bao.StoreChefKeys(ctx, c, hostname()); err != nil {
		fmt.Fprintf(os.Stderr, "warning: Chef keys not moved to OpenBao yet (the next unseal retries): %v\n", err)
	}
}

var keyFormat = regexp.MustCompile(`^[0-9a-f]{64}$`)

const keyAttempts = 3

// readKey reads the unseal key from the terminal (spaces ignored) or from stdin.
func readKey() (string, error) {
	if term.IsTerminal(int(os.Stdin.Fd())) {
		return askKey(os.Stdin, os.Stderr)
	}
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && line == "" {
		return "", err
	}
	k := normalizeKey(line)
	if !keyFormat.MatchString(k) {
		return k, errors.New("not a valid unseal key (64 hexadecimal characters)")
	}
	return k, nil
}

// askKey prompts on a terminal and asks again after an empty or malformed entry.
func askKey(in *os.File, out io.Writer) (string, error) {
	for i := 1; ; i++ {
		fmt.Fprint(out, "OpenBao unseal key (spaces optional): ")
		b, err := term.ReadPassword(int(in.Fd()))
		fmt.Fprintln(out)
		if err != nil {
			return "", err
		}
		k := normalizeKey(string(b))
		if keyFormat.MatchString(k) {
			return k, nil
		}
		if i == keyAttempts {
			return "", errors.New("no valid unseal key entered")
		}
		fmt.Fprintf(out, "Not a valid unseal key (64 hexadecimal characters, %d entered). Try again.\n", len(k))
	}
}

// normalizeKey drops bracketed-paste markers (terminals wrap pasted text in them) and all whitespace.
func normalizeKey(s string) string {
	s = strings.NewReplacer("\x1b[200~", "", "\x1b[201~", "").Replace(s)
	return strings.ToLower(strings.Join(strings.Fields(s), ""))
}
