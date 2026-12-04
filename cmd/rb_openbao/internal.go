package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/openbao/openbao/api/v2"
	"golang.org/x/term"

	"redborder-openbao/internal/bao"
)

// validNode: a Consul node name (short hostname); it ends up in a URL, never in a shell.
var validNode = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,62}$`)

// unsealNode is the webui's unlock form: the key comes on stdin, another manager is unsealed over SSH.
func unsealNode(ctx context.Context, node string) error {
	if !validNode.MatchString(node) {
		return errors.New("invalid node name")
	}
	key, err := readKey()
	if err != nil {
		return err
	}
	if node == hostname() {
		c, _, err := localClient(ctx)
		if err != nil {
			return err
		}
		return unsealWithKey(ctx, c, key)
	}
	ip, err := bao.NodeAddress(ctx, node)
	if err != nil {
		return err
	}
	if err := onPeer(ctx, ip, key+"\n", "unseal"); err != nil {
		return fmt.Errorf("unseal on %s (%s): %w", node, ip, err)
	}
	return nil
}

// peerNode returns the node named in args when it is another manager, "" for this one.
func peerNode(args []string) (string, error) {
	if len(args) == 0 || args[0] == hostname() {
		return "", nil
	}
	if !validNode.MatchString(args[0]) {
		return "", errors.New("invalid node name")
	}
	return args[0], nil
}

// keyStep runs key-peek or key-confirm here, or on the manager named in args with the same stdin, stdout and exit code.
func keyStep(ctx context.Context, step string, args []string) error {
	node, err := peerNode(args)
	if err != nil {
		return err
	}
	if node == "" {
		if step == "key-peek" {
			return keyPeek()
		}
		return keyConfirm(ctx)
	}
	ip, err := bao.NodeAddress(ctx, node)
	if err != nil {
		return err
	}
	stdin := ""
	if step == "key-confirm" {
		in, err := io.ReadAll(io.LimitReader(os.Stdin, 4096))
		if err != nil {
			return err
		}
		stdin = string(in)
	}
	err = onPeer(ctx, ip, stdin, "internal", step)
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		os.Exit(ee.ExitCode())
	}
	return err
}

// pendingKey is the unseal key still waiting on this manager; exit code 3 when there is none.
func pendingKey() ([]byte, error) {
	key, err := os.ReadFile(bao.KeyFile)
	if os.IsNotExist(err) {
		fmt.Fprintln(os.Stderr, errNoKey)
		os.Exit(3)
	}
	return key, err
}

// keyPeek hands the key to the webui, which shows it like show-key.
func keyPeek() error {
	key, err := pendingKey()
	if err != nil {
		return err
	}
	fmt.Print(string(key))
	return nil
}

// keyConfirm takes the typed-back key on stdin and deletes the key on a match.
func keyConfirm(ctx context.Context) error {
	key, err := pendingKey()
	if err != nil {
		return err
	}
	in, err := io.ReadAll(io.LimitReader(os.Stdin, 4096))
	if err != nil {
		return err
	}
	if normalizeKey(string(in)) != string(key) {
		return errors.New("the key does not match")
	}
	return keySaved(ctx)
}

// importCertSeeds runs after Chef generated a TLS key; before init there is nothing to do (init imports it).
func importCertSeeds(ctx context.Context) error {
	if _, err := os.Stat(filepath.Join(bao.AgentDir, "secret_id")); err != nil {
		fmt.Println("OpenBao agent not logged in yet; the seeds wait for 'rb_openbao init'")
		return nil
	}
	c, logout, err := agentClient(ctx, true)
	if err != nil {
		return err
	}
	defer logout()
	n, err := bao.ImportCertSeeds(ctx, c, bao.SeedDir)
	if err != nil {
		return err
	}
	fmt.Printf("Imported %d TLS keys into OpenBao\n", n)
	return nil
}

// chefServerSecrets stores the Chef server secrets file from stdin, with the agent login. base: the copy the
// change started from (default the agent's file), checked against what OpenBao holds.
func chefServerSecrets(ctx context.Context, args []string) error {
	if len(args) > 1 {
		return errors.New("usage: rb_openbao internal chef-server-secrets [base-file] < secrets-file")
	}
	base := bao.ChefSecretsRun
	if len(args) == 1 {
		base = args[0]
	}
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, 1<<20))
	if err != nil {
		return err
	}
	rendered, _ := os.ReadFile(base)
	c, logout, err := agentClient(ctx, true)
	if err != nil {
		return err
	}
	defer logout()
	if err := bao.PutChefServerSecrets(ctx, c, raw, rendered); err != nil {
		var re *api.ResponseError
		if errors.As(err, &re) && re.StatusCode == 403 {
			return fmt.Errorf("%w: the manager policy predates chef_server: unseal any manager once, or run 'rb_openbao setup'", err)
		}
		return err
	}
	fmt.Println("Chef server secrets stored in OpenBao")
	return nil
}

// recoverWipe is the other managers' part of 'recover': the old storage is kept aside, only the lost key opens it.
func recoverWipe() error {
	conf, err := os.ReadFile(openbaoConf)
	if err != nil {
		return err
	}
	dataDir, err := raftPath(conf)
	if err != nil {
		return err
	}
	if err := freshStorage(dataDir); err != nil {
		return err
	}
	_ = os.Remove(filepath.Join(bao.AgentDir, "secret_id")) // its AppRole was in the old storage
	fmt.Printf("%s: OpenBao storage moved aside; waiting to join with the new key\n", hostname())
	return nil
}

// rotateNode runs the per-manager steps of 'rotate'. Values come on stdin, never in argv.
func rotateNode(ctx context.Context, args []string) error {
	if len(args) != 1 {
		return errors.New("usage: rb_openbao internal rotate-node vrrp-state|vrrp-hold|vrrp-release|vrrp-ready[-active]|s3-ready|chef-s3[-restart]")
	}
	switch args[0] {
	case "vrrp-state":
		st, err := bao.VrrpState(ctx)
		if err == nil {
			fmt.Println(st)
		}
		return err
	case "vrrp-hold":
		return bao.VrrpHold(ctx)
	case "vrrp-release":
		return bao.VrrpRelease(ctx)
	case "vrrp-ready", "vrrp-ready-active":
		v, err := stdinValue()
		if err != nil || v == "" {
			return fmt.Errorf("%s: the new password on stdin", args[0])
		}
		return bao.VrrpReady(ctx, v, args[0] == "vrrp-ready-active")
	case "s3-ready":
		v, err := stdinValue()
		if err != nil {
			return err
		}
		return bao.S3Ready(ctx, v)
	case "chef-s3", "chef-s3-restart":
		v, err := stdinValue()
		if err != nil {
			return err
		}
		do := bao.ChefS3
		if args[0] == "chef-s3-restart" {
			do = bao.ChefS3Restart
		}
		msg, err := do(ctx, v)
		if err == nil {
			fmt.Println(msg)
		}
		return err
	}
	return fmt.Errorf("unknown rotate-node step %q", args[0])
}

// stdinValue is the first line of stdin, "" on a terminal (chef-s3 then reads the value from /run).
func stdinValue() (string, error) {
	if term.IsTerminal(int(os.Stdin.Fd())) {
		return "", nil
	}
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && err != io.EOF {
		return "", err
	}
	return strings.TrimSpace(line), nil
}
