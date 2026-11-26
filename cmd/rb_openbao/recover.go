package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"

	"redborder-openbao/internal/bao"
)

// recoverExport is in tmpfs; a rerun of 'rb_openbao recover' resumes from it.
const recoverExport = bao.KeyDir + "/recover-export.json"

func cmdRecover(ctx context.Context) error {
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return errors.New("recover needs an interactive terminal (it asks for confirmation and shows the new key)")
	}
	c, st, err := localClient(ctx)
	if err != nil {
		return err
	}
	conf, err := os.ReadFile(openbaoConf)
	if err != nil {
		return err
	}
	peers := peersFromConf(string(conf))
	dataDir, err := raftPath(conf)
	if err != nil {
		return err
	}

	var secrets map[string]map[string]interface{}
	if raw, err := os.ReadFile(recoverExport); err == nil {
		if err := json.Unmarshal(raw, &secrets); err != nil {
			return fmt.Errorf("%s is not valid: %w", recoverExport, err)
		}
		fmt.Printf("Resuming a previous recover: %d secrets in %s\n", len(secrets), recoverExport)
	} else {
		if secrets, err = exportForRecover(ctx, st.Initialized && !st.Sealed, peers); err != nil {
			return err
		}
	}

	ctx, cancel := afterPrompt()
	defer cancel()
	safe := func(err error) error {
		return fmt.Errorf("%w (the secrets are safe in %s: run 'rb_openbao recover' again)", err, recoverExport)
	}

	if st, err = bao.WaitReachable(ctx, c); err != nil {
		return safe(err)
	}
	if st.Initialized {
		if _, err := os.Stat(bao.KeyFile); err != nil || st.Sealed {
			// the other managers first, or they keep the old cluster running
			for _, ip := range peers {
				if err := onPeer(ctx, ip, "", "internal", "recover-wipe"); err != nil {
					return fmt.Errorf("reset of %s failed: %w (nothing changed here; the secrets are safe in %s: "+
						"fix it and run 'rb_openbao recover' again)", ip, err, recoverExport)
				}
			}
			if err := freshStorage(dataDir); err != nil {
				return safe(err)
			}
		}
	}
	if st, err = bao.WaitReachable(ctx, c); err != nil {
		return safe(err)
	}
	if !st.Initialized {
		if err := cmdInit(ctx); err != nil {
			return safe(err)
		}
	}

	// the new key stays in /run until show-key
	key, err := os.ReadFile(bao.KeyFile)
	if err != nil {
		k, rerr := readKey()
		if rerr != nil {
			return rerr
		}
		key = []byte(k)
		ctx, cancel = afterPrompt()
		defer cancel()
	}
	logout, err := loginRoot(ctx, c, strings.TrimSpace(string(key)))
	if err != nil {
		return err
	}
	defer logout()
	if _, err := bao.Import(ctx, c, secrets); err != nil {
		return safe(err)
	}
	for path := range secrets {
		if _, err := c.KVv2(bao.KVMount).Get(ctx, path); err != nil {
			return fmt.Errorf("check %s after import: %w (export kept in %s)", path, err, recoverExport)
		}
	}
	if err := bao.Wipe(recoverExport); err != nil {
		return err
	}
	startAgent()
	var failed []string
	for _, ip := range peers {
		fmt.Printf("Joining %s with the new key...\n", ip)
		if err := onPeer(ctx, ip, strings.TrimSpace(string(key))+"\n", "unseal"); err != nil {
			failed = append(failed, ip)
		}
	}
	fmt.Printf("\nRecovered %d secrets with a new unseal key.\n", len(secrets))
	if len(failed) > 0 {
		fmt.Printf("Not joined yet: %s. Run 'rb_openbao unseal' with the new key on each of them.\n", strings.Join(failed, ", "))
	}
	fmt.Println("Run 'rb_openbao show-key' to display the new unseal key and store it.")
	return nil
}

// exportForRecover reads every secret with the agent login, asks for confirmation and keeps the export in /run.
func exportForRecover(ctx context.Context, unsealed bool, peers []string) (map[string]map[string]interface{}, error) {
	if !unsealed {
		return nil, errors.New("recover only works while OpenBao is unsealed: the secrets are read from it")
	}
	ac, logout, err := agentClient(ctx, false)
	if err != nil {
		return nil, err
	}
	secrets, err := bao.ExportAll(ctx, ac)
	logout()
	if err != nil {
		return nil, err
	}
	if len(secrets) == 0 {
		return nil, errors.New("no secrets readable: nothing to recover")
	}
	names := make([]string, 0, len(secrets))
	for n := range secrets {
		names = append(names, n)
	}
	sort.Strings(names)
	fmt.Printf("Read %d secrets: %s\n\n", len(secrets), strings.Join(names, ", "))
	fmt.Printf("This re-initialises OpenBao with a new unseal key and imports the secrets again.\n")
	if len(peers) > 0 {
		fmt.Printf("Cluster: the other managers (%s) are reset too and join again with the new key.\n",
			strings.Join(peers, ", "))
	}
	fmt.Printf("The current storage is moved aside; it can only be opened with the lost key.\nContinue? [y/N] ")
	var answer string
	fmt.Scanln(&answer)
	if !strings.EqualFold(strings.TrimSpace(answer), "y") {
		return nil, errors.New("aborted, nothing changed")
	}
	data, _ := json.Marshal(secrets)
	if err := os.MkdirAll(bao.KeyDir, 0o700); err != nil {
		return nil, err
	}
	return secrets, bao.WriteFileAtomic(recoverExport, data, 0o600)
}

// freshStorage stops OpenBao, moves its raft storage aside and starts it again, uninitialised.
func freshStorage(dataDir string) error {
	if out, err := exec.Command("systemctl", "stop", "openbao-agent", "openbao").CombinedOutput(); err != nil {
		return fmt.Errorf("stop openbao: %v %s", err, out)
	}
	aside := dataDir + ".lost-key-" + time.Now().Format("20060102-150405")
	if err := os.Rename(dataDir, aside); err != nil {
		return err
	}
	fi, err := os.Stat(aside)
	if err != nil {
		return err
	}
	if err := os.Mkdir(dataDir, 0o750); err != nil {
		return err
	}
	if sys, ok := fi.Sys().(*syscall.Stat_t); ok {
		_ = os.Chown(dataDir, int(sys.Uid), int(sys.Gid))
	}
	fmt.Printf("Previous storage moved to %s. It can only be opened with the lost key; remove it once the cluster is verified.\n", aside)
	if out, err := exec.Command("systemctl", "start", "openbao").CombinedOutput(); err != nil {
		return fmt.Errorf("start openbao: %v %s", err, out)
	}
	return nil
}
