package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/openbao/openbao/api/v2"

	"redborder-openbao/internal/bao"
)

const openbaoConf = "/etc/openbao/openbao.hcl"

var errSealed = errors.New("OpenBao is sealed: run 'rb_openbao unseal' first")

func hostname() string {
	h, _ := os.Hostname()
	return strings.SplitN(h, ".", 2)[0]
}

// afterPrompt: typing at a prompt may use up the deadline of main, so the steps after it get their own.
func afterPrompt() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), 10*time.Minute)
}

// localClient connects to the OpenBao server of this manager and waits until it answers.
func localClient(ctx context.Context) (*api.Client, *api.SealStatusResponse, error) {
	c, err := bao.NewClient(bao.SocketAddr)
	if err != nil {
		return nil, nil, err
	}
	st, err := bao.WaitReachable(ctx, c)
	if err != nil {
		return nil, nil, err
	}
	return c, st, nil
}

// loginRoot gives c a root token generated with the unseal key; logout revokes it.
func loginRoot(ctx context.Context, c *api.Client, key string) (logout func(), err error) {
	token, err := bao.RootFromUnsealKey(ctx, c, key)
	if err != nil {
		return nil, err
	}
	c.SetToken(token)
	return func() { revokeToken(c) }, nil
}

func revokeToken(c *api.Client) {
	if err := c.Auth().Token().RevokeSelfWithContext(context.Background(), ""); err != nil {
		fmt.Fprintf(os.Stderr, "warning: could not revoke the root token: %v\n", err)
	}
}

// agentClient logs in with the agent's AppRole; active: on the active node (standbys do not serve writes).
func agentClient(ctx context.Context, active bool) (*api.Client, func(), error) {
	c, err := bao.NewClient(bao.SocketAddr)
	if err != nil {
		return nil, nil, err
	}
	if active {
		if c, err = bao.WaitActiveClient(ctx, c); err != nil {
			return nil, nil, err
		}
	}
	if err := bao.AppRoleLogin(ctx, c, bao.AgentDir); err != nil {
		return nil, nil, err
	}
	return c, func() { _ = c.Auth().Token().RevokeSelfWithContext(context.Background(), "") }, nil
}

// sshArgs runs rb_openbao with args on another manager as root over the sync network.
func sshArgs(ip string, args ...string) []string {
	// managers do not pin each other's host keys
	return append([]string{"-i", "/root/.ssh/rsa", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10",
		"-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR",
		"root@" + ip, "/usr/bin/rb_openbao"}, args...)
}

func onPeer(ctx context.Context, ip, stdin string, args ...string) error {
	cmd := exec.CommandContext(ctx, "ssh", sshArgs(ip, args...)...)
	cmd.Stdin = strings.NewReader(stdin)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	return cmd.Run()
}

var leaderAddr = regexp.MustCompile(`leader_api_addr\s*=\s*"https?://([0-9.]+):[0-9]+"`)

// peersFromConf returns the other managers' sync IPs from the retry_join blocks of openbao.hcl.
func peersFromConf(conf string) []string {
	var ips []string
	for _, m := range leaderAddr.FindAllStringSubmatch(conf, -1) {
		ips = append(ips, m[1])
	}
	return ips
}

var raftStorage = regexp.MustCompile(`(?s)storage\s+"raft"\s*\{[^}]*path\s*=\s*"([^"]+)"`)

func raftPath(conf []byte) (string, error) {
	m := raftStorage.FindSubmatch(conf)
	if m == nil {
		return "", fmt.Errorf("raft storage path not found in %s", openbaoConf)
	}
	return string(m[1]), nil
}

func startAgent() {
	if out, err := exec.Command("systemctl", "restart", "openbao-agent").CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "warning: could not start openbao-agent: %v %s\n", err, out)
	}
}

// startWaitingUnits starts the units with an openbao_secret_file drop-in that gave up waiting for their secrets.
func startWaitingUnits() {
	// a unit started before the agent rendered its files fails at once until it hits its start limit
	for deadline := time.Now().Add(90 * time.Second); time.Now().Before(deadline); time.Sleep(time.Second) {
		missing := false
		for _, f := range bao.SecretFiles("/etc/systemd/system") {
			if st, err := os.Stat(f); err != nil || st.Size() == 0 {
				missing = true
				break
			}
		}
		if !missing {
			break
		}
	}
	for _, u := range bao.SecretUnits("/etc/systemd/system") {
		if exec.Command("systemctl", "is-enabled", "--quiet", u).Run() != nil ||
			exec.Command("systemctl", "is-active", "--quiet", u).Run() == nil {
			continue
		}
		_ = exec.Command("systemctl", "reset-failed", u).Run()
		if out, err := exec.Command("systemctl", "start", "--no-block", u).CombinedOutput(); err != nil {
			fmt.Fprintf(os.Stderr, "warning: could not start %s: %v %s\n", u, err, out)
		} else {
			fmt.Printf("Starting %s (it was waiting for its secrets)\n", u)
		}
	}
}

func writeMotd(msg string) {
	_ = os.MkdirAll("/run/motd.d", 0o755)
	_ = bao.WriteFileAtomic(bao.MotdFile, []byte("*** "+msg+" ***\n"), 0o644)
}
