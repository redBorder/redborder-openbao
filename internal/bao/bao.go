// Package bao holds the control-plane operations for OpenBao on a redborder manager.
package bao

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	mrand "math/rand/v2"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/openbao/openbao/api/v2"
)

const (
	SocketAddr        = "unix:///run/openbao/openbao.sock"
	KeyDir            = "/run/rb_openbao"
	KeyFile           = KeyDir + "/unseal_key"
	AgentDir          = "/run/openbao-agent"
	MotdFile          = "/run/motd.d/90-openbao"
	managerPolicyName = "rb-manager"
	KVMount           = "secret"
	appRolePath       = "approle"
)

const managerPolicy = `
path "secret/data/*" { capabilities = ["read"] }
path "secret/metadata/*" { capabilities = ["list"] }
# TLS keys Chef generates on this node (rb_openbao internal import-seeds): create only, never overwrite
path "secret/data/cert_*" { capabilities = ["create", "read"] }
# Chef server secrets file: cinc-server-ctl (rb_cinc_server_ctl) changes it and writes it back
path "secret/data/chef_server" { capabilities = ["create", "read", "update"] }
`

// NewClient returns a client for addr without a token; it never takes one from the environment.
func NewClient(addr string) (*api.Client, error) {
	cfg := api.DefaultConfig()
	if cfg.Error != nil {
		return nil, cfg.Error
	}
	cfg.Address = addr
	cfg.Timeout = 30 * time.Second
	c, err := api.NewClient(cfg)
	if err != nil {
		return nil, err
	}
	c.ClearToken()
	return c, nil
}

// WaitReachable waits until the server answers sys/seal-status.
func WaitReachable(ctx context.Context, c *api.Client) (*api.SealStatusResponse, error) {
	for {
		s, err := c.Sys().SealStatusWithContext(ctx)
		if err == nil {
			return s, nil
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("openbao not reachable: %w", err)
		case <-time.After(2 * time.Second):
		}
	}
}

// WaitActive waits until the node is unsealed and has an active leader that can serve writes.
func WaitActive(ctx context.Context, c *api.Client) error {
	for {
		h, err := c.Sys().HealthWithContext(ctx)
		if err == nil && h.Initialized && !h.Sealed && !h.Standby {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("openbao not active: %v", err)
		case <-time.After(2 * time.Second):
		}
	}
}

// WaitUnsealed waits until this node is unsealed and the cluster has an active node (standby is fine).
func WaitUnsealed(ctx context.Context, c *api.Client) error {
	for {
		h, err := c.Sys().HealthWithContext(ctx)
		if err == nil && h.Initialized && !h.Sealed {
			if l, lerr := c.Sys().LeaderWithContext(ctx); lerr == nil && (l.IsSelf || l.LeaderAddress != "") {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("openbao not unsealed (or no active node in the cluster): %v", err)
		case <-time.After(2 * time.Second):
		}
	}
}

// activeClient returns c when this node is active, else a client for the active node (standbys do not serve writes).
func activeClient(ctx context.Context, c *api.Client) (*api.Client, error) {
	l, err := c.Sys().LeaderWithContext(ctx)
	if err != nil {
		return nil, fmt.Errorf("leader: %w", err)
	}
	if l.IsSelf {
		return c, nil
	}
	if l.LeaderAddress == "" {
		return nil, errors.New("no active OpenBao node in the cluster")
	}
	ac, err := NewClient(l.LeaderAddress)
	if err != nil {
		return nil, err
	}
	if h, err := ac.Sys().HealthWithContext(ctx); err != nil || h.Sealed || h.Standby {
		return nil, fmt.Errorf("leader %s not reachable or not active: %v", l.LeaderAddress, err)
	}
	return ac, nil
}

// WaitActiveClient is activeClient, retried for up to 5 minutes while the cluster elects a leader.
func WaitActiveClient(ctx context.Context, c *api.Client) (*api.Client, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	for {
		ac, err := activeClient(ctx, c)
		if err == nil {
			return ac, nil
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("no active OpenBao node after 5 minutes (are the other managers up and unsealed?): %w", err)
		case <-time.After(3 * time.Second):
		}
	}
}

// roleName is the AppRole (and role_id) of a manager.
func roleName(host string) string { return "manager-" + host }

// Setup creates the mounts, the policy and the generated passwords. Safe to run again.
func Setup(ctx context.Context, c *api.Client) error {
	err := c.Sys().MountWithContext(ctx, KVMount, &api.MountInput{Type: "kv", Options: map[string]string{"version": "2"}})
	if err != nil && !isExists(err) {
		return fmt.Errorf("mount kv: %w", err)
	}
	err = c.Sys().EnableAuthWithOptionsWithContext(ctx, appRolePath, &api.EnableAuthOptions{Type: "approle"})
	if err != nil && !isExists(err) {
		return fmt.Errorf("enable approle: %w", err)
	}
	if err := c.Sys().PutPolicyWithContext(ctx, managerPolicyName, managerPolicy); err != nil {
		return fmt.Errorf("policy: %w", err)
	}
	if err := waitKV(ctx, c); err != nil {
		return err
	}
	for path, field := range generatedPasswords {
		if err := ensureRandom(ctx, c, path, field); err != nil {
			return err
		}
	}
	return nil
}

// waitKV waits for a new KV v2 mount: it refuses requests while it upgrades its storage, just after the mount.
func waitKV(ctx context.Context, c *api.Client) error {
	for i := 0; ; i++ {
		_, err := c.KVv2(KVMount).Get(ctx, "redis")
		if err == nil || errors.Is(err, api.ErrSecretNotFound) {
			return nil
		}
		if i == 30 {
			return fmt.Errorf("kv mount not ready: %w", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

// generatedPasswords are the passwords OpenBao creates itself on a new install (KV path -> field).
var generatedPasswords = map[string]string{
	"redis":  "pass",
	"db_rep": "pass", // PostgreSQL replication user (cookbook-postgresql sets it on the role)
}

// ensureRandom stores a random hex value at path/field unless one is there: services already use it.
func ensureRandom(ctx context.Context, c *api.Client, path, field string) error {
	s, err := c.KVv2(KVMount).Get(ctx, path)
	exists := err == nil
	if exists && s.Data[field] != nil {
		return nil
	}
	if err != nil && !errors.Is(err, api.ErrSecretNotFound) {
		return fmt.Errorf("read %s: %w", path, err)
	}
	v, err := randomHex()
	if err != nil {
		return err
	}
	val := map[string]interface{}{field: v}
	if exists { // keep the other fields of this secret
		_, err = c.KVv2(KVMount).Patch(ctx, path, val)
	} else {
		_, err = c.KVv2(KVMount).Put(ctx, path, val)
	}
	if err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

// randomHex is a new password: 32 random bytes, hex.
func randomHex() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// AgentLogin (re)creates the AppRole of host and writes role_id + a fresh secret_id into dir (tmpfs);
// older secret_ids of host are destroyed. It also refreshes the manager policy (every unseal brings it up to date).
func AgentLogin(ctx context.Context, c *api.Client, host, dir string) error {
	role := roleName(host)
	base := "auth/" + appRolePath + "/role/" + role
	if err := c.Sys().PutPolicyWithContext(ctx, managerPolicyName, managerPolicy); err != nil {
		return fmt.Errorf("policy: %w", err)
	}
	if _, err := c.Logical().WriteWithContext(ctx, base, map[string]interface{}{
		"token_policies":     []string{managerPolicyName},
		"token_period":       "1h",
		"secret_id_ttl":      "0",
		"secret_id_num_uses": 0,
	}); err != nil {
		return fmt.Errorf("approle role: %w", err)
	}
	if _, err := c.Logical().WriteWithContext(ctx, base+"/role-id", map[string]interface{}{"role_id": role}); err != nil {
		return fmt.Errorf("role-id: %w", err)
	}
	s, err := c.Logical().WriteWithContext(ctx, base+"/secret-id", nil)
	if err != nil {
		return fmt.Errorf("secret-id: %w", err)
	}
	sid, _ := s.Data["secret_id"].(string)
	if sid == "" {
		return errors.New("secret-id: empty response")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := WriteFileAtomic(filepath.Join(dir, "role_id"), []byte(role), 0o600); err != nil {
		return err
	}
	if err := WriteFileAtomic(filepath.Join(dir, "secret_id"), []byte(sid), 0o600); err != nil {
		return err
	}
	keep, _ := s.Data["secret_id_accessor"].(string)
	l, err := c.Logical().ListWithContext(ctx, base+"/secret-id")
	if err != nil || l == nil || keep == "" {
		return err
	}
	keys, _ := l.Data["keys"].([]interface{})
	for _, k := range keys {
		if a, _ := k.(string); a != "" && a != keep {
			if _, err := c.Logical().WriteWithContext(ctx, base+"/secret-id-accessor/destroy",
				map[string]interface{}{"secret_id_accessor": a}); err != nil {
				return fmt.Errorf("destroy old secret-id: %w", err)
			}
		}
	}
	return nil
}

// RootFromUnsealKey generates a root token with the unseal key (generate-root). The caller revokes it.
func RootFromUnsealKey(ctx context.Context, c *api.Client, key string) (string, error) {
	// a generate-root on another manager at the same time cancels this attempt (and the other way round)
	for try := 1; ; try++ {
		token, err := rootFromUnsealKey(ctx, c, key)
		if err == nil || try == 5 || !cancelled.MatchString(err.Error()) {
			return token, err
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(time.Duration(1000+mrand.IntN(2000)) * time.Millisecond):
		}
	}
}

var (
	errIncomplete = errors.New("generate-root did not complete (more key shares needed?)")
	cancelled     = regexp.MustCompile(`(?i)nonce|root generation (already )?in progress`)
)

func rootFromUnsealKey(ctx context.Context, c *api.Client, key string) (string, error) {
	_, _ = rawGenRoot(ctx, c, http.MethodDelete, "attempt", nil) // drop a stale attempt left by an earlier crash
	st, err := rawGenRoot(ctx, c, http.MethodPut, "attempt", map[string]interface{}{})
	if err != nil {
		return "", fmt.Errorf("generate-root init: %w", err)
	}
	otp := st.OTP
	st, err = rawGenRoot(ctx, c, http.MethodPut, "update", map[string]interface{}{"key": key, "nonce": st.Nonce})
	if err != nil {
		return "", fmt.Errorf("generate-root update: %w", err)
	}
	if !st.Complete {
		return "", errIncomplete
	}
	return decodeRootToken(st.EncodedToken, otp)
}

func rawGenRoot(ctx context.Context, c *api.Client, method, op string, body map[string]interface{}) (*api.GenerateRootStatusResponse, error) {
	r := c.NewRequest(method, "/v1/sys/generate-root/"+op)
	if body != nil {
		if err := r.SetJSONBody(body); err != nil {
			return nil, err
		}
	}
	resp, err := c.RawRequestWithContext(ctx, r)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var st api.GenerateRootStatusResponse
	if method != http.MethodDelete {
		if err := resp.DecodeJSON(&st); err != nil {
			return nil, err
		}
	}
	return &st, nil
}

// decodeRootToken reverses the OTP encoding of generate-root (base64 raw, then XOR with the OTP).
func decodeRootToken(encoded, otp string) (string, error) {
	b, err := base64.RawStdEncoding.DecodeString(encoded)
	if err != nil {
		return "", fmt.Errorf("decode root token: %w", err)
	}
	if len(b) != len(otp) {
		return "", errors.New("decode root token: length mismatch with otp")
	}
	out := make([]byte, len(b))
	for i := range b {
		out[i] = b[i] ^ otp[i]
	}
	return string(out), nil
}

func isExists(err error) bool {
	var re *api.ResponseError
	if errors.As(err, &re) {
		return strings.Contains(strings.Join(re.Errors, " "), "existing mount") ||
			strings.Contains(strings.Join(re.Errors, " "), "path is already in use")
	}
	return false
}

// AppRoleLogin logs c in with the agent's role_id/secret_id from dir.
func AppRoleLogin(ctx context.Context, c *api.Client, dir string) error {
	rid, err := os.ReadFile(filepath.Join(dir, "role_id"))
	if err != nil {
		return fmt.Errorf("agent credentials: %w (is OpenBao unsealed and the agent logged in?)", err)
	}
	sid, err := os.ReadFile(filepath.Join(dir, "secret_id"))
	if err != nil {
		return fmt.Errorf("agent credentials: %w", err)
	}
	s, err := c.Logical().WriteWithContext(ctx, "auth/"+appRolePath+"/login", map[string]interface{}{
		"role_id": string(rid), "secret_id": string(sid),
	})
	if err != nil {
		return fmt.Errorf("approle login: %w", err)
	}
	c.SetToken(s.Auth.ClientToken)
	return nil
}
