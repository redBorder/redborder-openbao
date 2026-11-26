package bao

import (
	"context"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

// PgRoles maps the KV secrets of PostgreSQL users to their role (rb_configure_leader.sh creates them).
var PgRoles = map[string]string{
	"db_redborder": "redborder",
	"db_druid":     "druid",
	"db_radius":    "radius",
	"db_airflow":   "airflow",
	"db_rep":       "rep", // replication; no password before cookbook-postgresql sets it
}

// psql runs SQL against host as postgres; SQL on stdin: argv is visible in ps.
var psql = func(ctx context.Context, host, sql string) (string, error) {
	cmd := exec.CommandContext(ctx, "psql", "-h", host, "-U", "postgres", "-d", "postgres", "-XAtq", "-v", "ON_ERROR_STOP=1")
	cmd.Dir = "/"
	cmd.Stdin = strings.NewReader(sql)
	out, err := cmd.CombinedOutput()
	if err != nil {
		// psql echoes the failing statement on error: never show it, it holds a password hash
		return "", fmt.Errorf("psql on %s failed (%v)", host, err)
	}
	return strings.TrimSpace(string(out)), nil
}

// PgPrimary returns the PostgreSQL primary's address (postgres has no password on the sync network).
func PgPrimary(ctx context.Context) (string, error) {
	out, err := psql(ctx, "127.0.0.1", "SELECT pg_is_in_recovery();\n")
	if err != nil {
		return "", fmt.Errorf("PostgreSQL does not answer on this node (external database? then rotate it there): %w", err)
	}
	if out == "f" {
		return "127.0.0.1", nil
	}
	host, err := psql(ctx, "127.0.0.1", "SELECT sender_host FROM pg_stat_wal_receiver;\n")
	if err != nil || host == "" {
		return "", errors.New("this PostgreSQL is a replica that is not connected to its primary")
	}
	return "", fmt.Errorf("this PostgreSQL is a replica: run the rotation on the primary (%s)", host)
}

// pgVerifier is the SCRAM-SHA-256 verifier of a password: the plain value never reaches the server log.
func pgVerifier(pass string) string {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		panic(err)
	}
	return scramVerifier(pass, salt)
}

// scramVerifier: RFC 5802/7677 with PostgreSQL's 4096 iterations. Passwords are generated hex, so no SASLprep.
func scramVerifier(pass string, salt []byte) string {
	salted, err := pbkdf2.Key(sha256.New, pass, salt, 4096, 32)
	if err != nil {
		panic(err)
	}
	mac := func(msg string) []byte { h := hmac.New(sha256.New, salted); h.Write([]byte(msg)); return h.Sum(nil) }
	stored := sha256.Sum256(mac("Client Key"))
	b := base64.StdEncoding.EncodeToString
	return fmt.Sprintf("SCRAM-SHA-256$4096:%s$%s:%s", b(salt), b(stored[:]), b(mac("Server Key")))
}

// PgRotation: ALTER ROLE on the primary (replicas follow through WAL).
func PgRotation(path, role, primary string) Rotation {
	set := func(ctx context.Context, pass string) error {
		// role names come from PgRoles (fixed); the verifier is base64 with $ and :, never a quote
		_, err := psql(ctx, primary, fmt.Sprintf("ALTER ROLE %q PASSWORD '%s';\n", role, pgVerifier(pass)))
		return err
	}
	return Rotation{
		Path: path, Field: "pass",
		Apply: func(ctx context.Context, _, nv string) error {
			out, err := psql(ctx, primary, fmt.Sprintf("SELECT 1 FROM pg_roles WHERE rolname = '%s';\n", role))
			if err != nil {
				return err
			}
			if out != "1" {
				return fmt.Errorf("role %s not found on %s", role, primary)
			}
			return set(ctx, nv)
		},
		Revert: func(ctx context.Context, old, _ string) error { return set(ctx, old) },
	}
}
