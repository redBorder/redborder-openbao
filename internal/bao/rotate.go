package bao

import (
	"context"
	"crypto/rand"
	"fmt"
	"math/big"
	"time"

	"github.com/openbao/openbao/api/v2"
)

// Rotation changes one password: Apply (server accepts the new value) -> KV write -> Finish (old value stops working).
// A failed Apply or KV write leaves the old value in force (Revert undoes Apply).
type Rotation struct {
	Path, Field string
	New         func() (string, error) // new value; nil = randomHex (64 hex)
	Apply       func(ctx context.Context, old, new string) error
	Revert      func(ctx context.Context, old, new string) error
	Finish      func(ctx context.Context, old, new string) error
}

// Rotate runs r with c (a token that may write secret/data/<path>). Values are never printed.
func Rotate(ctx context.Context, c *api.Client, r Rotation) error {
	s, err := c.KVv2(KVMount).Get(ctx, r.Path)
	if err != nil {
		return fmt.Errorf("%s: read: %w", r.Path, err)
	}
	old, _ := s.Data[r.Field].(string)
	if old == "" {
		return fmt.Errorf("%s: no field %q in OpenBao", r.Path, r.Field)
	}
	gen := r.New
	if gen == nil {
		gen = randomHex
	}
	nv, err := gen()
	if err != nil {
		return err
	}
	if r.Apply != nil {
		if err := r.Apply(ctx, old, nv); err != nil {
			return fmt.Errorf("%s: %w (old password still in force)", r.Path, err)
		}
	}
	// CAS on the version read: a concurrent change must not be overwritten with a value the server never got
	if _, err := c.KVv2(KVMount).Patch(ctx, r.Path, map[string]interface{}{r.Field: nv},
		api.WithCheckAndSet(s.VersionMetadata.Version)); err != nil {
		if r.Revert != nil {
			if rerr := r.Revert(ctx, old, nv); rerr != nil {
				return fmt.Errorf("%s: write: %v; undo on the server failed: %v (it accepts a value that is in no store: run rotate again)", r.Path, err, rerr)
			}
		}
		return fmt.Errorf("%s: write: %w (old password still in force)", r.Path, err)
	}
	if r.Finish != nil {
		if err := r.Finish(ctx, old, nv); err != nil {
			return fmt.Errorf("%s: new password stored and in use, but: %w", r.Path, err)
		}
	}
	return nil
}

// randomAlnum returns n random [A-Za-z0-9] (for services that limit the length or charset).
func randomAlnum(n int) (string, error) {
	const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, n)
	for i := range b {
		k, err := rand.Int(rand.Reader, big.NewInt(int64(len(chars))))
		if err != nil {
			return "", err
		}
		b[i] = chars[k.Int64()]
	}
	return string(b), nil
}

// NodeExec runs 'rb_openbao internal rotate-node <op>' on a manager ("" = this one); values on stdin. Returns stdout.
type NodeExec func(ctx context.Context, node, stdin string, op ...string) (string, error)

func nodeName(n string) string {
	if n == "" {
		return "this manager"
	}
	return n
}

// waitAll polls check every pollInterval until it is true for every item or the timeout ends; returns those still failing.
func waitAll(ctx context.Context, items []string, timeout time.Duration, check func(string) bool) []string {
	deadline := time.Now().Add(timeout)
	for {
		var left []string
		for _, i := range items {
			if !check(i) {
				left = append(left, i)
			}
		}
		if len(left) == 0 || time.Now().After(deadline) {
			return left
		}
		select {
		case <-ctx.Done():
			return left
		case <-time.After(pollInterval):
		}
	}
}

// pollInterval between checks while waiting for the agents (shorter in tests).
var pollInterval = 5 * time.Second
