package bao

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

var consulAPI = "http://127.0.0.1:8500/v1/"

// keyMarkerKV is where the webui looks for nodes whose unseal key was not saved yet (a marker, no secret).
const keyMarkerKV = "kv/openbao/unseal_key_pending/"

func consul(ctx context.Context, method, path, body string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, consulAPI+path, strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	return (&http.Client{Timeout: 5 * time.Second}).Do(req)
}

// SetKeyPending sets or clears the marker for host; Consul being down must not block init or show-key.
func SetKeyPending(ctx context.Context, host string, pending bool) error {
	if pending {
		return SetKeyMarker(ctx, host, "1")
	}
	return consulKVWrite(ctx, http.MethodDelete, host, "")
}

// SetKeyMarker sets the key marker of host: "1" = waiting to be saved, "lost" = restarted before it was saved.
func SetKeyMarker(ctx context.Context, host, value string) error {
	return consulKVWrite(ctx, http.MethodPut, host, value)
}

func consulKVWrite(ctx context.Context, method, host, body string) error {
	resp, err := consul(ctx, method, keyMarkerKV+host, body)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("consul kv: %s", resp.Status)
	}
	return nil
}

// KeyMarker is the key marker of host, "" when there is none.
func KeyMarker(ctx context.Context, host string) (string, error) {
	resp, err := consul(ctx, http.MethodGet, keyMarkerKV+host+"?raw", "")
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return "", nil
	}
	if resp.StatusCode >= 300 {
		return "", fmt.Errorf("consul kv: %s", resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64))
	return strings.TrimSpace(string(b)), err
}

// NodeAddress returns the address (sync IP) Consul has for node.
func NodeAddress(ctx context.Context, node string) (string, error) {
	resp, err := consul(ctx, http.MethodGet, "catalog/node/"+node, "")
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var r struct{ Node *struct{ Address string } }
	if resp.StatusCode != http.StatusOK || json.NewDecoder(resp.Body).Decode(&r) != nil || r.Node == nil || r.Node.Address == "" {
		return "", fmt.Errorf("node %s not found in consul (%s)", node, resp.Status)
	}
	if net.ParseIP(r.Node.Address) == nil {
		return "", fmt.Errorf("node %s: consul address is not an IP", node)
	}
	return r.Node.Address, nil
}

// ManagersReady checks that every Consul node has a passing 'openbao' service check (joined and unsealed).
func ManagersReady(ctx context.Context) error {
	get := func(path string, v any) error {
		resp, err := consul(ctx, http.MethodGet, path, "")
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("consul %s: %s", path, resp.Status)
		}
		return json.NewDecoder(resp.Body).Decode(v)
	}
	var nodes []struct{ Node string }
	if err := get("catalog/nodes", &nodes); err != nil {
		return err
	}
	var svc []struct {
		Node   struct{ Node string }
		Checks []struct{ Status string }
	}
	if err := get("health/service/openbao", &svc); err != nil {
		return err
	}
	ok := map[string]bool{}
	for _, s := range svc {
		ok[s.Node.Node] = len(s.Checks) > 0
		for _, c := range s.Checks {
			ok[s.Node.Node] = ok[s.Node.Node] && c.Status == "passing"
		}
	}
	var bad []string
	for _, n := range nodes {
		if !ok[n.Node] {
			bad = append(bad, n.Node)
		}
	}
	if len(bad) > 0 {
		return fmt.Errorf("OpenBao is not joined and unsealed on %s: run 'rb_openbao unseal' and 'chef-client' there first", strings.Join(bad, ", "))
	}
	return nil
}
