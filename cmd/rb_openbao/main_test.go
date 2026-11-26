package main

import (
	"os"
	"testing"
)

func TestKeyRoundTrip(t *testing.T) {
	key := "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
	g := "abcdef01 23456789 abcdef01 23456789 abcdef01 23456789 abcdef01 23456789" // pasted in blocks
	for _, in := range []string{key, g, "  " + g + "\t", "\x1b[200~" + key + "\x1b[201~", "ABCDEF01" + key[8:]} {
		if normalizeKey(in) != key {
			t.Errorf("normalizeKey(%q) = %q", in, normalizeKey(in))
		}
	}
	if normalizeKey(key[:63]) == key {
		t.Error("short input must not match")
	}
}

func TestReadKeyFromPipeAcceptsGroupedKey(t *testing.T) {
	r, w, _ := os.Pipe()
	old := os.Stdin
	os.Stdin = r
	defer func() { os.Stdin = old }()
	_, _ = w.WriteString("abcdef01 23456789 abcdef01 23456789 abcdef01 23456789 abcdef01 23456789\n")
	w.Close()
	k, err := readKey()
	if err != nil || k != "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789" {
		t.Fatalf("readKey = %q, %v", k, err)
	}
}

func TestUnsealNodeArgs(t *testing.T) {
	for _, n := range []string{"manager-2", "m1"} {
		if !validNode.MatchString(n) {
			t.Errorf("%q must be valid", n)
		}
	}
	for _, n := range []string{"", "-oProxyCommand=x", "a b", "../x", "a/b", "a?x", "a.b"} {
		if validNode.MatchString(n) {
			t.Errorf("%q must be rejected", n)
		}
	}
	a := sshArgs("192.0.2.41", "unseal")
	if a[len(a)-3] != "root@192.0.2.41" || a[len(a)-1] != "unseal" {
		t.Fatalf("sshArgs: %v", a)
	}
}

func TestPeersFromConf(t *testing.T) {
	conf := `storage "raft" {
  path = "/var/lib/openbao/data"
  retry_join {
    leader_api_addr = "http://192.0.2.41:8200"
  }
  retry_join {
    leader_api_addr = "http://192.0.2.42:8200"
  }
}`
	if p := peersFromConf(conf); len(p) != 2 || p[0] != "192.0.2.41" || p[1] != "192.0.2.42" {
		t.Fatalf("peers %v", p)
	}
	if p := peersFromConf(`storage "raft" { path = "/x" }`); len(p) != 0 {
		t.Fatalf("single node peers %v", p)
	}
	if a := sshArgs("192.0.2.41", "internal", "recover-wipe"); a[len(a)-1] != "recover-wipe" || a[len(a)-3] != "/usr/bin/rb_openbao" {
		t.Fatalf("args %v", a)
	}
}

func TestPeerNode(t *testing.T) {
	for _, args := range [][]string{nil, {hostname()}} {
		if n, err := peerNode(args); n != "" || err != nil {
			t.Fatalf("%v must run locally: %q %v", args, n, err)
		}
	}
	if _, err := peerNode([]string{"bad;name"}); err == nil {
		t.Fatal("invalid node name accepted")
	}
	if n, _ := peerNode([]string{"m2"}); n != "m2" {
		t.Fatalf("m2: %q", n)
	}
}

func TestReadKeyFromPipeRejectsMalformedKey(t *testing.T) {
	for _, in := range []string{"\n", "abcdef01 23456789\n", "zzcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789\n"} {
		r, w, _ := os.Pipe()
		old := os.Stdin
		os.Stdin = r
		_, _ = w.WriteString(in)
		w.Close()
		if _, err := readKey(); err == nil {
			t.Errorf("readKey(%q): expected an error", in)
		}
		os.Stdin = old
		r.Close()
	}
}
