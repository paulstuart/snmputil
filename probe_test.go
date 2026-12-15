package snmputil

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestNextSibling(t *testing.T) {
	tests := map[string]string{
		".1.3.6.1.2.1.2.2":   ".1.3.6.1.2.1.2.3",
		"1.3.6.1.2.1.2.2":    ".1.3.6.1.2.1.2.3",
		".1.3.4294967295":    ".1.4",
		".4294967295":        "",
		".1.3.6.1.4.1.9.9.0": ".1.3.6.1.4.1.9.9.1",
	}
	for in, want := range tests {
		if got := nextSibling(in); got != want {
			t.Errorf("nextSibling(%s) = %q, want %q", in, got, want)
		}
	}
}

func TestTruncateOID(t *testing.T) {
	tests := []struct {
		oid  string
		n    int
		want string
	}{
		{".1.3.6.1.4.1.99999.1.2.3.4.5", 9, ".1.3.6.1.4.1.99999.1.2"},
		{".1.3.6.1.4.1.99999.1", 9, ".1.3.6.1.4.1.99999"}, // never the whole OID
		{".1", 9, ".1"},
	}
	for _, tt := range tests {
		if got := truncateOID(tt.oid, tt.n); got != tt.want {
			t.Errorf("truncateOID(%s, %d) = %s, want %s", tt.oid, tt.n, got, tt.want)
		}
	}
}

func TestCompareOIDs(t *testing.T) {
	if compareOIDs(".1.3.6.1.2.1.2.10", ".1.3.6.1.2.1.2.9") <= 0 {
		t.Error("arcs must compare numerically, not as text")
	}
	if compareOIDs(".1.3.6.1", ".1.3.6.1.0") >= 0 {
		t.Error("a prefix sorts before its subtree")
	}
	if compareOIDs("1.3.6", ".1.3.6") != 0 {
		t.Error("a leading dot is optional")
	}
}

func TestCredentialCandidates(t *testing.T) {
	c := Credentials{
		Hosts: map[string][]Profile{
			"10.0.0.1": {{Version: "3", AuthUser: "special"}},
		},
		Defaults: []Profile{{Version: "2c", Community: "public"}},
	}
	got := c.candidates("10.0.0.1")
	if len(got) != 2 || got[0].AuthUser != "special" || got[1].Community != "public" {
		t.Fatalf("host credentials must come first, then defaults: %+v", got)
	}
	for _, p := range got {
		if p.Host != "10.0.0.1" {
			t.Errorf("Host = %q, want 10.0.0.1", p.Host)
		}
	}
	if c.Defaults[0].Host != "" {
		t.Error("candidates must not modify the caller's Defaults")
	}
	if got := c.candidates("10.0.0.2"); len(got) != 1 {
		t.Errorf("other hosts get only the defaults, got %+v", got)
	}
}

// TestOIDIndex builds an index from a MIB collection on disk and reads it back.
func TestOIDIndex(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, MIBSources[0].Name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "LABEL-TEST-MIB"), []byte(labelTestMIB), 0o644); err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	if err := BuildOIDIndex(context.Background(), root, &buf); err != nil {
		t.Fatal(err)
	}
	ix, err := ReadOIDIndex(&buf)
	if err != nil {
		t.Fatal(err)
	}

	// labelTestMIB is enterprises.99999; adminState is its scalar 1.
	base := ".1.3.6.1.4.1.99999"
	if e, ok := ix.Name(base); !ok || e.String() != "LABEL-TEST-MIB::labelTestMIB" {
		t.Errorf("Name(%s) = %v, %v", base, e, ok)
	}
	if e, ok := ix.Unit(base + ".1.0"); !ok || e.Name != "adminState" || e.Kind != "scalar" {
		t.Errorf("Unit(adminState.0) = %+v, %v", e, ok)
	}
	// .10 must not match .1 as a text prefix would.
	if e, ok := ix.Unit(base + ".10.0"); ok {
		t.Errorf("Unit(%s.10.0) = %+v, want no match", base, e)
	}
	// IF-MIB::ifTable is not in this collection, but gomib's built-in
	// base modules are, so their nodes are indexed too.
	if _, ok := ix.Name(".1.3.6.1.4.1"); !ok {
		t.Error("enterprises missing from index")
	}
}

func TestExpandHosts(t *testing.T) {
	tests := []struct {
		specs []string
		want  []string
	}{
		{[]string{"10.0.0.0/30"}, []string{"10.0.0.1", "10.0.0.2"}},
		{[]string{"10.0.0.5/31"}, []string{"10.0.0.4", "10.0.0.5"}},
		{[]string{"10.0.0.7/32", "router1", "10.0.0.7"}, []string{"10.0.0.7", "router1"}},
		{[]string{"2001:db8::/126"}, []string{"2001:db8::", "2001:db8::1", "2001:db8::2", "2001:db8::3"}},
		{[]string{" ", ""}, nil},
	}
	for _, tt := range tests {
		got, err := ExpandHosts(tt.specs...)
		if err != nil {
			t.Errorf("%v: %v", tt.specs, err)
			continue
		}
		if !slices.Equal(got, tt.want) {
			t.Errorf("ExpandHosts(%v) = %v, want %v", tt.specs, got, tt.want)
		}
	}
	if hosts, _ := ExpandHosts("10.0.0.0/16"); len(hosts) != 1<<16-2 {
		t.Errorf("/16: got %d hosts", len(hosts))
	}
	for _, bad := range []string{"10.0.0.0/15", "2001:db8::/64", "10.0.0.0/33"} {
		if _, err := ExpandHosts(bad); err == nil {
			t.Errorf("ExpandHosts(%s): expected an error", bad)
		}
	}
}
