package scope

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const base = `
name: acme
authorized: true
domains: [example.com, Example.com.]
cidrs: [192.0.2.0/24, 10.10.0.0/16]
exclude:
  - dev.example.com
  - "*.corp.example.com"
  - 192.0.2.5
  - 203.0.113.0/24
`

func mustParse(t *testing.T, y string) *Scope {
	t.Helper() // failures are reported at the caller's line, not here
	s, err := Parse([]byte(y))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return s
}

func TestParseValid(t *testing.T) {
	s := mustParse(t, base)
	if s.Name() != "acme" {
		t.Errorf("Name() = %q", s.Name())
	}
	if got := s.Domains(); len(got) != 1 || got[0] != "example.com" {
		t.Errorf("Domains() = %v, want deduplicated [example.com]", got)
	}
	if len(s.Hash()) != 64 {
		t.Errorf("Hash() = %q, want sha256 hex", s.Hash())
	}
}

func TestParseErrors(t *testing.T) {
	tests := []struct {
		name, yaml, wantErr string
	}{
		{"empty", "", "empty"},
		{"not authorized", "name: a\ndomains: [example.com]", "authorized"},
		{"typo in key", "name: a\nauthorized: true\ndomains: [example.com]\nexlude: [x.example.com]", "exlude"},
		{"no targets", "name: a\nauthorized: true", "at least one"},
		{"bad name", "name: ../x\nauthorized: true\ndomains: [example.com]", "name"},
		{"wildcard domain", "name: a\nauthorized: true\ndomains: ['*.example.com']", "without '*'"},
		{"tld only", "name: a\nauthorized: true\ndomains: [com]", "single label"},
		{"bad cidr", "name: a\nauthorized: true\ncidrs: [300.0.0.0/8]", "cidr"},
		{"bad exclude", "name: a\nauthorized: true\ndomains: [example.com]\nexclude: ['bad host']", "exclude"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse([]byte(tt.yaml))
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("Parse() error = %v, want it to mention %q", err, tt.wantErr)
			}
		})
	}
}

func TestParseReportsAllErrors(t *testing.T) {
	_, err := Parse([]byte("name: a\ndomains: [com]\ncidrs: [nope]"))
	if err == nil {
		t.Fatal("want error")
	}
	for _, want := range []string{"authorized", "single label", "cidr"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q is missing %q", err, want)
		}
	}
}

func TestHashIgnoresOrder(t *testing.T) {
	a := mustParse(t, "name: a\nauthorized: true\ndomains: [a.com, b.com]")
	b := mustParse(t, "name: b\nauthorized: true\ndomains: [b.com, a.com]")
	c := mustParse(t, "name: a\nauthorized: true\ndomains: [a.com]")
	if a.Hash() != b.Hash() {
		t.Error("hash should not depend on list order or name")
	}
	if a.Hash() == c.Hash() {
		t.Error("hash should change when domains change")
	}
}

func TestLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "scope.yaml") // removed automatically after the test
	if err := os.WriteFile(path, []byte(base), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err != nil {
		t.Fatalf("Load: %v", err)
	}
	if _, err := Load(filepath.Join(t.TempDir(), "missing.yaml")); err == nil {
		t.Fatal("Load of a missing file should fail")
	}
}

func TestExampleScopeFileIsValidOnceAuthorized(t *testing.T) {
	data, err := os.ReadFile("../../scope.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(data); err == nil || !strings.Contains(err.Error(), "authorized") {
		t.Fatalf("example must ship unauthorized, got err = %v", err)
	}
	authorized := strings.Replace(string(data), "authorized: false", "authorized: true", 1)
	if _, err := Parse([]byte(authorized)); err != nil {
		t.Fatalf("example should be valid once authorized: %v", err)
	}
}

func TestAuthorize(t *testing.T) {
	s := mustParse(t, base)
	tests := []struct {
		value string
		want  bool
	}{
		{"example.com", true},
		{"WWW.Example.com.", true},
		{"a.b.example.com", true},
		{"notexample.com", false},
		{"example.com.evil.net", false},
		{"dev.example.com", false},      // exact exclude
		{"api.dev.example.com", true},   // exact exclude does not cover children
		{"corp.example.com", true},      // wildcard exclude does not cover the name itself
		{"vpn.corp.example.com", false}, // ...but covers everything below it
		{"192.0.2.10", true},            // IP literal inside cidrs
		{"192.0.2.5", false},            // excluded IP
		{"198.51.100.1", false},         // IP literal outside cidrs
		{"bad host", false},
		{"", false},
	}
	for _, tt := range tests {
		t.Run(tt.value, func(t *testing.T) {
			target, ok := s.Authorize(tt.value)
			if ok != tt.want {
				t.Fatalf("Authorize(%q) ok = %v, want %v", tt.value, ok, tt.want)
			}
			if ok != target.Valid() {
				t.Errorf("Authorize(%q) returned Valid() = %v alongside ok = %v", tt.value, target.Valid(), ok)
			}
		})
	}
}

func addrs(ss ...string) []netip.Addr {
	out := make([]netip.Addr, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParseAddr(s)
	}
	return out
}

func TestAuthorizeResolved(t *testing.T) {
	loose := mustParse(t, base)
	strict := mustParse(t, base+"strict_ip: true\n")
	tests := []struct {
		name  string
		scope *Scope
		ips   []netip.Addr
		want  bool
	}{
		{"public ip", loose, addrs("93.184.216.34"), true},
		{"public ip, strict", strict, addrs("93.184.216.34"), false},
		{"listed cidr, strict", strict, addrs("192.0.2.10"), true},
		{"excluded ip", loose, addrs("192.0.2.5"), false},
		{"excluded range", loose, addrs("203.0.113.9"), false},
		{"one bad ip fails closed", loose, addrs("93.184.216.34", "203.0.113.9"), false},
		{"loopback", loose, addrs("127.0.0.1"), false},
		{"private", loose, addrs("172.16.0.1"), false},
		{"listed private range", loose, addrs("10.10.1.1"), true},
		{"cloud metadata", loose, addrs("169.254.169.254"), false},
		{"cgnat", loose, addrs("100.64.0.1"), false},
		{"ipv6 loopback", loose, addrs("::1"), false},
		{"ipv4-mapped ipv6", loose, addrs("::ffff:192.0.2.5"), false},
		{"no ips", loose, nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			target, ok := tt.scope.Authorize("www.example.com")
			if !ok {
				t.Fatal("host gate should pass")
			}
			rt, ok := tt.scope.AuthorizeResolved(target, tt.ips)
			if ok != tt.want || ok != rt.Valid() {
				t.Fatalf("AuthorizeResolved(%v) ok = %v (Valid %v), want %v", tt.ips, ok, rt.Valid(), tt.want)
			}
		})
	}
}

func TestZeroTargetIsRejected(t *testing.T) {
	s := mustParse(t, base)
	// Any package can build the zero value; the gate must still refuse it.
	if _, ok := s.AuthorizeResolved(Target{}, addrs("93.184.216.34")); ok {
		t.Fatal("zero Target must not pass the IP gate")
	}
	if (ResolvedTarget{}).Valid() {
		t.Fatal("zero ResolvedTarget must not be Valid")
	}
}

func TestResolvedTargetIPsIsACopy(t *testing.T) {
	s := mustParse(t, base)
	target, _ := s.Authorize("www.example.com")
	rt, _ := s.AuthorizeResolved(target, addrs("93.184.216.34"))
	ips := rt.IPs()
	ips[0] = netip.MustParseAddr("127.0.0.1")
	if rt.IPs()[0].String() != "93.184.216.34" {
		t.Fatal("callers must not be able to change an authorized target's IPs")
	}
}

func TestStrictIPRequiresCIDRs(t *testing.T) {
	_, err := Parse([]byte("name: a\nauthorized: true\ndomains: [example.com]\nstrict_ip: true\n"))
	if err == nil || !strings.Contains(err.Error(), "strict_ip") {
		t.Fatalf("err = %v, want strict_ip error", err)
	}
}

// AllowDial must agree with the IP gate for every single address, including
// IPv4-mapped IPv6, which a socket address may carry.
func TestAllowDialMatchesIPGate(t *testing.T) {
	for _, y := range []string{base, base + "strict_ip: true\n"} {
		s := mustParse(t, y)
		target, _ := s.Authorize("www.example.com")
		for _, raw := range []string{"93.184.216.34", "192.0.2.10", "192.0.2.5", "203.0.113.9", "10.10.1.1", "10.0.0.1",
			"127.0.0.1", "169.254.169.254", "100.64.0.1", "::1", "fd00::1", "::ffff:192.0.2.5", "::ffff:10.0.0.1", "2001:db8::1"} {
			ip := netip.MustParseAddr(raw)
			_, gate := s.AuthorizeResolved(target, []netip.Addr{ip})
			if dial := s.AllowDial(ip); dial != gate {
				t.Errorf("%s (strict=%v): AllowDial=%v, gate=%v", raw, s.strictIP, dial, gate)
			}
		}
	}
}
