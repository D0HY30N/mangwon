package scope

import (
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestSubtract(t *testing.T) {
	p := netip.MustParsePrefix("10.0.0.0/8")
	got := subtract(p, netip.MustParsePrefix("10.10.0.0/16"))
	if len(got) != 8 {
		t.Fatalf("10/8 - 10.10/16 = %v, want 8 prefixes", got)
	}
	for _, q := range got {
		if q.Overlaps(netip.MustParsePrefix("10.10.0.0/16")) || !p.Overlaps(q) {
			t.Errorf("%v should be inside 10/8 and outside 10.10/16", q)
		}
	}
	if got := subtract(p, netip.MustParsePrefix("10.0.0.0/7")); got != nil {
		t.Errorf("covered prefix should vanish, got %v", got)
	}
	if got := subtract(p, netip.MustParsePrefix("192.0.2.0/24")); !slices.Equal(got, []netip.Prefix{p}) {
		t.Errorf("disjoint subtraction changed p: %v", got)
	}
	if got := subtract(netip.MustParsePrefix("fc00::/7"), netip.MustParsePrefix("10.0.0.0/8")); len(got) != 1 {
		t.Errorf("different families never overlap, got %v", got)
	}
}

// policyAllows re-implements networkpolicy's documented semantics, so the
// policy can be checked against the gate without importing it here.
func policyAllows(p DialPolicy, ip netip.Addr) bool {
	for _, d := range p.Deny {
		if d.Contains(ip) {
			return false
		}
	}
	if len(p.Allow) > 0 {
		for _, a := range p.Allow {
			if a.Contains(ip) {
				return true
			}
		}
		return false
	}
	return true
}

// Differential test: the dial policy and the IP gate are two
// implementations of one rule, so they must agree on every address. Random
// addresses plus the edges of every interesting prefix.
func TestDialPolicyMatchesIPGate(t *testing.T) {
	scopes := map[string]string{
		"loose":           base,
		"strict":          base + "strict_ip: true\n",
		"private listed":  "name: a\nauthorized: true\ndomains: [example.com]\ncidrs: [10.10.0.0/16, 127.0.0.1, 'fd00::/64']\nexclude: [10.10.5.0/24]\n",
		"domains only":    "name: a\nauthorized: true\ndomains: [example.com]\n",
		"excluded public": "name: a\nauthorized: true\ndomains: [example.com]\nexclude: [8.8.8.0/24, '2001:4860::/32']\n",
	}
	rng := rand.New(rand.NewPCG(1, 2)) // fixed seed: failures are reproducible
	for name, y := range scopes {
		t.Run(name, func(t *testing.T) {
			s := mustParse(t, y)
			pol := s.DialPolicy()

			var probes []netip.Addr
			edges := slices.Concat(nonPublic, s.cidrs, s.excludeNets, pol.Deny, pol.Allow)
			for _, p := range edges {
				probes = append(probes, p.Addr(), lastAddr(p), p.Addr().Prev(), lastAddr(p).Next())
			}
			for range 20000 {
				var b4 [4]byte
				var b16 [16]byte
				for i := range b4 {
					b4[i] = byte(rng.UintN(256))
				}
				for i := range b16 {
					b16[i] = byte(rng.UintN(256))
				}
				probes = append(probes, netip.AddrFrom4(b4), netip.AddrFrom16(b16))
			}

			for _, ip := range probes {
				if !ip.IsValid() {
					continue
				}
				gate := s.ipAllowed(ip.Unmap())
				dial := policyAllows(pol, ip)
				if ip.Is4In6() {
					// The dial policy may be stricter for mapped addresses, never looser.
					if dial && !gate {
						t.Fatalf("%s: dial policy allows a mapped address the gate refuses", ip)
					}
					continue
				}
				if gate != dial {
					t.Fatalf("%s: gate=%v dial policy=%v", ip, gate, dial)
				}
			}
		})
	}
}

func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

func TestStrictIPRequiresCIDRs(t *testing.T) {
	_, err := Parse([]byte("name: a\nauthorized: true\ndomains: [example.com]\nstrict_ip: true\n"))
	if err == nil || !strings.Contains(err.Error(), "strict_ip") {
		t.Fatalf("err = %v, want strict_ip error", err)
	}
}
