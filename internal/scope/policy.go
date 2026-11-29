package scope

import (
	"net/netip"
	"slices"
)

// DialPolicy is the IP gate expressed as allow/deny prefix lists, for
// enforcement inside an HTTP client's dialer at connect time.
//
// Why a second enforcement point: AuthorizeResolved checks the IPs that DNS
// returned during the DNS stage. If a name later resolves somewhere else
// (DNS rebinding, round-robin, a TTL expiring between stages), an HTTP
// client that re-resolves would connect to an address nobody checked. The
// dialer applies this policy to the address it is about to connect to.
//
// Semantics (those of projectdiscovery/networkpolicy): an address matching
// Deny is refused; otherwise, if Allow is non-empty the address must match
// it; otherwise it is allowed.
type DialPolicy struct {
	Allow []netip.Prefix
	Deny  []netip.Prefix
}

// ipv4Mapped (::ffff:a.b.c.d) is an IPv4 address in IPv6 clothing. The IP
// gate unmaps such addresses before checking them; the dialer might not, so
// the policy refuses the whole range. No public service needs it.
var ipv4Mapped = netip.MustParsePrefix("::ffff:0:0/96")

// DialPolicy returns the connect-time equivalent of the IP gate.
//
// Deny must win over Allow in this model, but in the gate an explicitly
// listed CIDR beats the non-public rule (a scoped 10.10.0.0/16 is allowed).
// So the listed CIDRs are carved out of the non-public ranges up front.
func (s *Scope) DialPolicy() DialPolicy {
	deny := slices.Clone(s.excludeNets)
	if s.strictIP {
		// Only listed ranges are allowed; everything else, including
		// non-public and mapped addresses, falls outside Allow.
		return DialPolicy{Allow: slices.Clone(s.cidrs), Deny: deny}
	}
	for _, p := range nonPublic {
		deny = append(deny, subtractAll(p, s.cidrs)...)
	}
	deny = append(deny, ipv4Mapped)
	return DialPolicy{Deny: deny}
}

// subtractAll returns the parts of p not covered by any prefix in cut.
func subtractAll(p netip.Prefix, cut []netip.Prefix) []netip.Prefix {
	parts := []netip.Prefix{p}
	for _, c := range cut {
		var next []netip.Prefix
		for _, q := range parts {
			next = append(next, subtract(q, c)...)
		}
		parts = next
	}
	return parts
}

// subtract returns p minus c as a list of prefixes. If c sits inside p, p
// is split in half repeatedly, keeping every half that doesn't contain c:
// 10.0.0.0/8 minus 10.10.0.0/16 yields eight prefixes (/9 ... /16).
func subtract(p, c netip.Prefix) []netip.Prefix {
	if !p.Overlaps(c) {
		return []netip.Prefix{p}
	}
	if c.Bits() <= p.Bits() {
		return nil // c covers all of p
	}
	lo, hi := halves(p)
	return append(subtract(lo, c), subtract(hi, c)...)
}

// halves splits a masked prefix into its two children, e.g. 10.0.0.0/8 into
// 10.0.0.0/9 and 10.128.0.0/9.
func halves(p netip.Prefix) (netip.Prefix, netip.Prefix) {
	bits := p.Bits() + 1
	b := p.Addr().AsSlice()
	b[(bits-1)/8] |= 0x80 >> ((bits - 1) % 8)
	hiAddr, _ := netip.AddrFromSlice(b)
	return netip.PrefixFrom(p.Addr(), bits), netip.PrefixFrom(hiAddr, bits)
}
