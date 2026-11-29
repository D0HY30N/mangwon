package scope

import (
	"net/netip"
	"slices"

	"github.com/D0HY30N/mangwon/internal/model"
)

// Target is a host that passed the host gate: resolving it via DNS is allowed.
//
// The field is unexported, so other packages cannot write
// scope.Target{host: "victim.com"}. Go does allow the zero value
// scope.Target{}, which is why active stages must also check Valid().
type Target struct {
	host string
}

// Host returns the normalized hostname (or IP literal).
func (t Target) Host() string { return t.host }

// Valid is false for the zero value, which Authorize never returns.
func (t Target) Valid() bool { return t.host != "" }

// ResolvedTarget passed the host gate and the IP gate: HTTP probing is allowed.
type ResolvedTarget struct {
	host string
	ips  []netip.Addr
}

// Host returns the normalized hostname.
func (t ResolvedTarget) Host() string { return t.host }

// IPs returns a copy of the authorized addresses.
func (t ResolvedTarget) IPs() []netip.Addr { return slices.Clone(t.ips) }

// Valid is false for the zero value.
func (t ResolvedTarget) Valid() bool { return t.host != "" && len(t.ips) > 0 }

// Authorize is the host gate. A hostname is in scope when it is one of the
// root domains or below one, and not excluded. An IP literal is in scope when
// it falls inside a configured CIDR and is not excluded.
func (s *Scope) Authorize(value string) (Target, bool) {
	if a, err := netip.ParseAddr(value); err == nil {
		a = a.Unmap()
		if s.inCIDRs(a) && !s.ipExcluded(a) {
			return Target{host: a.String()}, true
		}
		return Target{}, false
	}

	host, err := model.NormalizeHost(value)
	if err != nil || s.hostExcluded(host) {
		return Target{}, false
	}
	for _, d := range s.domains {
		if model.IsSubdomainOf(host, d) {
			return Target{host: host}, true
		}
	}
	return Target{}, false
}

// AuthorizeResolved is the IP gate, applied after DNS resolution. It fails
// closed: if any resolved address is not allowed, the whole target is
// rejected, because an HTTP client may connect to any of them.
func (s *Scope) AuthorizeResolved(t Target, ips []netip.Addr) (ResolvedTarget, bool) {
	if !t.Valid() || len(ips) == 0 {
		return ResolvedTarget{}, false
	}
	allowed := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		ip = ip.Unmap()
		if !s.ipAllowed(ip) {
			return ResolvedTarget{}, false
		}
		allowed = append(allowed, ip)
	}
	return ResolvedTarget{host: t.host, ips: allowed}, true
}

// nonPublic covers addresses that are never someone's internet-facing asset.
// A public name that resolves here usually means leaked internal DNS, and
// probing it would hit the scanner's own network (or cloud metadata at
// 169.254.169.254) instead of the target.
//
// An explicit prefix list (rather than netip's IsPrivate/IsLoopback helpers)
// keeps every refused range visible in one place.
var nonPublic = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),      // "this network"; 0.0.0.0 reaches localhost on Linux
	netip.MustParsePrefix("10.0.0.0/8"),     // RFC 1918
	netip.MustParsePrefix("100.64.0.0/10"),  // carrier-grade NAT
	netip.MustParsePrefix("127.0.0.0/8"),    // loopback
	netip.MustParsePrefix("169.254.0.0/16"), // link-local, incl. cloud metadata
	netip.MustParsePrefix("172.16.0.0/12"),  // RFC 1918
	netip.MustParsePrefix("192.168.0.0/16"), // RFC 1918
	netip.MustParsePrefix("224.0.0.0/4"),    // multicast
	netip.MustParsePrefix("::/128"),         // unspecified
	netip.MustParsePrefix("::1/128"),        // loopback
	netip.MustParsePrefix("fc00::/7"),       // unique local
	netip.MustParsePrefix("fe80::/10"),      // link-local
	netip.MustParsePrefix("ff00::/8"),       // multicast
}

func isNonPublic(ip netip.Addr) bool {
	for _, p := range nonPublic {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// AllowDial is the IP gate for a single address, for enforcement inside a
// dialer at connect time.
//
// Why a second check: AuthorizeResolved approves the IPs DNS returned during
// the DNS stage. A dialer hook (net.Dialer.Control) sees the address the OS
// is about to connect to, so calling AllowDial there also covers anything
// that could change in between (DNS rebinding, a bug in IP pinning). Both
// checks run the same function, so they cannot disagree.
func (s *Scope) AllowDial(ip netip.Addr) bool {
	return s.ipAllowed(ip.Unmap())
}

func (s *Scope) ipAllowed(ip netip.Addr) bool {
	switch {
	case !ip.IsValid() || s.ipExcluded(ip):
		return false
	case s.inCIDRs(ip):
		return true // explicitly listed ranges win, even private ones
	case s.strictIP || isNonPublic(ip):
		return false
	default:
		return true
	}
}

func (s *Scope) inCIDRs(ip netip.Addr) bool {
	for _, p := range s.cidrs {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func (s *Scope) ipExcluded(ip netip.Addr) bool {
	for _, p := range s.excludeNets {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func (s *Scope) hostExcluded(host string) bool {
	for _, p := range s.excludeHosts {
		if p.match(host) {
			return true
		}
	}
	return false
}
