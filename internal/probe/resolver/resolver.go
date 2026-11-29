// Package resolver implements probe.Resolver by sending DNS queries itself
// with github.com/miekg/dns, the DNS library that most Go DNS tools
// (including projectdiscovery's dnsx) are built on.
//
// It replaces an earlier adapter over dnsx. Talking to resolvers directly
// gives what the adapter had to work around or could not see:
//   - context support (ExchangeContext), instead of running a context-less
//     call in a goroutine and abandoning it on cancellation;
//   - the response code, so NXDOMAIN can skip the AAAA query;
//   - control over which answer records are accepted (see acceptChain);
//   - no /etc/hosts and no system resolver: results describe public DNS,
//     not the scanning machine's configuration.
package resolver

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"

	"github.com/D0HY30N/mangwon/internal/model"
	"github.com/D0HY30N/mangwon/internal/probe"
	"github.com/D0HY30N/mangwon/internal/scope"
)

// DefaultResolvers are well-known public recursive resolvers.
var DefaultResolvers = []string{"1.1.1.1:53", "1.0.0.1:53", "8.8.8.8:53", "8.8.4.4:53", "9.9.9.9:53"}

// Options configures the resolver.
type Options struct {
	Resolvers []string      // "ip" or "ip:port"; empty uses DefaultResolvers
	Retries   int           // extra attempts per query, each on the next resolver
	Timeout   time.Duration // per attempt
}

// DefaultOptions returns conservative settings.
func DefaultOptions() Options {
	return Options{Retries: 2, Timeout: 3 * time.Second}
}

// exchanger is the one *dns.Client method used; tests may substitute it.
type exchanger interface {
	ExchangeContext(ctx context.Context, m *dns.Msg, addr string) (*dns.Msg, time.Duration, error)
}

// Resolver is safe for concurrent use; one instance serves every worker.
type Resolver struct {
	udp, tcp exchanger
	servers  []string
	retries  int
	next     atomic.Uint64 // round-robin cursor, shared by all workers
}

var _ probe.Resolver = (*Resolver)(nil)

// New validates the resolver list and builds UDP and TCP clients.
func New(o Options) (*Resolver, error) {
	d := DefaultOptions()
	if len(o.Resolvers) == 0 {
		o.Resolvers = DefaultResolvers
	}
	if o.Retries < 0 {
		o.Retries = 0
	}
	if o.Timeout <= 0 {
		o.Timeout = d.Timeout
	}
	servers := make([]string, 0, len(o.Resolvers))
	for _, r := range o.Resolvers {
		s, err := parseServer(r)
		if err != nil {
			return nil, err
		}
		servers = append(servers, s)
	}
	return &Resolver{
		// UDPSize advertises EDNS0 buffer room so large answers fit in one
		// datagram more often; anything bigger comes back truncated and is
		// retried over TCP.
		udp:     &dns.Client{Net: "udp", Timeout: o.Timeout, UDPSize: 1232},
		tcp:     &dns.Client{Net: "tcp", Timeout: o.Timeout},
		servers: servers,
		retries: o.Retries,
	}, nil
}

// parseServer accepts "1.1.1.1", "1.1.1.1:53" or "[2606:4700::1111]:53".
// Hostnames are rejected: resolving the resolver would need a resolver.
func parseServer(s string) (string, error) {
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.String(), nil
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return netip.AddrPortFrom(a, 53).String(), nil
	}
	return "", fmt.Errorf("resolver: %q is not an IP or IP:port", s)
}

// Resolve implements probe.Resolver.
func (r *Resolver) Resolve(ctx context.Context, t scope.Target) (*model.DNSResult, error) {
	if !t.Valid() {
		return nil, probe.ErrInvalidTarget
	}
	// An in-scope IP literal needs no lookup.
	if a, err := netip.ParseAddr(t.Host()); err == nil {
		res := &model.DNSResult{Status: "NOERROR"}
		if a.Is4() {
			res.A = []string{a.String()}
		} else {
			res.AAAA = []string{a.String()}
		}
		return res, nil
	}

	host := t.Host()
	aResp, err := r.query(ctx, host, dns.TypeA)
	if err != nil {
		return nil, err
	}
	res := &model.DNSResult{Status: dns.RcodeToString[aResp.Rcode]}
	addAnswers(res, host, aResp)
	if aResp.Rcode == dns.RcodeNameError {
		return res, nil // NXDOMAIN: the name doesn't exist for any type, skip AAAA
	}

	aaaaResp, err := r.query(ctx, host, dns.TypeAAAA)
	if err != nil {
		return nil, err
	}
	addAnswers(res, host, aaaaResp)
	slices.Sort(res.A)
	slices.Sort(res.AAAA)
	res.A, res.AAAA = slices.Compact(res.A), slices.Compact(res.AAAA)
	return res, nil
}

// errRetry marks resolver-side failures worth trying elsewhere.
var errRetry = errors.New("resolver: server failure")

// query asks for one record type, trying the next resolver on network
// errors, SERVFAIL or REFUSED, and re-asking over TCP when UDP truncates.
func (r *Resolver) query(ctx context.Context, host string, qtype uint16) (*dns.Msg, error) {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(host), qtype) // sets RD (recursion desired) and a random ID
	m.SetEdns0(1232, false)

	var errs []error
	for range r.retries + 1 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		server := r.servers[r.next.Add(1)%uint64(len(r.servers))]
		resp, err := r.exchange(ctx, m, server)
		if err == nil {
			return resp, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		errs = append(errs, fmt.Errorf("%s: %w", server, err))
	}
	return nil, fmt.Errorf("resolver: %s %s: %w", host, dns.TypeToString[qtype], errors.Join(errs...))
}

func (r *Resolver) exchange(ctx context.Context, m *dns.Msg, server string) (*dns.Msg, error) {
	resp, _, err := r.udp.ExchangeContext(ctx, m, server)
	if err == nil && resp.Truncated {
		resp, _, err = r.tcp.ExchangeContext(ctx, m, server)
	}
	if err != nil {
		return nil, err
	}
	// miekg/dns already discards replies whose ID doesn't match. Also make
	// sure the server answered the question we asked.
	if len(resp.Question) != 1 || !strings.EqualFold(resp.Question[0].Name, m.Question[0].Name) || resp.Question[0].Qtype != m.Question[0].Qtype {
		return nil, fmt.Errorf("%w: reply is for a different question", errRetry)
	}
	switch resp.Rcode {
	case dns.RcodeSuccess, dns.RcodeNameError:
		return resp, nil
	default: // SERVFAIL, REFUSED, ...: this resolver can't help, another might
		return nil, fmt.Errorf("%w: %s", errRetry, dns.RcodeToString[resp.Rcode])
	}
}

// addAnswers copies into res only the records that belong to host: the
// CNAME chain starting at host, and A/AAAA records owned by a name on that
// chain. Anything else in the answer section (a buggy or malicious resolver
// adding records for unrelated names, the classic cache-poisoning shape) is
// ignored, so it can never reach the IP gate as one of host's addresses.
func addAnswers(res *model.DNSResult, host string, resp *dns.Msg) {
	chain := map[string]bool{dns.Fqdn(strings.ToLower(host)): true}
	// Answers may list CNAMEs in any order, so repeat until nothing new
	// joins the chain. Each pass adds a name or stops: it always terminates.
	for grew := true; grew; {
		grew = false
		for _, rr := range resp.Answer {
			c, ok := rr.(*dns.CNAME)
			if !ok || !chain[strings.ToLower(c.Hdr.Name)] {
				continue
			}
			target := strings.ToLower(c.Target)
			if chain[target] {
				continue
			}
			chain[target] = true
			grew = true
			if h, err := model.NormalizeHost(target); err == nil && !slices.Contains(res.CNAME, h) {
				res.CNAME = append(res.CNAME, h)
			}
		}
	}
	for _, rr := range resp.Answer {
		if !chain[strings.ToLower(rr.Header().Name)] {
			continue
		}
		switch v := rr.(type) {
		case *dns.A:
			if a, ok := netip.AddrFromSlice(v.A); ok && a.Unmap().Is4() {
				res.A = append(res.A, a.Unmap().String())
			}
		case *dns.AAAA:
			if a, ok := netip.AddrFromSlice(v.AAAA); ok && a.Is6() && !a.Is4In6() {
				res.AAAA = append(res.AAAA, a.String())
			}
		}
	}
}
