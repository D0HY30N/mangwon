// Package dnsx implements probe.Resolver with projectdiscovery's dnsx
// library: retrying, multi-resolver DNS lookups.
package dnsx

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"time"

	miekgdns "github.com/miekg/dns"
	"github.com/projectdiscovery/dnsx/libs/dnsx"
	"github.com/projectdiscovery/retryabledns"

	"github.com/D0HY30N/asm/internal/model"
	"github.com/D0HY30N/asm/internal/probe"
	"github.com/D0HY30N/asm/internal/scope"
)

// Options configures the resolver.
type Options struct {
	Resolvers []string // "1.1.1.1:53" style; empty uses dnsx's public defaults
	Retries   int
	Timeout   time.Duration // per query
}

// DefaultOptions returns conservative settings.
func DefaultOptions() Options {
	return Options{Retries: 2, Timeout: 3 * time.Second}
}

// querier is the single dnsx method we use, so tests can fake it.
type querier interface {
	QueryMultiple(host string) (*retryabledns.DNSData, error)
}

// Resolver resolves A and AAAA records. CNAMEs come back in the same answers,
// so no separate CNAME query is sent.
type Resolver struct {
	q querier
}

var _ probe.Resolver = (*Resolver)(nil)

// New builds a dnsx client. The client is safe for concurrent use, so one
// Resolver is shared by every worker.
func New(o Options) (*Resolver, error) {
	d := DefaultOptions()
	if len(o.Resolvers) == 0 {
		o.Resolvers = dnsx.DefaultResolvers
	}
	if o.Retries <= 0 {
		o.Retries = d.Retries
	}
	if o.Timeout <= 0 {
		o.Timeout = d.Timeout
	}
	c, err := dnsx.New(dnsx.Options{
		BaseResolvers: slices.Clone(o.Resolvers),
		MaxRetries:    o.Retries,
		QuestionTypes: []uint16{miekgdns.TypeA, miekgdns.TypeAAAA},
		// dnsx defaults to consulting /etc/hosts. A local override would
		// make the inventory describe this machine, not the internet.
		Hostsfile: false,
		Timeout:   o.Timeout,
	})
	if err != nil {
		return nil, fmt.Errorf("dnsx: init: %w", err)
	}
	return &Resolver{q: c}, nil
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
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// dnsx has no context parameter. Run the query in a goroutine and stop
	// waiting on cancellation; the abandoned query ends on its own within
	// Timeout x Retries, so nothing leaks for long.
	type answer struct {
		data *retryabledns.DNSData
		err  error
	}
	ch := make(chan answer, 1)
	go func() {
		d, err := r.q.QueryMultiple(t.Host())
		ch <- answer{d, err}
	}()

	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case a := <-ch:
		if a.err != nil {
			return nil, fmt.Errorf("dnsx: %s: %w", t.Host(), a.err)
		}
		return convert(a.data), nil
	}
}

func convert(d *retryabledns.DNSData) *model.DNSResult {
	res := &model.DNSResult{}
	if d == nil {
		return res
	}
	res.Status = d.StatusCode
	res.A = uniqueIPs(d.A, true)
	res.AAAA = uniqueIPs(d.AAAA, false)
	for _, c := range d.CNAME {
		if h, err := model.NormalizeHost(c); err == nil && !slices.Contains(res.CNAME, h) {
			res.CNAME = append(res.CNAME, h)
		}
	}
	return res
}

// uniqueIPs validates, deduplicates and sorts addresses of one family.
func uniqueIPs(raw []string, v4 bool) []string {
	var addrs []netip.Addr
	for _, s := range raw {
		a, err := netip.ParseAddr(s)
		if err != nil {
			continue
		}
		a = a.Unmap()
		if a.Is4() != v4 || slices.Contains(addrs, a) {
			continue
		}
		addrs = append(addrs, a)
	}
	slices.SortFunc(addrs, func(x, y netip.Addr) int { return x.Compare(y) })
	out := make([]string, len(addrs))
	for i, a := range addrs {
		out[i] = a.String()
	}
	return out
}
