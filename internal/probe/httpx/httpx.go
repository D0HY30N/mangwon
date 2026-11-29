// Package httpx implements probe.HTTPProber with projectdiscovery's httpx
// client (status, title, server header) and wappalyzergo (tech stack).
//
// Scope is enforced at three points:
//  1. Probe accepts only scope.ResolvedTarget (host and IP gates passed).
//  2. Each request is pinned to an IP the gate approved, via fastdialer's
//     context key, so the client does not re-resolve the name.
//  3. The dialer carries scope.DialPolicy and refuses any address outside
//     it, which also covers anything pinning misses.
//
// Redirects are never followed: a redirect to another host would be a
// request outside scope. The Location header is recorded instead.
package httpx

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	pdhttpx "github.com/projectdiscovery/httpx/common/httpx"
	"github.com/projectdiscovery/networkpolicy"
	wappalyzer "github.com/projectdiscovery/wappalyzergo"

	"github.com/D0HY30N/asm/internal/model"
	"github.com/D0HY30N/asm/internal/probe"
	"github.com/D0HY30N/asm/internal/scope"
	"github.com/D0HY30N/asm/internal/version"
)

// Endpoint is one scheme/port pair to try on every host.
type Endpoint struct {
	Scheme string // "http" or "https"
	Port   int
}

// Options configures the prober.
type Options struct {
	Endpoints   []Endpoint
	Timeout     time.Duration
	Retries     int
	MaxBodySize int64 // bytes read per response (title and tech detection only need the start)
}

// DefaultOptions probes the standard web ports. More ports arrive with the
// port-scanning stage (phase 2).
func DefaultOptions() Options {
	return Options{
		Endpoints:   []Endpoint{{"https", 443}, {"http", 80}},
		Timeout:     10 * time.Second,
		Retries:     1,
		MaxBodySize: 1 << 20,
	}
}

// Prober is safe for concurrent use; one instance serves every worker.
type Prober struct {
	client    *pdhttpx.HTTPX
	wap       *wappalyzer.Wappalyze
	endpoints []Endpoint
}

var _ probe.HTTPProber = (*Prober)(nil)

// New builds a prober whose dialer enforces sc's IP gate.
func New(sc *scope.Scope, o Options) (*Prober, error) {
	d := DefaultOptions()
	if len(o.Endpoints) == 0 {
		o.Endpoints = d.Endpoints
	}
	for _, e := range o.Endpoints {
		if (e.Scheme != "http" && e.Scheme != "https") || e.Port < 1 || e.Port > 65535 {
			return nil, fmt.Errorf("httpx: invalid endpoint %s:%d", e.Scheme, e.Port)
		}
	}
	if o.Timeout <= 0 {
		o.Timeout = d.Timeout
	}
	if o.Retries < 0 {
		o.Retries = 0
	}
	if o.MaxBodySize <= 0 {
		o.MaxBodySize = d.MaxBodySize
	}

	np, err := networkPolicy(sc.DialPolicy())
	if err != nil {
		return nil, err
	}

	opts := pdhttpx.DefaultOptions // a struct value, so this is a copy
	opts.NetworkPolicy = np
	opts.RandomAgent = false // identify ourselves honestly
	opts.DefaultUserAgent = version.UserAgent()
	opts.FollowRedirects = false
	opts.FollowHostRedirects = false
	opts.MaxRedirects = 0
	opts.Timeout = o.Timeout
	opts.RetryMax = o.Retries
	opts.MaxResponseBodySizeToRead = o.MaxBodySize
	opts.CdnCheck = "false" // avoid extra lookups; CDN tagging can come later
	opts.Proxy = ""         // a proxy would resolve and connect itself, bypassing the dial policy

	client, err := pdhttpx.New(&opts)
	if err != nil {
		return nil, fmt.Errorf("httpx: init: %w", err)
	}
	wap, err := wappalyzer.New()
	if err != nil {
		return nil, fmt.Errorf("httpx: wappalyzer: %w", err)
	}
	return &Prober{client: client, wap: wap, endpoints: slices.Clone(o.Endpoints)}, nil
}

func networkPolicy(p scope.DialPolicy) (*networkpolicy.NetworkPolicy, error) {
	str := func(ps []netip.Prefix) []string {
		out := make([]string, len(ps))
		for i, p := range ps {
			out[i] = p.String()
		}
		return out
	}
	np, err := networkpolicy.New(networkpolicy.Options{AllowList: str(p.Allow), DenyList: str(p.Deny)})
	if err != nil {
		return nil, fmt.Errorf("httpx: network policy: %w", err)
	}
	return np, nil
}

// Probe implements probe.HTTPProber.
func (p *Prober) Probe(ctx context.Context, t scope.ResolvedTarget) ([]model.HTTPResult, error) {
	if !t.Valid() {
		return nil, probe.ErrInvalidTarget
	}
	ip := t.IPs()[0] // pin to the first approved address (IPv4 first, from the DNS stage)
	ctx = context.WithValue(ctx, fastdialer.IP, ip.String())

	var results []model.HTTPResult
	var blocked error
	for _, e := range p.endpoints {
		if err := ctx.Err(); err != nil {
			return results, err
		}
		u := endpointURL(e, t.Host())
		r, err := p.fetch(ctx, u)
		switch {
		case err == nil:
			r.IP = ip.String()
			results = append(results, r)
		case ctx.Err() != nil:
			return results, ctx.Err()
		case isPolicyBlock(err):
			blocked = fmt.Errorf("%w: %s via %s", probe.ErrBlockedByPolicy, u, ip)
		default:
			// Refused, timed out, TLS on a plain port...: no web service there.
		}
	}
	if len(results) == 0 && blocked != nil {
		return nil, blocked
	}
	return results, nil
}

func (p *Prober) fetch(ctx context.Context, u string) (model.HTTPResult, error) {
	req, err := p.client.NewRequestWithContext(ctx, http.MethodGet, u)
	if err != nil {
		return model.HTTPResult{}, err
	}
	resp, err := p.client.Do(req, pdhttpx.UnsafeOptions{})
	if err != nil {
		return model.HTTPResult{}, err
	}
	tech := p.wap.Fingerprint(resp.Headers, resp.Data)
	return model.HTTPResult{
		URL:           u,
		StatusCode:    resp.StatusCode,
		Location:      resp.GetHeader("Location"),
		Title:         normalizeTitle(pdhttpx.ExtractTitle(resp)),
		WebServer:     resp.GetHeader("Server"),
		Tech:          slices.Sorted(maps.Keys(tech)),
		ContentLength: resp.ContentLength,
	}, nil
}

// normalizeTitle collapses whitespace and caps length, so a re-indented
// template does not show up as a "changed" asset in diffs.
func normalizeTitle(t string) string {
	t = strings.Join(strings.Fields(t), " ")
	if r := []rune(t); len(r) > 200 {
		t = string(r[:200])
	}
	return t
}

// isPolicyBlock recognizes fastdialer's refusal. Its errors are wrapped by
// several layers (retryablehttp, net/http), not all of which keep the chain
// for errors.Is, so the message is checked as a fallback.
func isPolicyBlock(err error) bool {
	return errors.Is(err, fastdialer.NoAddressAllowedError) ||
		strings.Contains(err.Error(), fastdialer.NoAddressAllowedError.Error())
}

// endpointURL builds e.g. "https://example.com" or "http://[2001:db8::1]:8080",
// omitting default ports so the Host header matches what browsers send.
func endpointURL(e Endpoint, host string) string {
	if (e.Scheme == "https" && e.Port == 443) || (e.Scheme == "http" && e.Port == 80) {
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
		return e.Scheme + "://" + host
	}
	return e.Scheme + "://" + net.JoinHostPort(host, strconv.Itoa(e.Port))
}
