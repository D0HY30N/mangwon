// Package web implements probe.HTTPProber on the standard library's
// net/http, plus wappalyzergo for technology fingerprints.
//
// It replaces an earlier adapter over projectdiscovery's httpx. That client
// re-resolves names itself, so pinning a request to a gate-approved IP had to
// go through an internal context key of its dialer, and the scope had to be
// translated into its allow/deny list format. Owning the transport removes
// both: scope is enforced with plain net/http hooks.
//
// Scope is enforced at three points:
//  1. Probe accepts only scope.ResolvedTarget (host and IP gates passed).
//  2. The transport's DialContext ignores the hostname in the URL and dials
//     the target's approved IPs directly, so no DNS lookup happens here at
//     all. Host header and TLS SNI still carry the hostname.
//  3. net.Dialer.Control runs scope.AllowDial on the socket address the OS is
//     about to connect to: the last moment before any packet leaves.
//
// Redirects are never followed (a redirect to another host would be a request
// outside scope); the Location header is recorded instead. Proxies are
// disabled, including HTTP(S)_PROXY from the environment, because a proxy
// would resolve and connect on our behalf, bypassing all of the above.
package web

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	wappalyzer "github.com/projectdiscovery/wappalyzergo"
	"golang.org/x/net/html"
	"golang.org/x/net/html/charset"

	"github.com/D0HY30N/mangwon/internal/model"
	"github.com/D0HY30N/mangwon/internal/probe"
	"github.com/D0HY30N/mangwon/internal/scope"
	"github.com/D0HY30N/mangwon/internal/version"
)

// Endpoint is one scheme/port pair to try on every host.
type Endpoint struct {
	Scheme string // "http" or "https"
	Port   int
}

// Options configures the prober.
type Options struct {
	Endpoints   []Endpoint
	Timeout     time.Duration // whole request, including reading the body
	MaxBodySize int64         // bytes read per response; title and fingerprints only need the start
}

// DefaultOptions probes the standard web ports. More ports arrive with the
// port-scanning stage (phase 2).
func DefaultOptions() Options {
	return Options{
		Endpoints:   []Endpoint{{"https", 443}, {"http", 80}},
		Timeout:     10 * time.Second,
		MaxBodySize: 1 << 20,
	}
}

// Prober is safe for concurrent use; one instance serves every worker.
type Prober struct {
	client    *http.Client
	wap       *wappalyzer.Wappalyze
	endpoints []Endpoint
	maxBody   int64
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
			return nil, fmt.Errorf("web: invalid endpoint %s:%d", e.Scheme, e.Port)
		}
	}
	if o.Timeout <= 0 {
		o.Timeout = d.Timeout
	}
	if o.MaxBodySize <= 0 {
		o.MaxBodySize = d.MaxBodySize
	}
	wap, err := wappalyzer.New()
	if err != nil {
		return nil, fmt.Errorf("web: wappalyzer: %w", err)
	}

	dialer := &net.Dialer{
		Timeout: 5 * time.Second,
		// Control runs after the socket is created and before connect(2),
		// with the literal address being connected to.
		Control: func(network, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil || !sc.AllowDial(ap.Addr()) {
				return fmt.Errorf("%w: %s", probe.ErrBlockedByPolicy, address)
			}
			return nil
		},
	}
	transport := &http.Transport{
		Proxy:       nil, // never http.ProxyFromEnvironment: see the package comment
		DialContext: pinnedDial(dialer),
		TLSClientConfig: &tls.Config{
			// This is fingerprinting, not trust: expired or self-signed
			// certificates must still be looked at, and old servers still
			// speak TLS 1.0, which Go refuses by default.
			InsecureSkipVerify: true,
			MinVersion:         tls.VersionTLS10,
		},
		ForceAttemptHTTP2:      true, // a custom DialContext disables HTTP/2 unless asked
		TLSHandshakeTimeout:    5 * time.Second,
		ResponseHeaderTimeout:  o.Timeout,
		MaxResponseHeaderBytes: 64 << 10,
		// Thousands of hosts, two requests each: idle connections would only
		// pile up.
		DisableKeepAlives: true,
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   o.Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse // return the 3xx itself, never follow it
		},
	}
	return &Prober{client: client, wap: wap, endpoints: slices.Clone(o.Endpoints), maxBody: o.MaxBodySize}, nil
}

// dialPlan travels in the request context: which IPs this request may use,
// and which one it ended up connected to.
type dialPlan struct {
	ips []netip.Addr

	mu        sync.Mutex
	connected netip.Addr
}

// planKey is an unexported type, so no other package can read or overwrite
// the plan in a context.
type planKey struct{}

// pinnedDial returns a DialContext that never resolves the hostname. It tries
// the target's approved IPs in order (IPv4 first, from the DNS stage) and
// keeps the first that connects. A request without a plan fails closed.
func pinnedDial(d *net.Dialer) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		plan, ok := ctx.Value(planKey{}).(*dialPlan)
		if !ok || len(plan.ips) == 0 {
			return nil, fmt.Errorf("%w: no pinned addresses for %s", probe.ErrBlockedByPolicy, addr)
		}
		_, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		var errs []error
		for _, ip := range plan.ips {
			conn, err := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if err == nil {
				plan.mu.Lock()
				plan.connected = ip
				plan.mu.Unlock()
				return conn, nil
			}
			if ctx.Err() != nil || errors.Is(err, probe.ErrBlockedByPolicy) {
				return nil, err // cancelled, or refused by scope: don't try the rest
			}
			errs = append(errs, err)
		}
		return nil, errors.Join(errs...)
	}
}

// Probe implements probe.HTTPProber.
func (p *Prober) Probe(ctx context.Context, t scope.ResolvedTarget) ([]model.HTTPResult, error) {
	if !t.Valid() {
		return nil, probe.ErrInvalidTarget
	}
	var results []model.HTTPResult
	var blocked error
	for _, e := range p.endpoints {
		if err := ctx.Err(); err != nil {
			return results, err
		}
		u := endpointURL(e, t.Host())
		r, err := p.fetch(ctx, u, t.IPs())
		switch {
		case err == nil:
			results = append(results, r)
		case ctx.Err() != nil:
			return results, ctx.Err()
		case errors.Is(err, probe.ErrBlockedByPolicy):
			// net.OpError and url.Error both implement Unwrap, so the
			// sentinel from Control is found without string matching.
			blocked = err
		default:
			// Refused, timed out, TLS on a plain port...: no web service there.
		}
	}
	if len(results) == 0 && blocked != nil {
		return nil, blocked
	}
	return results, nil
}

func (p *Prober) fetch(ctx context.Context, u string, ips []netip.Addr) (model.HTTPResult, error) {
	plan := &dialPlan{ips: ips}
	req, err := http.NewRequestWithContext(context.WithValue(ctx, planKey{}, plan), http.MethodGet, u, nil)
	if err != nil {
		return model.HTTPResult{}, err
	}
	req.Header.Set("User-Agent", version.UserAgent())
	req.Header.Set("Accept", "text/html,application/xhtml+xml,*/*;q=0.8")

	resp, err := p.client.Do(req)
	if err != nil {
		return model.HTTPResult{}, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, p.maxBody))
	if err != nil && len(body) == 0 {
		return model.HTTPResult{}, err
	}

	plan.mu.Lock()
	connected := plan.connected
	plan.mu.Unlock()

	return model.HTTPResult{
		URL:           u,
		IP:            connected.String(),
		StatusCode:    resp.StatusCode,
		Location:      resp.Header.Get("Location"),
		Title:         extractTitle(body, resp.Header.Get("Content-Type")),
		WebServer:     resp.Header.Get("Server"),
		Tech:          slices.Sorted(maps.Keys(p.wap.Fingerprint(resp.Header, body))),
		ContentLength: len(body),
	}, nil
}

// extractTitle decodes the page to UTF-8 (charset from the Content-Type
// header or <meta>, e.g. EUC-KR on many Korean sites) and returns the text
// of the first <title>, whitespace-normalized.
func extractTitle(body []byte, contentType string) string {
	r, err := charset.NewReader(bytes.NewReader(body), contentType)
	if err != nil {
		r = bytes.NewReader(body)
	}
	z := html.NewTokenizer(r)
	for {
		switch z.Next() {
		case html.ErrorToken:
			return "" // end of input, no title
		case html.StartTagToken:
			if name, _ := z.TagName(); string(name) == "title" {
				var sb strings.Builder
				for z.Next() == html.TextToken {
					sb.Write(z.Text()) // Text() already unescapes &amp; etc.
				}
				return normalizeTitle(sb.String())
			}
		}
	}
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
