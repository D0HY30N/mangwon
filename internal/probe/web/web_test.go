package web

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/text/encoding/korean"

	"github.com/D0HY30N/mangwon/internal/probe"
	"github.com/D0HY30N/mangwon/internal/scope"
)

// loopScope lists loopback explicitly, the only way the gate lets it through.
const loopScope = "name: t\nauthorized: true\ndomains: [example.com]\ncidrs: [127.0.0.1, '::1']\n"

func mustScope(t *testing.T, y string) *scope.Scope {
	t.Helper()
	s, err := scope.Parse([]byte(y))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// resolved builds a target whose approved IPs are ips. The hostname is never
// resolved: if the prober looked it up, requests would not reach the local
// test server.
func resolved(t *testing.T, s *scope.Scope, host string, ips ...string) scope.ResolvedTarget {
	t.Helper()
	if len(ips) == 0 {
		ips = []string{"127.0.0.1"}
	}
	tg, ok := s.Authorize(host)
	if !ok {
		t.Fatalf("%s not in scope", host)
	}
	var addrs []netip.Addr
	for _, ip := range ips {
		addrs = append(addrs, netip.MustParseAddr(ip))
	}
	rt, ok := s.AuthorizeResolved(tg, addrs)
	if !ok {
		t.Fatalf("%v should pass the IP gate", ips)
	}
	return rt
}

func port(t *testing.T, srv *httptest.Server) int {
	t.Helper()
	return srv.Listener.Addr().(*net.TCPAddr).Port
}

func newProber(t *testing.T, s *scope.Scope, eps ...Endpoint) *Prober {
	t.Helper()
	p, err := New(s, Options{Endpoints: eps, Timeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestProbeFingerprintsAndPinsIP(t *testing.T) {
	var gotHost, gotUA atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHost.Store(r.Host)
		gotUA.Store(r.UserAgent())
		w.Header().Set("Server", "nginx/1.25.3")
		w.Header().Set("X-Powered-By", "PHP/8.2.0")
		w.Write([]byte(`<html><head><title> Acme &amp;  Portal </title>
<meta name="generator" content="WordPress 6.4.2"></head><body>hi</body></html>`))
	}))
	defer srv.Close()

	s := mustScope(t, loopScope)
	got, err := newProber(t, s, Endpoint{"http", port(t, srv)}).Probe(context.Background(), resolved(t, s, "app.example.com"))
	if err != nil || len(got) != 1 {
		t.Fatalf("got %+v, err %v", got, err)
	}
	r := got[0]
	if r.StatusCode != 200 || r.Title != "Acme & Portal" || r.WebServer != "nginx/1.25.3" || r.IP != "127.0.0.1" || r.ContentLength == 0 {
		t.Errorf("result = %+v", r)
	}
	if !strings.HasPrefix(r.URL, "http://app.example.com:") {
		t.Errorf("URL = %q, want the hostname, not the IP", r.URL)
	}
	if h, _ := gotHost.Load().(string); !strings.HasPrefix(h, "app.example.com:") {
		t.Errorf("Host header = %q: pinning must keep the original hostname", h)
	}
	if ua, _ := gotUA.Load().(string); !strings.HasPrefix(ua, "mangwon/") {
		t.Errorf("User-Agent = %q", ua)
	}
	for _, want := range []string{"PHP", "WordPress", "Nginx"} {
		if !slices.ContainsFunc(r.Tech, func(s string) bool { return strings.HasPrefix(s, want) }) {
			t.Errorf("tech %v is missing %s", r.Tech, want)
		}
	}
}

func TestProbeTLS(t *testing.T) {
	var sni atomic.Value
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<title>secure</title>"))
	}))
	srv.TLS = &tls.Config{GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		sni.Store(hello.ServerName)
		return nil, nil
	}}
	srv.StartTLS() // self-signed: fingerprinting must still work
	defer srv.Close()

	s := mustScope(t, loopScope)
	got, err := newProber(t, s, Endpoint{"https", port(t, srv)}).Probe(context.Background(), resolved(t, s, "secure.example.com"))
	if err != nil || len(got) != 1 || got[0].Title != "secure" {
		t.Fatalf("got %+v, err %v", got, err)
	}
	if v, _ := sni.Load().(string); v != "secure.example.com" {
		t.Errorf("SNI = %q, want the hostname (virtual hosts depend on it)", v)
	}
}

func TestProbeFallsBackToNextApprovedIP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<title>v4</title>"))
	}))
	defer srv.Close()
	// The server listens on 127.0.0.1 only; [::1] on the same port refuses.
	s := mustScope(t, loopScope)
	got, err := newProber(t, s, Endpoint{"http", port(t, srv)}).Probe(context.Background(), resolved(t, s, "dual.example.com", "::1", "127.0.0.1"))
	if err != nil || len(got) != 1 || got[0].IP != "127.0.0.1" {
		t.Fatalf("got %+v, err %v; want the second address to answer", got, err)
	}
}

func TestProbeDoesNotFollowRedirects(t *testing.T) {
	var elsewhere atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { elsewhere.Add(1) }))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/login", http.StatusFound)
	}))
	defer srv.Close()

	s := mustScope(t, loopScope)
	got, err := newProber(t, s, Endpoint{"http", port(t, srv)}).Probe(context.Background(), resolved(t, s, "www.example.com"))
	if err != nil || len(got) != 1 || got[0].StatusCode != http.StatusFound || got[0].Location != other.URL+"/login" {
		t.Fatalf("got %+v, err %v; want 302 with Location recorded", got, err)
	}
	if elsewhere.Load() != 0 {
		t.Fatal("the redirect target was contacted; redirects must never be followed")
	}
}

// Simulates the address changing after the gate: the target was approved
// for 127.0.0.1 under one scope, but the prober enforces a scope where
// loopback is refused. Control must stop the connection before any byte.
func TestDialControlBlocksAddressesOutsideScope(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer srv.Close()

	approvedUnder := mustScope(t, loopScope)
	enforced := mustScope(t, "name: t\nauthorized: true\ndomains: [example.com]\n")
	_, err := newProber(t, enforced, Endpoint{"http", port(t, srv)}).Probe(context.Background(), resolved(t, approvedUnder, "rebind.example.com"))
	if !errors.Is(err, probe.ErrBlockedByPolicy) {
		t.Fatalf("err = %v, want ErrBlockedByPolicy found via errors.Is", err)
	}
	if hits.Load() != 0 {
		t.Fatal("the server was reached despite the dial check")
	}
}

func TestRequestWithoutPlanFailsClosed(t *testing.T) {
	s := mustScope(t, loopScope)
	p := newProber(t, s)
	req, _ := http.NewRequest(http.MethodGet, "http://www.example.com/", nil)
	if _, err := p.client.Do(req); !errors.Is(err, probe.ErrBlockedByPolicy) {
		t.Fatalf("err = %v: a request without pinned IPs must never resolve and connect on its own", err)
	}
}

// A proxy would resolve and connect on our behalf, bypassing pinning and the
// dial check, so the transport must have no proxy function at all.
//
// This inspects the transport instead of setting HTTP_PROXY and counting
// hits: http.ProxyFromEnvironment reads the environment once per process
// and caches it, so such a test passes or fails depending on test order.
func TestNoProxyIsConfigured(t *testing.T) {
	p := newProber(t, mustScope(t, loopScope))
	tr, ok := p.client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport is %T", p.client.Transport)
	}
	if tr.Proxy != nil {
		t.Fatal("Transport.Proxy must be nil (not http.ProxyFromEnvironment)")
	}
}

func TestTitleDecodesLegacyCharsets(t *testing.T) {
	euckr, err := korean.EUCKR.NewEncoder().String("<html><head><meta charset=\"euc-kr\"><title>한글 제목</title></head></html>")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html") // charset only in <meta>, as on many older sites
		w.Write([]byte(euckr))
	}))
	defer srv.Close()
	s := mustScope(t, loopScope)
	got, err := newProber(t, s, Endpoint{"http", port(t, srv)}).Probe(context.Background(), resolved(t, s, "kr.example.com"))
	if err != nil || len(got) != 1 || got[0].Title != "한글 제목" {
		t.Fatalf("got %+v, err %v", got, err)
	}
}

func TestBodyIsCapped(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(strings.Repeat("x", 4096) + "<title>too late</title>"))
	}))
	defer srv.Close()
	s := mustScope(t, loopScope)
	p, _ := New(s, Options{Endpoints: []Endpoint{{"http", port(t, srv)}}, MaxBodySize: 1024})
	got, err := p.Probe(context.Background(), resolved(t, s, "big.example.com"))
	if err != nil || len(got) != 1 || got[0].ContentLength != 1024 || got[0].Title != "" {
		t.Fatalf("got %+v, err %v; want exactly 1024 bytes read", got, err)
	}
}

func TestProbeClosedPortIsNotAnError(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := l.Addr().(*net.TCPAddr).Port
	l.Close()
	s := mustScope(t, loopScope)
	got, err := newProber(t, s, Endpoint{"http", closed}).Probe(context.Background(), resolved(t, s, "www.example.com"))
	if err != nil || len(got) != 0 {
		t.Fatalf("got %+v, err %v; want no results and no error", got, err)
	}
}

func TestProbeRejectsZeroTargetAndCancellation(t *testing.T) {
	s := mustScope(t, loopScope)
	p := newProber(t, s, Endpoint{"http", 80})
	if _, err := p.Probe(context.Background(), scope.ResolvedTarget{}); !errors.Is(err, probe.ErrInvalidTarget) {
		t.Fatalf("zero target: err = %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := p.Probe(ctx, resolved(t, s, "www.example.com")); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled: err = %v", err)
	}
}

func TestNewValidatesEndpoints(t *testing.T) {
	s := mustScope(t, loopScope)
	for _, e := range []Endpoint{{"ftp", 21}, {"http", 0}, {"https", 70000}} {
		if _, err := New(s, Options{Endpoints: []Endpoint{e}}); err == nil {
			t.Errorf("endpoint %+v should be rejected", e)
		}
	}
}

func TestHelpers(t *testing.T) {
	urls := map[string]string{
		endpointURL(Endpoint{"https", 443}, "example.com"): "https://example.com",
		endpointURL(Endpoint{"http", 80}, "example.com"):   "http://example.com",
		endpointURL(Endpoint{"http", 8080}, "example.com"): "http://example.com:8080",
		endpointURL(Endpoint{"https", 443}, "2001:db8::1"): "https://[2001:db8::1]",
		endpointURL(Endpoint{"http", 8080}, "2001:db8::1"): "http://[2001:db8::1]:8080",
	}
	for got, want := range urls {
		if got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
	if got := normalizeTitle("  Acme \n\t Portal  "); got != "Acme Portal" {
		t.Errorf("normalizeTitle = %q", got)
	}
	if got := normalizeTitle(strings.Repeat("가", 300)); len([]rune(got)) != 200 {
		t.Errorf("normalizeTitle cut to %d runes, want 200", len([]rune(got)))
	}
	if got := extractTitle([]byte("<html><body>no title</body></html>"), ""); got != "" {
		t.Errorf("extractTitle without title = %q", got)
	}
}

// TestLive sends two real requests (https and http) to example.com:
//
//	ASM_LIVE=1 go test -run TestLive -v ./internal/probe/web/
func TestLive(t *testing.T) {
	if os.Getenv("ASM_LIVE") != "1" {
		t.Skip("set ASM_LIVE=1 to probe example.com")
	}
	s := mustScope(t, "name: t\nauthorized: true\ndomains: [example.com]\n")
	ips, err := net.DefaultResolver.LookupNetIP(context.Background(), "ip4", "example.com")
	if err != nil {
		t.Fatal(err)
	}
	tg, _ := s.Authorize("example.com")
	rt, ok := s.AuthorizeResolved(tg, ips)
	if !ok {
		t.Fatalf("example.com IPs %v did not pass the gate", ips)
	}
	p, err := New(s, DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	got, err := p.Probe(context.Background(), rt)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range got {
		t.Logf("%+v", r)
	}
	if len(got) == 0 {
		t.Fatal("expected example.com to answer")
	}
}
