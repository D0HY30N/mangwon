package httpx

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

	"github.com/D0HY30N/asm/internal/probe"
	"github.com/D0HY30N/asm/internal/scope"
)

// loopScope puts 127.0.0.1 in scope explicitly, which is the only way the
// gate lets a loopback address through.
const loopScope = "name: t\nauthorized: true\ndomains: [example.com]\ncidrs: [127.0.0.1]\n"

func mustScope(t *testing.T, y string) *scope.Scope {
	t.Helper()
	s, err := scope.Parse([]byte(y))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// resolved builds a target for host whose approved IP is 127.0.0.1. The
// name is never resolved: if the prober re-resolved it, the request would
// not reach the local test server.
func resolved(t *testing.T, s *scope.Scope, host string) scope.ResolvedTarget {
	t.Helper()
	tg, ok := s.Authorize(host)
	if !ok {
		t.Fatalf("%s not in scope", host)
	}
	rt, ok := s.AuthorizeResolved(tg, []netip.Addr{netip.MustParseAddr("127.0.0.1")})
	if !ok {
		t.Fatal("127.0.0.1 should pass the IP gate")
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
		w.Write([]byte(`<html><head><title> Acme  Portal </title>
<meta name="generator" content="WordPress 6.4.2"></head><body>hi</body></html>`))
	}))
	defer srv.Close()

	s := mustScope(t, loopScope)
	p := newProber(t, s, Endpoint{"http", port(t, srv)})
	got, err := p.Probe(context.Background(), resolved(t, s, "app.example.com"))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("got %d results, want 1", len(got))
	}
	r := got[0]
	if r.StatusCode != 200 || r.Title != "Acme Portal" || r.WebServer != "nginx/1.25.3" || r.IP != "127.0.0.1" {
		t.Errorf("result = %+v", r)
	}
	if !strings.HasPrefix(r.URL, "http://app.example.com:") {
		t.Errorf("URL = %q, want the hostname, not the IP", r.URL)
	}
	if h, _ := gotHost.Load().(string); !strings.HasPrefix(h, "app.example.com:") {
		t.Errorf("Host header = %q: pinning must keep the original hostname", h)
	}
	if ua, _ := gotUA.Load().(string); !strings.HasPrefix(ua, "asm/") {
		t.Errorf("User-Agent = %q, want asm's own", ua)
	}
	for _, want := range []string{"PHP", "WordPress", "Nginx"} {
		if !slices.ContainsFunc(r.Tech, func(s string) bool { return strings.HasPrefix(s, want) }) {
			t.Errorf("tech %v is missing %s", r.Tech, want)
		}
	}
}

func TestProbeTLSUsesHostnameForSNI(t *testing.T) {
	var sni atomic.Value
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<title>secure</title>"))
	}))
	srv.TLS = &tls.Config{GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		sni.Store(hello.ServerName)
		return nil, nil
	}}
	srv.StartTLS() // self-signed: httpx fingerprints without verifying, like a browser click-through
	defer srv.Close()

	s := mustScope(t, loopScope)
	got, err := newProber(t, s, Endpoint{"https", port(t, srv)}).Probe(context.Background(), resolved(t, s, "secure.example.com"))
	if err != nil || len(got) != 1 || got[0].Title != "secure" {
		t.Fatalf("got %+v, err %v", got, err)
	}
	if v, _ := sni.Load().(string); v != "secure.example.com" {
		t.Errorf("SNI = %q, want secure.example.com (virtual hosts depend on it)", v)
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
	if err != nil || len(got) != 1 {
		t.Fatalf("got %+v, err %v", got, err)
	}
	if got[0].StatusCode != http.StatusFound || got[0].Location != other.URL+"/login" {
		t.Errorf("result = %+v, want 302 with Location recorded", got[0])
	}
	if elsewhere.Load() != 0 {
		t.Fatal("the redirect target was contacted; redirects must never be followed")
	}
}

// Simulates DNS changing after the gate: the target was approved for
// 127.0.0.1 under one scope, but the prober enforces a scope in which
// loopback is not allowed. The dialer must refuse before any byte is sent.
func TestDialPolicyBlocksAddressesOutsideScope(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer srv.Close()

	approvedUnder := mustScope(t, loopScope)
	enforced := mustScope(t, "name: t\nauthorized: true\ndomains: [example.com]\n")
	p := newProber(t, enforced, Endpoint{"http", port(t, srv)})

	_, err := p.Probe(context.Background(), resolved(t, approvedUnder, "rebind.example.com"))
	if !errors.Is(err, probe.ErrBlockedByPolicy) {
		t.Fatalf("err = %v, want ErrBlockedByPolicy", err)
	}
	if hits.Load() != 0 {
		t.Fatal("the server was reached despite the dial policy")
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

func TestNormalizeTitle(t *testing.T) {
	if got := normalizeTitle("  Acme \n\t Portal  "); got != "Acme Portal" {
		t.Errorf("got %q", got)
	}
	if got := normalizeTitle(strings.Repeat("가", 300)); len([]rune(got)) != 200 {
		t.Errorf("len = %d runes, want 200 (cut on rune boundaries, not bytes)", len([]rune(got)))
	}
}

func TestEndpointURL(t *testing.T) {
	cases := map[string]string{
		endpointURL(Endpoint{"https", 443}, "example.com"): "https://example.com",
		endpointURL(Endpoint{"http", 80}, "example.com"):   "http://example.com",
		endpointURL(Endpoint{"http", 8080}, "example.com"): "http://example.com:8080",
		endpointURL(Endpoint{"https", 443}, "2001:db8::1"): "https://[2001:db8::1]",
		endpointURL(Endpoint{"http", 8080}, "2001:db8::1"): "http://[2001:db8::1]:8080",
	}
	for got, want := range cases {
		if got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

// TestLive sends two real requests (https and http) to example.com, which
// IANA operates for documentation and testing:
//
//	ASM_LIVE=1 go test -run TestLive -v ./internal/probe/httpx/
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
