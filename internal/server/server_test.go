package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/D0HY30N/mangwon/internal/burp"
	"github.com/D0HY30N/mangwon/internal/diff"
	"github.com/D0HY30N/mangwon/internal/model"
	"github.com/D0HY30N/mangwon/internal/report"
	"github.com/D0HY30N/mangwon/internal/store/sqlite"
)

const (
	token = "test-token-0123456789-abcdefghijklmnopqrstuvwxyz"
	host  = "127.0.0.1:7878"
	xss   = `<script>alert(1)</script><img src=x onerror=alert(2)>`
)

func obs(value string, state model.ProbeState, http ...model.HTTPResult) model.Observation {
	return model.Observation{
		Asset: model.Asset{Kind: model.KindHost, Value: value}, InScope: state != model.ProbeSkipped,
		ProbeState: state, Sources: []string{"crtsh"}, HTTP: http,
		DNS: &model.DNSResult{Status: "NOERROR", A: []string{"192.0.2.10"}},
	}
}

// newTestServer fills a real SQLite database with two snapshots of "acme".
// The returned function adds another completed snapshot later.
func newTestServer(t *testing.T) (http.Handler, func(day int, sourceFailed bool, o ...model.Observation)) {
	t.Helper()
	ctx := context.Background()
	db, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "mangwon.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	t0 := time.Date(2026, 11, 1, 9, 0, 0, 0, time.UTC)
	scan := func(day int, sourceFailed bool, o ...model.Observation) {
		s, _ := db.CreateSnapshot(ctx, "acme", "hash", t0.Add(time.Duration(day)*24*time.Hour))
		if err := db.SaveObservations(ctx, s, o); err != nil {
			t.Fatal(err)
		}
		run := model.CollectorRun{Collector: "crtsh", Domain: "example.com", Found: len(o)}
		if sourceFailed {
			run.Error = "502"
		}
		db.SaveCollectorRuns(ctx, s.ID, []model.CollectorRun{run})
		db.FinishSnapshot(ctx, s.ID, model.SnapshotCompleted, t0.Add(time.Duration(day)*24*time.Hour+time.Minute))
	}
	scan(0, false, obs("www.example.com", model.ProbeAlive, model.HTTPResult{URL: "https://www.example.com", IP: "192.0.2.10", StatusCode: 200, Title: "Home"}))
	scan(1, false,
		obs("www.example.com", model.ProbeAlive, model.HTTPResult{URL: "https://www.example.com", IP: "192.0.2.10", StatusCode: 200, Title: xss}),
		obs("admin.example.com", model.ProbeAlive, model.HTTPResult{URL: "https://admin.example.com:8443", IP: "192.0.2.20", StatusCode: 401}),
		obs("vpn.corp.example.com", model.ProbeSkipped),
	)
	h, err := New(Config{Store: db, Token: token, AllowedHosts: []string{host, "localhost:7878"},
		Now: func() time.Time { return t0.Add(48 * time.Hour) }})
	if err != nil {
		t.Fatal(err)
	}
	return h, scan
}

type req struct {
	path   string
	host   string
	bearer string
	cookie string
	method string
}

func do(t *testing.T, h http.Handler, r req) *http.Response {
	t.Helper()
	return serve(h, newRequest(r))
}

func serve(h http.Handler, hr *http.Request) *http.Response {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, hr)
	return rec.Result()
}

func newRequest(r req) *http.Request {
	if r.method == "" {
		r.method = http.MethodGet
	}
	hr := httptest.NewRequest(r.method, r.path, nil)
	hr.Host = host
	if r.host != "" {
		hr.Host = r.host
	}
	if r.bearer != "" {
		hr.Header.Set("Authorization", "Bearer "+r.bearer)
	}
	if r.cookie != "" {
		hr.AddCookie(&http.Cookie{Name: cookieName, Value: r.cookie})
	}
	return hr
}

func body(t *testing.T, resp *http.Response) string {
	t.Helper()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestHostHeaderIsChecked(t *testing.T) {
	h, _ := newTestServer(t)
	// A DNS-rebinding page reaches us with its own name in Host.
	for _, bad := range []string{"evil.example:7878", "127.0.0.1:9999", "attacker.test"} {
		if resp := do(t, h, req{path: "/api/v1/scopes", host: bad, bearer: token}); resp.StatusCode != http.StatusMisdirectedRequest {
			t.Errorf("Host %q: status %d, want 421 even with a valid token", bad, resp.StatusCode)
		}
	}
	if resp := do(t, h, req{path: "/api/v1/scopes", host: "LOCALHOST:7878", bearer: token}); resp.StatusCode != http.StatusOK {
		t.Errorf("localhost (any case) should be accepted, got %d", resp.StatusCode)
	}
}

func TestAuthentication(t *testing.T) {
	h, _ := newTestServer(t)
	cases := []struct {
		name string
		r    req
		want int
	}{
		{"api without token", req{path: "/api/v1/scopes"}, 401},
		{"api wrong token", req{path: "/api/v1/scopes", bearer: "nope"}, 401},
		{"api bearer", req{path: "/api/v1/scopes", bearer: token}, 200},
		{"api cookie", req{path: "/api/v1/scopes", cookie: token}, 200},
		{"page without token", req{path: "/"}, 401},
		{"page wrong cookie", req{path: "/", cookie: "nope"}, 401},
		{"page cookie", req{path: "/", cookie: token}, 200},
		{"static needs auth too", req{path: "/static/style.css"}, 401},
		{"login with wrong token", req{path: "/?token=nope"}, 401},
	}
	for _, c := range cases {
		if resp := do(t, h, c.r); resp.StatusCode != c.want {
			t.Errorf("%s: status %d, want %d", c.name, resp.StatusCode, c.want)
		}
	}
	if resp := do(t, h, req{path: "/api/v1/scopes"}); resp.Header.Get("WWW-Authenticate") == "" {
		t.Error("401 from the API should carry WWW-Authenticate")
	}
}

func TestLoginSetsSafeCookieAndStripsToken(t *testing.T) {
	h, _ := newTestServer(t)
	resp := do(t, h, req{path: "/scopes/acme?token=" + token + "&x=1"})
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("status %d, want 303", resp.StatusCode)
	}
	if loc := resp.Header.Get("Location"); loc != "/scopes/acme?x=1" {
		t.Errorf("Location = %q: the token must be removed from the URL", loc)
	}
	var c *http.Cookie
	for _, ck := range resp.Cookies() {
		if ck.Name == cookieName {
			c = ck
		}
	}
	if c == nil || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Path != "/" {
		t.Fatalf("cookie = %+v, want HttpOnly, SameSite=Strict, Path=/", c)
	}
	// The API never accepts ?token= (it would end up in logs and history).
	if resp := do(t, h, req{path: "/api/v1/scopes?token=" + token}); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("API with ?token=: status %d, want 401", resp.StatusCode)
	}
}

func TestSecurityHeaders(t *testing.T) {
	h, _ := newTestServer(t)
	for _, path := range []string{"/", "/api/v1/scopes", "/static/app.js"} {
		resp := do(t, h, req{path: path, cookie: token})
		for header, want := range map[string]string{
			"X-Content-Type-Options": "nosniff",
			"X-Frame-Options":        "DENY",
			"Referrer-Policy":        "no-referrer",
			"Cache-Control":          "no-store",
		} {
			if got := resp.Header.Get(header); got != want {
				t.Errorf("%s: %s = %q, want %q", path, header, got, want)
			}
		}
		csp := resp.Header.Get("Content-Security-Policy")
		if !strings.Contains(csp, "script-src 'self'") || strings.Contains(csp, "unsafe-inline") || !strings.Contains(csp, "frame-ancestors 'none'") {
			t.Errorf("%s: CSP = %q", path, csp)
		}
	}
}

func TestPagesRenderAndEscapeHostileText(t *testing.T) {
	h, _ := newTestServer(t)
	for path, want := range map[string]string{
		"/":                                     "acme",
		"/scopes/acme":                          "Trend",
		"/snapshots/2":                          "Snapshot #2",
		"/snapshots/2?base=1":                   "Compared with",
		"/scopes/acme/assets/www.example.com":   "History",
		"/scopes/acme/assets/admin.example.com": "first seen in",
	} {
		resp := do(t, h, req{path: path, cookie: token})
		b := body(t, resp)
		if resp.StatusCode != http.StatusOK || !strings.Contains(b, want) {
			t.Errorf("%s: status %d, missing %q", path, resp.StatusCode, want)
			continue
		}
		if strings.Contains(b, "<script>alert") || strings.Contains(b, "<img src=x") {
			t.Errorf("%s: a page title was rendered as HTML", path)
		}
	}
	b := body(t, do(t, h, req{path: "/scopes/acme", cookie: token}))
	if !strings.Contains(b, "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Error("the hostile title should appear, escaped")
	}
	if !strings.Contains(b, `<svg class="chart"`) {
		t.Error("the trend chart is missing")
	}
}

func TestErrors(t *testing.T) {
	h, _ := newTestServer(t)
	for path, want := range map[string]int{
		"/scopes/nope":                      404,
		"/snapshots/99":                     404,
		"/snapshots/abc":                    400,
		"/scopes/acme/assets/x.example.com": 404,
		"/api/v1/snapshots/99":              404,
		"/api/v1/snapshots/0":               400,
		"/api/v1/snapshots/2/diff?base=x":   400,
		"/api/v1/scopes/nope/burp":          404,
		"/static/":                          404, // no directory listing
	} {
		if resp := do(t, h, req{path: path, cookie: token}); resp.StatusCode != want {
			t.Errorf("%s: status %d, want %d", path, resp.StatusCode, want)
		}
	}
	if resp := do(t, h, req{path: "/api/v1/scopes", bearer: token, method: http.MethodPost}); resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("POST: status %d, want 405 (the server is read-only)", resp.StatusCode)
	}
}

func TestAPI(t *testing.T) {
	h, _ := newTestServer(t)
	get := func(path string, v any) {
		t.Helper()
		resp := do(t, h, req{path: path, bearer: token})
		if resp.StatusCode != 200 || !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") {
			t.Fatalf("%s: status %d, type %q", path, resp.StatusCode, resp.Header.Get("Content-Type"))
		}
		if err := json.NewDecoder(resp.Body).Decode(v); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
	}
	var scopes []ScopeSummary
	get("/api/v1/scopes", &scopes)
	if len(scopes) != 1 || scopes[0].Name != "acme" || scopes[0].Latest.Snapshot.ID != 2 || scopes[0].Latest.InScope != 2 {
		t.Errorf("scopes = %+v", scopes)
	}
	var snaps []model.Snapshot
	get("/api/v1/scopes/acme/snapshots", &snaps)
	if len(snaps) != 2 || snaps[0].ID != 2 {
		t.Errorf("snapshots = %+v", snaps)
	}
	var doc report.Document
	get("/api/v1/snapshots/2", &doc)
	if doc.Snapshot.ID != 2 || len(doc.Assets) != 3 {
		t.Errorf("document = snapshot %d, %d assets", doc.Snapshot.ID, len(doc.Assets))
	}
	var d diff.Report
	get("/api/v1/snapshots/2/diff", &d)
	if len(d.Added) != 2 || len(d.Changed) != 1 {
		t.Errorf("diff = added %d, changed %d", len(d.Added), len(d.Changed))
	}
	var e burp.Export
	get("/api/v1/scopes/acme/burp", &e)
	if e.SnapshotID != 2 || len(e.Targets) != 2 || len(e.ProjectOptions.Project.Connections.HostnameResolution) != 2 {
		t.Errorf("burp export = %+v", e)
	}
	if e.Targets[0].Host != "admin.example.com" || e.Targets[0].Change != "added" {
		t.Errorf("first target = %+v, want admin.example.com marked added", e.Targets[0])
	}
}

func TestConfigValidation(t *testing.T) {
	if _, err := New(Config{}); err == nil {
		t.Error("missing store should fail")
	}
	db, _ := sqlite.Open(context.Background(), filepath.Join(t.TempDir(), "x.db"))
	defer db.Close()
	if _, err := New(Config{Store: db, Token: "short", AllowedHosts: []string{host}}); err == nil {
		t.Error("a short token should be rejected")
	}
	if _, err := New(Config{Store: db, Token: token}); err == nil {
		t.Error("missing AllowedHosts should fail")
	}
	tok, err := NewToken()
	if err != nil || len(tok) < MinTokenLength {
		t.Errorf("NewToken = %q, %v", tok, err)
	}
}

func TestAssetHistoryShowsAbsences(t *testing.T) {
	h, scan := newTestServer(t)
	scan(2, false, obs("www.example.com", model.ProbeAlive)) // admin.example.com is gone in #3
	b := body(t, do(t, h, req{path: "/scopes/acme/assets/admin.example.com", cookie: token}))
	if !strings.Contains(b, "not seen in this snapshot") || !strings.Contains(b, "#3") {
		t.Errorf("history should list #3 as a snapshot without the asset:\n%s", b)
	}
	if strings.Contains(b, `href="/snapshots/1"`) {
		t.Error("snapshots before the asset was first seen should not be listed")
	}
}

func TestSuspectRemovalsAreFolded(t *testing.T) {
	h, scan := newTestServer(t)
	if b := body(t, do(t, h, req{path: "/snapshots/2", cookie: token})); strings.Contains(b, "<details") {
		t.Fatal("snapshot 2 has no suspect removals, so nothing should be folded")
	}
	scan(2, true) // crt.sh fails and reports nothing: every removal is possibly false
	b := body(t, do(t, h, req{path: "/snapshots/3", cookie: token}))
	if !strings.Contains(b, `<details class="suspects">`) || !strings.Contains(b, "3 possibly false removals") {
		t.Errorf("suspect removals should be folded with a count:\n%s", b)
	}
	if !strings.Contains(b, "No confirmed changes.") {
		t.Error("with only suspect removals, the main table should say there are no confirmed changes")
	}
}
