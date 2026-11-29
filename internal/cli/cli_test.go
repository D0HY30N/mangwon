package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/D0HY30N/mangwon/internal/collector"
	"github.com/D0HY30N/mangwon/internal/model"
	"github.com/D0HY30N/mangwon/internal/probe"
	"github.com/D0HY30N/mangwon/internal/report"
	"github.com/D0HY30N/mangwon/internal/scope"
)

// world is a fake internet the tests can change between scans.
type world struct {
	mu     sync.Mutex
	hosts  []string          // what the passive source reports
	dns    map[string]string // host -> IPv4
	titles map[string]string // host -> page title
	block  bool              // resolver hangs until cancelled
	fail   error             // the passive source fails after sending its hosts
}

func (w *world) Name() string { return "fake" }

func (w *world) Collect(ctx context.Context, _ string, out chan<- model.Discovery) error {
	w.mu.Lock()
	hosts := append([]string(nil), w.hosts...)
	w.mu.Unlock()
	for _, h := range hosts {
		if err := collector.Send(ctx, out, model.Discovery{Value: h}); err != nil {
			return err
		}
	}
	return w.fail
}

func (w *world) Resolve(ctx context.Context, t scope.Target) (*model.DNSResult, error) {
	if w.block {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if ip, ok := w.dns[t.Host()]; ok {
		return &model.DNSResult{Status: "NOERROR", A: []string{ip}}, nil
	}
	return &model.DNSResult{Status: "NXDOMAIN"}, nil
}

func (w *world) Probe(_ context.Context, t scope.ResolvedTarget) ([]model.HTTPResult, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	title, ok := w.titles[t.Host()]
	if !ok {
		return nil, nil
	}
	return []model.HTTPResult{{URL: "https://" + t.Host(), IP: t.IPs()[0].String(), StatusCode: 200, Title: title}}, nil
}

func (w *world) deps() deps {
	return deps{
		collectors: func(scanFlags) ([]collector.Collector, error) { return []collector.Collector{w}, nil },
		resolver:   func(scanFlags) (probe.Resolver, error) { return w, nil },
		prober:     func(*scope.Scope, scanFlags) (probe.HTTPProber, error) { return w, nil },
		now:        func() time.Time { return time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC) },
	}
}

type env struct {
	t     *testing.T
	dir   string
	world *world
}

func newEnv(t *testing.T) *env {
	t.Helper()
	dir := t.TempDir()
	scopeYAML := "name: acme\nauthorized: true\ndomains: [example.com]\nexclude: ['*.corp.example.com']\n"
	if err := os.WriteFile(filepath.Join(dir, "scope.yaml"), []byte(scopeYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	return &env{t: t, dir: dir, world: &world{
		hosts:  []string{"www.example.com", "vpn.corp.example.com"},
		dns:    map[string]string{"example.com": "93.184.216.34", "www.example.com": "93.184.216.35"},
		titles: map[string]string{"www.example.com": "Home"},
	}}
}

// mangwon runs the real command tree in-process and returns exit code and output.
func (e *env) mangwon(ctx context.Context, args ...string) (int, string, string) {
	e.t.Helper()
	var stdout, stderr bytes.Buffer
	args = append([]string{"--db", filepath.Join(e.dir, "mangwon.db"), "--log-level", "warn"}, args...)
	code := run(ctx, args, &stdout, &stderr, e.world.deps())
	return code, stdout.String(), stderr.String()
}

func (e *env) scope() string { return filepath.Join(e.dir, "scope.yaml") }

func TestScanDiffReportFlow(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()

	code, out, errOut := e.mangwon(ctx, "scan", "-s", e.scope())
	if code != exitOK {
		t.Fatalf("first scan: exit %d\n%s%s", code, out, errOut)
	}
	for _, want := range []string{"Snapshot #1 (acme) completed", "3: 2 in scope, 1 out of scope", "First scan of this scope"} {
		if !strings.Contains(out, want) {
			t.Errorf("first scan output lacks %q:\n%s", want, out)
		}
	}

	// The internet changes: a new host appears, www's title changes.
	e.world.hosts = append(e.world.hosts, "api.example.com")
	e.world.dns["api.example.com"] = "93.184.216.36"
	e.world.titles["www.example.com"] = "Maintenance \x1b[2J" // includes a terminal escape

	reports := filepath.Join(e.dir, "reports")
	code, out, _ = e.mangwon(ctx, "scan", "-s", e.scope(), "--out", reports, "--fail-on-change")
	if code != exitChanged {
		t.Fatalf("second scan with --fail-on-change: exit %d, want %d\n%s", code, exitChanged, out)
	}
	if !strings.Contains(out, "Changes since #1: 1 added, 0 removed (0 possibly false), 1 changed") {
		t.Errorf("summary:\n%s", out)
	}
	for _, f := range []string{"acme-2.md", "acme-2.json"} {
		info, err := os.Stat(filepath.Join(reports, f))
		if err != nil {
			t.Fatalf("report %s: %v", f, err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("%s has mode %v; reports describe an attack surface and must be private", f, info.Mode().Perm())
		}
	}

	code, out, _ = e.mangwon(ctx, "diff", "--scope", "acme")
	if code != exitOK {
		t.Fatalf("diff: exit %d", code)
	}
	for _, want := range []string{"#1 -> #2 (acme): 1 added, 0 removed, 1 changed", "+ api.example.com (alive)", "~ www.example.com",
		`"Home" -> "Maintenance \x1b[2J"`} {
		if !strings.Contains(out, want) {
			t.Errorf("diff output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "\x1b") {
		t.Error("diff printed a raw escape sequence from a page title to the terminal")
	}

	code, out, _ = e.mangwon(ctx, "report", "--scope", "acme", "--format", "json")
	var doc report.Document
	if code != exitOK || json.Unmarshal([]byte(out), &doc) != nil {
		t.Fatalf("report json: exit %d\n%s", code, out)
	}
	if doc.Snapshot.ID != 2 || len(doc.Diff.Added) != 1 {
		t.Errorf("report = snapshot %d, added %d", doc.Snapshot.ID, len(doc.Diff.Added))
	}

	code, out, _ = e.mangwon(ctx, "snapshots", "--scope", "acme")
	if code != exitOK || !strings.Contains(out, "ID  STATUS") || strings.Count(out, "completed") != 2 {
		t.Errorf("snapshots: exit %d\n%s", code, out)
	}

	// Nothing changed this time: --fail-on-change exits 0.
	if code, out, _ := e.mangwon(ctx, "scan", "-s", e.scope(), "--fail-on-change"); code != exitOK || !strings.Contains(out, "No changes since snapshot #2") {
		t.Errorf("unchanged scan: exit %d\n%s", code, out)
	}
}

func TestUnauthorizedScopeIsRefused(t *testing.T) {
	e := newEnv(t)
	os.WriteFile(e.scope(), []byte("name: acme\ndomains: [example.com]\n"), 0o600)
	code, _, errOut := e.mangwon(context.Background(), "scan", "-s", e.scope())
	if code != exitError || !strings.Contains(errOut, "authorized") {
		t.Fatalf("exit %d, stderr:\n%s", code, errOut)
	}
	if _, err := os.Stat(filepath.Join(e.dir, "mangwon.db")); err == nil {
		t.Error("the database was created before the scope was validated")
	}
}

func TestInterruptMarksSnapshotFailed(t *testing.T) {
	e := newEnv(t)
	e.world.block = true
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel) // simulates Ctrl+C
	code, _, errOut := e.mangwon(ctx, "scan", "-s", e.scope())
	if code != exitInterrupt || !strings.Contains(errOut, "interrupted") {
		t.Fatalf("exit %d, stderr:\n%s", code, errOut)
	}
	e.world.block = false
	_, out, _ := e.mangwon(context.Background(), "snapshots", "--scope", "acme")
	if !strings.Contains(out, "failed") {
		t.Errorf("snapshot list should show the failed run:\n%s", out)
	}
	if code, _, errOut := e.mangwon(context.Background(), "diff", "--scope", "acme"); code != exitError || !strings.Contains(errOut, "no completed snapshot") {
		t.Errorf("diff with only a failed run: exit %d\n%s", code, errOut)
	}
}

func TestUsageErrors(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	cases := []struct {
		args []string
		want string
	}{
		{[]string{"scan"}, `required flag(s) "scope"`},
		{[]string{"report", "--format", "pdf", "--scope", "acme"}, "--format must be md or json"},
		{[]string{"diff"}, "pass --scope"},
		{[]string{"--log-format", "xml", "version"}, "--log-format"},
		{[]string{"scan", "-s", "x", "--bogus"}, "unknown flag"},
	}
	for _, c := range cases {
		code, _, errOut := e.mangwon(ctx, c.args...)
		if code != exitError || !strings.Contains(errOut, c.want) {
			t.Errorf("mangwon %v: exit %d, stderr %q, want it to mention %q", c.args, code, errOut, c.want)
		}
	}
	if code, out, _ := e.mangwon(ctx, "version"); code != exitOK || !strings.HasPrefix(out, "mangwon ") {
		t.Errorf("version: exit %d, %q", code, out)
	}
}

func TestParseEndpoints(t *testing.T) {
	eps, err := parseEndpoints(" https:443, http:80 ,https:8443")
	if err != nil || len(eps) != 3 || eps[2].Port != 8443 {
		t.Fatalf("got %+v, %v", eps, err)
	}
	for _, bad := range []string{"", "ftp:21", "https", "http:0", "https:x"} {
		if _, err := parseEndpoints(bad); err == nil {
			t.Errorf("parseEndpoints(%q) should fail", bad)
		}
	}
}

// A source outage makes everything only it reported look removed. Those
// removals must be flagged, sampled in the terminal, and must not trip
// --fail-on-change.
func TestSourceOutageDoesNotRaiseAlarm(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	for i := range 30 {
		e.world.hosts = append(e.world.hosts, fmt.Sprintf("h%02d.example.com", i))
	}
	if code, out, _ := e.mangwon(ctx, "scan", "-s", e.scope()); code != exitOK {
		t.Fatalf("first scan: exit %d\n%s", code, out)
	}

	e.world.hosts = nil
	e.world.fail = errors.New("upstream 502")
	code, out, _ := e.mangwon(ctx, "scan", "-s", e.scope(), "--fail-on-change")
	if code != exitOK {
		t.Fatalf("outage scan: exit %d, want 0 (only possibly false removals)\n%s", code, out)
	}
	if !strings.Contains(out, "32 removed (32 possibly false)") || !strings.Contains(out, `source fake failed for example.com: "upstream 502"`) {
		t.Errorf("summary should explain the outage:\n%s", out)
	}

	_, out, _ = e.mangwon(ctx, "diff", "--scope", "acme")
	if n := strings.Count(out, "[possibly false:"); n != maxSuspectLines {
		t.Errorf("listed %d suspect removals, want a sample of %d", n, maxSuspectLines)
	}
	if !strings.Contains(out, "...and 12 more possibly false removals") {
		t.Errorf("diff should say how many were left out:\n%s", out)
	}
}

// The exact sequence seen in a real run: healthy scan, source outage,
// recovery. Neither the outage nor the recovery may raise an alarm.
func TestOutageThenRecoveryIsQuiet(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	if code, out, _ := e.mangwon(ctx, "scan", "-s", e.scope()); code != exitOK {
		t.Fatalf("scan 1: exit %d\n%s", code, out)
	}
	healthy := e.world.hosts

	e.world.hosts, e.world.fail = nil, errors.New("upstream 502")
	code, out, _ := e.mangwon(ctx, "scan", "-s", e.scope(), "--fail-on-change")
	if code != exitOK || !strings.Contains(out, "This snapshot is degraded") {
		t.Fatalf("scan 2 (outage): exit %d\n%s", code, out)
	}

	e.world.hosts, e.world.fail = healthy, nil
	code, out, _ = e.mangwon(ctx, "scan", "-s", e.scope(), "--fail-on-change")
	if code != exitOK || !strings.Contains(out, "No changes since snapshot #1 (skipped degraded #2).") {
		t.Fatalf("scan 3 (recovered): exit %d, want 0 and a comparison with #1\n%s", code, out)
	}

	_, out, _ = e.mangwon(ctx, "snapshots", "--scope", "acme")
	if !strings.Contains(out, "SOURCES") || strings.Count(out, "degraded") != 1 {
		t.Errorf("snapshots should mark exactly one run degraded:\n%s", out)
	}
	_, out, _ = e.mangwon(ctx, "diff", "--scope", "acme")
	if !strings.Contains(out, "i skipped #2 as baseline: degraded runs under-report") {
		t.Errorf("diff should explain the skipped baseline:\n%s", out)
	}
}

// syncBuffer lets the test read serve's output while it is still running.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestServe(t *testing.T) {
	e := newEnv(t)
	if code, out, _ := e.mangwon(context.Background(), "scan", "-s", e.scope()); code != exitOK {
		t.Fatalf("scan: %d\n%s", code, out)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var stdout, stderr syncBuffer
	done := make(chan int, 1)
	go func() {
		done <- run(ctx, []string{"--db", filepath.Join(e.dir, "mangwon.db"), "--log-level", "warn", "serve", "--listen", "127.0.0.1:0"},
			&stdout, &stderr, e.world.deps())
	}()

	var url string
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if _, after, ok := strings.Cut(stdout.String(), "Dashboard: "); ok {
			url, _, _ = strings.Cut(after, "\n")
			break
		}
	}
	if url == "" {
		t.Fatalf("serve did not print its URL; stderr:\n%s", stderr.String())
	}
	base, tok, _ := strings.Cut(url, "/?token=")

	req, _ := http.NewRequest(http.MethodGet, base+"/api/v1/scopes", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("API: %v, %v", resp, err)
	}
	resp.Body.Close()

	saved, err := os.ReadFile(filepath.Join(e.dir, "mangwon.db.token"))
	if err != nil || strings.TrimSpace(string(saved)) != tok {
		t.Fatalf("token file = %q, %v; want the printed token", saved, err)
	}
	if info, _ := os.Stat(filepath.Join(e.dir, "mangwon.db.token")); info.Mode().Perm() != 0o600 {
		t.Errorf("token file mode = %v, want 0600", info.Mode().Perm())
	}

	cancel() // Ctrl+C
	select {
	case code := <-done:
		if code != exitOK || !strings.Contains(stdout.String(), "Stopped.") {
			t.Errorf("serve exit %d after graceful shutdown\n%s%s", code, stdout.String(), stderr.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("serve did not stop on cancellation")
	}
}

func TestServeRefusesNonLoopback(t *testing.T) {
	for _, addr := range []string{":7878", "0.0.0.0:7878", "192.168.1.5:7878", "example.com:7878", "[::]:7878"} {
		if err := checkLoopback(addr); err == nil {
			t.Errorf("checkLoopback(%q) accepted a non-loopback address", addr)
		}
	}
	for _, addr := range []string{"127.0.0.1:7878", "localhost:0", "[::1]:7878", "127.0.0.2:80"} {
		if err := checkLoopback(addr); err != nil {
			t.Errorf("checkLoopback(%q) = %v", addr, err)
		}
	}
}

func TestTokenFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.token")
	first, err := loadOrCreateToken(path, false)
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := loadOrCreateToken(path, false); again != first {
		t.Error("the token must survive restarts")
	}
	if rotated, _ := loadOrCreateToken(path, true); rotated == first {
		t.Error("--rotate-token must replace the token")
	}
	os.Chmod(path, 0o644)
	if _, err := loadOrCreateToken(path, false); err == nil || !strings.Contains(err.Error(), "other users") {
		t.Errorf("a world-readable token file must be refused, got %v", err)
	}
	os.WriteFile(path, []byte("short\n"), 0o600)
	if _, err := loadOrCreateToken(path, false); err == nil {
		t.Error("a too-short token must be refused")
	}
}

func TestDemo(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	db := filepath.Join(e.dir, "demo.db")
	code, out, errOut := e.mangwon(ctx, "--db", db, "demo")
	if code != exitOK || !strings.Contains(out, "Wrote 8 demo snapshots") {
		t.Fatalf("demo: exit %d\n%s%s", code, out, errOut)
	}
	if code, out, _ := e.mangwon(ctx, "--db", db, "snapshots", "--scope", "demo"); code != exitOK || strings.Count(out, "completed") != 8 {
		t.Errorf("snapshots after demo: exit %d\n%s", code, out)
	}
	// Refuses to touch an existing database.
	if code, _, errOut := e.mangwon(ctx, "--db", db, "demo"); code != exitError || !strings.Contains(errOut, "already exists") {
		t.Errorf("second demo: exit %d, %s", code, errOut)
	}
}
