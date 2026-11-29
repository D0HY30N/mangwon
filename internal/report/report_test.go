package report

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/D0HY30N/mangwon/internal/diff"
	"github.com/D0HY30N/mangwon/internal/model"
	"github.com/D0HY30N/mangwon/internal/store/sqlite"
)

// Golden-file testing: the expected Markdown lives in testdata/. After an
// intentional template change, regenerate it with
//
//	go test ./internal/report/ -update
//
// and review the diff in git like any other change.
var update = flag.Bool("update", false, "rewrite golden files")

var (
	t0   = time.Date(2026, 11, 29, 9, 0, 0, 0, time.UTC)
	t1   = t0.Add(4*time.Minute + 30*time.Second)
	head = model.Snapshot{ID: 7, ScopeName: "acme", ScopeHash: "9f2c1e0b7a6d5c4b3a29", StartedAt: t0, FinishedAt: &t1, Status: model.SnapshotCompleted, Degraded: true}
	base = model.Snapshot{ID: 5, ScopeName: "acme", ScopeHash: "9f2c1e0b7a6d5c4b3a29", StartedAt: t0.Add(-24 * time.Hour), Status: model.SnapshotCompleted}
)

const hostileTitle = "Login | <script>alert(1)</script> [click](http://evil.test) *now*\n# fake heading"

func fixture() Document {
	www := model.Observation{
		Asset: model.Asset{Kind: model.KindHost, Value: "www.example.com"}, InScope: true, ProbeState: model.ProbeAlive,
		Sources: []string{"crtsh", "subfinder:alienvault"},
		DNS:     &model.DNSResult{Status: "NOERROR", A: []string{"192.0.2.10"}, CNAME: []string{"www.example.cdn.net"}},
		HTTP: []model.HTTPResult{
			{URL: "https://www.example.com", IP: "192.0.2.10", StatusCode: 200, Title: "Example Home", WebServer: "nginx/1.25.3", Tech: []string{"Nginx:1.25.3", "PHP:8.2.0"}},
			{URL: "http://www.example.com", IP: "192.0.2.10", StatusCode: 301, Location: "https://www.example.com/", WebServer: "nginx/1.25.3", Tech: []string{"Nginx:1.25.3"}},
		},
	}
	admin := model.Observation{
		Asset: model.Asset{Kind: model.KindHost, Value: "admin.example.com"}, InScope: true, ProbeState: model.ProbeAlive,
		Sources: []string{"crtsh"},
		DNS:     &model.DNSResult{Status: "NOERROR", A: []string{"192.0.2.20"}},
		HTTP:    []model.HTTPResult{{URL: "https://admin.example.com", IP: "192.0.2.20", StatusCode: 200, Title: hostileTitle, WebServer: "Apache", Tech: []string{"Apache HTTP Server"}}},
	}
	old := model.Observation{Asset: model.Asset{Kind: model.KindHost, Value: "old.example.com"}, InScope: true, ProbeState: model.ProbeDead,
		Sources: []string{"subfinder:anubis"}, DNS: &model.DNSResult{Status: "NXDOMAIN"}}
	internal := model.Observation{Asset: model.Asset{Kind: model.KindHost, Value: "internal.example.com"}, InScope: true, ProbeState: model.ProbeIPBlocked,
		Sources: []string{"crtsh"}, DNS: &model.DNSResult{Status: "NOERROR", A: []string{"10.0.0.5"}}}
	vpn := model.Observation{Asset: model.Asset{Kind: model.KindHost, Value: "vpn.corp.example.com"}, ProbeState: model.ProbeSkipped, Sources: []string{"crtsh"}}

	runs := []model.CollectorRun{
		{Collector: "crtsh", Domain: "example.com", Found: 4, Elapsed: 2100 * time.Millisecond},
		{Collector: "subfinder", Domain: "example.com", Found: 2, Error: "subfinder: max enumeration time reached, partial results kept", Elapsed: 10 * time.Minute},
	}
	wasOld := admin
	wasOld.HTTP = []model.HTTPResult{{URL: "https://admin.example.com", StatusCode: 403, Title: "Forbidden", WebServer: "Apache"}}
	staging := model.Observation{Asset: model.Asset{Kind: model.KindHost, Value: "staging.example.com"}, InScope: true, ProbeState: model.ProbeAlive,
		Sources: []string{"subfinder:alienvault"}}

	obs := []model.Observation{admin, internal, old, vpn, www}
	d := diff.Compare(diff.Input{
		Base: &base, Head: head, HeadRuns: runs, Skipped: []int64{6},
		BaseObs: []model.Observation{wasOld, internal, old, vpn, staging},
		HeadObs: obs,
	}, diff.Options{})
	return New(head, obs, runs, d, t1.Add(time.Minute))
}

func TestMarkdownGolden(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteMarkdown(&buf, fixture()); err != nil {
		t.Fatal(err)
	}
	golden := filepath.Join("testdata", "report.golden.md")
	if *update {
		if err := os.WriteFile(golden, buf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatalf("%v (run with -update to create it)", err)
	}
	if !bytes.Equal(buf.Bytes(), want) {
		t.Errorf("Markdown differs from %s; run with -update if the change is intended.\n--- got ---\n%s", golden, buf.String())
	}
}

func TestHostileTextCannotInjectMarkdown(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteMarkdown(&buf, fixture()); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, bad := range []string{"<script>", "\n# fake heading"} {
		if strings.Contains(out, bad) {
			t.Errorf("report contains raw %q from a page title", bad)
		}
	}
	// "](" is only a link when the "]" is not escaped.
	if regexp.MustCompile(`(^|[^\\])\]\(`).MatchString(out) {
		t.Error("report contains an unescaped Markdown link from a page title")
	}
	// The hostile title stays inside its cell: the web-services row keeps
	// exactly 5 cells (6 unescaped pipes).
	found := false
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "| `https://admin.example.com`") {
			found = true
			if n := strings.Count(strings.ReplaceAll(line, `\|`, ""), "|"); n != 6 {
				t.Errorf("row has %d unescaped pipes, want 6:\n%s", n, line)
			}
		}
	}
	if !found {
		t.Fatal("web-services row for admin.example.com not found")
	}
}

func TestEscapeMD(t *testing.T) {
	tests := map[string]string{
		"plain text":      "plain text",
		"a|b":             `a\|b`,
		"[x](y)":          `\[x\](y)`,
		"<b>hi</b>":       "&lt;b&gt;hi&lt;/b&gt;",
		"line1\nline2":    "line1 line2",
		"*bold* _it_":     `\*bold\* \_it\_`,
		"`code`":          "\\`code\\`",
		"esc\x1b[31mred":  `esc\[31mred`, // terminal escape stripped
		"한글 제목":           "한글 제목",
		`back\slash`:      `back\\slash`,
		"![img](x)":       `\!\[img\](x)`,
		"~~strike~~ #tag": `\~\~strike\~\~ \#tag`,
	}
	for in, want := range tests {
		if got := escapeMD(in); got != want {
			t.Errorf("escapeMD(%q) = %q, want %q", in, got, want)
		}
	}
	if got := code("a`b"); got != "a\\`b" {
		t.Errorf("code with backtick = %q, must fall back to escaped text", got)
	}
	if got := code("www.example.com"); got != "`www.example.com`" {
		t.Errorf("code = %q", got)
	}
}

func TestSummary(t *testing.T) {
	s := fixture().Summary
	want := Summary{Total: 5, InScope: 4, OutOfScope: 1, Alive: 2, Dead: 1, IPBlocked: 1, WebServices: 3,
		TopTech: []TechCount{{"Nginx", 2}, {"Apache HTTP Server", 1}, {"PHP", 1}}}
	if s.Total != want.Total || s.InScope != want.InScope || s.OutOfScope != want.OutOfScope || s.Alive != want.Alive ||
		s.Dead != want.Dead || s.IPBlocked != want.IPBlocked || s.WebServices != want.WebServices {
		t.Errorf("summary = %+v", s)
	}
	if len(s.TopTech) != 3 || s.TopTech[0] != want.TopTech[0] || s.TopTech[1] != want.TopTech[1] || s.TopTech[2] != want.TopTech[2] {
		t.Errorf("top tech = %+v, want versions stripped, sorted by count then name", s.TopTech)
	}
}

func TestJSON(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteJSON(&buf, fixture()); err != nil {
		t.Fatal(err)
	}
	// encoding/json escapes "<" as a 6-character unicode escape by default.
	if strings.Contains(buf.String(), "\\u003c") || !strings.Contains(buf.String(), "<script>") {
		t.Error("JSON should keep < readable (SetEscapeHTML(false)); it is data, not HTML")
	}
	var back Document
	if err := json.Unmarshal(buf.Bytes(), &back); err != nil {
		t.Fatalf("output is not valid JSON: %v", err)
	}
	if back.Snapshot.ID != 7 || len(back.Assets) != 5 || back.Diff.Base.ID != 5 || len(back.Diff.Removed) != 1 {
		t.Errorf("round trip lost data: %+v", back.Snapshot)
	}
	if back.Diff.Removed[0].Suspect == "" {
		t.Error("staging was reported only by subfinder, which failed: its removal must be marked suspect")
	}
}

func TestBuildFromStore(t *testing.T) {
	ctx := context.Background()
	db, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "mangwon.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	s, _ := db.CreateSnapshot(ctx, "acme", "h", t0)
	db.SaveObservations(ctx, s, []model.Observation{{Asset: model.Asset{Kind: model.KindHost, Value: "example.com"}, InScope: true, ProbeState: model.ProbeDead, Sources: []string{"scope"}}})
	db.FinishSnapshot(ctx, s.ID, model.SnapshotCompleted, t1)

	doc, err := Build(ctx, db, s.ID, diff.Options{}, t1)
	if err != nil {
		t.Fatal(err)
	}
	if !doc.Diff.FirstScan || doc.Summary.Total != 1 {
		t.Fatalf("doc = %+v", doc.Summary)
	}
	var buf bytes.Buffer
	if err := WriteMarkdown(&buf, doc); err != nil || !strings.Contains(buf.String(), "First scan of this scope") {
		t.Fatalf("markdown: %v\n%s", err, buf.String())
	}
}

func TestLongListsAreCapped(t *testing.T) {
	doc := fixture()
	for i := range 120 {
		doc.Assets = append(doc.Assets, model.Observation{
			Asset:      model.Asset{Kind: model.KindHost, Value: fmt.Sprintf("n%03d.corp.example.com", i)},
			ProbeState: model.ProbeSkipped, Sources: []string{"crtsh"},
		})
	}
	var buf bytes.Buffer
	if err := WriteMarkdown(&buf, doc); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if !strings.Contains(out, "outside `scope.yaml`, so they received no requests: **121**") || !strings.Contains(out, "…and 71 more (see the JSON report).") {
		t.Errorf("out-of-scope section not capped as expected:\n%s", out)
	}
	if strings.Contains(out, "n119.corp.example.com") {
		t.Error("row beyond the cap was rendered")
	}
	var js bytes.Buffer
	WriteJSON(&js, doc)
	if !strings.Contains(js.String(), "n119.corp.example.com") {
		t.Error("the JSON report must keep every asset")
	}
}
