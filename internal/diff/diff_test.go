package diff

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/D0HY30N/mangwon/internal/model"
	"github.com/D0HY30N/mangwon/internal/store/sqlite"
)

func host(value string, state model.ProbeState, sources ...string) model.Observation {
	return model.Observation{
		Asset:      model.Asset{Kind: model.KindHost, Value: value},
		InScope:    state != model.ProbeSkipped,
		ProbeState: state,
		Sources:    sources,
	}
}

func withDNS(o model.Observation, a ...string) model.Observation {
	o.DNS = &model.DNSResult{Status: "NOERROR", A: a}
	return o
}

func withHTTP(o model.Observation, rs ...model.HTTPResult) model.Observation {
	o.HTTP = rs
	return o
}

var (
	base = &model.Snapshot{ID: 1, ScopeName: "acme", ScopeHash: "h1", Status: model.SnapshotCompleted}
	head = model.Snapshot{ID: 2, ScopeName: "acme", ScopeHash: "h1", Status: model.SnapshotCompleted}
	ok   = []model.CollectorRun{{Collector: "crtsh", Domain: "example.com"}, {Collector: "subfinder", Domain: "example.com"}}
)

func values(cs []Change) []string {
	var out []string
	for _, c := range cs {
		out = append(out, c.Value)
	}
	return out
}

func TestFirstScanReportsEverythingAsAdded(t *testing.T) {
	r := Compare(Input{Head: head, HeadObs: []model.Observation{
		host("www.example.com", model.ProbeAlive, "crtsh"), host("api.example.com", model.ProbeAlive, "crtsh"),
	}}, Options{})
	if !r.FirstScan || r.Base != nil {
		t.Fatalf("FirstScan = %v, Base = %v", r.FirstScan, r.Base)
	}
	if got := values(r.Added); !slices.Equal(got, []string{"api.example.com", "www.example.com"}) {
		t.Fatalf("added = %v (want sorted)", got)
	}
}

func TestClassification(t *testing.T) {
	r := Compare(Input{
		Base: base, Head: head, HeadRuns: ok,
		BaseObs: []model.Observation{
			host("same.example.com", model.ProbeAlive, "crtsh"),
			host("gone.example.com", model.ProbeAlive, "crtsh"),
			host("flip.example.com", model.ProbeAlive, "crtsh"),
		},
		HeadObs: []model.Observation{
			host("same.example.com", model.ProbeAlive, "crtsh", "subfinder:anubis"), // new source alone is not a change
			host("flip.example.com", model.ProbeDead, "crtsh"),
			host("new.example.com", model.ProbeAlive, "subfinder:alienvault"),
		},
	}, Options{})
	if got := values(r.Added); !slices.Equal(got, []string{"new.example.com"}) {
		t.Errorf("added = %v", got)
	}
	if got := values(r.Removed); !slices.Equal(got, []string{"gone.example.com"}) {
		t.Errorf("removed = %v", got)
	}
	if got := values(r.Changed); !slices.Equal(got, []string{"flip.example.com"}) {
		t.Errorf("changed = %v", got)
	}
	if f := r.Changed[0].Fields; len(f) != 1 || f[0] != (FieldChange{"state", "alive", "dead"}) {
		t.Errorf("fields = %+v", f)
	}
	if r.Removed[0].Suspect != "" {
		t.Errorf("crt.sh ran fine, so the removal is real; got suspect %q", r.Removed[0].Suspect)
	}
	if r.Empty() {
		t.Error("Empty() = true")
	}
}

func TestFieldChanges(t *testing.T) {
	const u = "https://www.example.com"
	old := withHTTP(withDNS(host("www.example.com", model.ProbeAlive, "crtsh"), "192.0.2.1", "192.0.2.2"),
		model.HTTPResult{URL: u, StatusCode: 200, Title: "Home", WebServer: "nginx", Tech: []string{"PHP", "Nginx"}, ContentLength: 100, IP: "192.0.2.1"},
		model.HTTPResult{URL: "http://www.example.com", StatusCode: 301, Location: u},
	)
	tests := []struct {
		name   string
		mutate func(o *model.Observation)
		opts   Options
		want   []FieldChange
	}{
		{"identical", func(o *model.Observation) {}, Options{}, nil},
		{"order of sets is irrelevant", func(o *model.Observation) {
			o.DNS.A = []string{"192.0.2.2", "192.0.2.1"}
			o.HTTP[0].Tech = []string{"Nginx", "PHP"}
		}, Options{}, nil},
		{"noise is ignored", func(o *model.Observation) {
			o.HTTP[0].ContentLength = 999
			o.HTTP[0].IP = "192.0.2.2"
		}, Options{}, nil},
		{"title and tech", func(o *model.Observation) {
			o.HTTP[0].Title = "Maintenance"
			o.HTTP[0].Tech = []string{"Nginx", "PHP", "WordPress"}
		}, Options{}, []FieldChange{
			{u + " title", "Home", "Maintenance"},
			{u + " tech", "Nginx, PHP", "Nginx, PHP, WordPress"},
		}},
		{"new ip", func(o *model.Observation) { o.DNS.A = []string{"203.0.113.9"} }, Options{},
			[]FieldChange{{"dns.a", "192.0.2.1, 192.0.2.2", "203.0.113.9"}}},
		{"new ip ignored", func(o *model.Observation) { o.DNS.A = []string{"203.0.113.9"} }, Options{IgnoreIPChanges: true}, nil},
		{"new cname is always reported", func(o *model.Observation) { o.DNS.CNAME = []string{"x.herokudns.com"} },
			Options{IgnoreIPChanges: true}, []FieldChange{{"dns.cname", "", "x.herokudns.com"}}},
		{"endpoint gone and new", func(o *model.Observation) {
			o.HTTP = []model.HTTPResult{o.HTTP[0], {URL: "https://www.example.com:8443", StatusCode: 401, Title: "Admin"}}
		}, Options{}, []FieldChange{
			{"http://www.example.com", "301", "(none)"},
			{"https://www.example.com:8443", "(none)", `401 "Admin"`},
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			n := old
			n.DNS = &model.DNSResult{A: slices.Clone(old.DNS.A), Status: old.DNS.Status}
			n.HTTP = slices.Clone(old.HTTP)
			n.HTTP[0].Tech = slices.Clone(old.HTTP[0].Tech)
			tt.mutate(&n)
			got := compareObs(&old, &n, tt.opts)
			if !slices.Equal(got, tt.want) {
				t.Fatalf("got  %+v\nwant %+v", got, tt.want)
			}
		})
	}
}

func TestSuspectRemovals(t *testing.T) {
	tests := []struct {
		name        string
		sources     []string
		runs        []model.CollectorRun
		wantSuspect string // substring; "" means not suspect
	}{
		{"only source failed", []string{"crtsh"},
			[]model.CollectorRun{{Collector: "crtsh", Domain: "example.com", Error: "502"}}, "crtsh (failed)"},
		{"only source did not run", []string{"subfinder:alienvault"},
			[]model.CollectorRun{{Collector: "crtsh", Domain: "example.com"}}, "subfinder:alienvault (not run)"},
		{"another source still works", []string{"crtsh", "subfinder:anubis"},
			[]model.CollectorRun{{Collector: "crtsh", Domain: "example.com", Error: "502"}, {Collector: "subfinder", Domain: "example.com"}}, ""},
		{"source ran for a different domain only", []string{"crtsh"},
			[]model.CollectorRun{{Collector: "crtsh", Domain: "example.org"}}, "crtsh (not run)"},
		{"root domain", []string{"scope"}, nil, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := Compare(Input{
				Base: base, Head: head, HeadRuns: tt.runs,
				BaseObs: []model.Observation{host("a.example.com", model.ProbeAlive, tt.sources...)},
			}, Options{})
			got := r.Removed[0].Suspect
			if (tt.wantSuspect == "") != (got == "") || !strings.Contains(got, tt.wantSuspect) {
				t.Fatalf("suspect = %q, want %q", got, tt.wantSuspect)
			}
		})
	}
}

func TestReportFlags(t *testing.T) {
	h := head
	h.ScopeHash = "h2"
	runs := []model.CollectorRun{{Collector: "crtsh", Domain: "example.com", Error: "timeout"}, {Collector: "subfinder", Domain: "example.com"}}
	r := Compare(Input{Base: base, Head: h, HeadRuns: runs}, Options{})
	if !r.ScopeChanged {
		t.Error("ScopeChanged should be set when scope hashes differ")
	}
	if len(r.FailedSources) != 1 || r.FailedSources[0].Collector != "crtsh" {
		t.Errorf("FailedSources = %+v", r.FailedSources)
	}
	if !r.Empty() {
		t.Error("no observations: report should be empty")
	}
}

func TestOutOfScopeAssetsAreTracked(t *testing.T) {
	r := Compare(Input{
		Base: base, Head: head, HeadRuns: ok,
		BaseObs: []model.Observation{host("dev.example.com", model.ProbeSkipped, "crtsh")},
		HeadObs: []model.Observation{
			withDNS(host("dev.example.com", model.ProbeAlive, "crtsh"), "192.0.2.5"), // scope widened
			host("new.corp.example.com", model.ProbeSkipped, "crtsh"),
		},
	}, Options{})
	if len(r.Added) != 1 || r.Added[0].InScope {
		t.Errorf("added = %+v: a new out-of-scope name is worth seeing, flagged as such", r.Added)
	}
	if len(r.Changed) != 1 || r.Changed[0].Fields[0] != (FieldChange{"in_scope", "false", "true"}) {
		t.Errorf("changed = %+v", r.Changed)
	}
}

// Integration: Load against the real SQLite store.
func TestLoad(t *testing.T) {
	ctx := context.Background()
	db, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "mangwon.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	t0 := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)

	scan := func(status model.SnapshotStatus, obs ...model.Observation) model.Snapshot {
		s, err := db.CreateSnapshot(ctx, "acme", "h1", t0)
		if err != nil {
			t.Fatal(err)
		}
		if err := db.SaveObservations(ctx, s, obs); err != nil {
			t.Fatal(err)
		}
		if err := db.SaveCollectorRuns(ctx, s.ID, ok); err != nil {
			t.Fatal(err)
		}
		if status != model.SnapshotRunning {
			db.FinishSnapshot(ctx, s.ID, status, t0)
		}
		return s
	}
	first := scan(model.SnapshotCompleted, host("www.example.com", model.ProbeAlive, "crtsh"))
	scan(model.SnapshotFailed) // must be skipped as a baseline
	second := scan(model.SnapshotCompleted, host("www.example.com", model.ProbeAlive, "crtsh"), host("api.example.com", model.ProbeAlive, "crtsh"))
	running := scan(model.SnapshotRunning)

	r, err := Load(ctx, db, 0, second.ID, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if r.Base == nil || r.Base.ID != first.ID || !slices.Equal(values(r.Added), []string{"api.example.com"}) || len(r.Removed) != 0 {
		t.Fatalf("report = base %v, added %v, removed %v", r.Base, values(r.Added), values(r.Removed))
	}

	if r, err := Load(ctx, db, 0, first.ID, Options{}); err != nil || !r.FirstScan || len(r.Added) != 1 {
		t.Fatalf("first scan: %+v, %v", r, err)
	}
	if r, err := Load(ctx, db, second.ID, first.ID, Options{}); err != nil || len(r.Removed) != 1 {
		t.Fatalf("explicit pair (reversed): removed %v, %v", values(r.Removed), err)
	}
	if _, err := Load(ctx, db, 0, running.ID, Options{}); !errors.Is(err, ErrNotCompleted) {
		t.Fatalf("running head: err = %v", err)
	}
	if _, err := Load(ctx, db, 999, second.ID, Options{}); err == nil {
		t.Fatal("missing explicit base should be an error")
	}
}

func TestHasConfirmedChanges(t *testing.T) {
	failed := []model.CollectorRun{{Collector: "crtsh", Domain: "example.com", Error: "502"}}
	gone := []model.Observation{host("a.example.com", model.ProbeAlive, "crtsh")}
	r := Compare(Input{Base: base, Head: head, HeadRuns: failed, BaseObs: gone}, Options{})
	if r.Empty() || r.HasConfirmedChanges() {
		t.Fatalf("only suspect removals: Empty=%v HasConfirmedChanges=%v, want false/false", r.Empty(), r.HasConfirmedChanges())
	}
	r = Compare(Input{Base: base, Head: head, HeadRuns: ok, BaseObs: gone}, Options{})
	if !r.HasConfirmedChanges() {
		t.Fatal("a removal reported by a source that worked is a confirmed change")
	}
	r = Compare(Input{Base: base, Head: head, HeadRuns: failed, HeadObs: gone}, Options{})
	if !r.HasConfirmedChanges() {
		t.Fatal("an addition is always a confirmed change")
	}
}

func TestLoadPrefersHealthyBaseline(t *testing.T) {
	ctx := context.Background()
	db, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "mangwon.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	t0 := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	full := []model.Observation{host("www.example.com", model.ProbeAlive, "crtsh"), host("api.example.com", model.ProbeAlive, "crtsh")}
	scan := func(crtshFails bool, obs []model.Observation) int64 {
		s, _ := db.CreateSnapshot(ctx, "acme", "h1", t0)
		db.SaveObservations(ctx, s, obs)
		run := model.CollectorRun{Collector: "crtsh", Domain: "example.com"}
		if crtshFails {
			run.Error = "502"
		}
		db.SaveCollectorRuns(ctx, s.ID, []model.CollectorRun{run})
		db.FinishSnapshot(ctx, s.ID, model.SnapshotCompleted, t0)
		return s.ID
	}

	// Outage first: no healthy snapshot exists, so the degraded one is used and flagged.
	outage := scan(true, nil)
	back := scan(false, full)
	r, err := Load(ctx, db, 0, back, Options{})
	if err != nil || r.Base.ID != outage || !r.Base.Degraded || len(r.Added) != 2 {
		t.Fatalf("fallback: base %+v, added %d, %v", r.Base, len(r.Added), err)
	}

	// Healthy, outage, recovered: the outage is skipped and nothing changed.
	outage2 := scan(true, nil)
	again := scan(false, full)
	r, err = Load(ctx, db, 0, again, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if r.Base.ID != back || r.Base.Degraded || !slices.Equal(r.SkippedBaselines, []int64{outage2}) {
		t.Fatalf("base = %d (degraded %v), skipped %v; want %d, skipped [%d]", r.Base.ID, r.Base.Degraded, r.SkippedBaselines, back, outage2)
	}
	if !r.Empty() {
		t.Fatalf("recovery after an outage must not look like change: added %v, removed %v", values(r.Added), values(r.Removed))
	}

	// An explicit base is honored even if degraded.
	if r, err := Load(ctx, db, outage2, again, Options{}); err != nil || r.Base.ID != outage2 || len(r.SkippedBaselines) != 0 {
		t.Fatalf("explicit base: %+v, %v", r.Base, err)
	}
}
