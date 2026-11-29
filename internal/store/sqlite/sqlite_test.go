package sqlite

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/D0HY30N/mangwon/internal/model"
	"github.com/D0HY30N/mangwon/internal/store"
)

var (
	ctx = context.Background()
	t0  = time.Date(2026, 11, 1, 9, 0, 0, 0, time.UTC)
)

// open uses a real file (not :memory:) so WAL mode and reopening are
// exercised exactly as in production. t.TempDir is removed after the test.
func open(t *testing.T) (*DB, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "mangwon.db")
	db, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db, path
}

func obs(value string, state model.ProbeState, sources ...string) model.Observation {
	return model.Observation{
		Asset:      model.Asset{Kind: model.KindHost, Value: value},
		InScope:    state != model.ProbeSkipped,
		ProbeState: state,
		Sources:    sources,
	}
}

func TestMigrationsAreIdempotent(t *testing.T) {
	db, path := open(t)
	var v int
	if err := db.db.QueryRow("PRAGMA user_version").Scan(&v); err != nil || v != 1 {
		t.Fatalf("user_version = %d, %v; want 1", v, err)
	}
	var mode string
	if err := db.db.QueryRow("PRAGMA journal_mode").Scan(&mode); err != nil || mode != "wal" {
		t.Fatalf("journal_mode = %q, %v; want wal", mode, err)
	}
	db.Close()
	db2, err := Open(ctx, path) // second open must not re-run 001
	if err != nil {
		t.Fatal(err)
	}
	db2.Close()

	// A database written by a newer binary must be refused, not corrupted.
	db3, _ := Open(ctx, path)
	db3.db.Exec("PRAGMA user_version = 99")
	db3.Close()
	if _, err := Open(ctx, path); err == nil {
		t.Fatal("opening a newer schema should fail")
	}
}

func TestForeignKeysAreEnforced(t *testing.T) {
	db, _ := open(t)
	err := db.SaveObservations(ctx, model.Snapshot{ID: 999, StartedAt: t0}, []model.Observation{obs("a.example.com", model.ProbeAlive)})
	if err == nil {
		t.Fatal("observations for a missing snapshot must be rejected (foreign_keys pragma)")
	}
}

func TestSnapshotLifecycle(t *testing.T) {
	db, _ := open(t)
	snap, err := db.CreateSnapshot(ctx, "acme", "hash1", t0)
	if err != nil {
		t.Fatal(err)
	}
	if snap.Status != model.SnapshotRunning || snap.FinishedAt != nil {
		t.Fatalf("new snapshot = %+v", snap)
	}
	if err := db.FinishSnapshot(ctx, snap.ID, model.SnapshotRunning, t0); err == nil {
		t.Error("running is not a final status")
	}
	if err := db.FinishSnapshot(ctx, snap.ID, model.SnapshotCompleted, t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := db.FinishSnapshot(ctx, snap.ID, model.SnapshotFailed, t0.Add(time.Hour)); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("finishing twice: err = %v, a completed baseline must stay completed", err)
	}
	got, err := db.GetSnapshot(ctx, snap.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != model.SnapshotCompleted || got.FinishedAt == nil || !got.FinishedAt.Equal(t0.Add(time.Minute)) || got.ScopeHash != "hash1" {
		t.Errorf("got %+v", got)
	}
	if _, err := db.GetSnapshot(ctx, 12345); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("missing snapshot: err = %v", err)
	}
}

func TestObservationsRoundTrip(t *testing.T) {
	db, _ := open(t)
	snap, _ := db.CreateSnapshot(ctx, "acme", "h", t0)
	alive := obs("www.example.com", model.ProbeAlive, "crtsh", "subfinder:alienvault")
	alive.DNS = &model.DNSResult{Status: "NOERROR", A: []string{"192.0.2.1"}, CNAME: []string{"cdn.example.net"}}
	alive.HTTP = []model.HTTPResult{{URL: "https://www.example.com", IP: "192.0.2.1", StatusCode: 200, Title: "Home", Tech: []string{"Nginx"}}}
	skipped := obs("vpn.corp.example.com", model.ProbeSkipped, "crtsh")
	dead := obs("old.example.com", model.ProbeDead, "subfinder:anubis")
	dead.DNS = &model.DNSResult{Status: "NXDOMAIN"}

	if err := db.SaveObservations(ctx, snap, []model.Observation{alive, skipped}); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveObservations(ctx, snap, []model.Observation{dead}); err != nil { // a second batch
		t.Fatal(err)
	}

	got, err := db.Observations(ctx, snap.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("got %d observations, want 3", len(got))
	}
	// Sorted by value: old, vpn.corp, www.
	want := []model.Observation{dead, skipped, alive}
	for i := range want {
		g, w := got[i], want[i]
		if g.Asset.Value != w.Asset.Value || g.InScope != w.InScope || g.ProbeState != w.ProbeState ||
			!reflect.DeepEqual(g.Sources, w.Sources) || !reflect.DeepEqual(g.DNS, w.DNS) || !reflect.DeepEqual(g.HTTP, w.HTTP) {
			t.Errorf("observation %d:\n got  %+v\n want %+v", i, g, w)
		}
		if g.SnapshotID != snap.ID || g.Asset.ID == 0 || !g.Asset.FirstSeen.Equal(t0) {
			t.Errorf("observation %d metadata: %+v", i, g)
		}
	}
	// The JSON columns stay queryable from SQL.
	var status int
	if err := db.db.QueryRow(`SELECT json_extract(http, '$[0].status_code') FROM observations WHERE http IS NOT NULL`).Scan(&status); err != nil || status != 200 {
		t.Errorf("json_extract status = %d, %v; want 200", status, err)
	}
	if got[1].DNS != nil || got[1].HTTP != nil {
		t.Error("an out-of-scope asset must have no DNS/HTTP data (it was never probed)")
	}
}

func TestAssetsKeepFirstSeenAcrossSnapshots(t *testing.T) {
	db, _ := open(t)
	s1, _ := db.CreateSnapshot(ctx, "acme", "h", t0)
	db.SaveObservations(ctx, s1, []model.Observation{obs("www.example.com", model.ProbeAlive, "crtsh")})
	s2, _ := db.CreateSnapshot(ctx, "acme", "h", t0.Add(24*time.Hour))
	db.SaveObservations(ctx, s2, []model.Observation{obs("www.example.com", model.ProbeAlive, "crtsh")})

	got, _ := db.Observations(ctx, s2.ID)
	a := got[0].Asset
	if !a.FirstSeen.Equal(t0) || !a.LastSeen.Equal(t0.Add(24*time.Hour)) {
		t.Fatalf("asset = %+v, want first_seen from snapshot 1 and last_seen from snapshot 2", a)
	}
	var n int
	db.db.QueryRow("SELECT count(*) FROM assets").Scan(&n)
	if n != 1 {
		t.Fatalf("%d asset rows, want 1 identity shared by both snapshots", n)
	}
}

func TestSaveObservationsIsAtomic(t *testing.T) {
	db, _ := open(t)
	snap, _ := db.CreateSnapshot(ctx, "acme", "h", t0)
	batch := []model.Observation{
		obs("a.example.com", model.ProbeAlive, "crtsh"),
		obs("a.example.com", model.ProbeAlive, "crtsh"), // duplicate: violates the primary key
	}
	if err := db.SaveObservations(ctx, snap, batch); err == nil {
		t.Fatal("want primary key error")
	}
	for _, table := range []string{"assets", "observations", "observation_sources", "sources"} {
		var n int
		db.db.QueryRow("SELECT count(*) FROM " + table).Scan(&n)
		if n != 0 {
			t.Errorf("%s has %d rows after a failed batch; the transaction must roll back", table, n)
		}
	}
}

func TestLatestCompletedAndList(t *testing.T) {
	db, _ := open(t)
	mk := func(scope string, status model.SnapshotStatus) int64 {
		s, err := db.CreateSnapshot(ctx, scope, "h", t0)
		if err != nil {
			t.Fatal(err)
		}
		if status != model.SnapshotRunning {
			db.FinishSnapshot(ctx, s.ID, status, t0)
		}
		return s.ID
	}
	first := mk("acme", model.SnapshotCompleted)
	second := mk("acme", model.SnapshotCompleted)
	mk("acme", model.SnapshotFailed)
	mk("other", model.SnapshotCompleted)
	current := mk("acme", model.SnapshotRunning)

	got, err := db.LatestCompleted(ctx, "acme", current)
	if err != nil || got.ID != second {
		t.Fatalf("baseline = %d, %v; want %d (failed and other-scope runs skipped)", got.ID, err, second)
	}
	if got, _ := db.LatestCompleted(ctx, "acme", second); got.ID != first {
		t.Errorf("before %d: got %d, want %d", second, got.ID, first)
	}
	if _, err := db.LatestCompleted(ctx, "acme", first); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("no earlier baseline: err = %v", err)
	}

	list, err := db.ListSnapshots(ctx, "acme", 2)
	if err != nil || len(list) != 2 || list[0].ID != current {
		t.Fatalf("list = %+v, %v; want newest 2", list, err)
	}
}

func TestCollectorRunsRoundTrip(t *testing.T) {
	db, _ := open(t)
	snap, _ := db.CreateSnapshot(ctx, "acme", "h", t0)
	runs := []model.CollectorRun{
		{Collector: "subfinder", Domain: "example.com", Found: 0, Error: "time limit", Elapsed: 2500 * time.Millisecond},
		{Collector: "crtsh", Domain: "example.com", Found: 42, Elapsed: 1200 * time.Millisecond},
	}
	if err := db.SaveCollectorRuns(ctx, snap.ID, runs); err != nil {
		t.Fatal(err)
	}
	got, err := db.CollectorRuns(ctx, snap.ID)
	if err != nil {
		t.Fatal(err)
	}
	want := []model.CollectorRun{runs[1], runs[0]} // ordered by collector name
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v\nwant %+v", got, want)
	}
}

func TestIPBlockedStateIsStorable(t *testing.T) {
	db, _ := open(t)
	snap, _ := db.CreateSnapshot(ctx, "acme", "h", t0)
	if err := db.SaveObservations(ctx, snap, []model.Observation{obs("internal.example.com", model.ProbeIPBlocked, "crtsh")}); err != nil {
		t.Fatalf("schema CHECK must accept %q: %v", model.ProbeIPBlocked, err)
	}
	bad := obs("x.example.com", "bogus")
	if err := db.SaveObservations(ctx, snap, []model.Observation{bad}); err == nil {
		t.Fatal("schema CHECK must reject unknown probe states")
	}
}

func TestDegradedSnapshotsAndLatestHealthy(t *testing.T) {
	db, _ := open(t)
	mk := func(failed bool) int64 {
		s, _ := db.CreateSnapshot(ctx, "acme", "h", t0)
		run := model.CollectorRun{Collector: "crtsh", Domain: "example.com"}
		if failed {
			run.Error = "502"
		}
		if err := db.SaveCollectorRuns(ctx, s.ID, []model.CollectorRun{run, {Collector: "subfinder", Domain: "example.com"}}); err != nil {
			t.Fatal(err)
		}
		db.FinishSnapshot(ctx, s.ID, model.SnapshotCompleted, t0)
		return s.ID
	}
	healthy := mk(false)
	degraded := mk(true)

	if s, _ := db.GetSnapshot(ctx, degraded); !s.Degraded {
		t.Error("a snapshot with a failed source must be Degraded")
	}
	if s, _ := db.GetSnapshot(ctx, healthy); s.Degraded {
		t.Error("a snapshot whose sources all succeeded must not be Degraded")
	}
	if got, err := db.LatestHealthy(ctx, "acme", 0); err != nil || got.ID != healthy {
		t.Fatalf("LatestHealthy = %d, %v; want %d", got.ID, err, healthy)
	}
	if got, _ := db.LatestCompleted(ctx, "acme", 0); got.ID != degraded {
		t.Fatalf("LatestCompleted = %d, want %d (it does not skip degraded runs)", got.ID, degraded)
	}
	if _, err := db.LatestHealthy(ctx, "acme", healthy); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("no healthy snapshot before the first: err = %v", err)
	}
	list, _ := db.ListSnapshots(ctx, "acme", 10)
	if len(list) != 2 || !list[0].Degraded || list[1].Degraded {
		t.Errorf("ListSnapshots degraded flags = %+v", list)
	}
}

func TestScopesTrendAndHistory(t *testing.T) {
	db, _ := open(t)
	day := func(n int) time.Time { return t0.Add(time.Duration(n) * 24 * time.Hour) }
	www := func(title string) model.Observation {
		o := obs("www.example.com", model.ProbeAlive, "crtsh")
		o.HTTP = []model.HTTPResult{{URL: "https://www.example.com", StatusCode: 200, Title: title}, {URL: "http://www.example.com", StatusCode: 301}}
		return o
	}
	scan := func(scope string, n int, status model.SnapshotStatus, o ...model.Observation) int64 {
		s, _ := db.CreateSnapshot(ctx, scope, "h", day(n))
		if err := db.SaveObservations(ctx, s, o); err != nil {
			t.Fatal(err)
		}
		db.FinishSnapshot(ctx, s.ID, status, day(n))
		return s.ID
	}
	first := scan("acme", 0, model.SnapshotCompleted, www("Home"), obs("vpn.corp.example.com", model.ProbeSkipped, "crtsh"))
	scan("acme", 1, model.SnapshotFailed) // not in trend or history
	third := scan("acme", 2, model.SnapshotCompleted, www("Maintenance"), obs("api.example.com", model.ProbeDead, "crtsh"))
	scan("beta", 0, model.SnapshotCompleted, obs("beta.example.org", model.ProbeAlive, "crtsh"))

	scopes, err := db.Scopes(ctx)
	if err != nil || !slices.Equal(scopes, []string{"acme", "beta"}) {
		t.Fatalf("scopes = %v, %v", scopes, err)
	}

	trend, err := db.Trend(ctx, "acme", 10)
	if err != nil || len(trend) != 2 {
		t.Fatalf("trend = %+v, %v", trend, err)
	}
	newest, oldest := trend[0], trend[1]
	if newest.Snapshot.ID != third || newest.Total != 2 || newest.InScope != 2 || newest.Alive != 1 || newest.OutOfScope != 0 || newest.WebServices != 2 {
		t.Errorf("newest = %+v", newest)
	}
	if oldest.Snapshot.ID != first || oldest.Total != 2 || oldest.InScope != 1 || oldest.OutOfScope != 1 || oldest.WebServices != 2 {
		t.Errorf("oldest = %+v", oldest)
	}

	hist, err := db.AssetHistory(ctx, "acme", model.KindHost, "www.example.com")
	if err != nil || len(hist) != 2 {
		t.Fatalf("history = %+v, %v", hist, err)
	}
	if hist[0].Snapshot.ID != first || hist[0].Observation.HTTP[0].Title != "Home" || hist[1].Observation.HTTP[0].Title != "Maintenance" {
		t.Errorf("history = %+v", hist)
	}
	if h, _ := db.AssetHistory(ctx, "beta", model.KindHost, "www.example.com"); len(h) != 0 {
		t.Errorf("history leaked across scopes: %+v", h)
	}
	if all, _ := db.Observations(ctx, third); len(all) != 2 {
		t.Errorf("unfiltered Observations returned %d rows, want 2", len(all))
	}
}
