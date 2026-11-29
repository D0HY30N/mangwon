package pipeline

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/D0HY30N/mangwon/internal/collector"
	"github.com/D0HY30N/mangwon/internal/model"
	"github.com/D0HY30N/mangwon/internal/scope"
	"github.com/D0HY30N/mangwon/internal/store/sqlite"
)

// ---- fakes -------------------------------------------------------------

type fakeCollector struct {
	name  string
	hosts []string
	err   error
}

func (f *fakeCollector) Name() string { return f.name }

func (f *fakeCollector) Collect(ctx context.Context, _ string, out chan<- model.Discovery) error {
	for _, h := range f.hosts {
		if err := collector.Send(ctx, out, model.Discovery{Value: h}); err != nil {
			return err
		}
	}
	return f.err
}

// fakeResolver answers from a table and records every host it was asked
// about, so tests can assert what reached the active stages.
type fakeResolver struct {
	answers map[string]*model.DNSResult
	block   bool // wait for cancellation instead of answering

	mu      sync.Mutex
	asked   []string
	running atomic.Int32
	peak    atomic.Int32
}

func (f *fakeResolver) Resolve(ctx context.Context, t scope.Target) (*model.DNSResult, error) {
	n := f.running.Add(1)
	defer f.running.Add(-1)
	for p := f.peak.Load(); n > p && !f.peak.CompareAndSwap(p, n); p = f.peak.Load() {
	}
	f.mu.Lock()
	f.asked = append(f.asked, t.Host())
	f.mu.Unlock()
	if f.block {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	time.Sleep(time.Millisecond)
	if ip, err := netip.ParseAddr(t.Host()); err == nil { // like dnsx: an IP literal resolves to itself
		return &model.DNSResult{A: []string{ip.String()}}, nil
	}
	if r, ok := f.answers[t.Host()]; ok {
		return r, nil
	}
	return &model.DNSResult{Status: "NXDOMAIN"}, nil
}

type fakeProber struct {
	mu    sync.Mutex
	asked []scope.ResolvedTarget
}

func (f *fakeProber) Probe(_ context.Context, t scope.ResolvedTarget) ([]model.HTTPResult, error) {
	f.mu.Lock()
	f.asked = append(f.asked, t)
	f.mu.Unlock()
	return []model.HTTPResult{{URL: "https://" + t.Host(), IP: t.IPs()[0].String(), StatusCode: 200, Title: t.Host()}}, nil
}

func (f *fakeProber) hosts() []string {
	var out []string
	for _, t := range f.asked {
		out = append(out, t.Host())
	}
	slices.Sort(out)
	return out
}

// ---- helpers -----------------------------------------------------------

const testScope = `
name: acme
authorized: true
domains: [example.com]
cidrs: [192.0.2.0/24]
exclude: [legacy.example.com, "*.corp.example.com"]
`

func a(ips ...string) *model.DNSResult { return &model.DNSResult{Status: "NOERROR", A: ips} }

func setup(t *testing.T, y string) (*scope.Scope, *sqlite.DB) {
	t.Helper()
	sc, err := scope.Parse([]byte(y))
	if err != nil {
		t.Fatal(err)
	}
	db, err := sqlite.Open(context.Background(), filepath.Join(t.TempDir(), "mangwon.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return sc, db
}

func sorted(s []string) []string { s = slices.Clone(s); slices.Sort(s); return s }

// ---- tests -------------------------------------------------------------

func TestRunEndToEnd(t *testing.T) {
	sc, db := setup(t, testScope)
	res := &fakeResolver{answers: map[string]*model.DNSResult{
		"example.com":          a("93.184.216.34"),
		"www.example.com":      a("192.0.2.10"),
		"api.example.com":      a("192.0.2.11"),
		"internal.example.com": a("10.0.0.5"), // leaked internal DNS
		// gone.example.com: NXDOMAIN
	}}
	web := &fakeProber{}
	cfg := Config{
		Scope: sc, Resolver: res, HTTP: web, Store: db,
		Collectors: []collector.Collector{
			&fakeCollector{name: "a", hosts: []string{"WWW.example.com", "api.example.com", "legacy.example.com",
				"vpn.corp.example.com", "other.org", "internal.example.com"}},
			&fakeCollector{name: "b", hosts: []string{"www.example.com", "gone.example.com"}},
		},
		Now: func() time.Time { return time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC) },
	}

	out, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}

	// Out-of-scope names never reached any active stage.
	wantDNS := []string{"api.example.com", "example.com", "gone.example.com", "internal.example.com", "www.example.com"}
	if got := sorted(res.asked); !slices.Equal(got, wantDNS) {
		t.Errorf("resolved %v, want %v", got, wantDNS)
	}
	wantHTTP := []string{"api.example.com", "example.com", "www.example.com"} // internal: IP gate; gone: no address
	if got := web.hosts(); !slices.Equal(got, wantHTTP) {
		t.Errorf("probed %v, want %v", got, wantHTTP)
	}

	snap, _ := db.GetSnapshot(context.Background(), out.Snapshot.ID)
	if snap.Status != model.SnapshotCompleted || out.Snapshot.Status != model.SnapshotCompleted {
		t.Fatalf("snapshot status = %s", snap.Status)
	}
	obs, err := db.Observations(context.Background(), snap.ID)
	if err != nil {
		t.Fatal(err)
	}
	type row struct {
		state   model.ProbeState
		sources []string
	}
	got := map[string]row{}
	for _, o := range obs {
		got[o.Asset.Value] = row{o.ProbeState, o.Sources}
		if !o.InScope && (o.DNS != nil || o.HTTP != nil) {
			t.Errorf("%s is out of scope but has probe data", o.Asset.Value)
		}
	}
	want := map[string]row{
		"example.com":          {model.ProbeAlive, []string{"scope"}},
		"www.example.com":      {model.ProbeAlive, []string{"a", "b"}}, // merged across sources
		"api.example.com":      {model.ProbeAlive, []string{"a"}},
		"internal.example.com": {model.ProbeIPBlocked, []string{"a"}},
		"gone.example.com":     {model.ProbeDead, []string{"b"}},
		"legacy.example.com":   {model.ProbeSkipped, []string{"a"}},
		"vpn.corp.example.com": {model.ProbeSkipped, []string{"a"}},
		"other.org":            {model.ProbeSkipped, []string{"a"}},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d observations %v, want %d", len(got), got, len(want))
	}
	for host, w := range want {
		if g := got[host]; g.state != w.state || !slices.Equal(g.sources, w.sources) {
			t.Errorf("%s = %+v, want %+v", host, g, w)
		}
	}

	wantStats := Stats{Discovered: 8, InScope: 5, OutOfScope: 3, Resolved: 4, Dead: 1, IPBlocked: 1, WebAlive: 3}
	if out.Stats != wantStats {
		t.Errorf("stats = %+v\nwant    %+v", out.Stats, wantStats)
	}
	runs, _ := db.CollectorRuns(context.Background(), snap.ID)
	if len(runs) != 2 || runs[0].Found != 6 || runs[1].Found != 2 {
		t.Errorf("collector runs = %+v", runs)
	}
}

// Property test: whatever the collectors emit and whatever DNS answers,
// every host reaching the resolver passed the host gate, and every target
// reaching the HTTP prober passed the IP gate with exactly its IPs.
func TestScopeIsNeverBypassed(t *testing.T) {
	labels := []string{"www", "api", "legacy", "vpn.corp", "corp", "dev", "x.y", "Admin", "*.wild"}
	suffixes := []string{"example.com", "example.com.", "EXAMPLE.COM", "example.org", "notexample.com", "example.com.evil.net"}
	// Weighted so plenty of hosts pass the IP gate and plenty are refused.
	allowed := []string{"192.0.2.1", "192.0.2.200", "203.0.113.5", "198.51.100.7", "93.184.216.34", "2001:db8::1"}
	refused := []string{"10.1.2.3", "127.0.0.1", "169.254.169.254", "100.64.1.1", "::1", "fd00::1", "::ffff:10.0.0.1"}

	for seed := range uint64(20) {
		t.Run(fmt.Sprint("seed", seed), func(t *testing.T) {
			rng := rand.New(rand.NewPCG(seed, 99))
			pick := func(s []string) string { return s[rng.IntN(len(s))] }

			var hosts []string
			answers := map[string]*model.DNSResult{}
			for range 60 {
				h := pick(labels) + "." + pick(suffixes)
				hosts = append(hosts, h, "192.0.2."+fmt.Sprint(rng.IntN(256)))
				var ips []string
				for range rng.IntN(3) {
					if rng.IntN(3) == 0 {
						ips = append(ips, pick(refused))
					} else {
						ips = append(ips, pick(allowed))
					}
				}
				if n, err := model.NormalizeHost(h); err == nil {
					answers[n] = &model.DNSResult{A: ips}
				}
			}
			strict := rng.IntN(2) == 0
			y := testScope
			if strict {
				y += "strict_ip: true\n"
			}
			sc, db := setup(t, y)
			res := &fakeResolver{answers: answers}
			web := &fakeProber{}
			_, err := Run(context.Background(), Config{
				Scope: sc, Resolver: res, HTTP: web, Store: db,
				Collectors: []collector.Collector{&fakeCollector{name: "fuzz", hosts: hosts}},
				DNS:        Limits{Workers: 8}, Web: Limits{Workers: 8},
			})
			if err != nil {
				t.Fatal(err)
			}
			// Guard against a vacuous pass: the fuzz input must exercise both
			// sides of each gate.
			if len(res.asked) == 0 || len(res.asked) == len(hosts) {
				t.Fatalf("resolver saw %d of %d inputs; the host gate was not exercised", len(res.asked), len(hosts))
			}
			if len(web.asked) < 3 || len(web.asked) == len(res.asked) {
				t.Fatalf("%d of %d resolved targets reached the prober; the IP gate was not exercised both ways", len(web.asked), len(res.asked))
			}
			t.Logf("inputs=%d resolved=%d probed=%d strict=%v", len(hosts), len(res.asked), len(web.asked), strict)
			for _, h := range res.asked {
				if _, ok := sc.Authorize(h); !ok {
					t.Fatalf("resolver was asked about out-of-scope %q", h)
				}
			}
			for _, rt := range web.asked {
				tg, _ := sc.Authorize(rt.Host())
				if _, ok := sc.AuthorizeResolved(tg, rt.IPs()); !ok {
					t.Fatalf("prober was given %s with IPs %v that the IP gate refuses", rt.Host(), rt.IPs())
				}
			}
		})
	}
}

func TestRunRespectsWorkerLimit(t *testing.T) {
	sc, db := setup(t, testScope)
	var hosts []string
	for i := range 40 {
		hosts = append(hosts, fmt.Sprintf("h%d.example.com", i))
	}
	res := &fakeResolver{}
	if _, err := Run(context.Background(), Config{
		Scope: sc, Resolver: res, HTTP: &fakeProber{}, Store: db,
		Collectors: []collector.Collector{&fakeCollector{name: "a", hosts: hosts}},
		DNS:        Limits{Workers: 3},
	}); err != nil {
		t.Fatal(err)
	}
	if p := res.peak.Load(); p > 3 {
		t.Fatalf("peak concurrent DNS lookups = %d, want <= 3", p)
	}
}

func TestCancellationMarksSnapshotFailed(t *testing.T) {
	sc, db := setup(t, testScope)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	out, err := Run(ctx, Config{
		Scope: sc, Resolver: &fakeResolver{block: true}, HTTP: &fakeProber{}, Store: db,
		Collectors: []collector.Collector{&fakeCollector{name: "a", hosts: []string{"www.example.com"}}},
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want deadline exceeded", err)
	}
	snap, gerr := db.GetSnapshot(context.Background(), out.Snapshot.ID)
	if gerr != nil || snap.Status != model.SnapshotFailed {
		t.Fatalf("snapshot = %+v, %v; must be recorded as failed even though ctx was cancelled", snap, gerr)
	}
	if obs, _ := db.Observations(context.Background(), snap.ID); len(obs) != 0 {
		t.Errorf("a failed scan saved %d observations", len(obs))
	}
	if _, err := db.LatestCompleted(context.Background(), "acme", 0); err == nil {
		t.Error("a failed scan must never be a diff baseline")
	}
}

func TestCollectorFailureIsRecordedNotFatal(t *testing.T) {
	sc, db := setup(t, testScope)
	out, err := Run(context.Background(), Config{
		Scope: sc, Resolver: &fakeResolver{}, HTTP: &fakeProber{}, Store: db,
		Collectors: []collector.Collector{
			&fakeCollector{name: "flaky", hosts: []string{"partial.example.com"}, err: errors.New("502 bad gateway")},
			&fakeCollector{name: "ok", hosts: []string{"www.example.com"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if out.Snapshot.Status != model.SnapshotCompleted {
		t.Fatalf("status = %s", out.Snapshot.Status)
	}
	runs, _ := db.CollectorRuns(context.Background(), out.Snapshot.ID)
	if len(runs) != 2 || runs[0].Collector != "flaky" || runs[0].Error != "502 bad gateway" || runs[0].Found != 1 {
		t.Fatalf("runs = %+v, want the failure and its partial count recorded", runs)
	}
}

func TestConfigValidation(t *testing.T) {
	if _, err := Run(context.Background(), Config{}); err == nil {
		t.Fatal("missing dependencies should be an error")
	}
}
