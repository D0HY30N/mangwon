package collector

import (
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/D0HY30N/mangwon/internal/model"
)

// fake is a test double: it implements Collector without any network.
type fake struct {
	name    string
	labels  []string
	err     error
	panics  bool
	blocks  bool
	running *atomic.Int32
	maxSeen *atomic.Int32
}

func (f *fake) Name() string { return f.name }

func (f *fake) Collect(ctx context.Context, domain string, out chan<- model.Discovery) error {
	if f.running != nil {
		n := f.running.Add(1)
		defer f.running.Add(-1)
		for {
			m := f.maxSeen.Load()
			if n <= m || f.maxSeen.CompareAndSwap(m, n) {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if f.panics {
		panic("boom")
	}
	for _, l := range f.labels {
		d := model.Discovery{Value: l + "." + domain, Source: "spoofed"}
		if err := Send(ctx, out, d); err != nil {
			return err
		}
	}
	if f.blocks {
		<-ctx.Done()
		return ctx.Err()
	}
	return f.err
}

// drain runs Run in a goroutine and collects everything it emits.
func drain(ctx context.Context, cs []Collector, domains []string, conc int) ([]model.Discovery, []Stat) {
	out := make(chan model.Discovery)
	var stats []Stat
	done := make(chan struct{})
	go func() {
		stats = Run(ctx, cs, domains, conc, out)
		close(done)
	}()
	var got []model.Discovery
	for d := range out { // ends when Run closes out
		got = append(got, d)
	}
	<-done // wait for the stats assignment before reading it
	return got, stats
}

func TestRunFansInAndNormalizes(t *testing.T) {
	cs := []Collector{
		&fake{name: "a", labels: []string{"WWW", "api", "bad label"}},
		&fake{name: "b", labels: []string{"*.cdn"}},
	}
	got, stats := drain(context.Background(), cs, []string{"example.com", "example.org"}, 4)

	var values []string
	for _, d := range got {
		if d.Kind != model.KindHost {
			t.Errorf("kind = %q, want host", d.Kind)
		}
		if d.Source != "a" && d.Source != "b" {
			t.Errorf("source = %q: runner must overwrite what the collector claims", d.Source)
		}
		values = append(values, d.Value)
	}
	slices.Sort(values)
	want := []string{"api.example.com", "api.example.org", "cdn.example.com", "cdn.example.org", "www.example.com", "www.example.org"}
	if !slices.Equal(values, want) {
		t.Fatalf("values = %v, want %v", values, want)
	}
	if len(stats) != 4 {
		t.Fatalf("len(stats) = %d, want 4 (2 collectors x 2 domains)", len(stats))
	}
	for _, s := range stats {
		wantFound := map[string]int{"a": 2, "b": 1}[s.Collector]
		if s.Found != wantFound || s.Err != nil {
			t.Errorf("stat %+v, want Found=%d Err=nil", s, wantFound)
		}
	}
}

func TestSourceLabel(t *testing.T) {
	tests := []struct{ collector, claimed, want string }{
		{"subfinder", "", "subfinder"},
		{"subfinder", "subfinder:alienvault", "subfinder:alienvault"},
		{"subfinder", "crtsh", "subfinder"},         // can't impersonate another collector
		{"subfinder", "subfinderx:a", "subfinder"},  // prefix must end at ':'
		{"subfinder", "subfinder:", "subfinder"},    // empty sub-source
		{"subfinder", "subfinder:a:b", "subfinder"}, // no nesting
		{"subfinder", "subfinder:a b", "subfinder"}, // no whitespace
	}
	for _, tt := range tests {
		if got := sourceLabel(tt.collector, tt.claimed); got != tt.want {
			t.Errorf("sourceLabel(%q, %q) = %q, want %q", tt.collector, tt.claimed, got, tt.want)
		}
	}
}

func TestRunIsolatesFailures(t *testing.T) {
	boom := errors.New("upstream 502")
	cs := []Collector{
		&fake{name: "flaky", labels: []string{"partial"}, err: boom},
		&fake{name: "buggy", panics: true},
		&fake{name: "ok", labels: []string{"www"}},
	}
	got, stats := drain(context.Background(), cs, []string{"example.com"}, 3)

	byName := map[string]Stat{}
	for _, s := range stats {
		byName[s.Collector] = s
	}
	if !errors.Is(byName["flaky"].Err, boom) || byName["flaky"].Found != 1 {
		t.Errorf("flaky: %+v, want its error and its partial result kept", byName["flaky"])
	}
	if byName["buggy"].Err == nil {
		t.Error("buggy: panic should be recovered into Err")
	}
	if byName["ok"].Err != nil || byName["ok"].Found != 1 {
		t.Errorf("ok: %+v, should be unaffected by the others", byName["ok"])
	}
	if len(got) != 2 {
		t.Errorf("got %d discoveries, want 2", len(got))
	}
}

func TestRunStopsOnCancel(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, stats := drain(ctx, []Collector{&fake{name: "slow", blocks: true}}, []string{"example.com"}, 1)
	if time.Since(start) > 2*time.Second {
		t.Fatal("Run did not return after cancellation")
	}
	if !errors.Is(stats[0].Err, context.DeadlineExceeded) {
		t.Errorf("Err = %v, want deadline exceeded", stats[0].Err)
	}
}

func TestRunLimitsConcurrency(t *testing.T) {
	var running, maxSeen atomic.Int32
	var cs []Collector
	for _, n := range []string{"a", "b", "c", "d", "e", "f"} {
		cs = append(cs, &fake{name: n, running: &running, maxSeen: &maxSeen})
	}
	drain(context.Background(), cs, []string{"example.com"}, 2)
	if m := maxSeen.Load(); m > 2 {
		t.Fatalf("max concurrent collectors = %d, want <= 2", m)
	}
}
