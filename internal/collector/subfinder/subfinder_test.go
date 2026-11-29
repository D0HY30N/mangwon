package subfinder

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/projectdiscovery/subfinder/v2/pkg/resolve"
	"github.com/projectdiscovery/subfinder/v2/pkg/runner"

	"github.com/D0HY30N/mangwon/internal/model"
)

// fakeEnum stands in for *runner.Runner. It streams entries through the
// ResultCallback like the real engine, then returns the final source map.
type fakeEnum struct {
	opts     *runner.Options
	stream   []resolve.HostEntry
	result   map[string]map[string]struct{}
	err      error
	hang     chan struct{} // if set: ignore ctx and block until closed (a misbehaving source)
	finished chan struct{}
	gotCtx   context.Context
}

func (f *fakeEnum) EnumerateSingleDomainWithCtx(ctx context.Context, _ string, _ []io.Writer) (map[string]map[string]struct{}, error) {
	f.gotCtx = ctx
	for i := range f.stream {
		f.opts.ResultCallback(&f.stream[i])
	}
	if f.hang != nil {
		<-f.hang
		// A late result after Collect has returned and out has been closed.
		f.opts.ResultCallback(&resolve.HostEntry{Host: "late.example.com", Source: "slow"})
		close(f.finished)
	}
	return f.result, f.err
}

func newTestCollector(f *fakeEnum, maxTime time.Duration) *Collector {
	return &Collector{
		opts: Options{MaxEnumerationTime: maxTime}.withDefaults(),
		newEnum: func(o *runner.Options) (enumerator, error) {
			f.opts = o
			return f, nil
		},
	}
}

func set(ss ...string) map[string]struct{} {
	m := map[string]struct{}{}
	for _, s := range ss {
		m[s] = struct{}{}
	}
	return m
}

// run mimics the collector runner: it closes out as soon as Collect returns.
func run(t *testing.T, c *Collector, ctx context.Context) ([]string, error) {
	t.Helper()
	out := make(chan model.Discovery, 100)
	err := c.Collect(ctx, "example.com", out)
	close(out)
	var got []string
	for d := range out {
		if d.Kind != model.KindHost {
			t.Errorf("kind = %q", d.Kind)
		}
		got = append(got, d.Value+" "+d.Source)
	}
	slices.Sort(got)
	return got, err
}

func TestCollectMergesStreamAndFinalSources(t *testing.T) {
	fe := &fakeEnum{
		stream: []resolve.HostEntry{{Host: "www.example.com", Source: "alienvault"}},
		result: map[string]map[string]struct{}{
			"www.example.com": set("alienvault", "anubis"),
			"api.example.com": set("hackertarget"),
		},
	}
	got, err := run(t, newTestCollector(fe, time.Minute), context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"api.example.com subfinder:hackertarget",
		"www.example.com subfinder:alienvault", // streamed once, not repeated from the final map
		"www.example.com subfinder:anubis",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestCollectEnforcesHardTimeLimit(t *testing.T) {
	fe := &fakeEnum{
		stream:   []resolve.HostEntry{{Host: "early.example.com", Source: "fast"}},
		hang:     make(chan struct{}),
		finished: make(chan struct{}),
	}
	start := time.Now()
	got, err := run(t, newTestCollector(fe, 50*time.Millisecond), context.Background())
	if !errors.Is(err, ErrTimeLimit) {
		t.Fatalf("err = %v, want ErrTimeLimit", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("Collect waited for the hung engine")
	}
	if !slices.Equal(got, []string{"early.example.com subfinder:fast"}) {
		t.Fatalf("partial results = %v, want the streamed one kept", got)
	}

	// Now let the abandoned engine continue: its late callback must be
	// dropped, not sent on the closed channel (which would panic).
	close(fe.hang)
	<-fe.finished
}

func TestCollectReportsCallerCancellation(t *testing.T) {
	fe := &fakeEnum{hang: make(chan struct{}), finished: make(chan struct{})}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	_, err := run(t, newTestCollector(fe, time.Minute), ctx)
	if !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrTimeLimit) {
		t.Fatalf("err = %v, want the caller's deadline, not ErrTimeLimit", err)
	}
	close(fe.hang)
	<-fe.finished
}

func TestCollectWrapsErrors(t *testing.T) {
	boom := errors.New("engine failed")
	fe := &fakeEnum{err: boom}
	if _, err := run(t, newTestCollector(fe, time.Minute), context.Background()); !errors.Is(err, boom) {
		t.Fatalf("err = %v, want wrapped %v", err, boom)
	}
	if fe.gotCtx == nil || fe.gotCtx.Err() == nil {
		t.Fatal("Collect should pass a derived, now-cancelled context to subfinder")
	}

	c := &Collector{opts: DefaultOptions(), newEnum: func(*runner.Options) (enumerator, error) { return nil, boom }}
	if _, err := run(t, c, context.Background()); !errors.Is(err, boom) {
		t.Fatalf("init err = %v, want wrapped %v", err, boom)
	}
}

func TestNewValidatesProviderConfig(t *testing.T) {
	if _, err := New(Options{ProviderConfig: filepath.Join(t.TempDir(), "missing.yaml")}); err == nil {
		t.Fatal("a missing provider config should be an error, not a silent fallback")
	}
	path := filepath.Join(t.TempDir(), "provider-config.yaml")
	if err := os.WriteFile(path, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := New(Options{ProviderConfig: path}); err != nil {
		t.Fatalf("New: %v", err)
	}
}

// The safety-relevant settings are tested directly: if someone flips
// RemoveWildcard on, subfinder would start sending DNS queries for every
// discovered name before the scope gate.
func TestRunnerOptionsArePassiveAndQuiet(t *testing.T) {
	o := runnerOptions(Options{ExcludeSources: []string{"crtsh"}})
	if o.RemoveWildcard {
		t.Error("RemoveWildcard must be false (it resolves names before the scope gate)")
	}
	if !o.Silent || !o.DisableUpdateCheck || !o.CaptureSources {
		t.Errorf("Silent=%v DisableUpdateCheck=%v CaptureSources=%v, want all true", o.Silent, o.DisableUpdateCheck, o.CaptureSources)
	}
	if o.Timeout != 30 || o.MaxEnumerationTime != 10 || o.Threads != 10 {
		t.Errorf("zero options must fall back to defaults, got Timeout=%d MaxEnumerationTime=%d Threads=%d", o.Timeout, o.MaxEnumerationTime, o.Threads)
	}
	if !slices.Contains(o.ExcludeSources, "crtsh") {
		t.Errorf("ExcludeSources = %v", o.ExcludeSources)
	}

	o = runnerOptions(Options{Timeout: 1500 * time.Millisecond, MaxEnumerationTime: 90 * time.Second})
	if o.Timeout != 2 || o.MaxEnumerationTime != 2 {
		t.Errorf("durations should round up, got Timeout=%d MaxEnumerationTime=%d", o.Timeout, o.MaxEnumerationTime)
	}
}

// TestLive runs the real subfinder engine (passive sources only):
//
//	ASM_LIVE=1 go test -run TestLive -v ./internal/collector/subfinder/
func TestLive(t *testing.T) {
	if os.Getenv("ASM_LIVE") != "1" {
		t.Skip("set ASM_LIVE=1 to query real passive sources")
	}
	o := DefaultOptions()
	o.MaxEnumerationTime = time.Minute
	c, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	got, err := run(t, c, context.Background())
	t.Logf("%d discoveries in %s, err=%v", len(got), time.Since(start).Round(time.Second), err)
	if err != nil && !errors.Is(err, ErrTimeLimit) {
		t.Fatal(err)
	}
	if time.Since(start) > 90*time.Second {
		t.Fatal("hard time limit was not enforced")
	}
	if len(got) == 0 {
		t.Fatal("expected some results for example.com")
	}
	t.Logf("sample: %v", got[:min(5, len(got))])
}
