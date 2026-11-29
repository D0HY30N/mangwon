// Package subfinder adapts projectdiscovery's subfinder library (imported as a
// Go package, not executed as a binary) to the collector.Collector interface.
//
// subfinder aggregates dozens of passive sources (passive DNS, search engines,
// threat-intel APIs). Many need API keys, read from subfinder's
// provider-config.yaml; sources without keys are skipped.
package subfinder

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/projectdiscovery/subfinder/v2/pkg/resolve"
	"github.com/projectdiscovery/subfinder/v2/pkg/runner"

	"github.com/D0HY30N/mangwon/internal/collector"
	"github.com/D0HY30N/mangwon/internal/model"
)

// Options are the knobs mangwon exposes. Keeping our own small struct (instead
// of passing runner.Options around) means the rest of mangwon doesn't depend on
// subfinder's types, and unsafe settings can't be switched on by accident.
type Options struct {
	ProviderConfig     string        // API keys file; "" uses subfinder's default location
	ExcludeSources     []string      // subfinder sources to skip
	Timeout            time.Duration // per-source request timeout
	MaxEnumerationTime time.Duration // hard upper bound for one domain
	RateLimit          int           // global HTTP requests/second across sources; 0 = unlimited
	Threads            int
}

// DefaultOptions excludes subfinder's own crt.sh source because mangwon already
// has a dedicated crt.sh collector; querying it twice only adds load.
func DefaultOptions() Options {
	return Options{
		ExcludeSources:     []string{"crtsh"},
		Timeout:            30 * time.Second,
		MaxEnumerationTime: 10 * time.Minute,
		Threads:            10,
	}
}

func (o Options) withDefaults() Options {
	d := DefaultOptions()
	if o.Timeout <= 0 {
		o.Timeout = d.Timeout
	}
	if o.MaxEnumerationTime <= 0 {
		o.MaxEnumerationTime = d.MaxEnumerationTime
	}
	if o.Threads <= 0 {
		o.Threads = d.Threads
	}
	return o
}

// enumerator is the one method we need from *runner.Runner. Declaring a small
// interface on the consumer side ("accept interfaces, return structs") lets
// tests swap in a fake without any network access.
type enumerator interface {
	EnumerateSingleDomainWithCtx(ctx context.Context, domain string, writers []io.Writer) (map[string]map[string]struct{}, error)
}

func newRunner(o *runner.Options) (enumerator, error) {
	r, err := runner.NewRunner(o)
	if err != nil {
		// Return a literal nil: a nil *runner.Runner stored in an interface
		// would compare != nil and look like a valid enumerator.
		return nil, err
	}
	return r, nil
}

// Collector runs subfinder's passive enumeration.
type Collector struct {
	opts    Options
	newEnum func(*runner.Options) (enumerator, error)
}

var _ collector.Collector = (*Collector)(nil)

// New validates options. The subfinder engine itself is built per domain so
// that each run gets its own result callback.
func New(o Options) (*Collector, error) {
	o = o.withDefaults()
	if o.ProviderConfig != "" {
		// subfinder silently falls back to its default file; fail loudly instead.
		if _, err := os.Stat(o.ProviderConfig); err != nil {
			return nil, fmt.Errorf("subfinder: provider config: %w", err)
		}
	}
	return &Collector{opts: o, newEnum: newRunner}, nil
}

// runnerOptions translates mangwon options into subfinder's. Building
// runner.Options by hand skips the CLI's flag defaults, so every value that
// matters is set explicitly here (a zero Timeout would make sources fail).
func runnerOptions(o Options) *runner.Options {
	o = o.withDefaults()
	return &runner.Options{
		// subfinder logs through a process-wide logger; silence it so mangwon
		// controls its own output.
		Silent:             true,
		DisableUpdateCheck: true,
		CaptureSources:     true,
		// Must stay false: wildcard removal resolves every name via DNS,
		// which would be active traffic before mangwon's scope gate runs.
		RemoveWildcard:     false,
		Threads:            o.Threads,
		Timeout:            int(math.Ceil(o.Timeout.Seconds())),
		MaxEnumerationTime: int(math.Ceil(o.MaxEnumerationTime.Minutes())),
		ProviderConfig:     o.ProviderConfig,
		ExcludeSources:     slices.Clone(o.ExcludeSources),
		RateLimit:          o.RateLimit,
	}
}

// Name implements collector.Collector.
func (c *Collector) Name() string { return "subfinder" }

// ErrTimeLimit marks a run cut short by MaxEnumerationTime. Results that
// arrived before the cut are kept.
var ErrTimeLimit = errors.New("subfinder: max enumeration time reached, partial results kept")

// Collect implements collector.Collector.
//
// subfinder's own MaxEnumerationTime is soft: it stops forwarding results but
// still waits for every source goroutine, and a source that ignores its
// context blocks the call indefinitely. So results are streamed through
// ResultCallback, and Collect enforces a hard deadline itself.
func (c *Collector) Collect(parent context.Context, domain string, out chan<- model.Discovery) error {
	ctx, cancel := context.WithTimeout(parent, c.opts.MaxEnumerationTime)
	defer cancel()
	// cutErr tells the caller's cancellation apart from our own time limit.
	cutErr := func() error {
		if err := parent.Err(); err != nil {
			return err
		}
		if ctx.Err() != nil {
			return ErrTimeLimit
		}
		return nil
	}

	// After Collect returns, the runner closes out. If we abandon a hung
	// subfinder call, its goroutine may still invoke the callback later, and a
	// send on a closed channel panics. emit therefore checks `closed` under
	// the same mutex that close-time takes.
	var (
		mu      sync.Mutex
		closed  bool
		emitted = map[[2]string]bool{}
	)
	emit := func(host, src string) {
		mu.Lock()
		defer mu.Unlock()
		key := [2]string{host, src}
		if closed || emitted[key] {
			return
		}
		emitted[key] = true
		// Send returns at once when ctx is done, so the lock is never held
		// long and a slow consumer cannot stall subfinder after cancellation.
		_ = collector.Send(ctx, out, model.Discovery{Kind: model.KindHost, Value: host, Source: "subfinder:" + src})
	}
	stop := func() {
		mu.Lock()
		closed = true
		mu.Unlock()
	}

	ro := runnerOptions(c.opts)
	ro.ResultCallback = func(e *resolve.HostEntry) { emit(e.Host, e.Source) }
	enum, err := c.newEnum(ro)
	if err != nil {
		return fmt.Errorf("subfinder: init: %w", err)
	}

	type result struct {
		found map[string]map[string]struct{}
		err   error
	}
	done := make(chan result, 1) // buffered: an abandoned goroutine can still finish and exit
	go func() {
		found, err := enum.EnumerateSingleDomainWithCtx(ctx, domain, nil)
		done <- result{found, err}
	}()

	select {
	case r := <-done:
		if r.err != nil {
			stop()
			return fmt.Errorf("subfinder: %w", r.err)
		}
		// The callback reports only the first source per host; the returned
		// map has all of them. Sorted for deterministic output.
		for _, host := range slices.Sorted(maps.Keys(r.found)) {
			for _, src := range slices.Sorted(maps.Keys(r.found[host])) {
				emit(host, src)
			}
		}
		stop()
		return cutErr() // subfinder stops early on cancellation without reporting it
	case <-ctx.Done():
		stop()
		return cutErr()
	}
}
