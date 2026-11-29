// Package collector defines passive discovery sources and runs them
// concurrently, merging their results into one channel (fan-in).
//
// Collectors only talk to third-party data sources (CT logs, passive DNS
// APIs), never to the target, so they run before the scope gate.
package collector

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/D0HY30N/mangwon/internal/model"
)

// Collector is a passive discovery source. Adding a source means writing one
// type with these two methods; the pipeline does not change.
//
// Contract:
//   - Send results on out, and never close it: the runner owns the channel.
//   - Return promptly once ctx is cancelled (use Send, which selects on ctx).
//   - Return an error for a failed run; partial results already sent are kept.
type Collector interface {
	Name() string
	Collect(ctx context.Context, domain string, out chan<- model.Discovery) error
}

// Send delivers d unless ctx is cancelled first. A plain `out <- d` would
// block forever if nobody is reading any more; select makes the send
// cancellable.
func Send(ctx context.Context, out chan<- model.Discovery, d model.Discovery) error {
	select {
	case out <- d:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Stat summarizes one (collector, domain) run.
type Stat struct {
	Collector string
	Domain    string
	Found     int // valid discoveries forwarded, before cross-source dedup
	Err       error
	Elapsed   time.Duration
}

type job struct {
	c      Collector
	domain string
}

// Run executes every collector against every domain, at most `concurrency`
// at a time, forwards their discoveries to out, and closes out when all of
// them have finished. It blocks until then and returns one Stat per job.
//
// A failing collector does not cancel the others: passive sources are flaky
// (crt.sh returns 502s regularly) and a partial inventory beats none. That is
// why this uses sync.WaitGroup and not errgroup, which cancels on first error.
func Run(ctx context.Context, collectors []Collector, domains []string, concurrency int, out chan<- model.Discovery) []Stat {
	defer close(out) // the sender closes the channel; receivers just range over it
	if concurrency < 1 {
		concurrency = 1
	}

	var jobs []job
	for _, c := range collectors {
		for _, d := range domains {
			jobs = append(jobs, job{c: c, domain: d})
		}
	}

	stats := make([]Stat, len(jobs))
	// A buffered channel used as a counting semaphore: a goroutine must put a
	// token in before working, so at most cap(sem) run at once.
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	for i, j := range jobs {
		wg.Add(1)
		// Since Go 1.22 each iteration has its own i and j, so the closure
		// captures the right values without copying them first.
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				stats[i] = Stat{Collector: j.c.Name(), Domain: j.domain, Err: ctx.Err()}
				return
			}
			defer func() { <-sem }()
			// Each goroutine writes only its own index, so no mutex is needed.
			stats[i] = runOne(ctx, j, out)
		}()
	}
	wg.Wait()
	return stats
}

// runOne gives the collector a private channel so it can count, normalize and
// label results before they reach the shared output.
func runOne(ctx context.Context, j job, out chan<- model.Discovery) Stat {
	start := time.Now()
	st := Stat{Collector: j.c.Name(), Domain: j.domain}

	local := make(chan model.Discovery)
	errc := make(chan error, 1) // buffered: the goroutine can always deliver its result and exit
	go func() {
		defer close(local)
		// A bug in one source must not crash the whole scan.
		defer func() {
			if r := recover(); r != nil {
				errc <- fmt.Errorf("collector %s panicked: %v", st.Collector, r)
			}
		}()
		errc <- j.c.Collect(ctx, j.domain, local)
	}()

	// Keep draining until the collector closes local, even after ctx is
	// cancelled; otherwise a collector blocked on send could leak.
	for d := range local {
		if d.Kind == "" {
			d.Kind = model.KindHost
		}
		if d.Kind == model.KindHost {
			host, err := model.NormalizeHost(d.Value)
			if err != nil {
				continue
			}
			d.Value = host
		}
		d.Source = sourceLabel(st.Collector, d.Source)
		if Send(ctx, out, d) == nil {
			st.Found++
		}
	}
	st.Err = <-errc
	st.Elapsed = time.Since(start)
	return st
}

// sourceLabel stops a collector from claiming to be another source. It may
// only refine its own name: "subfinder:alienvault" is kept for the subfinder
// collector, while anything else becomes plain "subfinder".
func sourceLabel(collector, claimed string) string {
	if sub, ok := strings.CutPrefix(claimed, collector+":"); ok && sub != "" && !strings.ContainsAny(sub, ": \t\n") {
		return claimed
	}
	return collector
}
