package pool

import (
	"context"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/time/rate"
)

func collect[T any](ch <-chan T) []T {
	var out []T
	for v := range ch {
		out = append(out, v)
	}
	return out
}

func TestMapProcessesEverything(t *testing.T) {
	ctx := context.Background()
	in := From(ctx, []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 10})
	got := collect(Map(ctx, in, 4, nil, func(_ context.Context, n int) int { return n * n }))
	slices.Sort(got) // order is not preserved
	want := []int{1, 4, 9, 16, 25, 36, 49, 64, 81, 100}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestMapBoundsConcurrency(t *testing.T) {
	var running, peak atomic.Int32
	fn := func(_ context.Context, _ int) struct{} {
		n := running.Add(1)
		defer running.Add(-1)
		for {
			p := peak.Load()
			if n <= p || peak.CompareAndSwap(p, n) {
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
		return struct{}{}
	}
	ctx := context.Background()
	collect(Map(ctx, From(ctx, make([]int, 30)), 3, nil, fn))
	if p := peak.Load(); p > 3 || p < 2 {
		t.Fatalf("peak concurrency = %d, want 2..3 with 3 workers", p)
	}
}

func TestMapRateLimits(t *testing.T) {
	ctx := context.Background()
	lim := rate.NewLimiter(rate.Limit(100), 1) // 100/s, no burst: ~10ms apart
	start := time.Now()
	collect(Map(ctx, From(ctx, make([]int, 11)), 8, lim, func(_ context.Context, n int) int { return n }))
	// 11 calls need at least 10 intervals of 10ms, even with 8 workers.
	if el := time.Since(start); el < 90*time.Millisecond {
		t.Fatalf("11 calls at 100/s took %s; limiter not applied", el)
	}
}

func TestMapStopsOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	in := make(chan int) // never closed: only cancellation can end the pool
	var calls atomic.Int32
	out := Map(ctx, in, 2, nil, func(_ context.Context, n int) int { calls.Add(1); return n })
	in <- 1
	<-out
	cancel()
	select {
	case _, ok := <-out:
		if ok {
			t.Fatal("unexpected extra result")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("out was not closed after cancellation")
	}
	if calls.Load() != 1 {
		t.Fatalf("calls = %d, want 1", calls.Load())
	}
}

func TestMapCancelWhileBlockedOnOutput(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	out := Map(ctx, From(ctx, []int{1, 2, 3}), 3, nil, func(_ context.Context, n int) int { return n })
	time.Sleep(20 * time.Millisecond) // workers are now blocked sending; nobody reads
	cancel()
	done := make(chan struct{})
	go func() { collect(out); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("workers blocked on send did not exit after cancellation")
	}
}

func TestMapZeroWorkersMeansOne(t *testing.T) {
	ctx := context.Background()
	if got := collect(Map(ctx, From(ctx, []int{1, 2}), 0, nil, func(_ context.Context, n int) int { return n })); len(got) != 2 {
		t.Fatalf("got %v", got)
	}
}
