// Package pool provides the bounded, rate-limited worker pool that every
// active pipeline stage (DNS, HTTP, and later ports/vulns) runs on.
package pool

import (
	"context"
	"sync"

	"golang.org/x/time/rate"
)

// Map runs fn on every value from in using `workers` goroutines, and streams
// the results on the returned channel. Before each call it waits on limiter
// (nil means unlimited), so `workers` caps concurrency and `limiter` caps
// requests per second: two separate knobs.
//
// The output channel is closed once in is drained, or once ctx is cancelled.
// Output order is not preserved. Producers feeding `in` must also select on
// ctx, because after cancellation nobody reads from in any more.
//
// Map is generic ([In, Out any]): one implementation serves the DNS stage
// (Target -> DNS result) and the HTTP stage (ResolvedTarget -> HTTP results)
// with full type checking and no interface{} casts.
func Map[In, Out any](ctx context.Context, in <-chan In, workers int, limiter *rate.Limiter, fn func(context.Context, In) Out) <-chan Out {
	if workers < 1 {
		workers = 1
	}
	out := make(chan Out)
	var wg sync.WaitGroup
	for range workers { // range over an int (Go 1.22+)
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				// Check ctx first so a cancelled pool stops promptly even
				// when input is still available.
				if ctx.Err() != nil {
					return
				}
				var v In
				var ok bool
				select {
				case v, ok = <-in:
					if !ok {
						return // input closed and drained
					}
				case <-ctx.Done():
					return
				}
				if limiter != nil {
					if err := limiter.Wait(ctx); err != nil {
						return
					}
				}
				r := fn(ctx, v)
				select {
				case out <- r:
				case <-ctx.Done():
					return
				}
			}
		}()
	}
	// A separate goroutine closes out after every worker exits; closing it
	// from a worker would race with the others still sending.
	go func() {
		wg.Wait()
		close(out)
	}()
	return out
}

// From streams a slice into a channel, stopping early if ctx is cancelled.
func From[T any](ctx context.Context, items []T) <-chan T {
	ch := make(chan T)
	go func() {
		defer close(ch)
		for _, it := range items {
			select {
			case ch <- it:
			case <-ctx.Done():
				return
			}
		}
	}()
	return ch
}
