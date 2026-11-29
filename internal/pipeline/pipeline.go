// Package pipeline wires the stages into one scan:
//
//	collectors ─fan-in─▶ dedupe + host gate ─▶ DNS pool ─▶ IP gate ─▶ HTTP pool
//	                          │ out of scope          │ refused IP
//	                          ▼                       ▼
//	                    recorded, never probed   recorded, no HTTP
//
// Stages are connected by channels and run concurrently: the first names
// from crt.sh are being resolved while subfinder is still collecting.
package pipeline

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"time"

	"golang.org/x/sync/errgroup"
	"golang.org/x/time/rate"

	"github.com/D0HY30N/mangwon/internal/collector"
	"github.com/D0HY30N/mangwon/internal/model"
	"github.com/D0HY30N/mangwon/internal/pool"
	"github.com/D0HY30N/mangwon/internal/probe"
	"github.com/D0HY30N/mangwon/internal/scope"
	"github.com/D0HY30N/mangwon/internal/store"
)

// Limits bounds one active stage: Workers caps concurrency, PerSecond caps
// the request rate (0 = unlimited).
type Limits struct {
	Workers   int
	PerSecond float64
}

func (l Limits) limiter() *rate.Limiter {
	if l.PerSecond <= 0 {
		return nil
	}
	return rate.NewLimiter(rate.Limit(l.PerSecond), 1) // burst 1: evenly spaced, no spikes
}

// Config holds a scan's dependencies. They are interfaces, so tests run the
// real pipeline against fakes.
type Config struct {
	Scope      *scope.Scope
	Collectors []collector.Collector
	Resolver   probe.Resolver
	HTTP       probe.HTTPProber
	Store      store.Store
	Logger     *slog.Logger

	CollectorConcurrency int
	DNS                  Limits
	Web                  Limits
	SaveBatch            int
	Now                  func() time.Time // injectable clock for tests
	// Extension point (phase 2): Ports and Vulns stages would take
	// scope.ResolvedTarget from the IP gate, exactly like Web.
}

func (c Config) withDefaults() (Config, error) {
	if c.Scope == nil || c.Resolver == nil || c.HTTP == nil || c.Store == nil {
		return c, errors.New("pipeline: Scope, Resolver, HTTP and Store are required")
	}
	if c.Logger == nil {
		c.Logger = slog.New(slog.DiscardHandler)
	}
	if c.CollectorConcurrency <= 0 {
		c.CollectorConcurrency = 4
	}
	if c.DNS.Workers <= 0 {
		c.DNS = Limits{Workers: 50, PerSecond: 100}
	}
	if c.Web.Workers <= 0 {
		c.Web = Limits{Workers: 20, PerSecond: 20}
	}
	if c.SaveBatch <= 0 {
		c.SaveBatch = 500
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	return c, nil
}

// Stats summarizes a run.
type Stats struct {
	Discovered    int // unique names from all sources
	InScope       int
	OutOfScope    int // recorded only
	Resolved      int
	Dead          int
	IPBlocked     int // in scope by name, refused by the IP gate
	WebAlive      int // at least one HTTP answer
	ResolveErrors int
	PolicyBlocked int // dial-time refusals
}

// Result is what Run returns.
type Result struct {
	Snapshot   model.Snapshot
	Stats      Stats
	Collectors []model.CollectorRun
}

// entry accumulates everything known about one name. Each field group has
// exactly one writer goroutine (sources: dispatcher; dns*: IP gate; http*:
// web sink), and all reads happen after the errgroup has finished. Distinct
// struct fields are distinct memory locations, so this is race-free without
// a mutex; `go test -race` checks it.
type entry struct {
	value     string
	sources   map[string]struct{}
	inScope   bool
	dns       *model.DNSResult
	dnsErr    error
	ipBlocked bool
	http      []model.HTTPResult
	httpErr   error
}

type dnsJob struct {
	e   *entry
	t   scope.Target
	res *model.DNSResult
	err error
}

type webJob struct {
	e   *entry
	t   scope.ResolvedTarget
	res []model.HTTPResult
	err error
}

// Run performs one scan and stores it as a snapshot. On error (including
// cancellation) the snapshot is marked failed and no observations are
// saved, so it can never become a diff baseline.
func Run(ctx context.Context, cfg Config) (res Result, err error) {
	cfg, err = cfg.withDefaults()
	if err != nil {
		return res, err
	}
	log := cfg.Logger.With("scope", cfg.Scope.Name())

	snap, err := cfg.Store.CreateSnapshot(ctx, cfg.Scope.Name(), cfg.Scope.Hash(), cfg.Now())
	if err != nil {
		return res, err
	}
	res.Snapshot = snap
	log.Info("scan started", "snapshot", snap.ID)

	defer func() {
		if err == nil {
			return
		}
		// ctx may be the reason we're failing; WithoutCancel keeps its values
		// but drops the cancellation so the failure can still be recorded.
		fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if ferr := cfg.Store.FinishSnapshot(fctx, snap.ID, model.SnapshotFailed, cfg.Now()); ferr != nil {
			err = errors.Join(err, ferr)
		}
		res.Snapshot.Status = model.SnapshotFailed
		log.Error("scan failed", "snapshot", snap.ID, "err", err)
	}()

	entries, stats, err := stream(ctx, cfg, log)
	if err != nil {
		return res, err
	}
	res.Collectors = stats
	for _, run := range stats {
		if run.Error != "" {
			res.Snapshot.Degraded = true
		}
	}

	obs := observations(snap.ID, entries)
	res.Stats = summarize(entries)
	for batch := range slices.Chunk(obs, cfg.SaveBatch) {
		if err := cfg.Store.SaveObservations(ctx, snap, batch); err != nil {
			return res, err
		}
	}
	if err := cfg.Store.SaveCollectorRuns(ctx, snap.ID, res.Collectors); err != nil {
		return res, err
	}
	finished := cfg.Now()
	if err := cfg.Store.FinishSnapshot(ctx, snap.ID, model.SnapshotCompleted, finished); err != nil {
		return res, err
	}
	res.Snapshot.Status = model.SnapshotCompleted
	res.Snapshot.FinishedAt = &finished
	log.Info("scan completed", "snapshot", snap.ID, "stats", res.Stats)
	return res, nil
}

// stream runs the concurrent part of the scan.
//
// Unlike the collector runner (where one flaky source must not stop the
// others), stage failures here are fatal, so errgroup is the right tool: the
// first error cancels gctx and every stage winds down.
func stream(ctx context.Context, cfg Config, log *slog.Logger) (map[string]*entry, []model.CollectorRun, error) {
	g, gctx := errgroup.WithContext(ctx)
	entries := map[string]*entry{}

	// Stage 1: passive collection (fan-in from every collector).
	discoveries := make(chan model.Discovery, 256)
	var stats []collector.Stat
	g.Go(func() error {
		stats = collector.Run(gctx, cfg.Collectors, cfg.Scope.Domains(), cfg.CollectorConcurrency, discoveries)
		return nil // individual collector failures are recorded, not fatal
	})

	// Stage 2: dedupe + host gate. The only goroutine touching the map.
	dnsIn := make(chan dnsJob)
	g.Go(func() error {
		defer close(dnsIn)
		add := func(d model.Discovery) error {
			if d.Kind != model.KindHost {
				return nil
			}
			e, seen := entries[d.Value]
			if !seen {
				e = &entry{value: d.Value, sources: map[string]struct{}{}}
				entries[d.Value] = e
				if t, ok := cfg.Scope.Authorize(d.Value); ok {
					e.inScope = true
					select {
					case dnsIn <- dnsJob{e: e, t: t}:
					case <-gctx.Done():
						return gctx.Err()
					}
				}
			}
			e.sources[d.Source] = struct{}{}
			return nil
		}
		// Root domains are assets too; CT queries for "%.example.com" skip them.
		for _, d := range cfg.Scope.Domains() {
			if err := add(model.Discovery{Kind: model.KindHost, Value: d, Source: "scope"}); err != nil {
				return err
			}
		}
		for d := range discoveries {
			if err := add(d); err != nil {
				return err
			}
		}
		return nil
	})

	// Stage 3: DNS on the worker pool.
	dnsOut := pool.Map(gctx, dnsIn, cfg.DNS.Workers, cfg.DNS.limiter(), func(ctx context.Context, j dnsJob) dnsJob {
		j.res, j.err = cfg.Resolver.Resolve(ctx, j.t)
		return j
	})

	// Stage 4: IP gate.
	webIn := make(chan webJob)
	g.Go(func() error {
		defer close(webIn)
		for j := range dnsOut {
			j.e.dns, j.e.dnsErr = j.res, j.err
			if j.err != nil {
				log.Debug("dns failed", "host", j.t.Host(), "err", j.err)
				continue
			}
			addrs := j.res.Addrs()
			if len(addrs) == 0 {
				continue
			}
			rt, ok := cfg.Scope.AuthorizeResolved(j.t, addrs)
			if !ok {
				j.e.ipBlocked = true
				log.Info("ip gate refused", "host", j.t.Host(), "ips", addrs)
				continue
			}
			select {
			case webIn <- webJob{e: j.e, t: rt}:
			case <-gctx.Done():
				return gctx.Err()
			}
		}
		return gctx.Err() // pool.Map closes dnsOut early on cancellation
	})

	// Stage 5: HTTP on the worker pool, then a single sink.
	webOut := pool.Map(gctx, webIn, cfg.Web.Workers, cfg.Web.limiter(), func(ctx context.Context, j webJob) webJob {
		j.res, j.err = cfg.HTTP.Probe(ctx, j.t)
		return j
	})
	g.Go(func() error {
		for j := range webOut {
			j.e.http, j.e.httpErr = j.res, j.err
			if errors.Is(j.err, probe.ErrBlockedByPolicy) {
				log.Warn("dial policy blocked", "host", j.t.Host(), "err", j.err)
			}
		}
		return gctx.Err()
	})

	if err := g.Wait(); err != nil {
		return nil, nil, err
	}
	// errgroup cancels gctx when Wait returns; check the caller's ctx too.
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}

	runs := make([]model.CollectorRun, len(stats))
	for i, s := range stats {
		runs[i] = model.CollectorRun{Collector: s.Collector, Domain: s.Domain, Found: s.Found, Elapsed: s.Elapsed}
		if s.Err != nil {
			runs[i].Error = s.Err.Error()
			log.Warn("collector failed", "collector", s.Collector, "domain", s.Domain, "found", s.Found, "err", s.Err)
		} else {
			log.Info("collector done", "collector", s.Collector, "domain", s.Domain, "found", s.Found, "elapsed", s.Elapsed.Round(time.Millisecond))
		}
	}
	return entries, runs, nil
}

func state(e *entry) model.ProbeState {
	switch {
	case !e.inScope:
		return model.ProbeSkipped
	case e.ipBlocked:
		return model.ProbeIPBlocked
	// Liveness is "has addresses" or "answered HTTP", never the DNS status
	// code: some zones answer NOERROR for names that don't exist.
	case len(e.http) > 0 || len(e.dns.Addrs()) > 0:
		return model.ProbeAlive
	default:
		return model.ProbeDead
	}
}

func observations(snapshotID int64, entries map[string]*entry) []model.Observation {
	out := make([]model.Observation, 0, len(entries))
	for _, e := range entries {
		out = append(out, model.Observation{
			SnapshotID: snapshotID,
			Asset:      model.Asset{Kind: model.KindHost, Value: e.value},
			InScope:    e.inScope,
			ProbeState: state(e),
			Sources:    slices.Sorted(maps.Keys(e.sources)),
			DNS:        e.dns,
			HTTP:       e.http,
		})
	}
	slices.SortFunc(out, func(a, b model.Observation) int { return cmp.Compare(a.Asset.Value, b.Asset.Value) })
	return out
}

func summarize(entries map[string]*entry) Stats {
	var s Stats
	for _, e := range entries {
		s.Discovered++
		if !e.inScope {
			s.OutOfScope++
			continue
		}
		s.InScope++
		if e.dnsErr != nil {
			s.ResolveErrors++
		}
		switch state(e) {
		case model.ProbeIPBlocked:
			s.IPBlocked++
		case model.ProbeDead:
			s.Dead++
		}
		if len(e.dns.Addrs()) > 0 {
			s.Resolved++
		}
		if len(e.http) > 0 {
			s.WebAlive++
		}
		if errors.Is(e.httpErr, probe.ErrBlockedByPolicy) {
			s.PolicyBlocked++
		}
	}
	return s
}

// String makes Stats readable in logs.
func (s Stats) String() string {
	return fmt.Sprintf("discovered=%d in_scope=%d out_of_scope=%d resolved=%d web=%d dead=%d ip_blocked=%d dns_errors=%d dial_blocked=%d",
		s.Discovered, s.InScope, s.OutOfScope, s.Resolved, s.WebAlive, s.Dead, s.IPBlocked, s.ResolveErrors, s.PolicyBlocked)
}
