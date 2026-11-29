// Package diff compares two snapshots and reports attack-surface drift:
// assets that appeared, disappeared, or changed.
//
// Compare is a pure function (data in, report out, no I/O), which makes the
// rules easy to test exhaustively. Load is the thin layer that fetches the
// data from a store.Store. ("Functional core, imperative shell".)
package diff

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/D0HY30N/mangwon/internal/model"
	"github.com/D0HY30N/mangwon/internal/store"
)

// Kind classifies a change.
type Kind string

const (
	Added   Kind = "added"
	Removed Kind = "removed"
	Changed Kind = "changed"
)

// FieldChange is one attribute that differs, rendered for humans.
type FieldChange struct {
	Field string `json:"field"`
	Old   string `json:"old"`
	New   string `json:"new"`
}

// Change describes one asset.
type Change struct {
	Kind      Kind               `json:"kind"`
	AssetKind model.AssetKind    `json:"asset_kind"`
	Value     string             `json:"value"`
	InScope   bool               `json:"in_scope"` // as of the newer snapshot (older for removals)
	Old       *model.Observation `json:"old,omitempty"`
	New       *model.Observation `json:"new,omitempty"`
	Fields    []FieldChange      `json:"fields,omitempty"`
	// Suspect explains why a removal may be false: every source that
	// reported the asset before failed or did not run this time.
	Suspect string `json:"suspect,omitempty"`
}

// Report is the result of comparing Base (older) with Head (newer).
type Report struct {
	Base      *model.Snapshot `json:"base,omitempty"` // nil on the first scan of a scope
	Head      model.Snapshot  `json:"head"`
	FirstScan bool            `json:"first_scan"`
	// ScopeChanged warns that scope.yaml differed between the runs, so some
	// additions and removals may come from the scope, not the internet.
	ScopeChanged  bool                 `json:"scope_changed"`
	FailedSources []model.CollectorRun `json:"failed_sources,omitempty"`
	// SkippedBaselines lists newer completed snapshots passed over as the
	// baseline because a source failed in them. If Base.Degraded is true,
	// no healthy snapshot existed and the newest completed one was used.
	SkippedBaselines []int64  `json:"skipped_baselines,omitempty"`
	Added            []Change `json:"added"`
	Removed          []Change `json:"removed"`
	Changed          []Change `json:"changed"`
}

// Empty reports whether nothing changed.
func (r Report) Empty() bool { return len(r.Added)+len(r.Removed)+len(r.Changed) == 0 }

// HasConfirmedChanges is like !Empty but ignores suspect removals. Alerting
// should use it: when crt.sh is down, every name only it knew about would
// otherwise "disappear" and trigger an alarm.
func (r Report) HasConfirmedChanges() bool {
	if len(r.Added) > 0 || len(r.Changed) > 0 {
		return true
	}
	for _, c := range r.Removed {
		if c.Suspect == "" {
			return true
		}
	}
	return false
}

// Options tunes noise.
type Options struct {
	// IgnoreIPChanges skips A/AAAA differences. Useful for hosts behind
	// load balancers or CDNs whose addresses rotate between runs.
	IgnoreIPChanges bool
}

// Input is everything Compare needs.
type Input struct {
	Base     *model.Snapshot
	BaseObs  []model.Observation
	Head     model.Snapshot
	HeadObs  []model.Observation
	HeadRuns []model.CollectorRun
	Skipped  []int64 // degraded snapshots between Base and Head that were not used
}

type key struct {
	kind  model.AssetKind
	value string
}

func index(obs []model.Observation) map[key]*model.Observation {
	m := make(map[key]*model.Observation, len(obs))
	for i := range obs {
		o := &obs[i] // pointer into the slice, not to the loop variable's copy
		m[key{o.Asset.Kind, o.Asset.Value}] = o
	}
	return m
}

// Compare diffs two snapshots. Results are sorted by asset value.
func Compare(in Input, opts Options) Report {
	r := Report{Head: in.Head, Base: in.Base, FirstScan: in.Base == nil, SkippedBaselines: in.Skipped}
	for _, run := range in.HeadRuns {
		if run.Error != "" {
			r.FailedSources = append(r.FailedSources, run)
		}
	}
	if in.Base != nil {
		r.ScopeChanged = in.Base.ScopeHash != in.Head.ScopeHash
	}

	oldIdx, newIdx := index(in.BaseObs), index(in.HeadObs)
	for k, n := range newIdx {
		o, existed := oldIdx[k]
		switch {
		case !existed:
			r.Added = append(r.Added, Change{Kind: Added, AssetKind: k.kind, Value: k.value, InScope: n.InScope, New: n})
		default:
			if fields := compareObs(o, n, opts); len(fields) > 0 {
				r.Changed = append(r.Changed, Change{Kind: Changed, AssetKind: k.kind, Value: k.value, InScope: n.InScope, Old: o, New: n, Fields: fields})
			}
		}
	}
	for k, o := range oldIdx {
		if _, still := newIdx[k]; !still {
			r.Removed = append(r.Removed, Change{
				Kind: Removed, AssetKind: k.kind, Value: k.value, InScope: o.InScope, Old: o,
				Suspect: suspectRemoval(o, in.HeadRuns),
			})
		}
	}
	for _, list := range []*[]Change{&r.Added, &r.Removed, &r.Changed} {
		slices.SortFunc(*list, func(a, b Change) int { return cmp.Compare(a.Value, b.Value) })
	}
	return r
}

// suspectRemoval returns a reason if no source that previously reported the
// asset succeeded in the newer run. Without this, one crt.sh outage would
// make every name only crt.sh knows about look "removed".
func suspectRemoval(old *model.Observation, runs []model.CollectorRun) string {
	var unreliable []string
	for _, src := range old.Sources {
		collector, _, _ := strings.Cut(src, ":") // "subfinder:alienvault" -> "subfinder"
		if collector == "scope" {
			return "" // root domains come from scope.yaml, not a source that can fail
		}
		status := "not run"
		for _, run := range runs {
			if run.Collector == collector && model.IsSubdomainOf(old.Asset.Value, run.Domain) {
				status = "ok"
				if run.Error != "" {
					status = "failed"
				}
				break
			}
		}
		if status == "ok" {
			return "" // a working source no longer reports it: likely really gone
		}
		unreliable = append(unreliable, fmt.Sprintf("%s (%s)", src, status))
	}
	if len(unreliable) == 0 {
		return ""
	}
	return "every source that reported it failed or did not run: " + strings.Join(unreliable, ", ")
}

func compareObs(o, n *model.Observation, opts Options) []FieldChange {
	var out []FieldChange
	add := func(field, old, new string) {
		if old != new {
			out = append(out, FieldChange{Field: field, Old: old, New: new})
		}
	}
	add("in_scope", fmt.Sprint(o.InScope), fmt.Sprint(n.InScope))
	add("state", string(o.ProbeState), string(n.ProbeState))

	od, nd := dnsOrEmpty(o.DNS), dnsOrEmpty(n.DNS)
	if !opts.IgnoreIPChanges {
		add("dns.a", set(od.A), set(nd.A))
		add("dns.aaaa", set(od.AAAA), set(nd.AAAA))
	}
	add("dns.cname", set(od.CNAME), set(nd.CNAME)) // a new CNAME often means a new provider: always report

	oldHTTP, newHTTP := byURL(o.HTTP), byURL(n.HTTP)
	urls := slices.Sorted(maps.Keys(oldHTTP))
	for u := range newHTTP {
		if _, ok := oldHTTP[u]; !ok {
			urls = append(urls, u)
		}
	}
	slices.Sort(urls)
	for _, u := range urls {
		oh, had := oldHTTP[u]
		nh, has := newHTTP[u]
		switch {
		case !had:
			add(u, "(none)", endpoint(nh))
		case !has:
			add(u, endpoint(oh), "(none)")
		default:
			// Content length and the connected IP are left out on purpose:
			// they change constantly without meaning anything.
			add(u+" status", fmt.Sprint(oh.StatusCode), fmt.Sprint(nh.StatusCode))
			add(u+" location", oh.Location, nh.Location)
			add(u+" title", oh.Title, nh.Title)
			add(u+" server", oh.WebServer, nh.WebServer)
			add(u+" tech", set(oh.Tech), set(nh.Tech))
		}
	}
	return out
}

func dnsOrEmpty(d *model.DNSResult) model.DNSResult {
	if d == nil {
		return model.DNSResult{}
	}
	return *d
}

// set renders a list order-insensitively, so [b a] and [a b] compare equal.
func set(s []string) string {
	s = slices.Clone(s)
	slices.Sort(s)
	return strings.Join(slices.Compact(s), ", ")
}

func byURL(rs []model.HTTPResult) map[string]model.HTTPResult {
	m := make(map[string]model.HTTPResult, len(rs))
	for _, r := range rs {
		m[r.URL] = r
	}
	return m
}

func endpoint(h model.HTTPResult) string {
	if h.Title == "" {
		return fmt.Sprint(h.StatusCode)
	}
	return fmt.Sprintf("%d %q", h.StatusCode, h.Title)
}

// ErrNotCompleted is returned when asked to diff a snapshot that did not
// finish successfully.
var ErrNotCompleted = errors.New("diff: only completed snapshots can be compared")

// Load builds a Report for headID. If baseID is 0, the baseline is chosen:
//
//  1. the newest completed snapshot before head in which every passive
//     source succeeded (degraded ones in between are listed as skipped);
//  2. if there is none, the newest completed snapshot, flagged via
//     Base.Degraded;
//  3. if there is no completed snapshot at all, this is the first scan.
//
// Why skip degraded runs: if crt.sh fails in run 2, run 2 under-reports.
// Diffing run 3 against it would show everything crt.sh returned again as
// "added", raising an alarm for what was only an outage.
func Load(ctx context.Context, st store.Store, baseID, headID int64, opts Options) (Report, error) {
	head, err := completed(ctx, st, headID)
	if err != nil {
		return Report{}, err
	}
	in := Input{Head: head}

	var base model.Snapshot
	if baseID > 0 {
		base, err = completed(ctx, st, baseID)
	} else {
		base, err = st.LatestHealthy(ctx, head.ScopeName, head.ID)
		if errors.Is(err, store.ErrNotFound) {
			base, err = st.LatestCompleted(ctx, head.ScopeName, head.ID)
		}
	}
	switch {
	case errors.Is(err, store.ErrNotFound) && baseID == 0:
		// First scan of this scope: everything is new.
	case err != nil:
		return Report{}, err
	default:
		in.Base = &base
		if in.BaseObs, err = st.Observations(ctx, base.ID); err != nil {
			return Report{}, err
		}
		if baseID == 0 {
			if in.Skipped, err = skippedBetween(ctx, st, head.ScopeName, base.ID, head.ID); err != nil {
				return Report{}, err
			}
		}
	}

	if in.HeadObs, err = st.Observations(ctx, head.ID); err != nil {
		return Report{}, err
	}
	if in.HeadRuns, err = st.CollectorRuns(ctx, head.ID); err != nil {
		return Report{}, err
	}
	return Compare(in, opts), nil
}

// skippedBetween returns completed snapshots strictly between base and head,
// oldest first. With a healthy base these are all degraded, since a healthy
// one would have been chosen instead.
func skippedBetween(ctx context.Context, st store.Store, scopeName string, baseID, headID int64) ([]int64, error) {
	list, err := st.ListSnapshots(ctx, scopeName, 1000)
	if err != nil {
		return nil, err
	}
	var out []int64
	for _, s := range list {
		if s.ID > baseID && s.ID < headID && s.Status == model.SnapshotCompleted {
			out = append(out, s.ID)
		}
	}
	slices.Sort(out)
	return out, nil
}

func completed(ctx context.Context, st store.Store, id int64) (model.Snapshot, error) {
	s, err := st.GetSnapshot(ctx, id)
	if err != nil {
		return s, fmt.Errorf("diff: snapshot %d: %w", id, err)
	}
	if s.Status != model.SnapshotCompleted {
		return s, fmt.Errorf("%w: snapshot %d is %s", ErrNotCompleted, id, s.Status)
	}
	return s, nil
}
