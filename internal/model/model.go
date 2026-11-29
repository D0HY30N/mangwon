// Package model defines the core data types shared by every pipeline stage.
//
// Relationships:
//
//	Snapshot 1 ──< Observation >── 1 Asset
//	                   └──< sources (names of the collectors that found it)
//
// An Asset is the long-lived identity ("api.example.com"). An Observation is
// what one Snapshot saw about that Asset. Diffs compare Observations.
package model

import (
	"net/netip"
	"slices"
	"time"
)

// AssetKind distinguishes asset types. Using a named string type (instead of a
// bare string) lets the compiler catch mix-ups and keeps values readable in
// SQLite and JSON.
type AssetKind string

const (
	KindHost AssetKind = "host"
	// Extension point (phase 2): KindService for "ip:port" found by naabu.
)

// Asset is an attack-surface item identified by (Kind, Value) across snapshots.
type Asset struct {
	ID        int64     `json:"id,omitempty"`
	Kind      AssetKind `json:"kind"`
	Value     string    `json:"value"` // normalized, see NormalizeHost
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
}

// SnapshotStatus tracks the lifecycle of one scan run.
type SnapshotStatus string

const (
	SnapshotRunning   SnapshotStatus = "running"
	SnapshotCompleted SnapshotStatus = "completed"
	SnapshotFailed    SnapshotStatus = "failed"
)

// Snapshot is one scan run.
type Snapshot struct {
	ID        int64     `json:"id"`
	ScopeName string    `json:"scope_name"`
	ScopeHash string    `json:"scope_hash"` // warns when diffing runs made with different scopes
	StartedAt time.Time `json:"started_at"`
	// A pointer expresses "not finished yet" as nil, which a zero time.Time can't do cleanly.
	FinishedAt *time.Time     `json:"finished_at,omitempty"`
	Status     SnapshotStatus `json:"status"`
	// Degraded is true when at least one passive source failed during the
	// run (derived from its collector runs). Such a snapshot under-reports.
	Degraded bool `json:"degraded"`
}

// ProbeState records what the active stages did with an asset.
type ProbeState string

const (
	ProbeAlive ProbeState = "alive" // resolved and/or answered HTTP
	ProbeDead  ProbeState = "dead"  // in scope, but did not resolve or answer
	// ProbeSkipped means the asset was discovered passively but is outside
	// scope.yaml, so no active request was ever sent to it.
	ProbeSkipped ProbeState = "skipped_out_of_scope"
	// ProbeIPBlocked means the name is in scope and resolved, but to an
	// address the IP gate refuses (excluded, non-public, or outside cidrs
	// with strict_ip). DNS was queried; HTTP was not.
	ProbeIPBlocked ProbeState = "skipped_ip_policy"
)

// CollectorRun records how one passive source did for one domain in a
// snapshot. A failed source matters for diffs: assets only it reports would
// otherwise look "removed".
type CollectorRun struct {
	Collector string        `json:"collector"`
	Domain    string        `json:"domain"`
	Found     int           `json:"found"`
	Error     string        `json:"error,omitempty"`
	Elapsed   time.Duration `json:"elapsed"`
}

// Discovery is what a collector emits: a candidate asset and who found it.
type Discovery struct {
	Kind   AssetKind
	Value  string
	Source string
}

// DNSResult holds resolved records for a host.
type DNSResult struct {
	// Status is the DNS response code (NOERROR, NXDOMAIN, ...). A CNAME
	// with NXDOMAIN is a classic dangling-record / takeover signal.
	Status string   `json:"status,omitempty"`
	A      []string `json:"a,omitempty"`
	AAAA   []string `json:"aaaa,omitempty"`
	CNAME  []string `json:"cname,omitempty"`
}

// Addrs parses A and AAAA records, skipping anything malformed.
// A method on a pointer receiver treats a nil *DNSResult as "no records"
// instead of panicking, so callers don't need a nil check.
func (r *DNSResult) Addrs() []netip.Addr {
	if r == nil {
		return nil
	}
	out := make([]netip.Addr, 0, len(r.A)+len(r.AAAA))
	for _, s := range slices.Concat(r.A, r.AAAA) {
		if a, err := netip.ParseAddr(s); err == nil {
			out = append(out, a.Unmap())
		}
	}
	return out
}

// HTTPResult describes one web endpoint that answered.
type HTTPResult struct {
	URL           string   `json:"url"`
	IP            string   `json:"ip"` // the address actually connected to
	StatusCode    int      `json:"status_code"`
	Location      string   `json:"location,omitempty"` // redirect target, recorded but never followed
	Title         string   `json:"title,omitempty"`
	WebServer     string   `json:"web_server,omitempty"`
	Tech          []string `json:"tech,omitempty"`
	ContentLength int      `json:"content_length"`
}

// Observation is the state of one Asset within one Snapshot.
type Observation struct {
	SnapshotID int64        `json:"snapshot_id"`
	Asset      Asset        `json:"asset"`
	InScope    bool         `json:"in_scope"`
	ProbeState ProbeState   `json:"probe_state"`
	Sources    []string     `json:"sources"`
	DNS        *DNSResult   `json:"dns,omitempty"` // nil: not resolved (or not allowed to)
	HTTP       []HTTPResult `json:"http,omitempty"`
}
