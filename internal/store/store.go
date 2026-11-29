// Package store persists snapshots. The pipeline, diff and report code
// depend only on the Store interface, so the backend (SQLite today) can be
// swapped without touching them.
package store

import (
	"context"
	"errors"
	"time"

	"github.com/D0HY30N/mangwon/internal/model"
)

// SnapshotCounts summarizes one snapshot for trend charts.
type SnapshotCounts struct {
	Snapshot    model.Snapshot `json:"snapshot"`
	Total       int            `json:"total"`
	InScope     int            `json:"in_scope"`
	Alive       int            `json:"alive"`
	OutOfScope  int            `json:"out_of_scope"`
	IPBlocked   int            `json:"ip_blocked"`
	WebServices int            `json:"web_services"`
}

// HistoryEntry is one snapshot's view of an asset.
type HistoryEntry struct {
	Snapshot    model.Snapshot    `json:"snapshot"`
	Observation model.Observation `json:"observation"`
}

// ErrNotFound is returned when a requested snapshot does not exist.
var ErrNotFound = errors.New("store: not found")

// Store is the persistence boundary.
//
// A snapshot's life: CreateSnapshot (running) -> SaveObservations, possibly
// in several batches -> FinishSnapshot (completed or failed). Only completed
// snapshots are ever used as a diff baseline; an interrupted scan would
// otherwise make every asset it never reached look "removed".
type Store interface {
	CreateSnapshot(ctx context.Context, scopeName, scopeHash string, startedAt time.Time) (model.Snapshot, error)
	// SaveObservations stores a batch atomically: either every observation
	// in it is saved, or none is.
	SaveObservations(ctx context.Context, snap model.Snapshot, obs []model.Observation) error
	FinishSnapshot(ctx context.Context, id int64, status model.SnapshotStatus, finishedAt time.Time) error
	SaveCollectorRuns(ctx context.Context, snapshotID int64, runs []model.CollectorRun) error
	CollectorRuns(ctx context.Context, snapshotID int64) ([]model.CollectorRun, error)

	GetSnapshot(ctx context.Context, id int64) (model.Snapshot, error)
	// LatestCompleted returns the newest completed snapshot of a scope with
	// an ID below beforeID (pass 0 for no upper bound).
	LatestCompleted(ctx context.Context, scopeName string, beforeID int64) (model.Snapshot, error)
	// LatestHealthy is LatestCompleted restricted to snapshots in which every
	// passive source succeeded: the preferred diff baseline, because a run
	// with a failed source under-reports and makes the next run look like
	// everything it missed was "added".
	LatestHealthy(ctx context.Context, scopeName string, beforeID int64) (model.Snapshot, error)
	ListSnapshots(ctx context.Context, scopeName string, limit int) ([]model.Snapshot, error)
	// Observations returns a snapshot's observations sorted by kind, value.
	Observations(ctx context.Context, snapshotID int64) ([]model.Observation, error)

	// Scopes lists every scope name with at least one snapshot, sorted.
	Scopes(ctx context.Context) ([]string, error)
	// Trend returns per-snapshot counts for a scope's completed snapshots,
	// newest first, for charts.
	Trend(ctx context.Context, scopeName string, limit int) ([]SnapshotCounts, error)
	// AssetHistory returns every observation of one asset across a scope's
	// completed snapshots, oldest first.
	AssetHistory(ctx context.Context, scopeName string, kind model.AssetKind, value string) ([]HistoryEntry, error)

	Close() error
}
