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

	Close() error
}
