// Package sqlite implements store.Store on SQLite through modernc.org/sqlite,
// a pure-Go translation of SQLite: no cgo, so `GOOS=windows go build` works
// from any machine.
package sqlite

import (
	"context"
	"database/sql"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"slices"
	"sort"
	"time"

	_ "modernc.org/sqlite" // registers the "sqlite" driver with database/sql

	"github.com/D0HY30N/mangwon/internal/model"
	"github.com/D0HY30N/mangwon/internal/store"
)

// The SQL files are compiled into the binary, so a single executable carries
// its own schema.
//
//go:embed migrations/*.sql
var migrationFS embed.FS

const timeLayout = time.RFC3339Nano

// DB is a SQLite-backed store.Store.
type DB struct {
	db *sql.DB
}

var _ store.Store = (*DB)(nil)

// Open opens (creating if needed) the database at path and applies pending
// migrations.
func Open(ctx context.Context, path string) (*DB, error) {
	// Per-connection settings go in the DSN so every pooled connection gets
	// them; foreign_keys in particular is off by default in SQLite and is
	// set per connection, not per file.
	q := url.Values{}
	q.Add("_pragma", "busy_timeout(5000)")
	q.Add("_pragma", "foreign_keys(1)")
	q.Add("_pragma", "journal_mode(WAL)") // readers don't block the writer
	q.Set("_txlock", "immediate")         // take the write lock at BEGIN, avoiding lock-upgrade deadlocks
	db, err := sql.Open("sqlite", "file:"+path+"?"+q.Encode())
	if err != nil {
		return nil, fmt.Errorf("sqlite: open: %w", err)
	}
	// SQLite allows one writer at a time. A single connection serializes
	// access in Go instead of surfacing SQLITE_BUSY, and a CLI tool loses
	// nothing by it.
	db.SetMaxOpenConns(1)

	s := &DB{db: db}
	if err := s.migrate(ctx); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

// Close implements store.Store.
func (s *DB) Close() error { return s.db.Close() }

// migrate applies migrations/NNN_*.sql in order, tracking progress in
// SQLite's built-in user_version header field. Each file runs in its own
// transaction together with the version bump, so a failure leaves the
// database at the previous version rather than half-migrated.
func (s *DB) migrate(ctx context.Context) error {
	names, err := fs.Glob(migrationFS, "migrations/*.sql")
	if err != nil {
		return err
	}
	sort.Strings(names)

	var current int
	if err := s.db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&current); err != nil {
		return fmt.Errorf("sqlite: read schema version: %w", err)
	}
	if current > len(names) {
		return fmt.Errorf("sqlite: database schema v%d is newer than this binary (v%d)", current, len(names))
	}
	for i := current; i < len(names); i++ {
		body, err := migrationFS.ReadFile(names[i])
		if err != nil {
			return err
		}
		err = s.inTx(ctx, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, string(body)); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d", i+1))
			return err
		})
		if err != nil {
			return fmt.Errorf("sqlite: migration %s: %w", names[i], err)
		}
	}
	return nil
}

// inTx runs fn in a transaction, committing on success and rolling back on
// error or panic.
func (s *DB) inTx(ctx context.Context, fn func(*sql.Tx) error) (err error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() {
		if p := recover(); p != nil {
			tx.Rollback()
			panic(p)
		}
		if err != nil {
			tx.Rollback() // the named result lets this deferred func see fn's error
		}
	}()
	if err = fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

func ts(t time.Time) string { return t.UTC().Format(timeLayout) }

func parseTS(s string) (time.Time, error) { return time.Parse(timeLayout, s) }

// CreateSnapshot implements store.Store.
func (s *DB) CreateSnapshot(ctx context.Context, scopeName, scopeHash string, startedAt time.Time) (model.Snapshot, error) {
	startedAt = startedAt.UTC()
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO snapshots (scope_name, scope_hash, started_at, status) VALUES (?, ?, ?, ?)`,
		scopeName, scopeHash, ts(startedAt), model.SnapshotRunning)
	if err != nil {
		return model.Snapshot{}, fmt.Errorf("sqlite: create snapshot: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return model.Snapshot{}, err
	}
	return model.Snapshot{ID: id, ScopeName: scopeName, ScopeHash: scopeHash, StartedAt: startedAt, Status: model.SnapshotRunning}, nil
}

// FinishSnapshot implements store.Store. Only a running snapshot can be
// finished, so a completed baseline can never be flipped to failed later.
func (s *DB) FinishSnapshot(ctx context.Context, id int64, status model.SnapshotStatus, finishedAt time.Time) error {
	if status != model.SnapshotCompleted && status != model.SnapshotFailed {
		return fmt.Errorf("sqlite: finish snapshot: invalid final status %q", status)
	}
	res, err := s.db.ExecContext(ctx,
		`UPDATE snapshots SET status = ?, finished_at = ? WHERE id = ? AND status = 'running'`,
		status, ts(finishedAt), id)
	if err != nil {
		return fmt.Errorf("sqlite: finish snapshot: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("sqlite: finish snapshot %d: %w (or not running)", id, store.ErrNotFound)
	}
	return nil
}

// SaveObservations implements store.Store.
func (s *DB) SaveObservations(ctx context.Context, snap model.Snapshot, obs []model.Observation) error {
	seen := ts(snap.StartedAt)
	return s.inTx(ctx, func(tx *sql.Tx) error {
		// Prepared once, executed per row: SQLite parses each statement once.
		upsertAsset, err := tx.PrepareContext(ctx, `
			INSERT INTO assets (kind, value, first_seen, last_seen) VALUES (?, ?, ?, ?)
			ON CONFLICT (kind, value) DO UPDATE SET
				first_seen = min(first_seen, excluded.first_seen),
				last_seen  = max(last_seen, excluded.last_seen)
			RETURNING id`)
		if err != nil {
			return err
		}
		defer upsertAsset.Close()
		// DO UPDATE (not DO NOTHING) so RETURNING yields the id of an existing row too.
		upsertSource, err := tx.PrepareContext(ctx, `
			INSERT INTO sources (name) VALUES (?)
			ON CONFLICT (name) DO UPDATE SET name = excluded.name
			RETURNING id`)
		if err != nil {
			return err
		}
		defer upsertSource.Close()
		insertObs, err := tx.PrepareContext(ctx, `
			INSERT INTO observations (snapshot_id, asset_id, in_scope, probe_state, dns, http)
			VALUES (?, ?, ?, ?, ?, ?)`)
		if err != nil {
			return err
		}
		defer insertObs.Close()
		linkSource, err := tx.PrepareContext(ctx, `
			INSERT OR IGNORE INTO observation_sources (snapshot_id, asset_id, source_id) VALUES (?, ?, ?)`)
		if err != nil {
			return err
		}
		defer linkSource.Close()

		sourceIDs := map[string]int64{}
		for _, o := range obs {
			var assetID int64
			if err := upsertAsset.QueryRowContext(ctx, o.Asset.Kind, o.Asset.Value, seen, seen).Scan(&assetID); err != nil {
				return fmt.Errorf("sqlite: asset %s: %w", o.Asset.Value, err)
			}
			dnsJSON, err := nullJSON(o.DNS, o.DNS == nil)
			if err != nil {
				return err
			}
			httpJSON, err := nullJSON(o.HTTP, len(o.HTTP) == 0)
			if err != nil {
				return err
			}
			if _, err := insertObs.ExecContext(ctx, snap.ID, assetID, o.InScope, o.ProbeState, dnsJSON, httpJSON); err != nil {
				return fmt.Errorf("sqlite: observation %s: %w", o.Asset.Value, err)
			}
			for _, name := range o.Sources {
				id, ok := sourceIDs[name]
				if !ok {
					if err := upsertSource.QueryRowContext(ctx, name).Scan(&id); err != nil {
						return fmt.Errorf("sqlite: source %s: %w", name, err)
					}
					sourceIDs[name] = id
				}
				if _, err := linkSource.ExecContext(ctx, snap.ID, assetID, id); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

// SaveCollectorRuns implements store.Store.
func (s *DB) SaveCollectorRuns(ctx context.Context, snapshotID int64, runs []model.CollectorRun) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		stmt, err := tx.PrepareContext(ctx, `
			INSERT INTO collector_runs (snapshot_id, collector, domain, found, error, elapsed_ms)
			VALUES (?, ?, ?, ?, ?, ?)`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		for _, r := range runs {
			errText := sql.NullString{String: r.Error, Valid: r.Error != ""}
			if _, err := stmt.ExecContext(ctx, snapshotID, r.Collector, r.Domain, r.Found, errText, r.Elapsed.Milliseconds()); err != nil {
				return fmt.Errorf("sqlite: collector run %s/%s: %w", r.Collector, r.Domain, err)
			}
		}
		return nil
	})
}

// CollectorRuns implements store.Store.
func (s *DB) CollectorRuns(ctx context.Context, snapshotID int64) ([]model.CollectorRun, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT collector, domain, found, error, elapsed_ms FROM collector_runs
		WHERE snapshot_id = ? ORDER BY collector, domain`, snapshotID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.CollectorRun
	for rows.Next() {
		var (
			r       model.CollectorRun
			errText sql.NullString
			ms      int64
		)
		if err := rows.Scan(&r.Collector, &r.Domain, &r.Found, &errText, &ms); err != nil {
			return nil, err
		}
		r.Error = errText.String
		r.Elapsed = time.Duration(ms) * time.Millisecond
		out = append(out, r)
	}
	return out, rows.Err()
}

// nullJSON encodes v, or returns SQL NULL when isNil.
func nullJSON(v any, isNil bool) (sql.NullString, error) {
	if isNil {
		return sql.NullString{}, nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		return sql.NullString{}, err
	}
	return sql.NullString{String: string(b), Valid: true}, nil
}

// degradedExpr is true when any passive source failed in the snapshot. It is
// derived from collector_runs rather than stored, so it can never drift from
// the runs it summarizes. The collector_runs primary key starts with
// snapshot_id, so this EXISTS is an index lookup.
const degradedExpr = `EXISTS (SELECT 1 FROM collector_runs r WHERE r.snapshot_id = snapshots.id AND r.error IS NOT NULL)`

const snapshotCols = `id, scope_name, scope_hash, started_at, finished_at, status, ` + degradedExpr

// rowScanner is satisfied by both *sql.Row and *sql.Rows.
type rowScanner interface{ Scan(dest ...any) error }

func scanSnapshot(r rowScanner) (model.Snapshot, error) {
	var (
		snap     model.Snapshot
		started  string
		finished sql.NullString
	)
	if err := r.Scan(&snap.ID, &snap.ScopeName, &snap.ScopeHash, &started, &finished, &snap.Status, &snap.Degraded); err != nil {
		return model.Snapshot{}, err
	}
	if err := fillTimes(&snap, started, finished); err != nil {
		return model.Snapshot{}, err
	}
	return snap, nil
}

func fillTimes(snap *model.Snapshot, started string, finished sql.NullString) error {
	var err error
	if snap.StartedAt, err = parseTS(started); err != nil {
		return err
	}
	if finished.Valid {
		t, err := parseTS(finished.String)
		if err != nil {
			return err
		}
		snap.FinishedAt = &t
	}
	return nil
}

func notFound(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return store.ErrNotFound
	}
	return err
}

// GetSnapshot implements store.Store.
func (s *DB) GetSnapshot(ctx context.Context, id int64) (model.Snapshot, error) {
	snap, err := scanSnapshot(s.db.QueryRowContext(ctx, `SELECT `+snapshotCols+` FROM snapshots WHERE id = ?`, id))
	return snap, notFound(err)
}

// LatestCompleted implements store.Store.
func (s *DB) LatestCompleted(ctx context.Context, scopeName string, beforeID int64) (model.Snapshot, error) {
	if beforeID <= 0 {
		beforeID = 1<<63 - 1
	}
	snap, err := scanSnapshot(s.db.QueryRowContext(ctx, `
		SELECT `+snapshotCols+` FROM snapshots
		WHERE scope_name = ? AND status = 'completed' AND id < ?
		ORDER BY id DESC LIMIT 1`, scopeName, beforeID))
	return snap, notFound(err)
}

// LatestHealthy implements store.Store: like LatestCompleted, but skips
// snapshots in which a passive source failed.
func (s *DB) LatestHealthy(ctx context.Context, scopeName string, beforeID int64) (model.Snapshot, error) {
	if beforeID <= 0 {
		beforeID = 1<<63 - 1
	}
	snap, err := scanSnapshot(s.db.QueryRowContext(ctx, `
		SELECT `+snapshotCols+` FROM snapshots
		WHERE scope_name = ? AND status = 'completed' AND id < ? AND NOT `+degradedExpr+`
		ORDER BY id DESC LIMIT 1`, scopeName, beforeID))
	return snap, notFound(err)
}

// ListSnapshots implements store.Store, newest first.
func (s *DB) ListSnapshots(ctx context.Context, scopeName string, limit int) ([]model.Snapshot, error) {
	if limit <= 0 {
		limit = 20
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT `+snapshotCols+` FROM snapshots WHERE scope_name = ? ORDER BY id DESC LIMIT ?`, scopeName, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Snapshot
	for rows.Next() {
		snap, err := scanSnapshot(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, snap)
	}
	return out, rows.Err() // rows.Err reports errors that ended iteration early
}

// Observations implements store.Store.
func (s *DB) Observations(ctx context.Context, snapshotID int64) ([]model.Observation, error) {
	return s.loadObservations(ctx, snapshotID, "", "")
}

// observation loads one asset's observation in one snapshot.
func (s *DB) observation(ctx context.Context, snapshotID int64, kind model.AssetKind, value string) (model.Observation, error) {
	obs, err := s.loadObservations(ctx, snapshotID, kind, value)
	if err != nil {
		return model.Observation{}, err
	}
	if len(obs) == 0 {
		return model.Observation{}, store.ErrNotFound
	}
	return obs[0], nil
}

// loadObservations loads a snapshot's observations, or only those of one
// asset when kind is non-empty. The filter is a bound parameter, never
// concatenated into the SQL.
func (s *DB) loadObservations(ctx context.Context, snapshotID int64, kind model.AssetKind, value string) ([]model.Observation, error) {
	sources, err := s.sourcesBySnapshot(ctx, snapshotID)
	if err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT a.id, a.kind, a.value, a.first_seen, a.last_seen, o.in_scope, o.probe_state, o.dns, o.http
		FROM observations o JOIN assets a ON a.id = o.asset_id
		WHERE o.snapshot_id = ? AND (? = '' OR (a.kind = ? AND a.value = ?))
		ORDER BY a.kind, a.value`, snapshotID, kind, kind, value)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []model.Observation
	for rows.Next() {
		var (
			o                 model.Observation
			first, last       string
			dnsJSON, httpJSON sql.NullString
		)
		if err := rows.Scan(&o.Asset.ID, &o.Asset.Kind, &o.Asset.Value, &first, &last,
			&o.InScope, &o.ProbeState, &dnsJSON, &httpJSON); err != nil {
			return nil, err
		}
		if o.Asset.FirstSeen, err = parseTS(first); err != nil {
			return nil, err
		}
		if o.Asset.LastSeen, err = parseTS(last); err != nil {
			return nil, err
		}
		if dnsJSON.Valid {
			o.DNS = &model.DNSResult{}
			if err := json.Unmarshal([]byte(dnsJSON.String), o.DNS); err != nil {
				return nil, fmt.Errorf("sqlite: dns of %s: %w", o.Asset.Value, err)
			}
		}
		if httpJSON.Valid {
			if err := json.Unmarshal([]byte(httpJSON.String), &o.HTTP); err != nil {
				return nil, fmt.Errorf("sqlite: http of %s: %w", o.Asset.Value, err)
			}
		}
		o.SnapshotID = snapshotID
		o.Sources = sources[o.Asset.ID]
		out = append(out, o)
	}
	return out, rows.Err()
}

func (s *DB) sourcesBySnapshot(ctx context.Context, snapshotID int64) (map[int64][]string, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT os.asset_id, src.name
		FROM observation_sources os JOIN sources src ON src.id = os.source_id
		WHERE os.snapshot_id = ?`, snapshotID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64][]string{}
	for rows.Next() {
		var id int64
		var name string
		if err := rows.Scan(&id, &name); err != nil {
			return nil, err
		}
		out[id] = append(out[id], name)
	}
	for id := range out {
		slices.Sort(out[id])
	}
	return out, rows.Err()
}

// Scopes implements store.Store.
func (s *DB) Scopes(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT scope_name FROM snapshots ORDER BY scope_name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		out = append(out, name)
	}
	return out, rows.Err()
}

// Trend implements store.Store. The counts are aggregated in SQL in one
// pass; json_array_length counts web endpoints inside the JSON column.
func (s *DB) Trend(ctx context.Context, scopeName string, limit int) ([]store.SnapshotCounts, error) {
	if limit <= 0 {
		limit = 30
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT `+snapshotCols+`,
			count(o.asset_id),
			coalesce(sum(o.in_scope), 0),
			coalesce(sum(o.probe_state = 'alive'), 0),
			coalesce(sum(o.in_scope = 0), 0),
			coalesce(sum(o.probe_state = 'skipped_ip_policy'), 0),
			coalesce(sum(json_array_length(coalesce(o.http, '[]'))), 0)
		FROM snapshots
		LEFT JOIN observations o ON o.snapshot_id = snapshots.id
		WHERE scope_name = ? AND status = 'completed'
		GROUP BY snapshots.id
		ORDER BY snapshots.id DESC
		LIMIT ?`, scopeName, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.SnapshotCounts
	for rows.Next() {
		var (
			c        store.SnapshotCounts
			started  string
			finished sql.NullString
		)
		if err := rows.Scan(&c.Snapshot.ID, &c.Snapshot.ScopeName, &c.Snapshot.ScopeHash, &started, &finished,
			&c.Snapshot.Status, &c.Snapshot.Degraded, &c.Total, &c.InScope, &c.Alive, &c.OutOfScope, &c.IPBlocked, &c.WebServices); err != nil {
			return nil, err
		}
		if err := fillTimes(&c.Snapshot, started, finished); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// AssetHistory implements store.Store.
func (s *DB) AssetHistory(ctx context.Context, scopeName string, kind model.AssetKind, value string) ([]store.HistoryEntry, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT snapshots.id
		FROM observations o
		JOIN assets a ON a.id = o.asset_id
		JOIN snapshots ON snapshots.id = o.snapshot_id
		WHERE snapshots.scope_name = ? AND snapshots.status = 'completed' AND a.kind = ? AND a.value = ?
		ORDER BY snapshots.id`, scopeName, kind, value)
	if err != nil {
		return nil, err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// Reuse the regular loaders so DNS/HTTP JSON and sources decode exactly
	// as everywhere else. One query per snapshot is fine at dashboard scale.
	out := make([]store.HistoryEntry, 0, len(ids))
	for _, id := range ids {
		snap, err := s.GetSnapshot(ctx, id)
		if err != nil {
			return nil, err
		}
		o, err := s.observation(ctx, id, kind, value)
		if err != nil {
			return nil, err
		}
		out = append(out, store.HistoryEntry{Snapshot: snap, Observation: o})
	}
	return out, nil
}
