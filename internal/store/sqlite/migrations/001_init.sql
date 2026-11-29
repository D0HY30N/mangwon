-- One row per scan run.
CREATE TABLE snapshots (
    id          INTEGER PRIMARY KEY,
    scope_name  TEXT    NOT NULL,
    scope_hash  TEXT    NOT NULL,
    started_at  TEXT    NOT NULL,          -- RFC 3339, UTC: sorts correctly as text
    finished_at TEXT,                      -- NULL while running
    status      TEXT    NOT NULL CHECK (status IN ('running', 'completed', 'failed'))
);
CREATE INDEX snapshots_by_scope ON snapshots (scope_name, status, id);

-- Long-lived asset identities, shared by every snapshot that saw them.
CREATE TABLE assets (
    id         INTEGER PRIMARY KEY,
    kind       TEXT NOT NULL,
    value      TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen  TEXT NOT NULL,
    UNIQUE (kind, value)
);

-- Discovery source names (crtsh, subfinder:alienvault, ...).
CREATE TABLE sources (
    id   INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE
);

-- What one snapshot saw about one asset. DNS and HTTP results are JSON:
-- they are always read whole, and SQLite's json_extract() can still query
-- them, e.g. WHERE json_extract(http, '$[0].status_code') = 200.
CREATE TABLE observations (
    snapshot_id INTEGER NOT NULL REFERENCES snapshots (id) ON DELETE CASCADE,
    asset_id    INTEGER NOT NULL REFERENCES assets (id),
    in_scope    INTEGER NOT NULL CHECK (in_scope IN (0, 1)),
    probe_state TEXT    NOT NULL CHECK (probe_state IN ('alive', 'dead', 'skipped_out_of_scope', 'skipped_ip_policy')),
    dns         TEXT,
    http        TEXT,
    PRIMARY KEY (snapshot_id, asset_id)
);

-- Many-to-many: which sources reported an asset in a snapshot.
CREATE TABLE observation_sources (
    snapshot_id INTEGER NOT NULL,
    asset_id    INTEGER NOT NULL,
    source_id   INTEGER NOT NULL REFERENCES sources (id),
    PRIMARY KEY (snapshot_id, asset_id, source_id),
    FOREIGN KEY (snapshot_id, asset_id) REFERENCES observations (snapshot_id, asset_id) ON DELETE CASCADE
);

-- How each passive source did per domain, so a diff can tell "asset gone"
-- from "the only source that reported it failed this time".
CREATE TABLE collector_runs (
    snapshot_id INTEGER NOT NULL REFERENCES snapshots (id) ON DELETE CASCADE,
    collector   TEXT    NOT NULL,
    domain      TEXT    NOT NULL,
    found       INTEGER NOT NULL,
    error       TEXT,                      -- NULL on success
    elapsed_ms  INTEGER NOT NULL,
    PRIMARY KEY (snapshot_id, collector, domain)
);
