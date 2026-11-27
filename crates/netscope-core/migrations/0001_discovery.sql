-- M2: scans, discovered hosts and the audit log.
-- Timestamps are Unix time in milliseconds (UTC).

CREATE TABLE scans (
    id             INTEGER PRIMARY KEY,
    kind           TEXT    NOT NULL,            -- 'discovery'
    target         TEXT    NOT NULL,            -- e.g. '192.168.1.0/24'
    privilege_mode TEXT    NOT NULL,            -- 'standard' | 'extended'
    options        TEXT    NOT NULL,            -- JSON
    started_ms     INTEGER NOT NULL,
    finished_ms    INTEGER,
    status         TEXT    NOT NULL             -- 'running' | 'completed' | 'cancelled' | 'failed'
);

-- One row per device; identity is 'mac:<mac>' when the MAC is known, else 'ip:<ip>'.
CREATE TABLE hosts (
    id          INTEGER PRIMARY KEY,
    identity    TEXT    NOT NULL UNIQUE,
    ip          TEXT    NOT NULL,
    mac         TEXT,
    vendor      TEXT,
    random_mac  INTEGER NOT NULL DEFAULT 0,
    first_seen_ms INTEGER NOT NULL,
    last_seen_ms  INTEGER NOT NULL
);

CREATE TABLE host_names (
    host_id INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    name    TEXT    NOT NULL,
    source  TEXT    NOT NULL,
    PRIMARY KEY (host_id, name, source)
);

CREATE TABLE host_services (
    host_id INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    source  TEXT    NOT NULL,
    name    TEXT    NOT NULL,
    detail  TEXT,
    PRIMARY KEY (host_id, source, name)
);

-- What a scan saw: the host's address, latency and the sources that found it.
CREATE TABLE scan_hosts (
    scan_id    INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    host_id    INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    ip         TEXT    NOT NULL,
    latency_ms REAL,
    sources    TEXT    NOT NULL,                -- comma separated
    PRIMARY KEY (scan_id, host_id)
);

-- Security-relevant user decisions, e.g. confirming authorization to scan public addresses.
CREATE TABLE audit_log (
    id      INTEGER PRIMARY KEY,
    at_ms   INTEGER NOT NULL,
    action  TEXT    NOT NULL,
    target  TEXT    NOT NULL,
    details TEXT
);

CREATE INDEX idx_scans_kind_started ON scans(kind, started_ms DESC);
CREATE INDEX idx_scan_hosts_host ON scan_hosts(host_id);
