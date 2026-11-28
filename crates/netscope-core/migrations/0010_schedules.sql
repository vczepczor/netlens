-- M5: scheduled scans.

CREATE TABLE schedules (
    id            INTEGER PRIMARY KEY,
    name          TEXT    NOT NULL,
    target        TEXT    NOT NULL,              -- local range, e.g. '192.168.1.0/24'
    kind          TEXT    NOT NULL,              -- 'discovery' | 'discoveryAndPorts'
    ports_json    TEXT    NOT NULL,              -- PortProfile as JSON
    rule_json     TEXT    NOT NULL,              -- ScheduleRule as JSON
    enabled       INTEGER NOT NULL DEFAULT 1,
    created_ms    INTEGER NOT NULL,
    next_run_ms   INTEGER,                       -- NULL when disabled
    last_run_ms   INTEGER,
    last_status   TEXT,                          -- running | completed | cancelled | failed
    last_scan_id  INTEGER,                       -- newest scan of the last run
    last_error_code    TEXT,
    last_error_message TEXT
);

CREATE INDEX idx_schedules_due ON schedules(enabled, next_run_ms);
