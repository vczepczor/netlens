-- M4: security findings. One row per (rule, host, port); later scans update
-- the row so that the user's decision (confirmed / ignored) is kept.

CREATE TABLE findings (
    id            INTEGER PRIMARY KEY,
    rule_id       TEXT    NOT NULL,
    host_id       INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    ip            TEXT    NOT NULL,               -- address when last seen
    port          INTEGER NOT NULL DEFAULT -1,    -- -1 = host-level finding
    protocol      TEXT    NOT NULL DEFAULT '',
    severity      TEXT    NOT NULL,               -- info | low | medium | high | critical
    confidence    TEXT    NOT NULL,               -- low | medium | high
    evidence_json TEXT    NOT NULL,               -- [Evidence]
    cve_json      TEXT    NOT NULL DEFAULT '[]',  -- [CVE id]
    kev           INTEGER NOT NULL DEFAULT 0,
    status        TEXT    NOT NULL,               -- new | confirmed | ignored | resolved
    first_seen_ms INTEGER NOT NULL,
    last_seen_ms  INTEGER NOT NULL,
    status_ms     INTEGER NOT NULL,               -- last status change
    UNIQUE (rule_id, host_id, port, protocol)
);

-- Which findings a scan observed (basis for scan diffs in M5).
CREATE TABLE scan_findings (
    scan_id    INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    finding_id INTEGER NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    PRIMARY KEY (scan_id, finding_id)
);

CREATE INDEX idx_findings_host ON findings(host_id);
CREATE INDEX idx_findings_status ON findings(status);
