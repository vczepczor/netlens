-- M3: open ports and identified services per host.

CREATE TABLE services (
    id            INTEGER PRIMARY KEY,
    host_id       INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    port          INTEGER NOT NULL,
    protocol      TEXT    NOT NULL,              -- 'tcp'
    name          TEXT,
    product       TEXT,
    version       TEXT,
    confidence    TEXT    NOT NULL,              -- 'low' | 'medium' | 'high'
    rule          TEXT,
    banner        TEXT,
    http_json     TEXT,                          -- HttpInfo as JSON
    tls_json      TEXT,                          -- TlsInfo as JSON
    first_seen_ms INTEGER NOT NULL,
    last_seen_ms  INTEGER NOT NULL,
    UNIQUE (host_id, port, protocol)
);

-- Which services a scan found open.
CREATE TABLE scan_services (
    scan_id    INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    service_id INTEGER NOT NULL REFERENCES services(id) ON DELETE CASCADE,
    ip         TEXT    NOT NULL,
    rtt_ms     REAL,
    PRIMARY KEY (scan_id, service_id)
);

CREATE INDEX idx_services_host ON services(host_id);
CREATE INDEX idx_hosts_ip ON hosts(ip);
