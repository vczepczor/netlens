-- Router UPnP check: port mappings the router reported (read-only check).

CREATE TABLE upnp_checks (
    scan_id     INTEGER PRIMARY KEY REFERENCES scans(id) ON DELETE CASCADE,
    result_json TEXT    NOT NULL,   -- RouterUpnp as JSON (mappings with is_new)
    checked_ms  INTEGER NOT NULL
);
