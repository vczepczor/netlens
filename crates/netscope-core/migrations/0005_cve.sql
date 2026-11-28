-- M4: offline cache of vulnerability data (NVD CVE API 2.0, CISA KEV).

-- One CVE as returned by NVD (CveRecord as JSON, without KEV data).
CREATE TABLE cve_records (
    cve_id      TEXT    PRIMARY KEY,
    score       REAL,                        -- highest CVSS base score
    record_json TEXT    NOT NULL,
    nvd_kev     INTEGER NOT NULL DEFAULT 0,  -- NVD's own cisaExploitAdd flag
    updated_ms  INTEGER NOT NULL
);

-- Result of one NVD query (a CPE name) → CVE ids.
CREATE TABLE cve_queries (
    cpe          TEXT    PRIMARY KEY,
    cve_ids_json TEXT    NOT NULL,
    fetched_ms   INTEGER NOT NULL
);

-- CISA Known Exploited Vulnerabilities catalog (CC0), replaced on refresh.
CREATE TABLE kev_catalog (
    cve_id             TEXT    PRIMARY KEY,
    vendor_project     TEXT    NOT NULL,
    product            TEXT    NOT NULL,
    name               TEXT    NOT NULL,
    date_added         TEXT    NOT NULL,
    due_date           TEXT,
    ransomware         INTEGER NOT NULL DEFAULT 0,
    required_action    TEXT    NOT NULL,
    short_description  TEXT    NOT NULL
);

-- Small key/value state: KEV version, last update times, last error.
CREATE TABLE security_meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
