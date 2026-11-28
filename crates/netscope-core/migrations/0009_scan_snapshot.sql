-- M5: what a scan saw at the time, so two scans can be compared later.

-- Service identification as seen by this scan (`services` keeps only the
-- latest state). `snapshot = 0` marks rows saved before this migration.
ALTER TABLE scan_services ADD COLUMN name TEXT;
ALTER TABLE scan_services ADD COLUMN product TEXT;
ALTER TABLE scan_services ADD COLUMN version TEXT;
ALTER TABLE scan_services ADD COLUMN snapshot INTEGER NOT NULL DEFAULT 0;

-- What a finished port scan fully covered (probed hosts, port ranges,
-- whether findings were evaluated) as JSON. NULL = unknown (older,
-- cancelled or failed scans): nothing can be reported as gone.
ALTER TABLE scans ADD COLUMN coverage_json TEXT;
