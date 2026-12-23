-- M10: opt-in invasive checks. A row means "switched on by the user"; no
-- row means off (the default). Kept here and not in settings.json, which the
-- web view can write directly: this table changes only together with an
-- audit log entry.
CREATE TABLE invasive_checks (
    name       TEXT    PRIMARY KEY,
    enabled_ms INTEGER NOT NULL
);
