-- M7: coarse OS family from the SYN-ACK of a SYN scan (latest per address).

CREATE TABLE host_os (
    ip         TEXT    PRIMARY KEY,
    guess_json TEXT    NOT NULL,   -- OsGuess as JSON (family, evidence)
    scan_id    INTEGER NOT NULL,   -- SYN scan that produced it
    seen_ms    INTEGER NOT NULL
);
