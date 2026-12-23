-- M10: scheduled port scans may also ask the known UDP services.
ALTER TABLE schedules ADD COLUMN udp INTEGER NOT NULL DEFAULT 0;
