-- Version of a cached NVD answer (2 = CVSS vectors stored).
ALTER TABLE cve_queries ADD COLUMN format INTEGER NOT NULL DEFAULT 1;
