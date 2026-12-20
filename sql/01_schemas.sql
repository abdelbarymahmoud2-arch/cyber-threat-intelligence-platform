-- ---------------------------------------------------------------------------
-- Medallion schemas + bronze bookkeeping
-- bronze : raw payloads exactly as they arrived, plus one row per ingest run
-- silver : cleaned, typed, de-duplicated entities
-- gold   : dimensional model (galaxy schema) + alert log
-- ---------------------------------------------------------------------------

CREATE SCHEMA IF NOT EXISTS bronze;
CREATE SCHEMA IF NOT EXISTS silver;
CREATE SCHEMA IF NOT EXISTS gold;

CREATE TABLE IF NOT EXISTS bronze.ingest_run (
    run_id          TEXT PRIMARY KEY,
    source          TEXT        NOT NULL,
    started_at      TIMESTAMPTZ NOT NULL,
    finished_at     TIMESTAMPTZ,
    status          TEXT        NOT NULL,          -- running | success | failed
    record_count    INTEGER,
    payload_path    TEXT,                          -- archived copy under CTI_DATA_DIR/bronze
    payload_sha256  TEXT,
    error           TEXT
);

-- The raw JSON of every pull, kept so silver can always be rebuilt from bronze.
CREATE TABLE IF NOT EXISTS bronze.raw_payload (
    run_id    TEXT  NOT NULL REFERENCES bronze.ingest_run (run_id) ON DELETE CASCADE,
    source    TEXT  NOT NULL,
    payload   JSONB NOT NULL,
    PRIMARY KEY (run_id)
);

CREATE INDEX IF NOT EXISTS ix_ingest_run_source_started
    ON bronze.ingest_run (source, started_at DESC);
