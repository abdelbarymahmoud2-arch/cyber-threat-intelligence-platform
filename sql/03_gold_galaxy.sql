-- ---------------------------------------------------------------------------
-- Gold: galaxy schema.
--
-- Four shared dimensions (date, vulnerability, asset, product) and three
-- fact tables at three different grains:
--
--   fact_vulnerability_daily  one row per (day, CVE)          - threat side
--   fact_cve_asset_exposure   one row per (day, CVE, asset)   - exposure side
--   fact_asset_posture        one row per (day, asset)        - roll-up side
--
-- Facts are keyed by integer surrogate keys; the natural keys (cve_id,
-- asset_id, vendor+product, the calendar date) stay unique in the dimensions
-- so a re-run of the same snapshot updates rather than duplicates.
-- ---------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS gold.dim_date (
    date_key   INTEGER PRIMARY KEY,             -- yyyymmdd
    full_date  DATE    NOT NULL UNIQUE,
    year       INTEGER NOT NULL,
    quarter    INTEGER NOT NULL,
    month      INTEGER NOT NULL,
    day        INTEGER NOT NULL,
    iso_week   INTEGER NOT NULL,
    day_name   TEXT    NOT NULL,
    is_weekend BOOLEAN NOT NULL
);

CREATE TABLE IF NOT EXISTS gold.dim_vulnerability (
    vuln_key          INTEGER PRIMARY KEY,
    cve_id            TEXT NOT NULL UNIQUE,
    published_date_key INTEGER REFERENCES gold.dim_date (date_key),
    severity          TEXT,
    cvss_base_score   NUMERIC(4, 1),
    cwe_ids           TEXT[],
    is_kev            BOOLEAN NOT NULL DEFAULT FALSE,
    kev_date_added    DATE,
    description       TEXT
);

CREATE TABLE IF NOT EXISTS gold.dim_asset (
    asset_key       INTEGER PRIMARY KEY,
    asset_id        TEXT NOT NULL UNIQUE,
    hostname        TEXT,
    environment     TEXT,
    internet_facing BOOLEAN NOT NULL DEFAULT FALSE,
    criticality     TEXT,
    owner           TEXT
);

CREATE TABLE IF NOT EXISTS gold.dim_product (
    product_key INTEGER PRIMARY KEY,
    vendor      TEXT NOT NULL,
    product     TEXT NOT NULL,
    UNIQUE (vendor, product)
);

CREATE TABLE IF NOT EXISTS gold.fact_vulnerability_daily (
    snapshot_date_key INTEGER NOT NULL REFERENCES gold.dim_date (date_key),
    vuln_key          INTEGER NOT NULL REFERENCES gold.dim_vulnerability (vuln_key),
    epss              NUMERIC(6, 5),
    epss_percentile   NUMERIC(6, 5),
    is_kev            BOOLEAN NOT NULL DEFAULT FALSE,
    risk_score        NUMERIC(5, 2) NOT NULL,
    risk_band         TEXT NOT NULL,
    alert_flagged     BOOLEAN NOT NULL DEFAULT FALSE,
    PRIMARY KEY (snapshot_date_key, vuln_key)
);

CREATE TABLE IF NOT EXISTS gold.fact_cve_asset_exposure (
    snapshot_date_key INTEGER NOT NULL REFERENCES gold.dim_date (date_key),
    vuln_key          INTEGER NOT NULL REFERENCES gold.dim_vulnerability (vuln_key),
    asset_key         INTEGER NOT NULL REFERENCES gold.dim_asset (asset_key),
    product_key       INTEGER REFERENCES gold.dim_product (product_key),
    matched_version   TEXT,
    exposure_score    NUMERIC(4, 1) NOT NULL,
    risk_score        NUMERIC(5, 2) NOT NULL,
    risk_band         TEXT NOT NULL,
    alert_flagged     BOOLEAN NOT NULL DEFAULT FALSE,
    PRIMARY KEY (snapshot_date_key, vuln_key, asset_key)
);

CREATE TABLE IF NOT EXISTS gold.fact_asset_posture (
    snapshot_date_key INTEGER NOT NULL REFERENCES gold.dim_date (date_key),
    asset_key         INTEGER NOT NULL REFERENCES gold.dim_asset (asset_key),
    matched_cves      INTEGER NOT NULL DEFAULT 0,
    critical_cves     INTEGER NOT NULL DEFAULT 0,
    high_cves         INTEGER NOT NULL DEFAULT 0,
    kev_cves          INTEGER NOT NULL DEFAULT 0,
    avg_risk          NUMERIC(5, 2),
    max_risk          NUMERIC(5, 2),
    PRIMARY KEY (snapshot_date_key, asset_key)
);

-- One row per alert actually sent (or skipped in dry-run), unique per day,
-- CVE, asset and channel so a repeated run cannot re-alert the same thing.
-- asset_id uses '' for CVE-level alerts that are not tied to an asset.
CREATE TABLE IF NOT EXISTS gold.alert (
    alert_id      BIGSERIAL PRIMARY KEY,
    snapshot_date DATE    NOT NULL,
    cve_id        TEXT    NOT NULL,
    asset_id      TEXT    NOT NULL DEFAULT '',
    risk_score    NUMERIC(5, 2) NOT NULL,
    risk_band     TEXT    NOT NULL,
    channel       TEXT    NOT NULL,             -- telegram | email | dry-run
    status        TEXT    NOT NULL,             -- sent | failed | skipped
    detail        TEXT,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (snapshot_date, cve_id, asset_id, channel)
);

CREATE INDEX IF NOT EXISTS ix_fact_vuln_risk ON gold.fact_vulnerability_daily (risk_score DESC);
CREATE INDEX IF NOT EXISTS ix_fact_exposure_risk ON gold.fact_cve_asset_exposure (risk_score DESC);
CREATE INDEX IF NOT EXISTS ix_alert_created ON gold.alert (created_at DESC);
