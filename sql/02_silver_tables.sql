-- ---------------------------------------------------------------------------
-- Silver: one table per source entity, typed and de-duplicated.
-- Natural keys are the conflict targets, so a re-run updates instead of
-- duplicating rows.
-- ---------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS silver.cve (
    cve_id            TEXT PRIMARY KEY,
    published_at      TIMESTAMPTZ,
    last_modified_at  TIMESTAMPTZ,
    vuln_status       TEXT,
    source_identifier TEXT,
    description       TEXT,
    cvss_version      TEXT,
    cvss_base_score   NUMERIC(4, 1),
    cvss_severity     TEXT,
    cvss_vector       TEXT,
    cwe_ids           TEXT[],
    loaded_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS silver.cve_cpe (
    cve_id              TEXT NOT NULL,
    criteria            TEXT NOT NULL,
    vendor              TEXT,
    product             TEXT,
    version_start_incl  TEXT,
    version_start_excl  TEXT,
    version_end_incl    TEXT,
    version_end_excl    TEXT,
    vulnerable          BOOLEAN NOT NULL DEFAULT TRUE,
    PRIMARY KEY (cve_id, criteria)
);

CREATE TABLE IF NOT EXISTS silver.kev (
    cve_id                        TEXT PRIMARY KEY,
    vendor_project                TEXT,
    product                       TEXT,
    vulnerability_name            TEXT,
    date_added                    DATE,
    short_description             TEXT,
    required_action               TEXT,
    due_date                      DATE,
    known_ransomware_campaign_use BOOLEAN,
    cwes                          TEXT[],
    loaded_at                     TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS silver.epss (
    cve_id        TEXT NOT NULL,
    score_date    DATE NOT NULL,
    epss          NUMERIC(6, 5),
    percentile    NUMERIC(6, 5),
    model_version TEXT,
    PRIMARY KEY (cve_id, score_date)
);

CREATE TABLE IF NOT EXISTS silver.asset (
    asset_id          TEXT PRIMARY KEY,
    hostname          TEXT,
    ip_address        INET,
    operating_system  TEXT,
    environment       TEXT,
    internet_facing   BOOLEAN NOT NULL DEFAULT FALSE,
    owner             TEXT,
    criticality       TEXT,
    loaded_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS silver.asset_software (
    asset_id TEXT NOT NULL,
    vendor   TEXT NOT NULL,
    product  TEXT NOT NULL,
    version  TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (asset_id, vendor, product, version)
);

CREATE INDEX IF NOT EXISTS ix_cve_cpe_product ON silver.cve_cpe (vendor, product);
CREATE INDEX IF NOT EXISTS ix_asset_software_product ON silver.asset_software (vendor, product);
