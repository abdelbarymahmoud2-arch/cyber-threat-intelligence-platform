-- ---------------------------------------------------------------------------
-- Analytical views the dashboard and Power BI read. Kept in SQL so the same
-- definitions serve both tools.
-- ---------------------------------------------------------------------------

-- Highest-risk vulnerabilities for the latest snapshot, with their exploit
-- signals in one row.
CREATE OR REPLACE VIEW gold.v_top_risks AS
SELECT
    d.full_date                            AS snapshot_date,
    v.cve_id,
    v.severity,
    v.cvss_base_score,
    f.is_kev,
    f.epss,
    f.epss_percentile,
    f.risk_score,
    f.risk_band,
    (SELECT count(*) FROM gold.fact_cve_asset_exposure e
      WHERE e.snapshot_date_key = f.snapshot_date_key
        AND e.vuln_key = f.vuln_key)       AS affected_assets
FROM gold.fact_vulnerability_daily f
JOIN gold.dim_vulnerability v ON v.vuln_key = f.vuln_key
JOIN gold.dim_date          d ON d.date_key = f.snapshot_date_key
WHERE f.snapshot_date_key = (SELECT max(snapshot_date_key) FROM gold.fact_vulnerability_daily);

-- Per-asset posture for the latest snapshot, joined to the asset attributes.
CREATE OR REPLACE VIEW gold.v_asset_posture AS
SELECT
    d.full_date        AS snapshot_date,
    a.asset_id,
    a.hostname,
    a.environment,
    a.internet_facing,
    a.criticality,
    p.matched_cves,
    p.critical_cves,
    p.high_cves,
    p.kev_cves,
    p.avg_risk,
    p.max_risk
FROM gold.fact_asset_posture p
JOIN gold.dim_asset a ON a.asset_key = p.asset_key
JOIN gold.dim_date  d ON d.date_key = p.snapshot_date_key
WHERE p.snapshot_date_key = (SELECT max(snapshot_date_key) FROM gold.fact_asset_posture);

-- Which CVE hit which host, with the product that matched. This is the view a
-- security analyst actually works from.
CREATE OR REPLACE VIEW gold.v_asset_exposure AS
SELECT
    d.full_date       AS snapshot_date,
    a.asset_id,
    a.hostname,
    a.environment,
    a.internet_facing,
    v.cve_id,
    v.severity,
    v.cvss_base_score,
    v.is_kev,
    pr.vendor,
    pr.product,
    e.matched_version,
    e.risk_score,
    e.risk_band
FROM gold.fact_cve_asset_exposure e
JOIN gold.dim_asset         a  ON a.asset_key  = e.asset_key
JOIN gold.dim_vulnerability v  ON v.vuln_key   = e.vuln_key
JOIN gold.dim_date          d  ON d.date_key   = e.snapshot_date_key
LEFT JOIN gold.dim_product  pr ON pr.product_key = e.product_key;

-- Daily trend used by the dashboard's time series.
CREATE OR REPLACE VIEW gold.v_daily_trend AS
SELECT
    d.full_date,
    count(*)                                                  AS scored_cves,
    count(*) FILTER (WHERE f.is_kev)                          AS kev_cves,
    count(*) FILTER (WHERE f.risk_band = 'critical')          AS critical_cves,
    count(*) FILTER (WHERE f.risk_band = 'high')              AS high_cves,
    round(avg(f.risk_score), 2)                               AS avg_risk
FROM gold.fact_vulnerability_daily f
JOIN gold.dim_date d ON d.date_key = f.snapshot_date_key
GROUP BY d.full_date
ORDER BY d.full_date;
