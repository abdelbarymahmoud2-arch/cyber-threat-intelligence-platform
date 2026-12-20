# Data model

## Galaxy schema

Four dimensions shared by three fact tables. "Galaxy" rather than "star"
because there is more than one fact table and they share the dimensions.

```mermaid
erDiagram
    dim_date ||--o{ fact_vulnerability_daily : snapshot
    dim_vulnerability ||--o{ fact_vulnerability_daily : ""
    dim_date ||--o{ fact_cve_asset_exposure : snapshot
    dim_vulnerability ||--o{ fact_cve_asset_exposure : ""
    dim_asset ||--o{ fact_cve_asset_exposure : ""
    dim_product ||--o{ fact_cve_asset_exposure : ""
    dim_date ||--o{ fact_asset_posture : snapshot
    dim_asset ||--o{ fact_asset_posture : ""

    dim_date {
        int date_key PK "yyyymmdd"
        date full_date
        int year
        int quarter
        int month
        int iso_week
        bool is_weekend
    }
    dim_vulnerability {
        int vuln_key PK
        text cve_id UK
        int published_date_key FK
        text severity
        numeric cvss_base_score
        text_array cwe_ids
        bool is_kev
        date kev_date_added
        text description
    }
    dim_asset {
        int asset_key PK
        text asset_id UK
        text hostname
        text environment
        bool internet_facing
        text criticality
        text owner
    }
    dim_product {
        int product_key PK
        text vendor
        text product
    }
    fact_vulnerability_daily {
        int snapshot_date_key PK
        int vuln_key PK
        numeric epss
        numeric epss_percentile
        bool is_kev
        numeric risk_score
        text risk_band
        bool alert_flagged
    }
    fact_cve_asset_exposure {
        int snapshot_date_key PK
        int vuln_key PK
        int asset_key PK
        int product_key FK
        text matched_version
        numeric exposure_score
        numeric risk_score
        text risk_band
        bool alert_flagged
    }
    fact_asset_posture {
        int snapshot_date_key PK
        int asset_key PK
        int matched_cves
        int critical_cves
        int high_cves
        int kev_cves
        numeric avg_risk
        numeric max_risk
    }
```

## Grain, stated once per fact

| Fact | One row per | Answers |
| --- | --- | --- |
| `fact_vulnerability_daily` | day × CVE | how dangerous is this CVE on its own, before we look at our estate |
| `fact_cve_asset_exposure` | day × CVE × asset | is this CVE installed on one of our hosts, and how bad is it there |
| `fact_asset_posture` | day × asset | how exposed is this host overall, and is it improving |

The two scores are deliberately different. The daily fact scores the threat
(CVSS + KEV + EPSS). The exposure fact adds the exposure component, which is
why the same CVE can be 89.4 on its own and 99.4 on an internet-facing host.

## Keys

- Surrogate integer keys (`vuln_key`, `asset_key`, `product_key`, `date_key`)
  so facts stay narrow and dimension attributes can change without rewriting
  history.
- Natural keys stay unique in the dimensions (`cve_id`, `asset_id`,
  `vendor + product`, `full_date`) so a re-run of the same snapshot updates
  instead of duplicating.
- `date_key` is `yyyymmdd` (`20261220`) - readable in a query result, sortable,
  and the same convention Power BI users expect.

## How the exposure join works

```mermaid
flowchart LR
    CPE[silver.cve_cpe<br/>vendor, product, version range] -->|vendor + product| J{join}
    SW[silver.asset_software<br/>asset_id, vendor, product, version] -->|vendor + product| J
    J --> V{version in range?}
    V -->|yes| F[fact_cve_asset_exposure]
    V -->|no| X[drop]
    F --> S[+ exposure points<br/>+ risk score]
```

The join is on the CPE vocabulary (`apache/log4j`, `microsoft/exchange_server`,
`paloaltonetworks/pan-os`), which is why the inventory has to be expressed in
those vendor/product names. Version matching uses the loose comparator in
`src/cti/versioning.py`; its limits are listed in the README.

## Views

| View | Used by |
| --- | --- |
| `gold.v_top_risks` | dashboard KPI table, Power BI "Top risks" page |
| `gold.v_asset_posture` | dashboard bar chart, Power BI "Assets" page |
| `gold.v_asset_exposure` | "which CVE hits which host" table |
| `gold.v_daily_trend` | trend line, Power BI sparkline |
