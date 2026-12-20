# Power BI

The gold layer is a normal PostgreSQL schema, so Power BI Desktop connects to it
directly. The dashboard in this repo (Streamlit) reads the same views - if a
number looks different in the two tools, they are reading different snapshots.

A `.pbix` file is a binary and is not committed here; these are the steps and
the definitions needed to rebuild the report in a few minutes.

## Connect

1. **Get Data -> PostgreSQL database**
2. Server: `localhost:5432`, Database: `cti`
3. Data connectivity mode: **Import** (DirectQuery also works, but the snapshot
   is daily so there is nothing to gain)
4. Credentials: the `cti` user and password from `docker-compose.yml`
5. Load these four views:
   - `gold.v_top_risks`
   - `gold.v_asset_posture`
   - `gold.v_asset_exposure`
   - `gold.v_daily_trend`

`gold.v_asset_exposure` already carries asset attributes, so the report needs no
relationships to be usable; if you want slicers to cross-filter, relate
`v_asset_posture[asset_id]` to `v_asset_exposure[asset_id]` (many-to-one).

## Measures

```dax
Critical CVEs =
CALCULATE ( COUNTROWS ( v_top_risks ), v_top_risks[risk_band] = "critical" )

KEV CVEs = CALCULATE ( COUNTROWS ( v_top_risks ), v_top_risks[is_kev] = TRUE )

Exposed Assets = DISTINCTCOUNT ( v_asset_posture[asset_id] )

Internet-Facing Assets =
CALCULATE ( DISTINCTCOUNT ( v_asset_posture[asset_id] ),
            v_asset_posture[internet_facing] = TRUE )

Average Risk = AVERAGE ( v_top_risks[risk_score] )

Highest Risk = MAX ( v_top_risks[risk_score] )

CVEs Above Threshold =
CALCULATE ( COUNTROWS ( v_top_risks ), v_top_risks[risk_score] >= 85 )

% of Estate With a KEV Finding =
DIVIDE (
    CALCULATE ( DISTINCTCOUNT ( v_asset_posture[asset_id] ), v_asset_posture[kev_cves] > 0 ),
    DISTINCTCOUNT ( v_asset_posture[asset_id] )
)

Risk Trend (7 day) =
CALCULATE ( AVERAGE ( v_daily_trend[avg_risk] ),
            DATESINPERIOD ( v_daily_trend[full_date], MAX ( v_daily_trend[full_date] ), -7, DAY ) )
```

## Suggested page layout

| Page | Visual | Fields |
| --- | --- | --- |
| Overview | 5 KPI cards | Critical CVEs, KEV CVEs, Exposed Assets, Internet-Facing Assets, Average Risk |
| Overview | line | `v_daily_trend[full_date]` x `avg_risk`, `critical_cves` |
| Risks | table with conditional formatting on `risk_score` | cve_id, severity, cvss, is_kev, epss, risk_score, affected_assets |
| Assets | bar chart | `asset_id` x `max_risk`, coloured by `internet_facing` |
| Assets | matrix | rows `asset_id`, columns `severity`, values count of `cve_id` from `v_asset_exposure` |
| Detail | drill-through on `cve_id` | `v_asset_exposure` filtered to that CVE |

Conditional formatting rule for `risk_score`: >= 85 red, >= 70 amber, else grey -
the same bands the pipeline uses, so the two tools tell the same story.

## Refresh

Schedule the pipeline (Airflow profile, or cron on the host) and set the dataset
to refresh after it, e.g. 06:00 local, with "import" mode. Because every load is
an upsert keyed on the snapshot date, a refresh picks up the new snapshot
without touching yesterday's numbers.
