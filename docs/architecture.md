# Architecture

## The shape of it

```mermaid
flowchart LR
    subgraph sources[Sources]
        NVD[NVD CVE API 2.0]
        KEV[CISA KEV JSON]
        EPSS[FIRST EPSS CSV]
        INV[(Asset inventory CSV)]
    end

    subgraph bronze[Bronze - raw]
        RAW[(bronze.raw_payload<br/>bronze.ingest_run)]
        FILES[/data/bronze/*.json.gz/]
    end

    subgraph silver[Silver - typed entities]
        CVE[(silver.cve)]
        CPE[(silver.cve_cpe)]
        K[(silver.kev)]
        E[(silver.epss)]
        A[(silver.asset)]
        AS[(silver.asset_software)]
    end

    subgraph gold[Gold - galaxy schema]
        DIMS[dim_date, dim_vulnerability,<br/>dim_asset, dim_product]
        F1[fact_vulnerability_daily]
        F2[fact_cve_asset_exposure]
        F3[fact_asset_posture]
    end

    OUT[Streamlit dashboard]
    PBI[Power BI]
    ALERT[[Telegram / email]]

    NVD --> RAW
    KEV --> RAW
    EPSS --> RAW
    INV --> RAW
    RAW --> FILES
    RAW --> CVE
    RAW --> CPE
    RAW --> K
    RAW --> E
    RAW --> A
    RAW --> AS
    CVE --> DIMS
    CPE --> DIMS
    K --> DIMS
    E --> F1
    A --> DIMS
    AS --> F2
    DIMS --> F1
    DIMS --> F2
    F2 --> F3
    F1 --> OUT
    F2 --> OUT
    F3 --> OUT
    F1 --> PBI
    F2 --> PBI
    F2 --> ALERT
```

## Why three layers

**Bronze keeps what arrived.** Every pull is stored twice: the JSONB document in
`bronze.raw_payload` and a gzipped file under `data/bronze/<source>/<date>/`.
Both carry the SHA-256 of the payload and the row count in `bronze.ingest_run`.
When a transformation turns out to be wrong you fix the code and replay bronze -
you never have to ask a rate-limited public API for the same data twice.

**Silver is the same facts, typed.** One table per entity, natural keys as
primary keys, arrays where the source has arrays (`cwe_ids`, `cwes`). The
normalisers are pure functions (payload in, DataFrame out) so they can be unit
tested against saved payloads without a database.

**Gold is a model, not a copy.** Four dimensions and three fact tables at three
grains. That is what makes "which host is exposed to what, how badly, and is it
getting worse" a single query instead of a join the analyst writes by hand.

## Why pandas here and Spark on the CV

The pipeline is written in Python + pandas because it has to run on one laptop
with `docker compose up`. The same code maps cleanly onto the cloud stack that
the project is described with:

| This repo (local)              | AWS equivalent                                  |
| ------------------------------ | ----------------------------------------------- |
| `data/bronze/*.json.gz`        | S3 raw bucket, partitioned by source and date    |
| `bronze.raw_payload` (JSONB)   | Glue catalogue table over the raw bucket         |
| `silver.*` loaders             | Glue / PySpark jobs                              |
| `gold.*` build                 | Spark job writing to Redshift or Athena          |
| Airflow DAG                    | MWAA                                            |
| Streamlit dashboard            | QuickSight or a hosted Streamlit                 |

The local code is what actually runs; the right-hand column is the same design
expressed in AWS services, not a claim that this repo deploys to AWS. Being
clear about that difference is cheaper than being caught by an interviewer who
asks to see the Terraform.

## Scheduling

`dags/cti_pipeline_dag.py` runs daily at 05:00 and calls the exact functions the
CLI calls (`cti.pipeline.run`, `cti.pipeline.quality_check`). There is no second
implementation in the scheduler. The DAG is an optional compose profile because
the default path (postgres + one-shot pipeline + dashboard) already shows the
whole pipeline working.

## Failure handling

- Every source pull is wrapped in an `ingest_run` row: `running` before the call,
  `success` or `failed` after it, with the error text. A failed pull leaves a
  trace instead of an empty table.
- Loads are `INSERT ... ON CONFLICT DO UPDATE`, so re-running the same day
  updates rows rather than duplicating them.
- Alerts are unique per `(snapshot_date, cve_id, asset_id, channel)`, so a
  re-run cannot spam the same message twice.
- `python -m cti.pipeline check` is the gate the DAG runs after the build: all
  sources landed, silver is populated, the latest snapshot has rows, and no
  score sits outside 0-100.
