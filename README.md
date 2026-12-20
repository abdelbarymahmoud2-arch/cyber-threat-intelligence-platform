# Cyber Threat Intelligence Data Platform

An end-to-end pipeline that turns public vulnerability feeds into one number per
CVE per host: **how exposed are we, and what do we fix first**.

It ingests NVD CVEs, the CISA Known Exploited Vulnerabilities catalogue and FIRST
EPSS scores, joins them against an asset inventory, models the result as a galaxy
schema in PostgreSQL, scores every CVE 0-100, and alerts above 85 over Telegram
or email. A Streamlit dashboard and Power BI both read the same gold layer.

```mermaid
flowchart LR
    A[NVD CVE API] --> B[(bronze<br/>raw JSONB)]
    C[CISA KEV] --> B
    D[FIRST EPSS] --> B
    E[Asset inventory CSV] --> B
    B --> F[(silver<br/>typed entities)]
    F --> G[(gold<br/>galaxy schema + scores)]
    G --> H[Streamlit]
    G --> I[Power BI]
    G --> J[Telegram / email alerts]
```

## Why this exists

A security team does not have a data problem, it has a queue problem. On any
given day NVD publishes hundreds of CVEs, the KEV list grows, and every scanner
in the estate produces its own list. What an analyst needs is one ranked queue
that answers: *is this in my estate, is anybody exploiting it, and how bad is it
here*.

That is the whole job of this pipeline:

1. pull the three public feeds and our inventory,
2. match CVEs to the software we actually run (including version ranges, not
   just product names),
3. score each match 0-100 from CVSS, KEV, EPSS and exposure,
4. alert only on the ones that clear the threshold,
5. keep every layer replayable so a scoring change can be re-run over history.

## Quick start

The whole thing runs offline on bundled sample payloads, then switches to the
live feeds with one flag.

```bash
git clone https://github.com/abdelbarymahmoud2-arch/cyber-threat-intelligence-platform.git
cd cyber-threat-intelligence-platform

# warehouse + dashboard
docker compose up -d db dashboard

# end-to-end run on the bundled sample payloads (no internet needed)
docker compose run --rm pipeline python -m cti.pipeline run --sample

# the same pipeline against the live NVD / CISA / FIRST feeds
docker compose run --rm pipeline python -m cti.pipeline run
```

Dashboard: <http://localhost:8501>

### Without Docker

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
export DATABASE_URL=postgresql+psycopg2://cti:cti@localhost:5432/cti
python -m cti.pipeline run --sample
streamlit run dashboard/app.py
```

You need a PostgreSQL 14+ database; the pipeline creates its own schemas, tables
and views on every run, so an empty database is enough.

### Airflow (optional)

```bash
docker compose --profile airflow up -d
# webserver on http://localhost:8080 (admin / admin), DAG: cti_threat_intel_daily
```

The DAG calls the same functions as the CLI: one build task and one data-quality
gate.

## What a sample run produces

**Everything in this section is a sample run**: the bundled payloads in
`data/samples/` against a local PostgreSQL 16 instance. It is demo output, not
live feeds, production data or operational activity.

```
silver.cve                     8
silver.cve_cpe                 7      CPE ranges extracted from the CVE configs
silver.kev                     6
silver.epss                    8
silver.asset                   8
silver.asset_software         12

gold.fact_vulnerability_daily  8      day x CVE, threat-side score
gold.fact_cve_asset_exposure   7      day x CVE x asset, full score
gold.fact_asset_posture        6      day x asset, roll-up
gold.alert                    13      dry-run records at or above 85
```

The highest-scoring exposure in that sample run:

| asset | CVE | product | version | score |
| --- | --- | --- | --- | --- |
| web-prod-01 | CVE-2021-44228 | apache/log4j | 2.14.1 | **99.36** |
| fw-edge-01 | CVE-2024-3400 | paloaltonetworks/pan-os | 10.2.6 | 98.59 |
| mail-gw-01 | CVE-2021-26855 | microsoft/exchange_server | 15.1.2176.2 | 97.73 |
| app-dev-01 | CVE-2021-44228 | apache/log4j | 2.14.1 | 95.36 |
| file-xfer-01 | CVE-2023-34362 | progress/moveit_transfer | 2023.0.1 | 94.03 |

Note what is *not* in that list: `web-prod-02` runs Log4j 2.17.1, which is
outside the Log4Shell version range, and Spring 5.3.22, which is past
CVE-2022-22965. Version-range matching is the difference between a useful queue
and a list of false alarms.

## The score

```
score = min(100, cvss_points + kev_points + epss_points + exposure_points)
```

| Component | Points | Earned when |
| --- | --- | --- |
| CVSS base score | 0-40 | `40 x cvss / 10` |
| CISA KEV | 0-25 | the CVE is known to be exploited in the wild |
| FIRST EPSS | 0-25 | `25 x epss`, the 30-day exploitation probability |
| Asset exposure | 0-10 | 10 internet-facing, 6 internal, 0 not installed here |

Bands: critical >= 85, high >= 70, medium >= 40, low below that. Full reasoning,
worked examples and the limits of the formula are in
[docs/risk-score.md](docs/risk-score.md).

Explain any score from the command line:

```bash
python -m cti.pipeline score --cve CVE-2021-44228 --cvss 10 --kev --epss 0.9745 --exposure internet
```

## The three layers

| Layer | Tables | What lives there |
| --- | --- | --- |
| **Bronze** | `bronze.raw_payload`, `bronze.ingest_run` | the exact JSON each source returned, its SHA-256, its row count, the run status, plus a gzipped copy under `data/bronze/` |
| **Silver** | `silver.cve`, `silver.cve_cpe`, `silver.kev`, `silver.epss`, `silver.asset`, `silver.asset_software` | typed, de-duplicated entities keyed on their natural keys |
| **Gold** | `dim_date`, `dim_vulnerability`, `dim_asset`, `dim_product` + `fact_vulnerability_daily`, `fact_cve_asset_exposure`, `fact_asset_posture` | the galaxy schema, the risk scores and the alert log |

Architecture and the AWS mapping: [docs/architecture.md](docs/architecture.md).
Model, grains and keys: [docs/data-model.md](docs/data-model.md).

## Alerting

Anything at or above `RISK_ALERT_THRESHOLD` (default 85) is sent over Telegram
or SMTP email, whichever is configured. `ALERTS_DRY_RUN=true` is the default, so
a fresh clone prints alerts and records them with status `skipped` instead of
messaging anybody.

Alerts are unique per `(snapshot_date, cve_id, asset_id, channel)`: running the
pipeline twice in one day cannot send the same alert twice.

```bash
# dry run (default)
python -m cti.pipeline run --sample

# actually send
ALERTS_DRY_RUN=false TELEGRAM_BOT_TOKEN=... TELEGRAM_CHAT_ID=... \
  python -m cti.pipeline run
```

## Configuration

Everything is environment driven; copy `.env.example` to `.env`.

| Variable | Default | Meaning |
| --- | --- | --- |
| `DATABASE_URL` | `postgresql+psycopg2://cti:cti@localhost:5432/cti` | warehouse connection |
| `CTI_DATA_DIR` | `./data` | bronze archive root |
| `NVD_API_KEY` | empty | optional; lifts NVD rate limit from 5 to 50 requests / 30 s |
| `NVD_WINDOW_DAYS` | `30` | how far back to pull published CVEs |
| `ASSET_INVENTORY_PATH` | `./data/assets_inventory.sample.csv` | inventory CSV |
| `RISK_ALERT_THRESHOLD` | `85` | alert cut-off |
| `ALERTS_DRY_RUN` | `true` | never send when true |
| `TELEGRAM_BOT_TOKEN` / `TELEGRAM_CHAT_ID` | empty | Telegram delivery |
| `SMTP_HOST` / `SMTP_PORT` / `SMTP_USER` / `SMTP_PASSWORD` | empty | email delivery |
| `ALERT_EMAIL_FROM` / `ALERT_EMAIL_TO` | empty | email addresses |

The asset inventory is a CSV with one row per installed package:
`hostname, ip_address, operating_system, environment, internet_facing, owner,
criticality, vendor, product, version`. `vendor` and `product` must use the CPE
vocabulary NVD speaks (`apache`/`log4j`, `microsoft`/`exchange_server`) because
that is the join key.

## Commands

```bash
python -m cti.pipeline run --sample        # offline, bundled payloads
python -m cti.pipeline run                 # live feeds
python -m cti.pipeline run --sources nvd   # one source only
python -m cti.pipeline score --cve ...     # explain a single score
python -m cti.pipeline status              # row counts per layer
python -m cti.pipeline check               # data-quality gate
pytest -q                                  # 33 unit tests, no database needed
```

## Tests

```
$ pytest -q
33 passed, 1 skipped
```

The 33 run without a database. The one that skips is a dashboard smoke test: it
renders the Streamlit app headlessly and only runs when a built warehouse is
reachable (`DATABASE_URL` set).

The tests cover the parts that are easy to get quietly wrong: the score
arithmetic and band boundaries, version comparison at range boundaries
(`2.15.0` is *not* in `< 2.15.0`), CPE parsing, the normalisers against saved
payloads, and the exposure join (a patched host must not appear in the result).
Thirty-three of them need no database and no network; the thirty-fourth renders the Streamlit app headlessly and is skipped unless a built warehouse is reachable.

## Project layout

```
src/cti/
  config.py            environment settings, one place
  db.py                engine, DDL application, ON CONFLICT upserts
  loader.py            bronze bookkeeping + silver writes
  scoring.py           the 0-100 formula and its explanation
  versioning.py        loose version comparison for CPE ranges
  alerts.py            threshold query, Telegram/SMTP delivery, alert log
  pipeline.py          CLI: run / score / status / check
  ingest/              one module per source (nvd, kev, epss, assets)
  transform/silver.py  payload -> DataFrame normalisers (pure functions)
  transform/gold.py    dims, facts, exposure matching, scoring
sql/                   01 schemas, 02 silver, 03 gold, 04 views
dags/                  Airflow DAG
dashboard/             Streamlit app
data/samples/          sample payloads used by --sample and by the tests
tests/                 unit tests
docs/                  architecture, data model, scoring, Power BI, Arabic walkthrough
```

## Honest limitations

- **Sample payloads are samples.** `data/samples/*.json` are shaped like the real
  API responses and use well-known public CVEs, but the numbers are a snapshot,
  not the live feed. Run without `--sample` for real data.
- **Version comparison is deliberately simple.** `versioning.py` splits on
  dots/dashes and compares numeric and alphabetic tokens. It handles the common
  CPE ranges and the tests pin the boundary behaviour, but it is not a full
  Debian/RPM comparator and it does not resolve wildcards inside a version.
- **EPSS is a daily snapshot per CVE.** The model keeps every score date, so a
  history builds up as the pipeline runs, but this repo does not backfill years
  of EPSS history.
- **The local pipeline is pandas, not Spark.** The AWS mapping in
  `docs/architecture.md` is the same design expressed in S3/Glue/Redshift; this
  repo does not deploy to AWS and does not pretend to.
- **Power BI is documented, not shipped.** The `.pbix` is a binary; `docs/powerbi.md`
  has the connection steps, views and DAX measures to rebuild it. The Streamlit
  app is the dashboard that runs out of the box.
- **Alerting is one digest per run**, not one message per finding, and there is
  no escalation or acknowledgement workflow behind it.

## Roadmap

- Backfill EPSS history and score historical snapshots to show risk decay after
  patching.
- Replace the loose version comparator with `packaging.version` plus a per-vendor
  fallback.
- Add a `fact_patch_sla` table so mean time to remediate becomes a metric, not a
  spreadsheet.
- Terraform for the AWS variant (S3 + Glue + Redshift + MWAA).

## Author

Mahmoud Abdelbary - Data Engineer, Riyadh.
