# Walkthrough

Written to be spoken from in an interview, not read as documentation.

## The project in one line

Three public vulnerability feeds and our own asset inventory go in; one ranked
queue of "fix this first, and here is why" comes out.

## What happens, step by step

1. **Ingest.** Pull CVEs from the NVD API, the Known Exploited Vulnerabilities
   catalogue from CISA, EPSS scores from FIRST, and our asset inventory from a
   CSV. Every payload lands in **bronze** exactly as it arrived, with its
   SHA-256, row count and run status, plus a gzipped copy on disk.
2. **Silver.** Normalise each source into one typed table per entity: `cve`,
   `cve_cpe`, `kev`, `epss`, `asset`, `asset_software`. Natural keys are the
   primary keys, so a re-run updates instead of duplicating.
3. **Gold.** Build the dimensional model: four dimensions and three fact tables
   at three different grains.
4. **Score.** Give every CVE a 0-100 risk score, and every CVE that is actually
   installed on a host a score that includes its exposure.
5. **Alert.** Send anything at or above 85 over Telegram or email - or, in the
   default dry-run mode, print it and record it as skipped.

## The three decisions you will be asked about

**1. Medallion, not one big job.**
Bronze keeps what arrived, so when a transformation turns out to be wrong you fix
the code and replay from bronze instead of asking a rate-limited public API for
the same data twice. Silver is the same facts, typed. Gold is a model, not a copy
- which is why it is three fact tables and not one.

**2. A galaxy schema, because there is more than one fact.**
`fact_vulnerability_daily` is one row per day per CVE: how dangerous the CVE is
on its own. `fact_cve_asset_exposure` is one row per day per CVE per host: the
same CVE with the exposure component added, which is why the same CVE can be
89.36 on its own and 99.36 on an internet-facing host. `fact_asset_posture` is one
row per day per host, for "how exposed is this machine overall". A star schema
would force those three grains into one table and lose the meaning.

**3. CVSS is capped at 40 of the 100 points.**
Because CVSS describes the vulnerability, not our situation. A 10.0 CVSS that
nobody is exploiting and that we do not run should not reach "critical" on its
own. KEV is a flat 25 - it is a fact, not a probability. EPSS is scaled by its own
number, 0-25. Exposure is worth at most 10, and it is the only component that
depends on our estate.

## The part that actually matters technically

Matching is not "is this product installed", it is "is the installed **version**
inside the vulnerable range". NVD says Log4Shell is `>= 2.0.0, < 2.15.0`. A host
running 2.17.1 is not affected; a host running 2.14.1 is. `src/cti/versioning.py`
splits a version into numeric and alphabetic tokens and compares them part by
part, with explicit inclusive and exclusive bounds. The tests pin the boundary:
2.15.0 must **not** match `< 2.15.0`. It is not a full Debian or RPM comparator,
and the README says so.

## How to run it

```bash
docker compose up -d db dashboard
docker compose run --rm pipeline python -m cti.pipeline run --sample   # offline
docker compose run --rm pipeline python -m cti.pipeline run            # live feeds
pytest -q
```

## Questions and short answers

**Why bronze, silver, gold?**
One responsibility per layer: bronze preserves, silver cleans, gold models. When
something is wrong you know which layer to look at, and you can replay from any
of them.

**Surrogate keys or natural keys?**
Both, deliberately. Integer surrogate keys in the facts keep them narrow; natural
keys (`cve_id`, `asset_id`, `vendor + product`, `full_date`) stay unique in the
dimensions so the upsert can update instead of duplicate.

**How is the pipeline idempotent?**
Every load is `INSERT ... ON CONFLICT DO UPDATE` keyed on the natural key, and
alerts are unique per (day, CVE, asset, channel). Running it twice changes no
counts - I checked that against a real database.

**What happens when a source fails?**
Each pull has a row in `bronze.ingest_run`: running before, success or failed
after, with the error text. `python -m cti.pipeline check` is the gate the Airflow
DAG runs after the build: every source landed, silver is populated, the latest
snapshot has rows, and no score sits outside 0-100.

**What would you do differently at scale?**
The local pipeline is pandas. The same design on AWS is S3 for bronze, Glue or
PySpark for silver, Redshift for gold, MWAA for the schedule - that mapping is in
`docs/architecture.md`, and it is a mapping, not Terraform.

**What would you not do again?**
Write the version comparator myself. `packaging.version` plus a small fallback
would have been less code and fewer edge cases.

## Be honest about this

- The sample payloads in `data/samples/` are shaped like the real API responses
  and use well-known public CVEs, but they are a snapshot, not the live feed.
  Every figure in the README is a sample run against them.
- The project is local. Nothing is deployed to AWS.
- Power BI is documented (`docs/powerbi.md` has the views and the DAX), not
  shipped as a `.pbix`. The dashboard that runs out of the box is Streamlit.
- Alerting is one digest per run. There is no escalation or acknowledgement
  workflow behind it.
