"""Command line entry point.

    python -m cti.pipeline run --sample          # bundled sample payloads, offline
    python -m cti.pipeline run                   # live NVD + CISA KEV + FIRST EPSS
    python -m cti.pipeline run --sources nvd     # one source only
    python -m cti.pipeline score --cve CVE-2021-44228 --cvss 10 --kev --epss 0.97
    python -m cti.pipeline status

The Airflow DAG calls run() directly, so the CLI and the scheduler execute
exactly the same code path.
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from datetime import date
from pathlib import Path
from typing import Optional, Sequence

from . import db, loader
from .alerts import dispatch
from .config import settings
from .ingest import assets as assets_source
from .ingest import epss as epss_source
from .ingest import kev as kev_source
from .ingest import nvd as nvd_source
from .logging_setup import configure
from .scoring import explain
from .transform import gold

log = logging.getLogger(__name__)

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
SAMPLE_DIR = PROJECT_ROOT / "data" / "samples"

ALL_SOURCES = ("nvd", "kev", "epss", "assets")


def run(
    sample: bool = False,
    sources: Sequence[str] = ALL_SOURCES,
    snapshot: Optional[date] = None,
    threshold: Optional[float] = None,
    dry_run: Optional[bool] = None,
    inventory_path: Optional[Path] = None,
    engine=None,
) -> dict:
    engine = engine or db.get_engine()
    threshold = settings.risk_alert_threshold if threshold is None else threshold
    sources = tuple(sources)

    db.apply_schema(engine)
    bronze_dir = None if sample else settings.bronze_dir

    artifacts: dict[str, object] = {}
    inventory = None

    # ---------------- ingest ------------------------------------------
    for source in sources:
        run_id = loader.start_run(engine, source)
        try:
            if source == "nvd":
                artifact = (
                    nvd_source.load_sample(SAMPLE_DIR / "nvd_sample.json")
                    if sample
                    else nvd_source.fetch(
                        settings.nvd_window_days, settings.nvd_api_key, bronze_dir
                    )
                )
            elif source == "kev":
                artifact = (
                    kev_source.load_sample(SAMPLE_DIR / "kev_sample.json")
                    if sample
                    else kev_source.fetch(bronze_dir)
                )
            elif source == "epss":
                artifact = (
                    epss_source.load_sample(SAMPLE_DIR / "epss_sample.json")
                    if sample
                    else epss_source.fetch(bronze_dir)
                )
            elif source == "assets":
                path = inventory_path or settings.asset_inventory_path
                inventory, artifact = assets_source.load(path, bronze_dir)
            else:
                raise ValueError(f"unknown source {source!r}")

            loader.write_raw_payload(engine, run_id, source, artifact.payload)
            loader.finish_run(engine, run_id, artifact)
            artifacts[source] = artifact
            log.info("ingested %s: %s records", source, artifact.record_count)
        except Exception as exc:  # noqa: BLE001
            loader.finish_run(engine, run_id, error=str(exc)[:500])
            log.exception("ingest failed for %s", source)
            raise

    # ---------------- silver ------------------------------------------
    counts = loader.load_silver(
        engine,
        nvd_payload=artifacts["nvd"].payload if "nvd" in artifacts else None,
        kev_payload=artifacts["kev"].payload if "kev" in artifacts else None,
        epss_payload=artifacts["epss"].payload if "epss" in artifacts else None,
        inventory=inventory,
    )
    log.info("silver load: %s", counts)

    # ---------------- gold --------------------------------------------
    gold_summary = gold.build(engine, snapshot_date=snapshot, threshold=threshold)

    # ---------------- alerts ------------------------------------------
    alert_summary = dispatch(engine, threshold=threshold, dry_run=dry_run)
    log.info("alerts: %s", alert_summary)

    return {
        "mode": "sample" if sample else "live",
        "sources": list(sources),
        "silver": counts,
        "gold": gold_summary,
        "alerts": alert_summary,
    }


def status(engine=None) -> dict:
    engine = engine or db.get_engine()
    queries = {
        "bronze.ingest_run": "SELECT count(*) AS n FROM bronze.ingest_run",
        "silver.cve": "SELECT count(*) AS n FROM silver.cve",
        "silver.cve_cpe": "SELECT count(*) AS n FROM silver.cve_cpe",
        "silver.kev": "SELECT count(*) AS n FROM silver.kev",
        "silver.epss": "SELECT count(*) AS n FROM silver.epss",
        "silver.asset": "SELECT count(*) AS n FROM silver.asset",
        "gold.fact_vulnerability_daily": "SELECT count(*) AS n FROM gold.fact_vulnerability_daily",
        "gold.fact_cve_asset_exposure": "SELECT count(*) AS n FROM gold.fact_cve_asset_exposure",
        "gold.fact_asset_posture": "SELECT count(*) AS n FROM gold.fact_asset_posture",
        "gold.alert": "SELECT count(*) AS n FROM gold.alert",
    }
    out = {}
    for name, sql in queries.items():
        try:
            out[name] = int(db.read_frame(engine, sql)["n"].iloc[0])
        except Exception as exc:  # noqa: BLE001
            out[name] = f"unavailable ({exc.__class__.__name__})"
    return out



def quality_check(engine=None) -> dict:
    """Small data-quality gate the Airflow DAG runs after the build.

    It answers four questions: did every source land, is silver populated, does
    the latest snapshot have rows, and are the scores inside 0-100.
    """
    engine = engine or db.get_engine()
    checks: dict[str, object] = {}

    runs = db.read_frame(
        engine,
        """
        SELECT DISTINCT ON (source) source, status, started_at
          FROM bronze.ingest_run
         ORDER BY source, started_at DESC
        """,
    )
    checks["ingest_runs_ok"] = bool(not runs.empty and (runs["status"] == "success").all())
    checks["sources_seen"] = sorted(runs["source"].tolist()) if not runs.empty else []

    counts = status(engine)
    checks["silver_cves"] = counts.get("silver.cve", 0)
    checks["latest_scored_cves"] = int(
        db.read_frame(
            engine,
            """
            SELECT count(*) AS n FROM gold.fact_vulnerability_daily
             WHERE snapshot_date_key = (SELECT max(snapshot_date_key) FROM gold.fact_vulnerability_daily)
            """,
        )["n"].iloc[0]
    )
    out_of_range = db.read_frame(
        engine,
        """
        SELECT count(*) AS n FROM (
            SELECT risk_score FROM gold.fact_vulnerability_daily
            UNION ALL
            SELECT risk_score FROM gold.fact_cve_asset_exposure
        ) scores WHERE risk_score < 0 OR risk_score > 100
        """,
    )["n"].iloc[0]
    checks["scores_out_of_range"] = int(out_of_range)

    ok = (
        bool(checks["ingest_runs_ok"])
        and int(checks["silver_cves"] or 0) > 0
        and int(checks["latest_scored_cves"] or 0) > 0
        and int(checks["scores_out_of_range"]) == 0
    )
    checks["ok"] = ok
    if not ok:
        raise RuntimeError(f"data quality check failed: {checks}")
    return checks


def main(argv: Optional[Sequence[str]] = None) -> int:
    configure()
    parser = argparse.ArgumentParser(prog="cti", description="Cyber Threat Intelligence pipeline")
    sub = parser.add_subparsers(dest="command", required=True)

    run_cmd = sub.add_parser("run", help="ingest, transform, score and alert")
    run_cmd.add_argument("--sample", action="store_true", help="use the bundled sample payloads")
    run_cmd.add_argument(
        "--sources",
        default=",".join(ALL_SOURCES),
        help=f"comma separated subset of {','.join(ALL_SOURCES)}",
    )
    run_cmd.add_argument("--snapshot", help="snapshot date, YYYY-MM-DD (default today)")
    run_cmd.add_argument("--threshold", type=float, help="alert threshold (default from .env)")
    run_cmd.add_argument("--dry-run", action="store_true", help="never send, only record")
    run_cmd.add_argument("--inventory", help="path to the asset inventory CSV")

    score_cmd = sub.add_parser("score", help="explain the score for one CVE")
    score_cmd.add_argument("--cve", required=True)
    score_cmd.add_argument("--cvss", type=float, default=0.0)
    score_cmd.add_argument("--epss", type=float, default=0.0)
    score_cmd.add_argument("--kev", action="store_true")
    score_cmd.add_argument(
        "--exposure",
        choices=["none", "internal", "internet"],
        default="none",
        help="asset exposure used for the score",
    )

    sub.add_parser("status", help="row counts per layer")
    sub.add_parser("check", help="run the data quality gate")

    args = parser.parse_args(argv)

    if args.command == "run":
        snapshot = date.fromisoformat(args.snapshot) if args.snapshot else None
        sources = tuple(s.strip() for s in args.sources.split(",") if s.strip())
        summary = run(
            sample=args.sample,
            sources=sources,
            snapshot=snapshot,
            threshold=args.threshold,
            dry_run=True if args.dry_run else None,
            inventory_path=Path(args.inventory) if args.inventory else None,
        )
        print(json.dumps(summary, indent=2, default=str))
        return 0

    if args.command == "score":
        from .scoring import EXPOSURE_INTERNAL, EXPOSURE_INTERNET_FACING, EXPOSURE_NONE

        exposure = {
            "none": EXPOSURE_NONE,
            "internal": EXPOSURE_INTERNAL,
            "internet": EXPOSURE_INTERNET_FACING,
        }[args.exposure]
        print(
            json.dumps(
                explain(args.cve, args.cvss, args.kev, args.epss, exposure).as_dict(),
                indent=2,
            )
        )
        return 0

    if args.command == "status":
        print(json.dumps(status(), indent=2))
        return 0

    if args.command == "check":
        print(json.dumps(quality_check(), indent=2))
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
