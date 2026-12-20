"""Writes: bronze bookkeeping and the silver upserts.

Kept apart from transform/silver.py so the normalisers stay pure functions that
the tests can call without a database.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from typing import Optional
from uuid import uuid4

import pandas as pd
from sqlalchemy.engine import Engine

from . import db
from .ingest.base import RawArtifact
from .transform import silver

log = logging.getLogger(__name__)

RUN_COLUMNS = [
    "run_id",
    "source",
    "started_at",
    "finished_at",
    "status",
    "record_count",
    "payload_path",
    "payload_sha256",
    "error",
]


def start_run(engine: Engine, source: str) -> str:
    run_id = f"{source}-{datetime.now(timezone.utc):%Y%m%dT%H%M%S}-{uuid4().hex[:6]}"
    db.upsert(
        engine,
        "bronze",
        "ingest_run",
        RUN_COLUMNS,
        [
            (
                run_id,
                source,
                datetime.now(timezone.utc),
                None,
                "running",
                None,
                None,
                None,
                None,
            )
        ],
        conflict_cols=["run_id"],
    )
    return run_id


def finish_run(
    engine: Engine,
    run_id: str,
    artifact: Optional[RawArtifact] = None,
    error: Optional[str] = None,
) -> None:
    status = "failed" if error else "success"
    with engine.begin() as conn:
        conn.exec_driver_sql(
            """
            UPDATE bronze.ingest_run
               SET finished_at = now(), status = %s, record_count = %s,
                   payload_path = %s, payload_sha256 = %s, error = %s
             WHERE run_id = %s
            """,
            (
                status,
                artifact.record_count if artifact else None,
                artifact.path if artifact else None,
                artifact.sha256 if artifact else None,
                error,
                run_id,
            ),
        )


def write_raw_payload(engine: Engine, run_id: str, source: str, payload: object) -> None:
    blob = json.dumps(payload, default=str)
    with engine.begin() as conn:
        conn.exec_driver_sql(
            """
            INSERT INTO bronze.raw_payload (run_id, source, payload)
            VALUES (%s, %s, %s::jsonb)
            ON CONFLICT (run_id) DO UPDATE SET payload = EXCLUDED.payload
            """,
            (run_id, source, blob),
        )


def load_silver(
    engine: Engine,
    nvd_payload: Optional[dict] = None,
    kev_payload: Optional[dict] = None,
    epss_payload: Optional[dict] = None,
    inventory: Optional[pd.DataFrame] = None,
) -> dict:
    counts: dict[str, int] = {}

    if nvd_payload is not None:
        cves, cpes = silver.normalize_nvd(nvd_payload)
        counts["cve"] = db.upsert(
            engine,
            "silver",
            "cve",
            silver.CVE_COLUMNS,
            db.frame_rows(cves, silver.CVE_COLUMNS),
            conflict_cols=["cve_id"],
        )
        counts["cve_cpe"] = db.upsert(
            engine,
            "silver",
            "cve_cpe",
            silver.CPE_COLUMNS,
            db.frame_rows(cpes, silver.CPE_COLUMNS),
            conflict_cols=["cve_id", "criteria"],
        )

    if kev_payload is not None:
        kev = silver.normalize_kev(kev_payload)
        counts["kev"] = db.upsert(
            engine,
            "silver",
            "kev",
            silver.KEV_COLUMNS,
            db.frame_rows(kev, silver.KEV_COLUMNS),
            conflict_cols=["cve_id"],
        )

    if epss_payload is not None:
        epss = silver.normalize_epss(epss_payload)
        counts["epss"] = db.upsert(
            engine,
            "silver",
            "epss",
            silver.EPSS_COLUMNS,
            db.frame_rows(epss, silver.EPSS_COLUMNS),
            conflict_cols=["cve_id", "score_date"],
        )

    if inventory is not None:
        assets, software = silver.split_assets(inventory)
        counts["asset"] = db.upsert(
            engine,
            "silver",
            "asset",
            silver.ASSET_COLUMNS,
            db.frame_rows(assets, silver.ASSET_COLUMNS),
            conflict_cols=["asset_id"],
        )
        counts["asset_software"] = db.upsert(
            engine,
            "silver",
            "asset_software",
            silver.SOFTWARE_COLUMNS,
            db.frame_rows(software, silver.SOFTWARE_COLUMNS),
            conflict_cols=["asset_id", "vendor", "product", "version"],
            update_cols=[],
        )

    return counts
