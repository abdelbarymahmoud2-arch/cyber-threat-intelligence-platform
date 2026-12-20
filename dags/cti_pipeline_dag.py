"""Airflow DAG for the CTI platform.

It calls the same functions the CLI calls - there is no second implementation
hiding in the scheduler. Start it with:

    docker compose --profile airflow up -d

The DAG lives in its own optional profile because the default `docker compose
up` path (postgres + one-shot pipeline + dashboard) is enough to see the whole
thing work.
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta

from airflow import DAG
from airflow.operators.python import PythonOperator

from cti.pipeline import quality_check, run

log = logging.getLogger(__name__)

DEFAULT_ARGS = {
    "owner": "mahmoud",
    "retries": 1,
    "retry_delay": timedelta(minutes=10),
    "depends_on_past": False,
}


def task_run_pipeline() -> None:
    summary = run(sample=False)
    log.info("pipeline summary: %s", summary)


def task_quality_check() -> None:
    checks = quality_check()
    log.info("quality checks: %s", checks)


with DAG(
    dag_id="cti_threat_intel_daily",
    description="Ingest NVD/KEV/EPSS, rebuild the galaxy schema, score and alert",
    start_date=datetime(2026, 1, 1),
    schedule="0 5 * * *",
    catchup=False,
    max_active_runs=1,
    default_args=DEFAULT_ARGS,
    tags=["cti", "security"],
) as dag:
    ingest_build = PythonOperator(
        task_id="ingest_build_score",
        python_callable=task_run_pipeline,
        doc_md=(
            "Ingest the three feeds plus the asset inventory, rebuild silver and "
            "gold, then dispatch alerts for anything at or above the threshold."
        ),
    )

    gate = PythonOperator(
        task_id="quality_gate",
        python_callable=task_quality_check,
        doc_md="Fail the run when a source did not land or a score is out of range.",
    )

    ingest_build >> gate
