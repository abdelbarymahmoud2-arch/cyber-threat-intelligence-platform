"""PostgreSQL helpers.

Two jobs only: apply the DDL files, and upsert a batch of rows through
psycopg2 so Python lists land in TEXT[] columns without any string juggling.
"""

from __future__ import annotations

import logging
import math
from datetime import date, datetime
from pathlib import Path
from typing import Any, Iterable, Sequence

import pandas as pd
from psycopg2.extras import execute_values
from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine

log = logging.getLogger(__name__)

SQL_DIR = Path(__file__).resolve().parent.parent.parent / "sql"


def get_engine(url: str | None = None) -> Engine:
    from .config import settings

    return create_engine(url or settings.database_url, future=True, pool_pre_ping=True)


def apply_schema(engine: Engine, sql_dir: Path | None = None) -> list[str]:
    """Run every .sql file in sql/ in filename order (01_, 02_, ...)."""
    directory = sql_dir or SQL_DIR
    applied: list[str] = []
    files = sorted(directory.glob("*.sql"))
    with engine.begin() as conn:
        for path in files:
            conn.exec_driver_sql(path.read_text(encoding="utf-8"))
            applied.append(path.name)
            log.info("applied %s", path.name)
    return applied


def _clean(value: Any) -> Any:
    """Turn pandas/numpy scalars into something psycopg2 can adapt."""
    if value is None or value is pd.NaT:
        return None
    if isinstance(value, (list, tuple, dict)):
        return value
    try:
        if pd.isna(value):
            return None
    except (TypeError, ValueError):
        pass
    if isinstance(value, pd.Timestamp):
        return value.to_pydatetime()
    if isinstance(value, datetime):
        return value
    if isinstance(value, date):
        return value
    if hasattr(value, "item"):  # numpy scalar
        return value.item()
    if isinstance(value, float) and math.isnan(value):
        return None
    return value


def frame_rows(frame: pd.DataFrame, columns: Sequence[str]) -> list[tuple]:
    """DataFrame -> list of tuples in the given column order."""
    if frame.empty:
        return []
    return [
        tuple(_clean(v) for v in record)
        for record in frame[list(columns)].itertuples(index=False, name=None)
    ]


def upsert(
    engine: Engine,
    schema: str,
    table: str,
    columns: Sequence[str],
    rows: Iterable[tuple],
    conflict_cols: Sequence[str],
    update_cols: Sequence[str] | None = None,
    page_size: int = 500,
) -> int:
    """INSERT ... ON CONFLICT DO UPDATE, so re-runs are idempotent."""
    rows = list(rows)
    if not rows:
        return 0

    cols = ", ".join(columns)
    updates = list(update_cols) if update_cols is not None else [
        c for c in columns if c not in conflict_cols
    ]
    if updates:
        set_clause = ", ".join(f"{c} = EXCLUDED.{c}" for c in updates)
        statement = (
            f"INSERT INTO {schema}.{table} ({cols}) VALUES %s "
            f"ON CONFLICT ({', '.join(conflict_cols)}) DO UPDATE SET {set_clause}"
        )
    else:
        statement = (
            f"INSERT INTO {schema}.{table} ({cols}) VALUES %s ON CONFLICT DO NOTHING"
        )

    raw = engine.raw_connection()
    try:
        with raw.cursor() as cur:
            execute_values(cur, statement, rows, page_size=page_size)
        raw.commit()
    finally:
        raw.close()
    log.info("upserted %s rows into %s.%s", len(rows), schema, table)
    return len(rows)


def read_frame(engine: Engine, sql: str, **params: Any) -> pd.DataFrame:
    with engine.connect() as conn:
        return pd.read_sql(text(sql), conn, params=params or None)
