"""Silver -> gold: the galaxy schema and the risk scores.

Shape of the model (also drawn in docs/data-model.md):

    dim_date  dim_vulnerability  dim_asset  dim_product
        \\         |        |        /          /
         fact_vulnerability_daily   (day x CVE, threat side, no asset)
         fact_cve_asset_exposure    (day x CVE x asset, full score)
         fact_asset_posture         (day x asset, roll-up)

The exposure fact is what produces alerts: a CVE that is not installed on any
of our hosts keeps its threat-side score, and one that is installed picks up
exposure points on top.
"""

from __future__ import annotations

import logging
from datetime import date, timedelta
from typing import Iterable, Optional

import pandas as pd
from sqlalchemy.engine import Engine

from .. import db
from ..scoring import (
    CRITICAL_BAND,
    EXPOSURE_INTERNET_FACING,
    EXPOSURE_INTERNAL,
    risk_band,
    risk_score,
)
from ..versioning import in_range

log = logging.getLogger(__name__)

DIM_DATE_COLUMNS = [
    "date_key",
    "full_date",
    "year",
    "quarter",
    "month",
    "day",
    "iso_week",
    "day_name",
    "is_weekend",
]
DIM_VULN_COLUMNS = [
    "vuln_key",
    "cve_id",
    "published_date_key",
    "severity",
    "cvss_base_score",
    "cwe_ids",
    "is_kev",
    "kev_date_added",
    "description",
]
DIM_ASSET_COLUMNS = [
    "asset_key",
    "asset_id",
    "hostname",
    "environment",
    "internet_facing",
    "criticality",
    "owner",
]
DIM_PRODUCT_COLUMNS = ["product_key", "vendor", "product"]
FACT_VULN_COLUMNS = [
    "snapshot_date_key",
    "vuln_key",
    "epss",
    "epss_percentile",
    "is_kev",
    "risk_score",
    "risk_band",
    "alert_flagged",
]
FACT_EXPOSURE_COLUMNS = [
    "snapshot_date_key",
    "vuln_key",
    "asset_key",
    "product_key",
    "matched_version",
    "exposure_score",
    "risk_score",
    "risk_band",
    "alert_flagged",
]
FACT_POSTURE_COLUMNS = [
    "snapshot_date_key",
    "asset_key",
    "matched_cves",
    "critical_cves",
    "high_cves",
    "kev_cves",
    "avg_risk",
    "max_risk",
]


# ---------------------------------------------------------------------------
# dimensions
# ---------------------------------------------------------------------------
def dim_date_frame(dates: Iterable[Optional[date]]) -> pd.DataFrame:
    wanted = sorted({d for d in dates if d is not None})
    if not wanted:
        return pd.DataFrame(columns=DIM_DATE_COLUMNS)
    index = pd.date_range(min(wanted), max(wanted), freq="D")
    frame = pd.DataFrame({"full_date": index.date})
    frame["date_key"] = frame["full_date"].apply(lambda d: d.year * 10000 + d.month * 100 + d.day)
    frame["year"] = frame["full_date"].apply(lambda d: d.year)
    frame["quarter"] = frame["full_date"].apply(lambda d: (d.month - 1) // 3 + 1)
    frame["month"] = frame["full_date"].apply(lambda d: d.month)
    frame["day"] = frame["full_date"].apply(lambda d: d.day)
    frame["iso_week"] = frame["full_date"].apply(lambda d: d.isocalendar()[1])
    frame["day_name"] = frame["full_date"].apply(lambda d: d.strftime("%A"))
    frame["is_weekend"] = frame["full_date"].apply(lambda d: d.weekday() >= 5)
    return frame[DIM_DATE_COLUMNS]


def _assign_keys(
    frame: pd.DataFrame,
    natural_cols: list[str],
    key_col: str,
    existing: dict[tuple, int],
) -> tuple[pd.DataFrame, dict[tuple, int]]:
    if frame.empty:
        frame = frame.copy()
        frame[key_col] = pd.Series(dtype="int64")
        return frame, existing

    frame = frame.copy()
    next_key = max(existing.values(), default=0) + 1
    keys: list[int] = []
    for row in frame[natural_cols].itertuples(index=False, name=None):
        key = existing.get(row)
        if key is None:
            key = next_key
            existing[row] = key
            next_key += 1
        keys.append(key)
    frame[key_col] = keys
    return frame, existing


def _existing_map(engine: Engine, table: str, key_col: str, natural_cols: list[str]) -> dict:
    """natural key tuple -> existing surrogate key, so keys stay stable across runs."""
    columns = ", ".join(natural_cols)
    frame = db.read_frame(engine, f"SELECT {columns}, {key_col} FROM {table}")
    if frame.empty:
        return {}
    width = len(natural_cols)
    return {
        tuple(row[:width]): int(row[width])
        for row in frame.itertuples(index=False, name=None)
    }


def dim_vulnerability_frame(
    cves: pd.DataFrame, kev: pd.DataFrame
) -> pd.DataFrame:
    frame = cves.copy()
    if frame.empty:
        return pd.DataFrame(columns=DIM_VULN_COLUMNS)

    kev_flags = kev.set_index("cve_id") if not kev.empty else pd.DataFrame()
    frame["is_kev"] = frame["cve_id"].isin(kev_flags.index if len(kev_flags) else [])
    frame["kev_date_added"] = frame["cve_id"].map(
        kev_flags["date_added"] if len(kev_flags) else {}
    )
    frame["published_date_key"] = frame["published_at"].apply(
        lambda ts: None
        if pd.isna(ts)
        else ts.date().year * 10000 + ts.date().month * 100 + ts.date().day
    )
    frame["severity"] = frame["cvss_severity"]
    return frame[DIM_VULN_COLUMNS[1:]]  # vuln_key is added by _assign_keys


def dim_product_frame(cpes: pd.DataFrame, software: pd.DataFrame) -> pd.DataFrame:
    pairs = set()
    for frame in (cpes, software):
        if frame.empty:
            continue
        subset = frame.dropna(subset=["vendor", "product"])[["vendor", "product"]]
        pairs.update(map(tuple, subset.drop_duplicates().itertuples(index=False, name=None)))
    return pd.DataFrame(sorted(pairs), columns=["vendor", "product"])


# ---------------------------------------------------------------------------
# facts
# ---------------------------------------------------------------------------
def match_exposures(
    cpes: pd.DataFrame,
    software: pd.DataFrame,
    assets: pd.DataFrame,
    vuln_keys: dict[str, int],
    asset_keys: dict[str, int],
    product_keys: dict[tuple, int],
) -> pd.DataFrame:
    """Every (CVE, asset) pair where the installed version sits in the CVE's range."""
    if cpes.empty or software.empty or assets.empty:
        return pd.DataFrame(columns=FACT_EXPOSURE_COLUMNS)

    merged = cpes.merge(software, on=["vendor", "product"], how="inner")
    if merged.empty:
        return pd.DataFrame(columns=FACT_EXPOSURE_COLUMNS)

    exposure_attr = assets.set_index("asset_id")["internet_facing"].to_dict()
    rows = []
    for record in merged.itertuples(index=False):
        if not in_range(
            record.version,
            record.version_start_incl,
            record.version_start_excl,
            record.version_end_incl,
            record.version_end_excl,
        ):
            continue
        internet_facing = exposure_attr.get(record.asset_id)
        exposure = (
            EXPOSURE_INTERNET_FACING if internet_facing else EXPOSURE_INTERNAL
        )
        rows.append(
            {
                "cve_id": record.cve_id,
                "asset_id": record.asset_id,
                "vendor": record.vendor,
                "product": record.product,
                "matched_version": record.version,
                "exposure_score": exposure,
            }
        )

    if not rows:
        return pd.DataFrame(columns=FACT_EXPOSURE_COLUMNS)

    frame = pd.DataFrame(rows).drop_duplicates(["cve_id", "asset_id"])
    frame["vuln_key"] = frame["cve_id"].map(vuln_keys)
    frame["asset_key"] = frame["asset_id"].map(asset_keys)
    frame["product_key"] = [
        product_keys.get((vendor, product))
        for vendor, product in zip(frame["vendor"], frame["product"])
    ]
    return frame


def score_exposures(
    exposures: pd.DataFrame, cves: pd.DataFrame, kev_ids: set[str], epss_map: dict
) -> pd.DataFrame:
    if exposures.empty:
        return exposures

    cvss_map = cves.set_index("cve_id")["cvss_base_score"].to_dict()
    frame = exposures.copy()
    frame["is_kev"] = frame["cve_id"].isin(kev_ids)
    frame["risk_score"] = [
        risk_score(
            cvss_map.get(cve_id),
            is_kev,
            epss_map.get(cve_id),
            exposure,
        )
        for cve_id, is_kev, exposure in zip(
            frame["cve_id"], frame["is_kev"], frame["exposure_score"]
        )
    ]
    frame["risk_band"] = frame["risk_score"].apply(risk_band)
    return frame


def fact_vulnerability_frame(
    cves: pd.DataFrame,
    kev_ids: set[str],
    epss: pd.DataFrame,
    snapshot_date: date,
    threshold: float,
) -> pd.DataFrame:
    if cves.empty:
        return pd.DataFrame(columns=FACT_VULN_COLUMNS)

    date_key = snapshot_date.year * 10000 + snapshot_date.month * 100 + snapshot_date.day
    latest_epss = (
        epss.sort_values("score_date").drop_duplicates("cve_id", keep="last")
        if not epss.empty
        else pd.DataFrame(columns=EPSS_COLUMNS_FALLBACK)
    )
    epss_map = latest_epss.set_index("cve_id")["epss"].to_dict()
    percentile_map = latest_epss.set_index("cve_id")["percentile"].to_dict()

    frame = pd.DataFrame({"cve_id": cves["cve_id"]})
    frame["snapshot_date_key"] = date_key
    frame["epss"] = frame["cve_id"].map(epss_map)
    frame["epss_percentile"] = frame["cve_id"].map(percentile_map)
    frame["is_kev"] = frame["cve_id"].isin(kev_ids)
    frame["risk_score"] = [
        risk_score(cvss, is_kev, epss_map.get(cve_id))
        for cve_id, cvss, is_kev in zip(
            frame["cve_id"], cves["cvss_base_score"], frame["is_kev"]
        )
    ]
    frame["risk_band"] = frame["risk_score"].apply(risk_band)
    frame["alert_flagged"] = frame["risk_score"] >= threshold
    return frame


EPSS_COLUMNS_FALLBACK = ["cve_id", "score_date", "epss", "percentile", "model_version"]


def fact_posture_frame(exposures: pd.DataFrame, snapshot_date: date) -> pd.DataFrame:
    if exposures.empty:
        return pd.DataFrame(columns=FACT_POSTURE_COLUMNS)

    date_key = snapshot_date.year * 10000 + snapshot_date.month * 100 + snapshot_date.day
    grouped = exposures.groupby("asset_key")
    frame = pd.DataFrame(
        {
            "matched_cves": grouped.size(),
            "critical_cves": grouped["risk_band"].apply(lambda s: (s == "critical").sum()),
            "high_cves": grouped["risk_band"].apply(lambda s: (s == "high").sum()),
            "kev_cves": grouped["is_kev"].sum(),
            "avg_risk": grouped["risk_score"].mean().round(2),
            "max_risk": grouped["risk_score"].max(),
        }
    ).reset_index()
    frame["snapshot_date_key"] = date_key
    return frame[FACT_POSTURE_COLUMNS]


# ---------------------------------------------------------------------------
# orchestration
# ---------------------------------------------------------------------------
def build(
    engine: Engine,
    snapshot_date: Optional[date] = None,
    threshold: float = CRITICAL_BAND,
) -> dict:
    snapshot_date = snapshot_date or date.today()
    log.info("building gold for snapshot %s (alert threshold %s)", snapshot_date, threshold)

    cves = db.read_frame(engine, "SELECT * FROM silver.cve")
    cpes = db.read_frame(engine, "SELECT * FROM silver.cve_cpe")
    kev = db.read_frame(engine, "SELECT * FROM silver.kev")
    epss = db.read_frame(engine, "SELECT * FROM silver.epss")
    assets = db.read_frame(engine, "SELECT * FROM silver.asset")
    software = db.read_frame(engine, "SELECT * FROM silver.asset_software")

    # ---- dim_date ------------------------------------------------------
    published = [ts.date() for ts in cves["published_at"] if pd.notna(ts)] if not cves.empty else []
    dates = dim_date_frame(published + [snapshot_date])
    db.upsert(
        engine,
        "gold",
        "dim_date",
        DIM_DATE_COLUMNS,
        db.frame_rows(dates, DIM_DATE_COLUMNS),
        conflict_cols=["date_key"],
    )

    # ---- dim_vulnerability ---------------------------------------------
    vuln_existing = _existing_map(engine, "gold.dim_vulnerability", "vuln_key", ["cve_id"])
    vuln_frame = dim_vulnerability_frame(cves, kev)
    vuln_frame, vuln_map = _assign_keys(vuln_frame, ["cve_id"], "vuln_key", vuln_existing)
    db.upsert(
        engine,
        "gold",
        "dim_vulnerability",
        DIM_VULN_COLUMNS,
        db.frame_rows(vuln_frame, DIM_VULN_COLUMNS),
        conflict_cols=["vuln_key"],
    )
    vuln_keys = {cve: key for (cve,), key in vuln_map.items()}

    # ---- dim_asset ------------------------------------------------------
    asset_existing = _existing_map(engine, "gold.dim_asset", "asset_key", ["asset_id"])
    asset_frame = assets[DIM_ASSET_COLUMNS[1:]].copy() if not assets.empty else pd.DataFrame(
        columns=DIM_ASSET_COLUMNS[1:]
    )
    asset_frame, asset_map = _assign_keys(asset_frame, ["asset_id"], "asset_key", asset_existing)
    db.upsert(
        engine,
        "gold",
        "dim_asset",
        DIM_ASSET_COLUMNS,
        db.frame_rows(asset_frame, DIM_ASSET_COLUMNS),
        conflict_cols=["asset_key"],
    )
    asset_keys = {asset: key for (asset,), key in asset_map.items()}

    # ---- dim_product ----------------------------------------------------
    product_existing = _existing_map(
        engine, "gold.dim_product", "product_key", ["vendor", "product"]
    )
    product_frame = dim_product_frame(cpes, software)
    product_frame, product_map = _assign_keys(
        product_frame, ["vendor", "product"], "product_key", product_existing
    )
    db.upsert(
        engine,
        "gold",
        "dim_product",
        DIM_PRODUCT_COLUMNS,
        db.frame_rows(product_frame, DIM_PRODUCT_COLUMNS),
        conflict_cols=["product_key"],
    )
    product_keys = {(v, p): key for (v, p), key in product_map.items()}

    # ---- fact_vulnerability_daily ---------------------------------------
    kev_ids = set(kev["cve_id"]) if not kev.empty else set()
    epss_map = (
        epss.sort_values("score_date").drop_duplicates("cve_id", keep="last")
        .set_index("cve_id")["epss"]
        .to_dict()
        if not epss.empty
        else {}
    )
    vuln_fact = fact_vulnerability_frame(cves, kev_ids, epss, snapshot_date, threshold)
    vuln_fact = vuln_fact.merge(
        vuln_frame[["cve_id", "vuln_key"]], on="cve_id", how="left"
    )
    db.upsert(
        engine,
        "gold",
        "fact_vulnerability_daily",
        FACT_VULN_COLUMNS,
        db.frame_rows(vuln_fact, FACT_VULN_COLUMNS),
        conflict_cols=["snapshot_date_key", "vuln_key"],
    )

    # ---- fact_cve_asset_exposure ---------------------------------------
    exposures = match_exposures(cpes, software, assets, vuln_keys, asset_keys, product_keys)
    exposures = score_exposures(exposures, cves, kev_ids, epss_map)
    if not exposures.empty:
        exposures["snapshot_date_key"] = (
            snapshot_date.year * 10000 + snapshot_date.month * 100 + snapshot_date.day
        )
        exposures["alert_flagged"] = exposures["risk_score"] >= threshold
    db.upsert(
        engine,
        "gold",
        "fact_cve_asset_exposure",
        FACT_EXPOSURE_COLUMNS,
        db.frame_rows(exposures, FACT_EXPOSURE_COLUMNS),
        conflict_cols=["snapshot_date_key", "vuln_key", "asset_key"],
    )

    # ---- fact_asset_posture --------------------------------------------
    posture = fact_posture_frame(exposures, snapshot_date)
    db.upsert(
        engine,
        "gold",
        "fact_asset_posture",
        FACT_POSTURE_COLUMNS,
        db.frame_rows(posture, FACT_POSTURE_COLUMNS),
        conflict_cols=["snapshot_date_key", "asset_key"],
    )

    summary = {
        "snapshot_date": snapshot_date.isoformat(),
        "cves": int(len(cves)),
        "kev_cves": len(kev_ids),
        "exposures": int(len(exposures)),
        "assets": int(len(assets)),
        "alerts_flagged": int(
            (vuln_fact["alert_flagged"].sum() if not vuln_fact.empty else 0)
            + (exposures["alert_flagged"].sum() if not exposures.empty else 0)
        ),
    }
    log.info("gold build summary: %s", summary)
    return summary
