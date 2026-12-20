"""Asset inventory.

Expected CSV columns (one row per installed piece of software, so a host with
three packages has three rows):

    hostname, ip_address, operating_system, environment, internet_facing,
    owner, criticality, vendor, product, version

`vendor`/`product` use the CPE vocabulary NVD speaks (apache, log4j-core;
microsoft, exchange_server; f5, big-ip), which is what makes the join in gold
possible.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Optional

import pandas as pd

from .base import RawArtifact, archive, payload_digest

log = logging.getLogger(__name__)

REQUIRED_COLUMNS = {
    "hostname",
    "ip_address",
    "operating_system",
    "environment",
    "internet_facing",
    "owner",
    "criticality",
    "vendor",
    "product",
    "version",
}

TRUE_VALUES = {"1", "true", "yes", "y", "t"}


def read_inventory(path: Path) -> pd.DataFrame:
    frame = pd.read_csv(path)
    missing = REQUIRED_COLUMNS - set(frame.columns)
    if missing:
        raise ValueError(f"asset inventory {path} is missing columns: {sorted(missing)}")

    frame = frame.fillna({"version": "", "owner": "", "environment": "", "criticality": ""})
    frame["internet_facing"] = (
        frame["internet_facing"].astype(str).str.strip().str.lower().isin(TRUE_VALUES)
    )
    frame["vendor"] = frame["vendor"].astype(str).str.strip().str.lower()
    frame["product"] = frame["product"].astype(str).str.strip().str.lower()
    frame["version"] = frame["version"].astype(str).str.strip()
    frame["hostname"] = frame["hostname"].astype(str).str.strip()
    frame["asset_id"] = frame["hostname"].str.lower()
    return frame


def load(
    path: Path,
    bronze_dir: Optional[Path] = None,
) -> tuple[pd.DataFrame, RawArtifact]:
    frame = read_inventory(path)
    payload = frame.to_dict(orient="records")
    path_out = digest = None
    if bronze_dir is not None:
        path_out, digest = archive(bronze_dir, "assets", payload)
    artifact = RawArtifact(
        source="assets",
        payload=payload,
        record_count=len(payload),
        sha256=digest or payload_digest(payload),
        path=path_out,
    )
    log.info("loaded %s asset software rows from %s", len(frame), path)
    return frame, artifact
