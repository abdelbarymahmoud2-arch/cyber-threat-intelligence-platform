"""FIRST EPSS scores.

The public file is a gzipped CSV whose first line is a comment carrying the
model version and the score date:

    #model_version:v2025.03.14,score_date:2025-03-14T00:00:00+0000
    cve,epss,percentile
    CVE-2024-3400,0.97234,0.99912
"""

from __future__ import annotations

import csv
import gzip
import io
import json
import logging
from pathlib import Path
from typing import Optional

import requests

from .base import RawArtifact, archive, payload_digest

log = logging.getLogger(__name__)

EPSS_URL = "https://epss.cyentia.com/epss_scores-current.csv.gz"


def parse_csv(text: str) -> dict:
    model_version = None
    score_date = None
    scores: list[dict] = []

    lines = text.splitlines()
    start = 0
    if lines and lines[0].startswith("#"):
        header = lines[0].lstrip("#")
        for part in header.split(","):
            key, _, value = part.partition(":")
            key = key.strip()
            value = value.strip()
            if key == "model_version":
                model_version = value
            elif key == "score_date":
                score_date = value
        start = 1

    reader = csv.DictReader(io.StringIO("\n".join(lines[start:])))
    for row in reader:
        if not row.get("cve"):
            continue
        scores.append(
            {
                "cve": row["cve"].strip(),
                "epss": float(row["epss"]),
                "percentile": float(row["percentile"]),
            }
        )

    return {
        "source": "epss",
        "model_version": model_version,
        "score_date": score_date,
        "scores": scores,
    }


def fetch(
    bronze_dir: Optional[Path] = None,
    session: Optional[requests.Session] = None,
) -> RawArtifact:
    session = session or requests.Session()
    log.info("fetching FIRST EPSS scores")
    response = session.get(EPSS_URL, timeout=180)
    response.raise_for_status()
    payload = parse_csv(gzip.decompress(response.content).decode("utf-8"))

    path = digest = None
    if bronze_dir is not None:
        path, digest = archive(bronze_dir, "epss", payload)

    return RawArtifact(
        source="epss",
        payload=payload,
        record_count=len(payload["scores"]),
        sha256=digest or payload_digest(payload),
        path=path,
    )


def load_sample(path: Path) -> RawArtifact:
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    return RawArtifact(
        source="epss",
        payload=payload,
        record_count=len(payload.get("scores", [])),
        sha256=payload_digest(payload),
        path=str(path),
    )
