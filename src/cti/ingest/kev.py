"""CISA Known Exploited Vulnerabilities catalogue (a single JSON document)."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Optional

import requests

from .base import RawArtifact, archive, payload_digest

log = logging.getLogger(__name__)

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def fetch(
    bronze_dir: Optional[Path] = None,
    session: Optional[requests.Session] = None,
) -> RawArtifact:
    session = session or requests.Session()
    log.info("fetching CISA KEV catalogue")
    response = session.get(KEV_URL, timeout=120)
    response.raise_for_status()
    payload = response.json()

    path = digest = None
    if bronze_dir is not None:
        path, digest = archive(bronze_dir, "kev", payload)

    return RawArtifact(
        source="kev",
        payload=payload,
        record_count=len(payload.get("vulnerabilities", [])),
        sha256=digest or payload_digest(payload),
        path=path,
    )


def load_sample(path: Path) -> RawArtifact:
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    return RawArtifact(
        source="kev",
        payload=payload,
        record_count=len(payload.get("vulnerabilities", [])),
        sha256=payload_digest(payload),
        path=str(path),
    )
