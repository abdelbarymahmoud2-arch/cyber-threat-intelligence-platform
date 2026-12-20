"""NVD CVE feed (API 2.0).

Pulls CVEs published inside a rolling window. NVD allows 5 requests per 30
seconds without an API key and 50 with one, so the page loop waits between
calls instead of hammering the endpoint.
"""

from __future__ import annotations

import logging
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

import requests

from .base import RawArtifact, archive, payload_digest

log = logging.getLogger(__name__)

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
RESULTS_PER_PAGE = 2000
SLEEP_WITHOUT_KEY = 6.0
SLEEP_WITH_KEY = 0.6


def _stamp(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%S.000")


def fetch(
    window_days: int,
    api_key: Optional[str] = None,
    bronze_dir: Optional[Path] = None,
    session: Optional[requests.Session] = None,
    max_pages: int = 20,
) -> RawArtifact:
    session = session or requests.Session()
    end = datetime.now(timezone.utc)
    start = end - timedelta(days=window_days)
    pause = SLEEP_WITH_KEY if api_key else SLEEP_WITHOUT_KEY
    headers = {"apiKey": api_key} if api_key else {}

    vulnerabilities: list[dict] = []
    start_index = 0
    total = None
    page = 0

    while page < max_pages:
        params = {
            "pubStartDate": _stamp(start),
            "pubEndDate": _stamp(end),
            "resultsPerPage": RESULTS_PER_PAGE,
            "startIndex": start_index,
        }
        log.info("NVD page %s (startIndex=%s)", page + 1, start_index)
        response = session.get(NVD_URL, params=params, headers=headers, timeout=120)
        response.raise_for_status()
        body = response.json()

        total = body.get("totalResults", 0)
        batch = body.get("vulnerabilities", [])
        vulnerabilities.extend(batch)
        start_index += len(batch)
        page += 1

        if not batch or start_index >= total:
            break
        time.sleep(pause)

    payload = {
        "source": "nvd",
        "window": {"start": _stamp(start), "end": _stamp(end), "days": window_days},
        "totalResults": total or len(vulnerabilities),
        "vulnerabilities": vulnerabilities,
    }

    path = digest = None
    if bronze_dir is not None:
        path, digest = archive(bronze_dir, "nvd", payload)

    return RawArtifact(
        source="nvd",
        payload=payload,
        record_count=len(vulnerabilities),
        sha256=digest or payload_digest(payload),
        path=path,
    )


def load_sample(path: Path) -> RawArtifact:
    import json

    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    return RawArtifact(
        source="nvd",
        payload=payload,
        record_count=len(payload.get("vulnerabilities", [])),
        sha256=payload_digest(payload),
        path=str(path),
    )
