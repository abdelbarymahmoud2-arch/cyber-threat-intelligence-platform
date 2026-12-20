"""Shared bronze helpers: hash the payload, archive it, describe the pull."""

from __future__ import annotations

import gzip
import hashlib
import json
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

log = logging.getLogger(__name__)


@dataclass
class RawArtifact:
    source: str
    payload: Any
    record_count: int
    fetched_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    sha256: str = ""
    path: Optional[str] = None

    @property
    def meta(self) -> dict:
        return {
            "source": self.source,
            "record_count": self.record_count,
            "fetched_at": self.fetched_at.isoformat(),
            "sha256": self.sha256,
            "path": self.path,
        }


def payload_digest(payload: Any) -> str:
    blob = json.dumps(payload, sort_keys=True, default=str).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


def archive(bronze_dir: Path, source: str, payload: Any) -> tuple[str, str]:
    """Write the payload to data/bronze/<source>/<date>/<source>-<ts>.json.gz.

    The warehouse keeps the same payload in bronze.raw_payload; the file is the
    cheap copy you can diff, copy to S3 or replay without a database.
    """
    digest = payload_digest(payload)
    now = datetime.now(timezone.utc)
    target = bronze_dir / source / now.strftime("%Y-%m-%d")
    target.mkdir(parents=True, exist_ok=True)
    path = target / f"{source}-{now.strftime('%H%M%S')}-{digest[:8]}.json.gz"
    with gzip.open(path, "wt", encoding="utf-8") as handle:
        json.dump(payload, handle, default=str)
    log.info("archived %s payload to %s", source, path)
    return str(path), digest
