"""Bronze payloads -> typed silver tables.

Every function here is pure: payload in, DataFrame out. That is what makes the
normalisation testable without a database, and it is why the tests can run
against the same sample payloads the demo uses.
"""

from __future__ import annotations

import logging
import re
from datetime import date, datetime, timezone
from typing import Any, Iterable, Optional

import pandas as pd

log = logging.getLogger(__name__)

CVSS_PREFERENCE = ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2")

CVE_COLUMNS = [
    "cve_id",
    "published_at",
    "last_modified_at",
    "vuln_status",
    "source_identifier",
    "description",
    "cvss_version",
    "cvss_base_score",
    "cvss_severity",
    "cvss_vector",
    "cwe_ids",
]
CPE_COLUMNS = [
    "cve_id",
    "criteria",
    "vendor",
    "product",
    "version_start_incl",
    "version_start_excl",
    "version_end_incl",
    "version_end_excl",
    "vulnerable",
]
KEV_COLUMNS = [
    "cve_id",
    "vendor_project",
    "product",
    "vulnerability_name",
    "date_added",
    "short_description",
    "required_action",
    "due_date",
    "known_ransomware_campaign_use",
    "cwes",
]
EPSS_COLUMNS = ["cve_id", "score_date", "epss", "percentile", "model_version"]
ASSET_COLUMNS = [
    "asset_id",
    "hostname",
    "ip_address",
    "operating_system",
    "environment",
    "internet_facing",
    "owner",
    "criticality",
]
SOFTWARE_COLUMNS = ["asset_id", "vendor", "product", "version"]


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
def _parse_dt(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    text = str(value).replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        try:
            parsed = datetime.strptime(text, "%Y-%m-%dT%H:%M:%S.%f")
        except ValueError:
            return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _parse_date(value: Optional[str]) -> Optional[date]:
    if not value:
        return None
    text = str(value)[:10]
    try:
        return date.fromisoformat(text)
    except ValueError:
        return None


def _best_cvss(metrics: dict[str, Any]) -> tuple[Optional[str], Optional[float], Optional[str], Optional[str]]:
    """Pick the newest CVSS version NVD published, preferring a Primary score."""
    for key in CVSS_PREFERENCE:
        entries = metrics.get(key) or []
        if not entries:
            continue
        entries = sorted(entries, key=lambda e: 0 if e.get("type") == "Primary" else 1)
        data = entries[0].get("cvssData", {})
        version = data.get("version") or key.replace("cvssMetricV", "").replace("V", "")
        score = data.get("baseScore")
        severity = data.get("baseSeverity") or entries[0].get("baseSeverity")
        vector = data.get("vectorString")
        return (
            str(version) if version else None,
            float(score) if score is not None else None,
            severity,
            vector,
        )
    return None, None, None, None


def _english(values: Iterable[dict[str, Any]]) -> str:
    for item in values or []:
        if item.get("lang") == "en":
            return (item.get("value") or "").strip()
    return ""


def parse_cpe(criteria: str) -> tuple[Optional[str], Optional[str], Optional[str]]:
    """cpe:2.3:part:vendor:product:version:... -> (vendor, product, version).

    Colons inside a component are escaped with a backslash in CPE 2.3; none of
    the components we use here (vendor, product, version) contain one in
    practice, and the split below keeps a note of that limit.
    """
    parts = criteria.split(":")
    if len(parts) < 6:
        return None, None, None

    def clean(value: str) -> Optional[str]:
        value = value.replace("\\", "")
        return None if value in {"", "*", "-"} else value.lower()

    return clean(parts[3]), clean(parts[4]), clean(parts[5])


def _iter_cpe_matches(configurations: list[dict]) -> Iterable[dict]:
    for config in configurations or []:
        for node in config.get("nodes", []) or []:
            for match in node.get("cpeMatch", []) or []:
                yield match
            for child in node.get("children", []) or []:
                for match in child.get("cpeMatch", []) or []:
                    yield match


# ---------------------------------------------------------------------------
# normalisers
# ---------------------------------------------------------------------------
def normalize_nvd(payload: dict) -> tuple[pd.DataFrame, pd.DataFrame]:
    cve_rows: list[dict] = []
    cpe_rows: dict[tuple[str, str], dict] = {}

    for item in payload.get("vulnerabilities", []) or []:
        cve = item.get("cve") or {}
        cve_id = cve.get("id")
        if not cve_id:
            continue

        version, score, severity, vector = _best_cvss(cve.get("metrics") or {})
        cwes = sorted(
            {
                w.get("value")
                for weakness in cve.get("weaknesses", []) or []
                for w in weakness.get("description", []) or []
                if w.get("value")
            }
        )

        cve_rows.append(
            {
                "cve_id": cve_id,
                "published_at": _parse_dt(cve.get("published")),
                "last_modified_at": _parse_dt(cve.get("lastModified")),
                "vuln_status": cve.get("vulnStatus"),
                "source_identifier": cve.get("sourceIdentifier"),
                "description": _english(cve.get("descriptions", [])),
                "cvss_version": version,
                "cvss_base_score": score,
                "cvss_severity": severity,
                "cvss_vector": vector,
                "cwe_ids": cwes,
            }
        )

        for match in _iter_cpe_matches(cve.get("configurations", []) or []):
            criteria = match.get("criteria")
            if not criteria or not match.get("vulnerable", True):
                continue
            vendor, product, _ = parse_cpe(criteria)
            cpe_rows[(cve_id, criteria)] = {
                "cve_id": cve_id,
                "criteria": criteria,
                "vendor": vendor,
                "product": product,
                "version_start_incl": match.get("versionStartIncluding"),
                "version_start_excl": match.get("versionStartExcluding"),
                "version_end_incl": match.get("versionEndIncluding"),
                "version_end_excl": match.get("versionEndExcluding"),
                "vulnerable": True,
            }

    cve_frame = pd.DataFrame(cve_rows, columns=CVE_COLUMNS)
    cpe_frame = pd.DataFrame(list(cpe_rows.values()), columns=CPE_COLUMNS)
    log.info("normalised %s CVEs and %s CPE matches", len(cve_frame), len(cpe_frame))
    return cve_frame, cpe_frame


def normalize_kev(payload: dict) -> pd.DataFrame:
    rows = []
    for item in payload.get("vulnerabilities", []) or []:
        cve_id = item.get("cveID")
        if not cve_id:
            continue
        rows.append(
            {
                "cve_id": cve_id,
                "vendor_project": item.get("vendorProject"),
                "product": item.get("product"),
                "vulnerability_name": item.get("vulnerabilityName"),
                "date_added": _parse_date(item.get("dateAdded")),
                "short_description": item.get("shortDescription"),
                "required_action": item.get("requiredAction"),
                "due_date": _parse_date(item.get("dueDate")),
                "known_ransomware_campaign_use": str(
                    item.get("knownRansomwareCampaignUse", "")
                ).strip().lower()
                == "known",
                "cwes": list(item.get("cwes") or []),
            }
        )
    frame = pd.DataFrame(rows, columns=KEV_COLUMNS)
    log.info("normalised %s KEV entries", len(frame))
    return frame


def normalize_epss(payload: dict) -> pd.DataFrame:
    score_date = _parse_date(str(payload.get("score_date", ""))[:10]) or date.today()
    model_version = payload.get("model_version")
    rows = [
        {
            "cve_id": entry["cve"],
            "score_date": score_date,
            "epss": float(entry["epss"]),
            "percentile": float(entry["percentile"]),
            "model_version": model_version,
        }
        for entry in payload.get("scores", []) or []
        if entry.get("cve")
    ]
    frame = pd.DataFrame(rows, columns=EPSS_COLUMNS)
    log.info("normalised %s EPSS scores for %s", len(frame), score_date)
    return frame


def split_assets(inventory: pd.DataFrame) -> tuple[pd.DataFrame, pd.DataFrame]:
    assets = (
        inventory.sort_values(["asset_id", "vendor", "product"])
        .drop_duplicates("asset_id")[ASSET_COLUMNS]
        .reset_index(drop=True)
    )
    software = inventory[SOFTWARE_COLUMNS].drop_duplicates().reset_index(drop=True)
    log.info("normalised %s assets and %s software rows", len(assets), len(software))
    return assets, software
