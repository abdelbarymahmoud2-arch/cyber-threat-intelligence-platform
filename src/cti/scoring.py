"""The 0-100 risk score.

One formula, four components, no hidden magic:

    cvss      0-40   the published base score scaled from 0-10
    kev       0-25   the CVE is in CISA's Known Exploited Vulnerabilities list
    epss      0-25   FIRST's probability of exploitation in the next 30 days
    exposure  0-10   one of our assets runs the affected product
                     10 when that asset is internet facing, 6 when it is not

The score is the sum, clipped to 0-100. The weights live in WEIGHTS so the
formula can be changed in one place, and explain() returns the breakdown the
dashboard and the alert message both print.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Optional

WEIGHTS = {"cvss": 40.0, "kev": 25.0, "epss": 25.0, "exposure": 10.0}

EXPOSURE_INTERNET_FACING = 10.0
EXPOSURE_INTERNAL = 6.0
EXPOSURE_NONE = 0.0

CRITICAL_BAND = 85.0
HIGH_BAND = 70.0
MEDIUM_BAND = 40.0


def exposure_score(internet_facing: Optional[bool]) -> float:
    """Exposure points for an asset match; None means no asset matched."""
    if internet_facing is None:
        return EXPOSURE_NONE
    return EXPOSURE_INTERNET_FACING if internet_facing else EXPOSURE_INTERNAL


def risk_score(
    cvss: Optional[float],
    is_kev: bool,
    epss: Optional[float],
    exposure: float = EXPOSURE_NONE,
) -> float:
    cvss_part = WEIGHTS["cvss"] * (max(0.0, min(float(cvss or 0.0), 10.0)) / 10.0)
    kev_part = WEIGHTS["kev"] if is_kev else 0.0
    epss_part = WEIGHTS["epss"] * max(0.0, min(float(epss or 0.0), 1.0))
    exposure_part = max(0.0, min(float(exposure or 0.0), WEIGHTS["exposure"]))
    return round(min(100.0, cvss_part + kev_part + epss_part + exposure_part), 2)


def risk_band(score: float) -> str:
    if score >= CRITICAL_BAND:
        return "critical"
    if score >= HIGH_BAND:
        return "high"
    if score >= MEDIUM_BAND:
        return "medium"
    return "low"


@dataclass(frozen=True)
class ScoreBreakdown:
    cve_id: str
    cvss: Optional[float]
    is_kev: bool
    epss: Optional[float]
    exposure: float
    cvss_points: float
    kev_points: float
    epss_points: float
    exposure_points: float
    score: float
    band: str

    def as_dict(self) -> dict:
        return asdict(self)


def explain(
    cve_id: str,
    cvss: Optional[float],
    is_kev: bool,
    epss: Optional[float],
    exposure: float = EXPOSURE_NONE,
) -> ScoreBreakdown:
    """Same numbers as risk_score(), itemised for a human."""
    cvss_points = round(
        WEIGHTS["cvss"] * (max(0.0, min(float(cvss or 0.0), 10.0)) / 10.0), 2
    )
    kev_points = WEIGHTS["kev"] if is_kev else 0.0
    epss_points = round(WEIGHTS["epss"] * max(0.0, min(float(epss or 0.0), 1.0)), 2)
    exposure_points = max(0.0, min(float(exposure or 0.0), WEIGHTS["exposure"]))
    score = round(min(100.0, cvss_points + kev_points + epss_points + exposure_points), 2)
    return ScoreBreakdown(
        cve_id=cve_id,
        cvss=cvss,
        is_kev=bool(is_kev),
        epss=epss,
        exposure=exposure,
        cvss_points=cvss_points,
        kev_points=kev_points,
        epss_points=epss_points,
        exposure_points=exposure_points,
        score=score,
        band=risk_band(score),
    )
