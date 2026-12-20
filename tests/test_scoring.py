import pytest

from cti.scoring import (
    EXPOSURE_INTERNAL,
    EXPOSURE_INTERNET_FACING,
    explain,
    exposure_score,
    risk_band,
    risk_score,
)


def test_worst_case_is_capped_at_100():
    assert risk_score(10.0, True, 1.0, EXPOSURE_INTERNET_FACING) == 100.0


def test_cvss_alone_is_scaled_to_40_points():
    assert risk_score(10.0, False, 0.0) == 40.0
    assert risk_score(5.0, False, 0.0) == 20.0
    assert risk_score(None, False, None) == 0.0


def test_kev_adds_25_points():
    assert risk_score(0.0, True, 0.0) == 25.0


def test_epss_is_weighted_to_25_points():
    assert risk_score(0.0, False, 0.5) == 12.5
    assert risk_score(0.0, False, 1.0) == 25.0


def test_exposure_points():
    assert exposure_score(None) == 0.0
    assert exposure_score(True) == EXPOSURE_INTERNET_FACING
    assert exposure_score(False) == EXPOSURE_INTERNAL


def test_unknown_inputs_are_treated_as_zero():
    assert risk_score(None, False, None, None) == 0.0


def test_cvss_above_ten_is_clipped():
    assert risk_score(12.0, False, 0.0) == 40.0


def test_bands():
    assert risk_band(100) == "critical"
    assert risk_band(85) == "critical"
    assert risk_band(84.99) == "high"
    assert risk_band(70) == "high"
    assert risk_band(69.9) == "medium"
    assert risk_band(40) == "medium"
    assert risk_band(39.9) == "low"


def test_explain_matches_risk_score():
    breakdown = explain("CVE-2021-44228", 10.0, True, 0.97451, EXPOSURE_INTERNET_FACING)
    assert breakdown.score == risk_score(10.0, True, 0.97451, EXPOSURE_INTERNET_FACING)
    assert breakdown.cvss_points == 40.0
    assert breakdown.kev_points == 25.0
    assert breakdown.epss_points == pytest.approx(24.36, abs=0.01)
    assert breakdown.exposure_points == 10.0
    assert breakdown.band == "critical"


def test_kev_without_asset_can_still_alert():
    # a CVE that is not installed anywhere still clears 85 if it is in KEV and
    # the exploitation probability is high enough - that is intended
    assert risk_score(9.8, True, 0.99) > 85
