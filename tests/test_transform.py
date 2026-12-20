import json
from datetime import date

import pandas as pd
import pytest

from cti.ingest import assets as assets_source
from cti.transform import gold, silver

from .conftest import PROJECT_ROOT, SAMPLES


@pytest.fixture(scope="module")
def nvd_payload():
    return json.loads((SAMPLES / "nvd_sample.json").read_text())


@pytest.fixture(scope="module")
def kev_payload():
    return json.loads((SAMPLES / "kev_sample.json").read_text())


@pytest.fixture(scope="module")
def epss_payload():
    return json.loads((SAMPLES / "epss_sample.json").read_text())


@pytest.fixture(scope="module")
def inventory():
    return assets_source.read_inventory(PROJECT_ROOT / "data" / "assets_inventory.sample.csv")


def test_normalize_nvd_parses_cvss_and_cwes(nvd_payload):
    cves, cpes = silver.normalize_nvd(nvd_payload)
    assert len(cves) == 8
    log4shell = cves.set_index("cve_id").loc["CVE-2021-44228"]
    assert float(log4shell["cvss_base_score"]) == 10.0
    assert log4shell["cvss_severity"] == "CRITICAL"
    assert "CWE-502" in list(log4shell["cwe_ids"])
    assert log4shell["published_at"].year == 2021


def test_normalize_nvd_extracts_cpe_ranges(nvd_payload):
    _, cpes = silver.normalize_nvd(nvd_payload)
    assert len(cpes) == 7  # the HTTP/2 CVE in the sample has no CPE configuration
    log4j = cpes[cpes["cve_id"] == "CVE-2021-44228"].iloc[0]
    assert log4j["vendor"] == "apache"
    assert log4j["product"] == "log4j"
    assert log4j["version_end_excl"] == "2.15.0"


def test_parse_cpe_handles_wildcards():
    assert silver.parse_cpe("cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*") == ("apache", "log4j", None)
    assert silver.parse_cpe("cpe:2.3:a:f5:big-ip:15.1.0:*:*:*:*:*:*")[2] == "15.1.0"
    assert silver.parse_cpe("not-a-cpe") == (None, None, None)


def test_normalize_kev(kev_payload):
    kev = silver.normalize_kev(kev_payload)
    assert len(kev) == 6
    log4shell = kev.set_index("cve_id").loc["CVE-2021-44228"]
    assert log4shell["known_ransomware_campaign_use"] in (True, False)
    assert log4shell["date_added"] == date(2021, 12, 10)


def test_normalize_epss(epss_payload):
    epss = silver.normalize_epss(epss_payload)
    assert len(epss) == 8
    assert epss["score_date"].iloc[0] == date(2026, 12, 20)
    assert epss["model_version"].iloc[0] == "v2025.03.14"


def test_split_assets(inventory):
    assets, software = silver.split_assets(inventory)
    assert len(assets) == 8
    assert len(software) == 12
    assert assets.set_index("asset_id").loc["web-prod-01", "internet_facing"] in (True, 1)


def test_match_exposures_only_matches_versions_in_range(nvd_payload, inventory):
    _, cpes = silver.normalize_nvd(nvd_payload)
    assets, software = silver.split_assets(inventory)
    vuln_keys = {cve: i + 1 for i, cve in enumerate(sorted(cpes["cve_id"].unique()))}
    asset_keys = {a: i + 1 for i, a in enumerate(assets["asset_id"])}
    product_keys = {
        (v, p): i + 1
        for i, (v, p) in enumerate(cpes[["vendor", "product"]].drop_duplicates().itertuples(index=False, name=None))
    }

    exposures = gold.match_exposures(cpes, software, assets, vuln_keys, asset_keys, product_keys)
    pairs = set(zip(exposures["cve_id"], exposures["asset_id"]))

    assert ("CVE-2021-44228", "web-prod-01") in pairs
    assert ("CVE-2022-22965", "web-prod-01") in pairs
    assert ("CVE-2024-3400", "fw-edge-01") in pairs
    # 2.17.1 is outside the Log4Shell range, so the patched host must not appear
    assert ("CVE-2021-44228", "web-prod-02") not in pairs
    assert ("CVE-2022-22965", "web-prod-02") not in pairs
    assert len(pairs) == 7


def test_score_exposures_uses_internet_facing_weight(nvd_payload, kev_payload, epss_payload, inventory):
    cves, cpes = silver.normalize_nvd(nvd_payload)
    kev = silver.normalize_kev(kev_payload)
    epss = silver.normalize_epss(epss_payload)
    assets, software = silver.split_assets(inventory)

    vuln_keys = {c: i + 1 for i, c in enumerate(cves["cve_id"])}
    asset_keys = {a: i + 1 for i, a in enumerate(assets["asset_id"])}
    product_keys = {
        (v, p): i + 1
        for i, (v, p) in enumerate(cpes[["vendor", "product"]].drop_duplicates().itertuples(index=False, name=None))
    }
    exposures = gold.match_exposures(cpes, software, assets, vuln_keys, asset_keys, product_keys)

    epss_map = epss.set_index("cve_id")["epss"].to_dict()
    scored = gold.score_exposures(exposures, cves, set(kev["cve_id"]), epss_map)
    row = scored[(scored["cve_id"] == "CVE-2021-44228") & (scored["asset_id"] == "web-prod-01")].iloc[0]
    assert row["exposure_score"] == 10.0
    assert row["risk_score"] > 90
    assert row["risk_band"] == "critical"


def test_dim_date_keys_are_yyyymmdd():
    frame = gold.dim_date_frame([date(2026, 12, 20), date(2026, 12, 18)])
    assert list(frame["date_key"]) == [20261218, 20261219, 20261220]
    assert frame["is_weekend"].iloc[-1] in (True, False)


def test_fact_posture_rolls_up_per_asset(nvd_payload, kev_payload, epss_payload, inventory):
    cves, cpes = silver.normalize_nvd(nvd_payload)
    kev = silver.normalize_kev(kev_payload)
    epss = silver.normalize_epss(epss_payload)
    assets, software = silver.split_assets(inventory)
    vuln_keys = {c: i + 1 for i, c in enumerate(cves["cve_id"])}
    asset_keys = {a: i + 1 for i, a in enumerate(assets["asset_id"])}
    product_keys = {
        (v, p): i + 1
        for i, (v, p) in enumerate(cpes[["vendor", "product"]].drop_duplicates().itertuples(index=False, name=None))
    }
    exposures = gold.match_exposures(cpes, software, assets, vuln_keys, asset_keys, product_keys)
    scored = gold.score_exposures(
        exposures, cves, set(kev["cve_id"]), epss.set_index("cve_id")["epss"].to_dict()
    )
    posture = gold.fact_posture_frame(scored, date(2026, 12, 20)).set_index("asset_key")

    web_key = asset_keys["web-prod-01"]
    assert posture.loc[web_key, "matched_cves"] == 2
    assert posture.loc[web_key, "kev_cves"] == 2
    assert posture.loc[web_key, "max_risk"] > 90
