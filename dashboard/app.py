"""Streamlit dashboard over the gold layer.

    streamlit run dashboard/app.py

Reads only the gold views, so what you see here is the same model Power BI
connects to (see docs/powerbi.md).
"""

from __future__ import annotations

import os

import pandas as pd
import plotly.express as px
import streamlit as st
from sqlalchemy import create_engine, text
from sqlalchemy.exc import ProgrammingError

DATABASE_URL = os.getenv(
    "DATABASE_URL", "postgresql+psycopg2://cti:cti@localhost:5432/cti"
)

st.set_page_config(page_title="CTI Risk Dashboard", page_icon="🛡️", layout="wide")


@st.cache_resource
def get_engine():
    return create_engine(DATABASE_URL, pool_pre_ping=True)


@st.cache_data(ttl=300)
def query(sql: str, params: dict | None = None) -> pd.DataFrame:
    with get_engine().connect() as conn:
        return pd.read_sql(text(sql), conn, params=params or {})


def load(name: str, sql: str) -> pd.DataFrame:
    try:
        return query(sql)
    except (ProgrammingError, Exception) as exc:  # noqa: BLE001
        st.error(
            f"Could not read {name}. Has the pipeline run yet? "
            f"Try `python -m cti.pipeline run --sample`.\n\n{exc}"
        )
        st.stop()


st.title("🛡️ Cyber Threat Intelligence — Risk Dashboard")
st.caption(
    "NVD CVEs + CISA KEV + FIRST EPSS scored against our own asset inventory. "
    "Scores are 0-100; the alert threshold is 85."
)

summary = load(
    "the daily trend",
    "SELECT * FROM gold.v_daily_trend ORDER BY full_date DESC LIMIT 1",
)
top = load("the top risks", "SELECT * FROM gold.v_top_risks ORDER BY risk_score DESC")
posture = load(
    "asset posture", "SELECT * FROM gold.v_asset_posture ORDER BY max_risk DESC"
)
exposure = load(
    "asset exposure", "SELECT * FROM gold.v_asset_exposure ORDER BY risk_score DESC"
)
trend = load("the trend", "SELECT * FROM gold.v_daily_trend ORDER BY full_date")
alerts = query("SELECT * FROM gold.alert ORDER BY created_at DESC LIMIT 200")

# ---------------------------------------------------------------- KPI row
latest = summary.iloc[0] if not summary.empty else None
col1, col2, col3, col4, col5 = st.columns(5)
col1.metric("CVEs scored", int(latest["scored_cves"]) if latest is not None else 0)
col2.metric("In KEV", int(latest["kev_cves"]) if latest is not None else 0)
col3.metric("Critical", int(latest["critical_cves"]) if latest is not None else 0)
col4.metric("Exposed assets", int(len(posture)))
col5.metric("Avg risk", f"{float(latest['avg_risk']):.1f}" if latest is not None else "-")

# ---------------------------------------------------------------- top risks
st.subheader("Highest-risk vulnerabilities")
st.dataframe(
    top[
        [
            "cve_id",
            "severity",
            "cvss_base_score",
            "is_kev",
            "epss",
            "risk_score",
            "risk_band",
            "affected_assets",
        ]
    ],
    use_container_width=True,
    hide_index=True,
)

left, right = st.columns(2)

with left:
    st.subheader("Risk by asset")
    if not posture.empty:
        chart = px.bar(
            posture,
            x="asset_id",
            y="max_risk",
            color="internet_facing",
            hover_data=["environment", "criticality", "matched_cves", "kev_cves"],
            labels={"max_risk": "highest risk score", "internet_facing": "internet facing"},
        )
        chart.add_hline(y=85, line_dash="dash", line_color="red", annotation_text="alert threshold")
        st.plotly_chart(chart, use_container_width=True)
    else:
        st.info("No asset exposure in the latest snapshot.")

with right:
    st.subheader("Severity mix")
    if not top.empty:
        counts = top["severity"].fillna("UNKNOWN").value_counts().reset_index()
        counts.columns = ["severity", "count"]
        st.plotly_chart(
            px.pie(counts, names="severity", values="count", hole=0.45),
            use_container_width=True,
        )

st.subheader("Trend")
if len(trend) > 1:
    st.plotly_chart(
        px.line(trend, x="full_date", y=["critical_cves", "kev_cves", "scored_cves"]),
        use_container_width=True,
    )
else:
    st.info("One snapshot so far — the trend appears after the pipeline has run on two days.")

st.subheader("Which CVE hits which host")
st.dataframe(
    exposure[
        [
            "asset_id",
            "hostname",
            "environment",
            "internet_facing",
            "cve_id",
            "severity",
            "is_kev",
            "vendor",
            "product",
            "matched_version",
            "risk_score",
            "risk_band",
        ]
    ],
    use_container_width=True,
    hide_index=True,
)

with st.expander(f"Alert log ({len(alerts)} rows)"):
    st.dataframe(alerts, use_container_width=True, hide_index=True)

st.caption(
    "Data source: the gold layer of the CTI platform. "
    "Rebuild with `python -m cti.pipeline run` (live feeds) or `--sample` (bundled payloads)."
)
