"""Smoke test for the Streamlit app.

Skipped unless a database with a built gold layer is reachable, because the
dashboard is useless without one. Run it after `python -m cti.pipeline run
--sample`:

    DATABASE_URL=... pytest tests/test_dashboard.py
"""

import os
from pathlib import Path

import pytest

streamlit = pytest.importorskip("streamlit")

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def _database_ready() -> bool:
    if not os.getenv("DATABASE_URL"):
        return False
    try:
        from sqlalchemy import create_engine, text

        engine = create_engine(os.environ["DATABASE_URL"], pool_pre_ping=True)
        with engine.connect() as conn:
            return conn.execute(text("SELECT count(*) FROM gold.v_top_risks")).scalar() > 0
    except Exception:  # noqa: BLE001
        return False


@pytest.mark.skipif(not _database_ready(), reason="no built gold layer available")
def test_dashboard_renders_without_exception():
    from streamlit.testing.v1 import AppTest

    app = AppTest.from_file(str(PROJECT_ROOT / "dashboard" / "app.py"), default_timeout=60)
    app.run()

    assert not app.exception
    assert not app.error
    assert app.title[0].value.startswith("🛡️ Cyber Threat Intelligence")
    labels = [metric.label for metric in app.metric]
    assert "CVEs scored" in labels
