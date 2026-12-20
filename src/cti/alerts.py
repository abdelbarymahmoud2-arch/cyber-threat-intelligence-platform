"""Alerting for anything at or above the risk threshold.

Two channels: a Telegram bot message and plain SMTP email. Both are optional -
with ALERTS_DRY_RUN=true (the default) the run prints the alerts it would send
and records them with status 'skipped', which keeps a demo run from messaging
anyone.

Every alert is written to gold.alert with a unique key of
(snapshot_date, cve_id, asset_id, channel), so re-running the pipeline on the
same day never sends the same alert twice.
"""

from __future__ import annotations

import logging
import smtplib
from datetime import date
from email.message import EmailMessage
from typing import Optional

import pandas as pd
import requests
from sqlalchemy.engine import Engine

from . import db
from .config import settings

log = logging.getLogger(__name__)

ALERT_COLUMNS = [
    "snapshot_date",
    "cve_id",
    "asset_id",
    "risk_score",
    "risk_band",
    "channel",
    "status",
    "detail",
]

QUERY = """
WITH latest AS (SELECT max(snapshot_date_key) AS key FROM gold.fact_vulnerability_daily)
SELECT
    d.full_date            AS snapshot_date,
    v.cve_id               AS cve_id,
    COALESCE(a.asset_id, '') AS asset_id,
    f.risk_score           AS risk_score,
    f.risk_band            AS risk_band,
    v.cvss_base_score      AS cvss_base_score,
    v.severity             AS severity,
    v.is_kev               AS is_kev,
    COALESCE(fd.epss, 0)   AS epss,
    a.internet_facing      AS internet_facing,
    v.description          AS description
FROM gold.fact_cve_asset_exposure f
JOIN gold.dim_date          d ON d.date_key = f.snapshot_date_key
JOIN gold.dim_vulnerability v ON v.vuln_key = f.vuln_key
JOIN gold.dim_asset         a ON a.asset_key = f.asset_key
LEFT JOIN gold.fact_vulnerability_daily fd
       ON fd.snapshot_date_key = f.snapshot_date_key AND fd.vuln_key = f.vuln_key
WHERE f.risk_score >= :threshold
  AND f.snapshot_date_key = (SELECT key FROM latest)

UNION ALL

SELECT
    d.full_date            AS snapshot_date,
    v.cve_id               AS cve_id,
    ''                     AS asset_id,
    f.risk_score           AS risk_score,
    f.risk_band            AS risk_band,
    v.cvss_base_score      AS cvss_base_score,
    v.severity             AS severity,
    f.is_kev               AS is_kev,
    COALESCE(f.epss, 0)    AS epss,
    NULL                   AS internet_facing,
    v.description          AS description
FROM gold.fact_vulnerability_daily f
JOIN gold.dim_date          d ON d.date_key = f.snapshot_date_key
JOIN gold.dim_vulnerability v ON v.vuln_key = f.vuln_key
WHERE f.risk_score >= :threshold
  AND f.snapshot_date_key = (SELECT key FROM latest)
ORDER BY risk_score DESC
"""


def collect(engine: Engine, threshold: float) -> pd.DataFrame:
    frame = db.read_frame(engine, QUERY, threshold=threshold)
    log.info("%s alerts at or above %.1f", len(frame), threshold)
    return frame


def format_message(row: pd.Series) -> str:
    where = f" on {row['asset_id']}" if row["asset_id"] else " (no asset matched)"
    exposure = (
        "internet facing"
        if row.get("internet_facing") is True
        else ("internal" if row["asset_id"] else "not installed here")
    )
    description = (row.get("description") or "").strip()
    if len(description) > 220:
        description = description[:217] + "..."
    return (
        f"[{str(row['risk_band']).upper()}] risk {row['risk_score']:.1f} - {row['cve_id']}{where}\n"
        f"CVSS {row['cvss_base_score']} | KEV {'yes' if row['is_kev'] else 'no'} | "
        f"EPSS {row['epss']:.3f} | {exposure}\n"
        f"{description}"
    )


def send_telegram(text: str) -> tuple[bool, str]:
    token, chat_id = settings.telegram_bot_token, settings.telegram_chat_id
    if not token or not chat_id:
        return False, "telegram not configured"
    response = requests.post(
        f"https://api.telegram.org/bot{token}/sendMessage",
        json={"chat_id": chat_id, "text": text, "disable_web_page_preview": True},
        timeout=30,
    )
    if response.status_code >= 300:
        return False, f"telegram HTTP {response.status_code}: {response.text[:200]}"
    return True, "sent"


def send_email(subject: str, body: str) -> tuple[bool, str]:
    if not (settings.smtp_host and settings.alert_email_to and settings.alert_email_from):
        return False, "email not configured"
    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = settings.alert_email_from
    message["To"] = settings.alert_email_to
    message.set_content(body)
    try:
        with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=30) as smtp:
            smtp.starttls()
            if settings.smtp_user and settings.smtp_password:
                smtp.login(settings.smtp_user, settings.smtp_password)
            smtp.send_message(message)
    except Exception as exc:  # noqa: BLE001 - the reason matters, not the type
        return False, f"email failed: {exc}"
    return True, "sent"


def dispatch(
    engine: Engine,
    threshold: Optional[float] = None,
    dry_run: Optional[bool] = None,
    max_messages: int = 10,
) -> dict:
    threshold = settings.risk_alert_threshold if threshold is None else threshold
    dry_run = settings.alerts_dry_run if dry_run is None else dry_run

    alerts = collect(engine, threshold)
    if alerts.empty:
        return {"alerts": 0, "sent": 0, "skipped": 0, "failed": 0}

    channel = "dry-run" if dry_run else ("telegram" if settings.telegram_bot_token else "email")
    rows: list[tuple] = []
    sent = skipped = failed = 0

    digest_lines = [format_message(row) for _, row in alerts.head(max_messages).iterrows()]
    if len(alerts) > max_messages:
        digest_lines.append(f"... and {len(alerts) - max_messages} more")
    digest = "\n\n".join(digest_lines)

    bulk_status = ("skipped", "dry run - nothing sent")
    if not dry_run:
        if channel == "telegram":
            ok, detail = send_telegram(digest)
        else:
            ok, detail = send_email(
                f"[CTI] {len(alerts)} vulnerabilities at risk >= {threshold:.0f}",
                digest,
            )
        bulk_status = ("sent", detail) if ok else ("failed", detail)
        log.info("alert dispatch via %s: %s", channel, detail)

    for _, row in alerts.iterrows():
        status = bulk_status[0] if not dry_run else "skipped"
        detail = bulk_status[1]
        if dry_run:
            log.info("DRY RUN alert: %s", format_message(row).replace("\n", " | "))
        rows.append(
            (
                row["snapshot_date"],
                row["cve_id"],
                row["asset_id"],
                float(row["risk_score"]),
                row["risk_band"],
                channel,
                status,
                detail,
            )
        )
        if status == "sent":
            sent += 1
        elif status == "failed":
            failed += 1
        else:
            skipped += 1

    db.upsert(
        engine,
        "gold",
        "alert",
        ALERT_COLUMNS,
        rows,
        conflict_cols=["snapshot_date", "cve_id", "asset_id", "channel"],
        update_cols=[],
    )

    return {
        "alerts": int(len(alerts)),
        "sent": sent,
        "skipped": skipped,
        "failed": failed,
        "channel": channel,
    }


def already_alerted(engine: Engine, snapshot_date: date) -> int:
    frame = db.read_frame(
        engine,
        "SELECT count(*) AS n FROM gold.alert WHERE snapshot_date = :d",
        d=snapshot_date,
    )
    return int(frame["n"].iloc[0]) if not frame.empty else 0
