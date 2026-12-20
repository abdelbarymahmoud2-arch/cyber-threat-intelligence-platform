"""Environment driven configuration. Everything has a working default so the
demo runs without a .env file."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

try:  # python-dotenv is optional at runtime
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:  # pragma: no cover - only when the dependency is absent
    pass


def _bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None or raw == "":
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    database_url: str
    data_dir: Path
    nvd_api_key: str | None
    nvd_window_days: int
    asset_inventory_path: Path
    risk_alert_threshold: float
    alerts_dry_run: bool
    telegram_bot_token: str | None
    telegram_chat_id: str | None
    smtp_host: str | None
    smtp_port: int
    smtp_user: str | None
    smtp_password: str | None
    alert_email_from: str | None
    alert_email_to: str | None

    @property
    def bronze_dir(self) -> Path:
        return self.data_dir / "bronze"

    @classmethod
    def from_env(cls) -> "Settings":
        return cls(
            database_url=os.getenv(
                "DATABASE_URL", "postgresql+psycopg2://cti:cti@localhost:5432/cti"
            ),
            data_dir=Path(os.getenv("CTI_DATA_DIR", "./data")),
            nvd_api_key=os.getenv("NVD_API_KEY") or None,
            nvd_window_days=int(os.getenv("NVD_WINDOW_DAYS", "30")),
            asset_inventory_path=Path(
                os.getenv("ASSET_INVENTORY_PATH", "./data/assets_inventory.sample.csv")
            ),
            risk_alert_threshold=float(os.getenv("RISK_ALERT_THRESHOLD", "85")),
            alerts_dry_run=_bool("ALERTS_DRY_RUN", True),
            telegram_bot_token=os.getenv("TELEGRAM_BOT_TOKEN") or None,
            telegram_chat_id=os.getenv("TELEGRAM_CHAT_ID") or None,
            smtp_host=os.getenv("SMTP_HOST") or None,
            smtp_port=int(os.getenv("SMTP_PORT", "587")),
            smtp_user=os.getenv("SMTP_USER") or None,
            smtp_password=os.getenv("SMTP_PASSWORD") or None,
            alert_email_from=os.getenv("ALERT_EMAIL_FROM") or None,
            alert_email_to=os.getenv("ALERT_EMAIL_TO") or None,
        )


settings = Settings.from_env()
