"""Configuration settings for Sentinel VPS security system."""

import os
from pathlib import Path
from dotenv import load_dotenv

# Base Paths
BASE_DIR = Path(__file__).resolve().parent.parent
ROOT_DIR = BASE_DIR.parent

# Load environment variables from sentinel/.env or sentinel/backend/.env
load_dotenv(ROOT_DIR / ".env")
load_dotenv(BASE_DIR / ".env")

DATA_DIR = Path(os.getenv("SENTINEL_DATA_DIR", ROOT_DIR / "data"))
DATA_DIR.mkdir(parents=True, exist_ok=True)

# Database
DB_PATH = os.getenv("SENTINEL_DB_PATH", str(DATA_DIR / "sentinel.db"))
DATABASE_URL = f"sqlite:///{DB_PATH}"

# Server Port & Host
PORT = int(os.getenv("PORT", "9000"))
HOST = os.getenv("HOST", "0.0.0.0")

# Security Monitoring & Ingestion
AUTH_LOG_PATH = os.getenv("AUTH_LOG_PATH", "/var/log/auth.log")
ENABLE_SIMULATION_MODE = os.getenv("ENABLE_SIMULATION_MODE", "true").lower() in ("true", "1", "yes")

# Mitigation & Response Defaults
AUTO_BLOCK_DEFAULT = os.getenv("AUTO_BLOCK_DEFAULT", "false").lower() in ("true", "1", "yes")
MIN_RISK_THRESHOLD = int(os.getenv("MIN_RISK_THRESHOLD", "60"))

# Gemini AI Integration
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "")
GEMINI_MODEL = os.getenv("GEMINI_MODEL", "gemini-1.5-flash")

# Primary Alert Channels (Telegram & Email)
TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "")
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID", "")

SMTP_HOST = os.getenv("SMTP_HOST", "")
SMTP_PORT = int(os.getenv("SMTP_PORT", "587"))
SMTP_USER = os.getenv("SMTP_USER", "")
SMTP_PASSWORD = os.getenv("SMTP_PASSWORD", "")
ALERT_EMAIL_TO = os.getenv("ALERT_EMAIL_TO", "")
ALERT_EMAIL_FROM = os.getenv("ALERT_EMAIL_FROM", "")
