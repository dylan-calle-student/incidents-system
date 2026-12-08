"""Playbook orchestrator and notification dispatcher."""

import asyncio
import logging
from datetime import datetime, timedelta, timezone
from sqlalchemy.orm import Session

from app.config import (
    TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID,
    SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASSWORD,
    ALERT_EMAIL_TO, ALERT_EMAIL_FROM,
    MIN_RISK_THRESHOLD, AUTO_BLOCK_DEFAULT
)
from app.db.database import SessionLocal
from app.db.models import Incident, Setting, BlockedIP, TrustedIP
from app.playbooks.telegram import send_telegram_alert
from app.playbooks.email_notifier import send_email_alert
from app.playbooks.firewall import block_ip, expel_ip_sessions

logger = logging.getLogger("sentinel.playbooks.dispatcher")

MEDIUM_BLOCK_DELAY_SECONDS = 15 * 60  # 15 minutes


def get_setting(db: Session, key: str, default: str = "") -> str:
    s = db.query(Setting).filter(Setting.key == key).first()
    return s.value if s and s.value else default


def get_response_mode(db: Session) -> str:
    """Returns active response mode: 'strict', 'medium', or 'manual'."""
    mode = get_setting(db, "response_mode", "").lower()
    if mode in ("strict", "medium", "manual"):
        return mode
    auto_block = get_setting(db, "auto_block_enabled", str(AUTO_BLOCK_DEFAULT)).lower() in ("true", "1")
    return "strict" if auto_block else "manual"


def _apply_firewall_block(
    ip_address: str,
    reason: str,
    db: Session,
    expel_connections: bool = False,
) -> str:
    """Blocks an IP at the system firewall, optionally expels active connections, and records it."""
    expelled_count = 0
    if expel_connections and ip_address not in ("127.0.0.1", "::1", "localhost"):
        expelled_count, _ = expel_ip_sessions(ip_address)

    blocked, _ = block_ip(ip_address, dry_run=False)
    existing = db.query(BlockedIP).filter(BlockedIP.ip_address == ip_address).first()
    if not existing:
        db.add(BlockedIP(ip_address=ip_address, reason=reason))
        db.commit()
    status = "FIREWALL_BLOCKED" if blocked else "FIREWALL_FAILED"
    if expelled_count > 0:
        return f"{status}, EXPELLED_{expelled_count}_CONNS"
    return status


async def execute_playbooks(incident: Incident, db: Session) -> str:
    """
    Executes automated response playbooks based on response_mode:
    - strict: notify + auto-block immediately when risk >= threshold
    - medium: notify + schedule auto-block in 15 min if no human action is taken
    - manual: notify only, never auto-block
    """
    actions_taken = []

    # Read active settings from DB with fallback to env vars
    tg_token = get_setting(db, "telegram_bot_token", TELEGRAM_BOT_TOKEN)
    tg_chat = get_setting(db, "telegram_chat_id", TELEGRAM_CHAT_ID)

    smtp_h = get_setting(db, "smtp_host", SMTP_HOST)
    smtp_p = int(get_setting(db, "smtp_port", str(SMTP_PORT)))
    smtp_u = get_setting(db, "smtp_user", SMTP_USER)
    smtp_pw = get_setting(db, "smtp_password", SMTP_PASSWORD)
    mail_to = get_setting(db, "alert_email_to", ALERT_EMAIL_TO)
    mail_from = get_setting(db, "alert_email_from", ALERT_EMAIL_FROM)

    response_mode = get_response_mode(db)
    min_risk = int(get_setting(db, "min_risk_threshold", str(MIN_RISK_THRESHOLD)))

    if incident.risk_score < min_risk:
        return "NONE (Risk below notification threshold)"

    # 1. Telegram Dispatch
    if tg_token and tg_chat:
        tg_ok = await send_telegram_alert(
            bot_token=tg_token,
            chat_id=tg_chat,
            event_type=incident.event_type,
            source_ip=incident.source_ip,
            user_attempted=incident.user_attempted,
            severity=incident.severity,
            risk_score=incident.risk_score,
            explanation=incident.explanation,
        )
        if tg_ok:
            actions_taken.append("TELEGRAM_DISPATCHED")

    # 2. Email Dispatch
    if smtp_h and mail_to:
        email_ok = await send_email_alert(
            smtp_host=smtp_h,
            smtp_port=smtp_p,
            smtp_user=smtp_u,
            smtp_password=smtp_pw,
            from_email=mail_from,
            to_email=mail_to,
            event_type=incident.event_type,
            source_ip=incident.source_ip,
            user_attempted=incident.user_attempted,
            severity=incident.severity,
            risk_score=incident.risk_score,
            explanation=incident.explanation,
        )
        if email_ok:
            actions_taken.append("EMAIL_DISPATCHED")

    # 3. Containment based on response_mode (never auto-block trusted IPs)
    is_trusted = db.query(TrustedIP).filter(TrustedIP.ip_address == incident.source_ip).first() is not None
    if not is_trusted:
        should_expel = incident.event_type in (
            "UNAUTHORIZED_SSH_LOGIN",
            "SSH_BRUTE_FORCE",
            "REVERSE_SHELL",
        )
        if response_mode == "strict":
            result = _apply_firewall_block(
                incident.source_ip,
                f"Auto-mitigation (Strict): {incident.event_type} (Risk: {incident.risk_score})",
                db,
                expel_connections=should_expel,
            )
            actions_taken.append(result)
        elif response_mode == "medium":
            actions_taken.append("PENDING_BLOCK_15M")
        else:
            actions_taken.append("MANUAL_NOTIFY_ONLY")

    action_summary = ", ".join(actions_taken) if actions_taken else "LOGGED_ONLY"
    incident.action_taken = action_summary
    db.commit()
    return action_summary


def process_pending_blocks(db: Session, now: datetime | None = None) -> int:
    """Blocks IPs from 'medium' mode incidents after 15 minutes if no human action was taken."""
    current_time = now or datetime.now(timezone.utc)
    cutoff = current_time - timedelta(seconds=MEDIUM_BLOCK_DELAY_SECONDS)

    pending_incidents = (
        db.query(Incident)
        .filter(
            Incident.is_resolved == False,  # noqa: E712
            Incident.action_taken.contains("PENDING_BLOCK_15M"),
        )
        .all()
    )

    executed = 0
    for inc in pending_incidents:
        inc_ts = inc.timestamp
        if inc_ts is None:
            continue
        if inc_ts.tzinfo is None:
            inc_ts = inc_ts.replace(tzinfo=timezone.utc)
        if inc_ts > cutoff:
            continue

        is_trusted = db.query(TrustedIP).filter(TrustedIP.ip_address == inc.source_ip).first() is not None
        already_blocked = db.query(BlockedIP).filter(BlockedIP.ip_address == inc.source_ip).first() is not None

        if is_trusted:
            inc.action_taken = inc.action_taken.replace("PENDING_BLOCK_15M", "CANCELLED_TRUSTED_IP")
            db.commit()
            continue

        if already_blocked:
            inc.action_taken = inc.action_taken.replace("PENDING_BLOCK_15M", "ALREADY_BLOCKED")
            db.commit()
            continue

        result = _apply_firewall_block(
            inc.source_ip,
            f"Auto-mitigation (Medium 15m timeout): {inc.event_type} (Risk: {inc.risk_score})",
            db,
            expel_connections=inc.event_type in (
                "UNAUTHORIZED_SSH_LOGIN",
                "SSH_BRUTE_FORCE",
                "REVERSE_SHELL",
            ),
        )
        inc.action_taken = inc.action_taken.replace("PENDING_BLOCK_15M", f"AUTO_BLOCKED_15M ({result})")
        db.commit()
        executed += 1
        logger.warning(f"Medium mode 15m timeout reached: blocked {inc.source_ip} for incident ID={inc.id}")

    return executed


async def monitor_delayed_blocks() -> None:
    """Background task: checks every 30s for medium-mode incidents awaiting 15-min auto-block."""
    while True:
        try:
            await asyncio.sleep(30)
            db = SessionLocal()
            try:
                process_pending_blocks(db)
            finally:
                db.close()
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.error(f"Error in delayed block monitor: {exc}")
