"""Playbook orchestrator and notification dispatcher."""

import logging
from sqlalchemy.orm import Session
from app.config import (
    TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID,
    SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASSWORD,
    ALERT_EMAIL_TO, ALERT_EMAIL_FROM,
    MIN_RISK_THRESHOLD, AUTO_BLOCK_DEFAULT
)
from app.db.models import Incident, Setting, BlockedIP
from app.playbooks.telegram import send_telegram_alert
from app.playbooks.email_notifier import send_email_alert
from app.playbooks.firewall import block_ip

logger = logging.getLogger("sentinel.playbooks.dispatcher")

def get_setting(db: Session, key: str, default: str = "") -> str:
    s = db.query(Setting).filter(Setting.key == key).first()
    return s.value if s and s.value else default

async def execute_playbooks(incident: Incident, db: Session) -> str:
    """
    Executes automated response playbooks:
    1. Telegram Alert
    2. Email Alert
    3. Firewall Containment (if auto-block enabled and risk >= threshold)
    Returns a comma-separated summary of actions taken.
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

    auto_block = get_setting(db, "auto_block_enabled", str(AUTO_BLOCK_DEFAULT)).lower() in ("true", "1")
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
            explanation=incident.explanation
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
            explanation=incident.explanation
        )
        if email_ok:
            actions_taken.append("EMAIL_DISPATCHED")

    # 3. Active Firewall Containment
    if auto_block and incident.risk_score >= 80:
        blocked, msg = block_ip(incident.source_ip, dry_run=False)
        actions_taken.append("FIREWALL_BLOCKED" if blocked else "FIREWALL_FAILED")
        
        # Record in BlockedIP table
        existing = db.query(BlockedIP).filter(BlockedIP.ip_address == incident.source_ip).first()
        if not existing:
            block_entry = BlockedIP(
                ip_address=incident.source_ip,
                reason=f"Auto-mitigation: {incident.event_type} (Risk: {incident.risk_score})"
            )
            db.add(block_entry)
            db.commit()

    action_summary = ", ".join(actions_taken) if actions_taken else "LOGGED_ONLY"
    incident.action_taken = action_summary
    db.commit()
    return action_summary
