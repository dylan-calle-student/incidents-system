"""Telegram notification playbook with Spanish messages."""

import logging
import httpx

logger = logging.getLogger("sentinel.playbooks.telegram")

async def send_telegram_alert(
    bot_token: str,
    chat_id: str,
    event_type: str,
    source_ip: str,
    user_attempted: str | None,
    severity: str,
    risk_score: int,
    explanation: str
) -> bool:
    """Sends a rich formatted alert in Spanish to a Telegram chat/channel."""
    if not bot_token or not chat_id:
        logger.warning("Telegram alert skipped: bot_token or chat_id not configured.")
        return False

    severity_emojis = {
        "CRITICAL": "🚨",
        "HIGH": "⚠️",
        "MEDIUM": "🔍",
        "LOW": "ℹ️"
    }
    emoji = severity_emojis.get(severity, "⚡")

    severity_es = {
        "CRITICAL": "CRÍTICO",
        "HIGH": "ALTO",
        "MEDIUM": "MEDIO",
        "LOW": "BAJO"
    }.get(severity, severity)

    event_map = {
        "UNAUTHORIZED_SSH_LOGIN": "ACCESO SSH NO AUTORIZADO",
        "SSH_BRUTE_FORCE": "FUERZA BRUTA SSH",
        "PORT_SCAN": "ESCANEO DE PUERTOS DE RED",
        "REVERSE_SHELL": "SHELL INVERSA DETECTADA",
        "TEST_COMMUNICATION": "PRUEBA DE CONECTIVIDAD"
    }
    event_display = event_map.get(event_type, event_type)

    message_text = (
        f"{emoji} *ALERTA DE SEGURIDAD SENTINEL VPS*\n"
        f"━━━━━━━━━━━━━━━━━━━━━━\n"
        f"*Severidad:* `{severity_es}` | *Nivel de Riesgo:* `{risk_score}/100`\n"
        f"*Evento:* `{event_display}`\n"
        f"*IP de Origen:* `{source_ip}`\n"
        f"*Usuario Objetivo:* `{user_attempted or 'N/A'}`\n"
        f"━━━━━━━━━━━━━━━━━━━━━━\n"
        f"*Explicación Forense:*\n{explanation}\n"
        f"━━━━━━━━━━━━━━━━━━━━━━\n"
        f"🛡️ _Protegido por el Agente Sentinel VPS_"
    )

    url = f"https://api.telegram.org/bot{bot_token}/sendMessage"
    payload = {
        "chat_id": chat_id,
        "text": message_text,
        "parse_mode": "Markdown"
    }

    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            resp = await client.post(url, json=payload)
            if resp.status_code == 200:
                logger.info(f"Telegram alert successfully sent in Spanish for {source_ip}")
                return True
            else:
                logger.error(f"Telegram API error {resp.status_code}: {resp.text}")
                return False
    except Exception as exc:
        logger.error(f"Failed to deliver Telegram alert: {exc}")
        return False
