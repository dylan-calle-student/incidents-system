"""API routes for system settings and notification test triggers."""

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy.orm import Session
from app.db.database import get_db
from app.db.models import Setting
from app.playbooks.telegram import send_telegram_alert
from app.playbooks.email_notifier import send_email_alert
from app.config import (
    TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID,
    SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASSWORD,
    ALERT_EMAIL_TO, ALERT_EMAIL_FROM,
    MIN_RISK_THRESHOLD, AUTO_BLOCK_DEFAULT,
    GEMINI_API_KEY, GEMINI_MODEL
)

router = APIRouter(prefix="/api/settings", tags=["settings"])

class SettingsUpdate(BaseModel):
    gemini_api_key: str | None = None
    gemini_model: str | None = None
    telegram_bot_token: str | None = None
    telegram_chat_id: str | None = None
    smtp_host: str | None = None
    smtp_port: int | None = None
    smtp_user: str | None = None
    smtp_password: str | None = None
    alert_email_to: str | None = None
    alert_email_from: str | None = None
    auto_block_enabled: bool | None = None
    response_mode: str | None = None
    min_risk_threshold: int | None = None

def get_or_default(db: Session, key: str, default: str) -> str:
    s = db.query(Setting).filter(Setting.key == key).first()
    return s.value if s and s.value != "" else default


def resolve_response_mode(db: Session) -> str:
    """Returns active response mode ('strict', 'medium', or 'manual')."""
    mode = get_or_default(db, "response_mode", "").lower()
    if mode in ("strict", "medium", "manual"):
        return mode
    auto_block = get_or_default(db, "auto_block_enabled", str(AUTO_BLOCK_DEFAULT)).lower() in ("true", "1")
    return "strict" if auto_block else "manual"

@router.get("")
def get_settings(db: Session = Depends(get_db)):
    response_mode = resolve_response_mode(db)
    return {
        "gemini_api_key": get_or_default(db, "gemini_api_key", GEMINI_API_KEY),
        "gemini_model": get_or_default(db, "gemini_model", GEMINI_MODEL),
        "telegram_bot_token": get_or_default(db, "telegram_bot_token", TELEGRAM_BOT_TOKEN),
        "telegram_chat_id": get_or_default(db, "telegram_chat_id", TELEGRAM_CHAT_ID),
        "smtp_host": get_or_default(db, "smtp_host", SMTP_HOST),
        "smtp_port": int(get_or_default(db, "smtp_port", str(SMTP_PORT))),
        "smtp_user": get_or_default(db, "smtp_user", SMTP_USER),
        # Mask password for safety in UI
        "smtp_password_set": bool(get_or_default(db, "smtp_password", SMTP_PASSWORD)),
        "alert_email_to": get_or_default(db, "alert_email_to", ALERT_EMAIL_TO),
        "alert_email_from": get_or_default(db, "alert_email_from", ALERT_EMAIL_FROM),
        "auto_block_enabled": response_mode == "strict",
        "response_mode": response_mode,
        "min_risk_threshold": int(get_or_default(db, "min_risk_threshold", str(MIN_RISK_THRESHOLD)))
    }

@router.post("")
def update_settings(payload: SettingsUpdate, db: Session = Depends(get_db)):
    data = payload.model_dump(exclude_unset=True)
    if "response_mode" in data and data["response_mode"] is not None:
        mode = str(data["response_mode"]).lower()
        if mode not in ("strict", "medium", "manual"):
            mode = "manual"
        data["response_mode"] = mode
        data["auto_block_enabled"] = (mode == "strict")
    elif "auto_block_enabled" in data and data["auto_block_enabled"] is not None:
        data["response_mode"] = "strict" if data["auto_block_enabled"] else "manual"

    for field, val in data.items():
        if val is not None:
            setting = db.query(Setting).filter(Setting.key == field).first()
            if not setting:
                setting = Setting(key=field)
                db.add(setting)
            setting.value = str(val)
    db.commit()
    return {"message": "Settings updated successfully"}

@router.post("/test-gemini")
async def test_gemini_connection(db: Session = Depends(get_db)):
    gemini_key = get_or_default(db, "gemini_api_key", GEMINI_API_KEY)
    gemini_mod = get_or_default(db, "gemini_model", GEMINI_MODEL)
    if not gemini_key:
        return {"success": False, "message": "Gemini API key is not configured."}
    
    from app.engine.analyzer import analyze_with_gemini
    try:
        score, severity, explanation = await analyze_with_gemini(
            event_type="UNAUTHORIZED_SSH_LOGIN",
            source_ip="198.51.100.42",
            user_attempted="root",
            is_trusted=False,
            metadata={"test_mode": True},
            api_key=gemini_key,
            model=gemini_mod
        )
        if "Gemini" in explanation:
            return {"success": True, "message": f"Conexión con Gemini ({gemini_mod}) exitosa! Puntuación de prueba: {score}"}
        return {"success": False, "message": "La solicitud a Gemini falló. Verifique su API Key o cuota."}
    except Exception as exc:
        return {"success": False, "message": f"Error en la prueba de Gemini: {exc}"}

@router.post("/test-telegram")
async def test_telegram_channel(db: Session = Depends(get_db)):
    bot_token = get_or_default(db, "telegram_bot_token", TELEGRAM_BOT_TOKEN)
    chat_id = get_or_default(db, "telegram_chat_id", TELEGRAM_CHAT_ID)
    
    success = await send_telegram_alert(
        bot_token=bot_token,
        chat_id=chat_id,
        event_type="TEST_COMMUNICATION",
        source_ip="127.0.0.1",
        user_attempted="admin",
        severity="LOW",
        risk_score=15,
        explanation="Verificación de conectividad enviada desde el panel de Sentinel VPS. ¡El canal de alertas por Telegram está configurado y operativo!"
    )
    return {"success": success, "message": "Mensaje de prueba enviado a Telegram" if success else "Error al enviar a Telegram. Verifique el Token del Bot y el Chat ID."}

@router.post("/test-email")
async def test_email_channel(db: Session = Depends(get_db)):
    smtp_host = get_or_default(db, "smtp_host", SMTP_HOST)
    smtp_port = int(get_or_default(db, "smtp_port", str(SMTP_PORT)))
    smtp_user = get_or_default(db, "smtp_user", SMTP_USER)
    smtp_pw = get_or_default(db, "smtp_password", SMTP_PASSWORD)
    mail_to = get_or_default(db, "alert_email_to", ALERT_EMAIL_TO)
    mail_from = get_or_default(db, "alert_email_from", ALERT_EMAIL_FROM)
    
    success = await send_email_alert(
        smtp_host=smtp_host,
        smtp_port=smtp_port,
        smtp_user=smtp_user,
        smtp_password=smtp_pw,
        from_email=mail_from,
        to_email=mail_to,
        event_type="TEST_COMMUNICATION",
        source_ip="127.0.0.1",
        user_attempted="admin",
        severity="LOW",
        risk_score=15,
        explanation="Verification test dispatched from Sentinel VPS dashboard. Your SMTP Email alert channel is operational!"
    )
    return {"success": success, "message": "Email test dispatched" if success else "Failed to send email. Verify SMTP host, credentials, and recipient email."}
