"""Email notification playbook using SMTP."""

import asyncio
import logging
import smtplib
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText

logger = logging.getLogger("sentinel.playbooks.email")

def _send_email_sync(
    smtp_host: str,
    smtp_port: int,
    smtp_user: str,
    smtp_password: str,
    from_email: str,
    to_email: str,
    event_type: str,
    source_ip: str,
    user_attempted: str | None,
    severity: str,
    risk_score: int,
    explanation: str
) -> bool:
    if not smtp_host or not to_email:
        logger.warning("Email alert skipped: smtp_host or to_email not configured.")
        return False

    severity_es = {
        "CRITICAL": "CRÍTICO",
        "HIGH": "ALTO",
        "MEDIUM": "MEDIO",
        "LOW": "BAJO"
    }.get(severity, severity)

    event_map = {
        "UNAUTHORIZED_SSH_LOGIN": "ACCESO SSH NO AUTORIZADO",
        "SSH_BRUTE_FORCE": "FUERZA BRUTA SSH",
        "PORT_SCAN": "ESCANEO DE PUERTOS",
        "REVERSE_SHELL": "SHELL INVERSA DETECTADA",
        "TEST_COMMUNICATION": "PRUEBA DE CONECTIVIDAD"
    }
    event_display = event_map.get(event_type, event_type)

    msg = MIMEMultipart("alternative")
    msg["Subject"] = f"[{severity_es}] Alerta Sentinel VPS: {event_display} desde {source_ip}"
    msg["From"] = from_email or smtp_user or "sentinel@vps.local"
    msg["To"] = to_email

    color = "#dc2626" if severity == "CRITICAL" else "#ea580c" if severity == "HIGH" else "#eab308"

    html_content = f"""
    <html>
      <body style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; background-color: #0f172a; color: #f8fafc; padding: 24px; margin: 0;">
        <div style="max-width: 600px; margin: 0 auto; background-color: #1e293b; border-radius: 8px; border: 1px solid #334155; overflow: hidden;">
          <div style="background-color: {color}; padding: 16px 24px; color: #ffffff; font-weight: bold; font-size: 18px;">
            🚨 Alerta de Seguridad Sentinel VPS: {severity_es}
          </div>
          <div style="padding: 24px;">
            <p style="font-size: 14px; color: #94a3b8; margin-top: 0;">Se ha detectado un incidente de seguridad automatizado en su servidor VPS.</p>
            
            <table style="width: 100%; border-collapse: collapse; margin: 16px 0;">
              <tr>
                <td style="padding: 8px 0; color: #94a3b8; width: 140px;">Tipo de Evento:</td>
                <td style="padding: 8px 0; font-weight: bold; color: #f1f5f9;">{event_display}</td>
              </tr>
              <tr>
                <td style="padding: 8px 0; color: #94a3b8;">IP de Origen:</td>
                <td style="padding: 8px 0; font-weight: bold; color: {color};">{source_ip}</td>
              </tr>
              <tr>
                <td style="padding: 8px 0; color: #94a3b8;">Usuario Objetivo:</td>
                <td style="padding: 8px 0; color: #f1f5f9;">{user_attempted or 'N/A'}</td>
              </tr>
              <tr>
                <td style="padding: 8px 0; color: #94a3b8;">Nivel de Riesgo:</td>
                <td style="padding: 8px 0; font-weight: bold; color: {color};">{risk_score} / 100</td>
              </tr>
            </table>

            <div style="background-color: #0f172a; border-left: 4px solid {color}; padding: 12px 16px; border-radius: 4px; margin: 16px 0;">
              <strong style="color: #cbd5e1; font-size: 13px; text-transform: uppercase;">Explicación Forense:</strong>
              <p style="margin: 6px 0 0 0; font-size: 14px; line-height: 1.5; color: #e2e8f0; white-space: pre-line;">{explanation}</p>
            </div>

            <p style="font-size: 12px; color: #64748b; margin-top: 24px; border-top: 1px solid #334155; padding-top: 12px;">
              Protegido por el Agente de Seguridad Sentinel VPS • Monitoreo de host activo
            </p>
          </div>
        </div>
      </body>
    </html>
    """

    part = MIMEText(html_content, "html")
    msg.attach(part)

    try:
        with smtplib.SMTP(smtp_host, smtp_port, timeout=10) as server:
            if smtp_port in (587, 25):
                server.starttls()
            if smtp_user and smtp_password:
                server.login(smtp_user, smtp_password)
            server.sendmail(msg["From"], [to_email], msg.as_string())
        logger.info(f"Email alert successfully sent to {to_email}")
        return True
    except Exception as exc:
        logger.error(f"Failed to send email alert: {exc}")
        return False

async def send_email_alert(
    smtp_host: str,
    smtp_port: int,
    smtp_user: str,
    smtp_password: str,
    from_email: str,
    to_email: str,
    event_type: str,
    source_ip: str,
    user_attempted: str | None,
    severity: str,
    risk_score: int,
    explanation: str
) -> bool:
    """Async wrapper for sending emails via thread executor."""
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(
        None,
        _send_email_sync,
        smtp_host,
        smtp_port,
        smtp_user,
        smtp_password,
        from_email,
        to_email,
        event_type,
        source_ip,
        user_attempted,
        severity,
        risk_score,
        explanation
    )
