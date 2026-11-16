"""API endpoints for external collector hooks (e.g. PAM, sshrc, auditd)."""

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
from app.db.database import get_db
from app.collectors.auth_collector import record_ssh_login

router = APIRouter(prefix="/api/collectors", tags=["collectors"])

class SSHLoginWebhook(BaseModel):
    ip: str = Field(..., json_schema_extra={"example": "192.168.122.252"})
    user: str = Field("root", json_schema_extra={"example": "dylan-gnu"})
    auth_method: str = Field("sshrc", json_schema_extra={"example": "publickey"})

@router.post("/ssh-login")
async def report_ssh_login(payload: SSHLoginWebhook, db: Session = Depends(get_db)):
    incident = await record_ssh_login(
        user=payload.user,
        ip=payload.ip,
        auth_method=payload.auth_method,
        raw_info=f"Webhook report: SSH login by {payload.user} from {payload.ip}",
        db=db
    )
    if incident:
        return {"status": "alert_dispatched", "incident_id": incident.id, "severity": incident.severity}
    return {"status": "trusted_or_low_risk", "message": "Login accepted without alert."}
