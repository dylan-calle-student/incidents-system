"""API routes for blocked IPs management and active session expulsion."""

from datetime import datetime, timezone
import os
import subprocess
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
from app.db.database import get_db
from app.db.models import BlockedIP, Incident
from app.playbooks.firewall import block_ip, unblock_ip, expel_ip_sessions, detect_firewall_backend

router = APIRouter(prefix="/api/blocked-ips", tags=["blocked-ips"])

@router.get("/firewall-info")
def get_firewall_info():
    """Returns detected firewall tool (UFW, Firewalld, iptables) and kernel enforcement capability."""
    backend, bin_path = detect_firewall_backend()
    is_root = os.geteuid() == 0
    sudo_works = False
    if not is_root and bin_path:
        try:
            test_proc = subprocess.run(["sudo", "-n", bin_path, "--version"], capture_output=True)
            if test_proc.returncode == 0:
                sudo_works = True
        except Exception:
            pass

    backend_names = {
        "ufw": "UFW (Uncomplicated Firewall)",
        "firewalld": "Firewalld (Fedora / RHEL)",
        "iptables": "iptables (Kernel Netfilter)"
    }

    syntax_map = {
        "ufw": f"{bin_path or 'ufw'} insert 1 deny from <IP> to any",
        "firewalld": f"{bin_path or 'firewall-cmd'} --add-rich-rule=\"rule family='ipv4' source address='<IP>' drop\"",
        "iptables": f"{bin_path or 'iptables'} -I INPUT -s <IP> -j DROP"
    }

    return {
        "backend": backend,
        "binary_path": bin_path,
        "backend_display": backend_names.get(backend, backend),
        "is_root": is_root,
        "can_enforce_kernel": is_root or sudo_works,
        "block_syntax": syntax_map.get(backend, "firewall drop <IP>")
    }

class ExpelRequest(BaseModel):
    ip_address: str = Field(..., json_schema_extra={"example": "192.168.122.252"})
    reason: str | None = Field("Expulsión y bloqueo manual desde panel", json_schema_extra={"example": "Acceso no autorizado"})
    incident_id: int | None = Field(None, json_schema_extra={"example": 1})

class ManualBlockRequest(BaseModel):
    ip_address: str = Field(..., json_schema_extra={"example": "203.0.113.50"})
    reason: str = Field("Bloqueo administrativo preventivo", json_schema_extra={"example": "IP maliciosa"})

@router.get("")
def list_blocked_ips(db: Session = Depends(get_db)):
    """Lists all blocked IPs ordered by most recent block."""
    return db.query(BlockedIP).order_by(BlockedIP.blocked_at.desc()).all()

@router.post("/expel")
def expel_and_block_ip(payload: ExpelRequest, db: Session = Depends(get_db)):
    """
    Expels any active SSH/terminal sessions from the IP immediately (SIGKILL)
    and enforces a system-level firewall DROP rule.
    """
    ip = payload.ip_address.strip()
    if not ip:
        raise HTTPException(status_code=400, detail="IP address cannot be empty.")

    # 1. Terminate all active sessions from this IP
    sessions_killed, kill_details = expel_ip_sessions(ip)

    # 2. Apply system firewall block (iptables)
    fw_success, fw_msg = block_ip(ip, dry_run=False)

    # 3. Record or update BlockedIP in database
    now = datetime.now(timezone.utc)
    entry = db.query(BlockedIP).filter(BlockedIP.ip_address == ip).first()
    if entry:
        entry.is_active = True
        entry.reason = payload.reason or entry.reason
        entry.blocked_at = now
    else:
        entry = BlockedIP(
            ip_address=ip,
            reason=payload.reason or "Expulsión manual desde panel",
            blocked_at=now,
            is_active=True
        )
        db.add(entry)

    # 4. If incident_id is passed, update its action_taken status
    if payload.incident_id:
        incident = db.query(Incident).filter(Incident.id == payload.incident_id).first()
        if incident:
            incident.action_taken = "EXPELLED_AND_BLOCKED"
            incident.is_resolved = True

    db.commit()

    return {
        "success": True,
        "ip_address": ip,
        "sessions_killed": sessions_killed,
        "details": kill_details,
        "firewall_message": fw_msg,
        "message": f"IP {ip} expulsada ({sessions_killed} sesión(es) terminada(s)). {fw_msg}"
    }

@router.post("")
def manual_block_ip(payload: ManualBlockRequest, db: Session = Depends(get_db)):
    """Manually bans an IP address and expels any active sessions."""
    ip = payload.ip_address.strip()
    if not ip:
        raise HTTPException(status_code=400, detail="IP address cannot be empty.")

    sessions_killed, kill_details = expel_ip_sessions(ip)
    fw_success, fw_msg = block_ip(ip, dry_run=False)

    now = datetime.now(timezone.utc)
    entry = db.query(BlockedIP).filter(BlockedIP.ip_address == ip).first()
    if entry:
        entry.is_active = True
        entry.reason = payload.reason
        entry.blocked_at = now
    else:
        entry = BlockedIP(
            ip_address=ip,
            reason=payload.reason,
            blocked_at=now,
            is_active=True
        )
        db.add(entry)

    db.commit()
    db.refresh(entry)

    return {
        "success": True,
        "entry": entry,
        "sessions_killed": sessions_killed,
        "firewall_message": fw_msg,
        "message": f"IP {ip} bloqueada en el sistema."
    }

@router.post("/{blocked_id}/unblock")
def unblock_entry(blocked_id: int, db: Session = Depends(get_db)):
    """Unblocks an IP from the system firewall and marks it inactive."""
    entry = db.query(BlockedIP).filter(BlockedIP.id == blocked_id).first()
    if not entry:
        raise HTTPException(status_code=404, detail="Blocked IP entry not found")

    success, msg = unblock_ip(entry.ip_address, dry_run=False)
    entry.is_active = False
    db.commit()
    return {"message": msg, "ip_address": entry.ip_address}

@router.delete("/{blocked_id}")
def delete_blocked_entry(blocked_id: int, db: Session = Depends(get_db)):
    """Deletes the blocked entry and unblocks the IP from firewall."""
    entry = db.query(BlockedIP).filter(BlockedIP.id == blocked_id).first()
    if not entry:
        raise HTTPException(status_code=404, detail="Blocked IP entry not found")

    unblock_ip(entry.ip_address, dry_run=False)
    db.delete(entry)
    db.commit()
    return {"message": f"IP {entry.ip_address} eliminada de la lista y desbloqueada."}
