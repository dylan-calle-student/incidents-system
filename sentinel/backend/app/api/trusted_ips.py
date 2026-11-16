"""API routes for trusted IP allowlist management."""

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
from app.db.database import get_db
from app.db.models import TrustedIP

router = APIRouter(prefix="/api/trusted-ips", tags=["trusted-ips"])

class TrustedIPCreate(BaseModel):
    ip_address: str = Field(..., json_schema_extra={"example": "192.168.1.100"})
    label: str = Field("Administrator Device", json_schema_extra={"example": "Home Office"})

@router.get("")
def list_trusted_ips(db: Session = Depends(get_db)):
    return db.query(TrustedIP).order_by(TrustedIP.created_at.desc()).all()

@router.post("")
def add_trusted_ip(payload: TrustedIPCreate, db: Session = Depends(get_db)):
    existing = db.query(TrustedIP).filter(TrustedIP.ip_address == payload.ip_address.strip()).first()
    if existing:
        raise HTTPException(status_code=400, detail="IP address is already in the trusted allowlist")

    trusted = TrustedIP(ip_address=payload.ip_address.strip(), label=payload.label)
    db.add(trusted)
    db.commit()
    db.refresh(trusted)
    return trusted

@router.get("/client-ip")
def get_client_ip(request: Request):
    """Returns the caller's IP address to make adding current IP to allowlist one-click."""
    client_host = request.client.host if request.client else "127.0.0.1"
    # Check for X-Forwarded-For if behind reverse proxy
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        client_host = forwarded.split(",")[0].strip()
    return {"ip": client_host}

@router.delete("/{trusted_id}")
def delete_trusted_ip(trusted_id: int, db: Session = Depends(get_db)):
    entry = db.query(TrustedIP).filter(TrustedIP.id == trusted_id).first()
    if not entry:
        raise HTTPException(status_code=404, detail="Trusted IP entry not found")
    db.delete(entry)
    db.commit()
    return {"message": "IP removed from trusted allowlist"}
