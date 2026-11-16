"""API routes for incident management."""

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from sqlalchemy import desc
from app.db.database import get_db
from app.db.models import Incident, BlockedIP, TrustedIP

router = APIRouter(prefix="/api/incidents", tags=["incidents"])

@router.get("")
def list_incidents(
    skip: int = 0,
    limit: int = 50,
    severity: str | None = None,
    db: Session = Depends(get_db)
):
    query = db.query(Incident)
    if severity:
        query = query.filter(Incident.severity == severity.upper())
    incidents = query.order_by(desc(Incident.timestamp)).offset(skip).limit(limit).all()
    return incidents

@router.get("/stats")
def get_incident_stats(db: Session = Depends(get_db)):
    total = db.query(Incident).count()
    critical = db.query(Incident).filter(Incident.severity == "CRITICAL").count()
    high = db.query(Incident).filter(Incident.severity == "HIGH").count()
    blocked = db.query(BlockedIP).filter(BlockedIP.is_active == True).count()
    trusted = db.query(TrustedIP).count()

    return {
        "total_incidents": total,
        "critical_count": critical,
        "high_count": high,
        "blocked_ips_count": blocked,
        "trusted_ips_count": trusted,
        "system_status": "CRITICAL THREAT" if critical > 0 else "SECURE"
    }

@router.get("/{incident_id}")
def get_incident(incident_id: int, db: Session = Depends(get_db)):
    incident = db.query(Incident).filter(Incident.id == incident_id).first()
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    return incident

@router.post("/{incident_id}/resolve")
def resolve_incident(incident_id: int, db: Session = Depends(get_db)):
    incident = db.query(Incident).filter(Incident.id == incident_id).first()
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    incident.is_resolved = True
    db.commit()
    return {"message": "Incident marked as resolved", "id": incident.id}

@router.delete("/{incident_id}")
def delete_incident(incident_id: int, db: Session = Depends(get_db)):
    incident = db.query(Incident).filter(Incident.id == incident_id).first()
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    db.delete(incident)
    db.commit()
    return {"message": "Incident deleted"}
