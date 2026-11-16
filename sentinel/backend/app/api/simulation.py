"""API routes for interactive security simulations."""

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
from app.db.database import get_db
from app.engine.simulator import (
    simulate_unauthorized_login,
    simulate_ssh_brute_force,
    simulate_network_scan
)

router = APIRouter(prefix="/api/simulate", tags=["simulation"])

class UnauthorizedLoginPayload(BaseModel):
    ip_address: str = Field("198.51.100.42", json_schema_extra={"example": "198.51.100.42"})
    user: str = Field("root", json_schema_extra={"example": "root"})

class BruteForcePayload(BaseModel):
    ip_address: str = Field("203.0.113.88", json_schema_extra={"example": "203.0.113.88"})
    user: str = Field("admin", json_schema_extra={"example": "admin"})
    attempts: int = Field(8, json_schema_extra={"example": 8})

class PortScanPayload(BaseModel):
    ip_address: str = Field("192.0.2.77", json_schema_extra={"example": "192.0.2.77"})
    ports: list[int] = Field(default_factory=lambda: [21, 22, 23, 80, 443, 3306, 8080])

@router.post("/unauthorized-login")
async def trigger_unauthorized_login(payload: UnauthorizedLoginPayload, db: Session = Depends(get_db)):
    await simulate_unauthorized_login(payload.ip_address, payload.user, db)
    return {"message": f"Simulated unauthorized SSH login for {payload.user} from {payload.ip_address}"}

@router.post("/brute-force")
async def trigger_brute_force(payload: BruteForcePayload, db: Session = Depends(get_db)):
    await simulate_ssh_brute_force(payload.ip_address, payload.user, payload.attempts, db)
    return {"message": f"Simulated {payload.attempts} brute force attempts from {payload.ip_address}"}

@router.post("/port-scan")
async def trigger_port_scan(payload: PortScanPayload, db: Session = Depends(get_db)):
    await simulate_network_scan(payload.ip_address, payload.ports, db)
    return {"message": f"Simulated port scan from {payload.ip_address} on {len(payload.ports)} ports"}
