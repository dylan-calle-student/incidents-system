"""Network reconnaissance and port scan collector."""

import asyncio
import logging
from collections import defaultdict
from datetime import datetime, timezone
from sqlalchemy.orm import Session
from app.db.models import Incident, TrustedIP, Setting
from app.engine.analyzer import evaluate_incident_smart
from app.playbooks.dispatcher import execute_playbooks

logger = logging.getLogger("sentinel.collectors.network")

# Tracking of probed ports per source IP: ip -> list of (port, timestamp)
_probed_ports: dict[str, list[tuple[int, datetime]]] = defaultdict(list)
SCAN_WINDOW_SECONDS = 30
PORT_THRESHOLD = 5

async def record_port_probe(ip: str, port: int, db: Session):
    """Records a port probe attempt and flags port scanning behavior."""
    now = datetime.now(timezone.utc)
    cutoff = now.timestamp() - SCAN_WINDOW_SECONDS

    # Clean old probes
    _probed_ports[ip] = [(p, t) for p, t in _probed_ports[ip] if t.timestamp() > cutoff]
    _probed_ports[ip].append((port, now))

    unique_ports = list({p for p, t in _probed_ports[ip]})
    if len(unique_ports) >= PORT_THRESHOLD:
        trusted_entry = db.query(TrustedIP).filter(TrustedIP.ip_address == ip).first()
        is_trusted = trusted_entry is not None

        # Check for recent duplicate alert
        recent_alert = db.query(Incident).filter(
            Incident.source_ip == ip,
            Incident.event_type == "PORT_SCAN",
            Incident.timestamp >= datetime.fromtimestamp(cutoff, tz=timezone.utc)
        ).first()

        if not recent_alert:
            gemini_key = db.query(Setting).filter(Setting.key == "gemini_api_key").first()
            gemini_mod = db.query(Setting).filter(Setting.key == "gemini_model").first()
            
            score, severity, explanation = await evaluate_incident_smart(
                event_type="PORT_SCAN",
                source_ip=ip,
                user_attempted=None,
                is_trusted=is_trusted,
                metadata={"ports": unique_ports},
                api_key=gemini_key.value if gemini_key else "",
                model=gemini_mod.value if gemini_mod else "gemini-1.5-flash"
            )

            incident = Incident(
                event_type="PORT_SCAN",
                source_ip=ip,
                user_attempted=None,
                severity=severity,
                risk_score=score,
                raw_log=f"TCP Port scan detected: {len(unique_ports)} ports targeted ({unique_ports[:10]})",
                explanation=explanation
            )
            db.add(incident)
            db.commit()
            db.refresh(incident)
            await execute_playbooks(incident, db)
