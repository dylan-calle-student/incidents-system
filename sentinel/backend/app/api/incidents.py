"""API routes for incident management."""

import os
from collections import Counter
from datetime import datetime, timedelta, timezone
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session
from sqlalchemy import desc
from app.db.database import get_db
from app.db.models import Incident, BlockedIP, TrustedIP, Setting
from app.engine.geoip import resolve_ip_geo
from app.engine.noise_collector import collect_internet_noise
from app.playbooks.firewall import detect_firewall_backend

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

@router.get("/analytics")
def get_incident_analytics(window: str = Query("24h", alias="range"), db: Session = Depends(get_db)):
    """Return timeline series, attack-type breakdown, and GeoIP origin stats."""
    now = datetime.now(timezone.utc)
    use_7d = window == "7d"
    window_start = now - (timedelta(days=7) if use_7d else timedelta(hours=24))

    all_incidents = db.query(Incident).order_by(desc(Incident.timestamp)).all()

    # Build timeline buckets (7 days by day, or 24 hours by hour)
    buckets = {}
    bucket_keys = []
    if use_7d:
        for i in range(6, -1, -1):
            day = (now - timedelta(days=i)).strftime("%d/%m")
            buckets[day] = {"label": day, "total": 0, "critical": 0, "high": 0, "medium": 0}
            bucket_keys.append(day)
    else:
        for i in range(23, -1, -1):
            hr = (now - timedelta(hours=i)).strftime("%H:00")
            buckets[hr] = {"label": hr, "total": 0, "critical": 0, "high": 0, "medium": 0}
            bucket_keys.append(hr)

    type_counts = Counter()
    severity_counts = Counter()
    country_counts = Counter()
    country_codes = {}
    geo_map = {}

    for inc in all_incidents:
        ts = inc.timestamp
        if ts is not None and ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)

        if ts is not None and ts >= window_start:
            key = ts.strftime("%d/%m") if use_7d else ts.strftime("%H:00")
            if key in buckets:
                buckets[key]["total"] += 1
                sev = (inc.severity or "MEDIUM").upper()
                if sev == "CRITICAL":
                    buckets[key]["critical"] += 1
                elif sev == "HIGH":
                    buckets[key]["high"] += 1
                else:
                    buckets[key]["medium"] += 1

        type_counts[inc.event_type or "UNKNOWN"] += 1
        severity_counts[(inc.severity or "MEDIUM").upper()] += 1

        ip = inc.source_ip
        if ip:
            if ip not in geo_map:
                # Limit remote lookups per request to keep endpoint fast
                geo_map[ip] = resolve_ip_geo(ip, db, allow_remote=len(geo_map) < 15)
            geo = geo_map[ip]
            c_name = geo["country"]
            country_counts[c_name] += 1
            country_codes[c_name] = geo["country_code"]

    event_labels = {
        "UNAUTHORIZED_SSH_LOGIN": "Acceso SSH No Autorizado",
        "SSH_BRUTE_FORCE": "Fuerza Bruta SSH",
        "PORT_SCAN": "Escaneo de Puertos",
        "REVERSE_SHELL": "Shell Inversa",
    }
    by_type = [
        {"type": k, "label": event_labels.get(k, k), "count": v}
        for k, v in type_counts.most_common()
    ]

    total_geo = sum(country_counts.values()) or 1
    top_countries = [
        {
            "country": c_name,
            "country_code": country_codes.get(c_name, "UN"),
            "count": cnt,
            "percentage": round((cnt / total_geo) * 100, 1),
        }
        for c_name, cnt in country_counts.most_common(6)
    ]

    return {
        "range": "7d" if use_7d else "24h",
        "timeline": [buckets[k] for k in bucket_keys],
        "by_type": by_type,
        "by_severity": dict(severity_counts),
        "top_countries": top_countries,
        "geo_map": geo_map,
    }


def _read_proc_metrics() -> dict:
    """Read lightweight process and host memory/CPU metrics from /proc."""
    agent_ram_mb = 0.0
    sys_total_mb = 0.0
    sys_used_mb = 0.0

    try:
        with open("/proc/self/status", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    kb = int(line.split()[1])
                    agent_ram_mb = round(kb / 1024.0, 1)
                    break
    except Exception:
        pass

    try:
        meminfo = {}
        with open("/proc/meminfo", "r", encoding="utf-8") as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 2:
                    meminfo[parts[0].rstrip(":")] = int(parts[1])
        total_kb = meminfo.get("MemTotal", 0)
        avail_kb = meminfo.get("MemAvailable", meminfo.get("MemFree", 0))
        if total_kb > 0:
            sys_total_mb = round(total_kb / 1024.0, 0)
            sys_used_mb = round((total_kb - avail_kb) / 1024.0, 0)
    except Exception:
        pass

    try:
        load_1m = round(os.getloadavg()[0], 2)
    except Exception:
        load_1m = 0.0

    return {
        "agent_ram_mb": agent_ram_mb,
        "system_ram_used_mb": sys_used_mb,
        "system_ram_total_mb": sys_total_mb,
        "cpu_load_1m": load_1m,
        "cpu_count": os.cpu_count() or 1,
    }


def _compute_security_posture(db: Session) -> dict:
    """Calculate a 0-100 security score and human-readable posture checks."""
    settings_rows = {s.key: (s.value or "").strip() for s in db.query(Setting).all()}
    fw_backend, _ = detect_firewall_backend()

    unresolved_critical = (
        db.query(Incident)
        .filter(Incident.severity == "CRITICAL", Incident.is_resolved == False)
        .count()
    )
    has_ai = bool(settings_rows.get("gemini_api_key"))
    has_alerts = bool(
        (settings_rows.get("telegram_bot_token") and settings_rows.get("telegram_chat_id"))
        or settings_rows.get("smtp_user")
    )
    auto_block = settings_rows.get("auto_block_enabled", "false").lower() == "true"

    score = 20  # Base monitoring score
    checks = []

    if fw_backend:
        score += 25
        checks.append({"label": f"Cortafuegos activo ({fw_backend.upper()})", "ok": True})
    else:
        checks.append({"label": "Cortafuegos del núcleo no detectado", "ok": False})

    if unresolved_critical == 0:
        score += 25
        checks.append({"label": "Sin amenazas críticas pendientes", "ok": True})
    else:
        penalty = min(25, unresolved_critical * 10)
        score += max(0, 25 - penalty)
        checks.append({"label": f"{unresolved_critical} amenaza(s) crítica(s) activa(s)", "ok": False})

    if has_ai:
        score += 15
        checks.append({"label": "Motor de IA Gemini conectado", "ok": True})
    else:
        score += 5
        checks.append({"label": "Modo heurístico local (IA sin configurar)", "ok": False})

    if has_alerts:
        score += 15
        checks.append({"label": "Alertas tempranas configuradas", "ok": True})
    else:
        checks.append({"label": "Sin canal de alertas configurado", "ok": False})

    score = max(0, min(100, score))
    if score >= 85:
        grade = "Óptimo"
    elif score >= 65:
        grade = "Bueno"
    elif score >= 45:
        grade = "Atención"
    else:
        grade = "Crítico"

    return {
        "security_score": score,
        "grade": grade,
        "firewall_backend": fw_backend or "ninguno",
        "auto_block_enabled": auto_block,
        "unresolved_critical": unresolved_critical,
        "checks": checks,
    }


@router.get("/system-health")
def get_system_health(db: Session = Depends(get_db)):
    """Return lightweight VPS resource footprint and overall security score."""
    metrics = _read_proc_metrics()
    posture = _compute_security_posture(db)
    return {**metrics, **posture}


@router.get("/report")
def get_incident_report(db: Session = Depends(get_db)):
    """Return structured executive report data for printable/PDF export."""
    now = datetime.now(timezone.utc)
    incidents = db.query(Incident).order_by(desc(Incident.timestamp)).all()
    blocked_ips = db.query(BlockedIP).filter(BlockedIP.is_active == True).order_by(desc(BlockedIP.blocked_at)).all()
    trusted_count = db.query(TrustedIP).count()
    posture = _compute_security_posture(db)

    type_counts = Counter()
    severity_counts = Counter()
    country_counts = Counter()
    country_codes = {}
    geo_cache_local = {}

    for inc in incidents:
        type_counts[inc.event_type or "UNKNOWN"] += 1
        severity_counts[(inc.severity or "MEDIUM").upper()] += 1
        ip = inc.source_ip
        if ip:
            if ip not in geo_cache_local:
                geo_cache_local[ip] = resolve_ip_geo(ip, db, allow_remote=len(geo_cache_local) < 15)
            geo = geo_cache_local[ip]
            country_counts[geo["country"]] += 1
            country_codes[geo["country"]] = geo["country_code"]

    event_labels = {
        "UNAUTHORIZED_SSH_LOGIN": "Acceso SSH No Autorizado",
        "SSH_BRUTE_FORCE": "Fuerza Bruta SSH",
        "PORT_SCAN": "Escaneo de Puertos",
        "REVERSE_SHELL": "Shell Inversa",
    }

    total = len(incidents)
    resolved = sum(1 for i in incidents if i.is_resolved)
    crit_total = severity_counts.get("CRITICAL", 0)
    blocked_total = len(blocked_ips)

    if total == 0:
        exec_summary = (
            "Durante el período evaluado, Sentinel VPS mantuvo el monitoreo continuo del servidor "
            "sin registrar incidentes de seguridad ni intentos de intrusión."
        )
    else:
        top_country = country_counts.most_common(1)[0][0] if country_counts else "origen desconocido"
        exec_summary = (
            f"Sentinel VPS registró {total} evento(s) de seguridad ({crit_total} crítico(s)), "
            f"manteniendo {blocked_total} dirección(es) IP bloqueada(s) en el cortafuegos del sistema. "
            f"El principal origen geográfico detectado fue {top_country}, y la puntuación actual de "
            f"protección del servidor es de {posture['security_score']}/100 ({posture['grade']})."
        )

    recent_items = []
    for inc in incidents[:20]:
        geo = geo_cache_local.get(inc.source_ip, {"country": "Desconocido", "country_code": "UN", "city": ""})
        recent_items.append({
            "id": inc.id,
            "timestamp": inc.timestamp.isoformat() if inc.timestamp else None,
            "event_type": event_labels.get(inc.event_type, inc.event_type),
            "source_ip": inc.source_ip,
            "country": geo.get("country", "Desconocido"),
            "country_code": geo.get("country_code", "UN"),
            "severity": inc.severity,
            "risk_score": inc.risk_score,
            "action_taken": inc.action_taken or "REGISTRADO",
            "is_resolved": inc.is_resolved,
        })

    return {
        "generated_at": now.isoformat(),
        "executive_summary": exec_summary,
        "summary": {
            "total_incidents": total,
            "resolved_incidents": resolved,
            "critical_incidents": crit_total,
            "blocked_ips_count": blocked_total,
            "trusted_ips_count": trusted_count,
            "security_score": posture["security_score"],
            "grade": posture["grade"],
        },
        "by_type": [
            {"label": event_labels.get(k, k), "count": v}
            for k, v in type_counts.most_common()
        ],
        "top_countries": [
            {"country": c, "country_code": country_codes.get(c, "UN"), "count": cnt}
            for c, cnt in country_counts.most_common(5)
        ],
        "blocked_ips": [
            {
                "ip_address": b.ip_address,
                "reason": b.reason,
                "blocked_at": b.blocked_at.isoformat() if b.blocked_at else None,
            }
            for b in blocked_ips[:15]
        ],
        "recent_incidents": recent_items,
    }

@router.get("/internet-noise")
def get_internet_noise(db: Session = Depends(get_db)):
    """Return passive internet background noise (non-threat probes) from Debian/RHEL logs."""
    incident_ips = {
        row[0]
        for row in db.query(Incident.source_ip).distinct().all()
        if row[0]
    }
    return collect_internet_noise(db, exclude_ips=incident_ips)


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
