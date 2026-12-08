"""GeoIP lookup and SQLite caching helper for Sentinel VPS."""

import ipaddress
import logging
import httpx
from sqlalchemy.orm import Session
from app.db.models import GeoIPCache

logger = logging.getLogger("sentinel.geoip")

# Deterministic demo mappings for RFC 5737 documentation/simulation IPs
SIMULATION_GEO_MAP = {
    "198.51.100.42": {
        "country": "Rusia",
        "country_code": "RU",
        "city": "Moscú",
        "isp": "Simulación (Acceso SSH)",
        "lat": 55.7558,
        "lon": 37.6173,
    },
    "203.0.113.88": {
        "country": "China",
        "country_code": "CN",
        "city": "Pekín",
        "isp": "Simulación (Fuerza Bruta)",
        "lat": 39.9042,
        "lon": 116.4074,
    },
    "192.0.2.77": {
        "country": "Alemania",
        "country_code": "DE",
        "city": "Fráncfort",
        "isp": "Simulación (Escaneo de Puertos)",
        "lat": 50.1109,
        "lon": 8.6821,
    },
}

DOC_NETWORKS = [
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
]


def _classify_special_ip(ip_str: str) -> dict | None:
    """Return immediate GeoIP metadata for private, loopback, or simulation IPs."""
    if ip_str in SIMULATION_GEO_MAP:
        return SIMULATION_GEO_MAP[ip_str]

    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return {
            "country": "Desconocido",
            "country_code": "UN",
            "city": "",
            "isp": "",
            "lat": None,
            "lon": None,
        }

    for net in DOC_NETWORKS:
        if ip_obj in net:
            return {
                "country": "Estados Unidos",
                "country_code": "US",
                "city": "Ashburn",
                "isp": "Simulación RFC 5737",
                "lat": 39.0438,
                "lon": -77.4874,
            }

    if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local:
        return {
            "country": "Red Local (LAN)",
            "country_code": "LOCAL",
            "city": "Intranet",
            "isp": "Red Privada",
            "lat": None,
            "lon": None,
        }

    return None


def resolve_ip_geo(ip_str: str, db: Session, allow_remote: bool = True) -> dict:
    """Resolve an IP address using special rules, SQLite cache, or ip-api.com."""
    if not ip_str:
        return {"country": "Desconocido", "country_code": "UN", "city": "", "isp": ""}

    special = _classify_special_ip(ip_str)
    if special:
        return special

    cached = db.query(GeoIPCache).filter(GeoIPCache.ip_address == ip_str).first()
    if cached:
        return {
            "country": cached.country,
            "country_code": cached.country_code,
            "city": cached.city or "",
            "isp": cached.isp or "",
            "lat": cached.lat,
            "lon": cached.lon,
        }

    if not allow_remote:
        return {"country": "Desconocido", "country_code": "UN", "city": "", "isp": ""}

    # Query lightweight public GeoIP endpoint with a short timeout
    result = {
        "country": "Desconocido",
        "country_code": "UN",
        "city": "",
        "isp": "",
        "lat": None,
        "lon": None,
    }
    try:
        resp = httpx.get(
            f"http://ip-api.com/json/{ip_str}",
            params={"fields": "status,country,countryCode,city,isp,lat,lon", "lang": "es"},
            timeout=2.0,
        )
        if resp.status_code == 200:
            data = resp.json()
            if data.get("status") == "success":
                result = {
                    "country": data.get("country") or "Desconocido",
                    "country_code": data.get("countryCode") or "UN",
                    "city": data.get("city") or "",
                    "isp": data.get("isp") or "",
                    "lat": data.get("lat"),
                    "lon": data.get("lon"),
                }
    except Exception as exc:
        logger.debug("GeoIP lookup failed for %s: %s", ip_str, exc)

    # Persist in cache to avoid repeated lookups
    try:
        entry = GeoIPCache(
            ip_address=ip_str,
            country=result["country"],
            country_code=result["country_code"],
            city=result["city"],
            isp=result["isp"],
            lat=result["lat"],
            lon=result["lon"],
        )
        db.merge(entry)
        db.commit()
    except Exception:
        db.rollback()

    return result
