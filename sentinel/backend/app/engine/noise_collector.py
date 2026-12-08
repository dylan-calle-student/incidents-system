"""Passive internet background-noise collector for Debian and RHEL/Fedora VPS nodes."""

import ipaddress
import re
import subprocess
from collections import Counter
from pathlib import Path
from sqlalchemy.orm import Session
from app.collectors.network_collector import get_observed_network_noise
from app.engine.geoip import resolve_ip_geo

# Regex patterns for common internet background noise in auth/firewall logs
NOISE_LINE_PATTERNS = [
    re.compile(r"(?:Invalid user|Connection closed by|Did not receive identification string|Unable to negotiate|Connection reset by).*?\b(\d{1,3}(?:\.\d{1,3}){3})\b", re.IGNORECASE),
    re.compile(r"\[UFW BLOCK\].*?SRC=(\d{1,3}(?:\.\d{1,3}){3})", re.IGNORECASE),
    re.compile(r"FINAL_REJECT.*?SRC=(\d{1,3}(?:\.\d{1,3}){3})", re.IGNORECASE),
]

# Sample background noise used when running locally without public VPS log traffic
DEMO_NOISE_IPS = [
    ("45.155.205.91", "Sondeo SSH automatizado (Botnet)"),
    ("185.220.101.34", "Escaneo pasivo en puerto 22"),
    ("103.145.13.42", "Intento sin identificación SSH"),
    ("167.94.138.60", "Rastreo periódico de Internet (Censys/Shodan)"),
    ("91.240.118.172", "Paquete SYN descartado por Firewall"),
    ("177.54.148.10", "Sondeo aleatorio de puertos"),
]

# Deterministic fallback coordinates for demo noise IPs if offline
DEMO_NOISE_GEO = {
    "45.155.205.91": {"country": "Países Bajos", "country_code": "NL", "city": "Ámsterdam", "isp": "Background Scanner", "lat": 52.3676, "lon": 4.9041},
    "185.220.101.34": {"country": "Alemania", "country_code": "DE", "city": "Fráncfort", "isp": "Tor Exit / Scanner", "lat": 50.1109, "lon": 8.6821},
    "103.145.13.42": {"country": "Singapur", "country_code": "SG", "city": "Singapur", "isp": "APNIC Cloud Probe", "lat": 1.3521, "lon": 103.8198},
    "167.94.138.60": {"country": "Estados Unidos", "country_code": "US", "city": "Ann Arbor", "isp": "Internet Census", "lat": 42.2808, "lon": -83.7430},
    "91.240.118.172": {"country": "Rusia", "country_code": "RU", "city": "San Petersburgo", "isp": "Passive Bot", "lat": 59.9311, "lon": 30.3609},
    "177.54.148.10": {"country": "Brasil", "country_code": "BR", "city": "São Paulo", "isp": "Random Port Probe", "lat": -23.5505, "lon": -46.6333},
}


def detect_linux_family() -> str:
    """Detect whether the host is Debian-based or RHEL/Fedora-based."""
    try:
        os_rel = Path("/etc/os-release").read_text(encoding="utf-8", errors="ignore").lower()
        if any(k in os_rel for k in ("rhel", "fedora", "centos", "rocky", "almalinux", "amzn")):
            return "RHEL / Fedora"
        if any(k in os_rel for k in ("debian", "ubuntu")):
            return "Debian / Ubuntu"
    except Exception:
        pass
    return "Linux"


def _is_public_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return not (ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_multicast)
    except ValueError:
        return False


def _tail_lines(path: Path, max_lines: int = 400) -> list[str]:
    try:
        if path.exists() and path.is_file():
            lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
            return lines[-max_lines:]
    except Exception:
        pass
    return []


def _read_journal_noise(unit: str, max_lines: int = 250) -> list[str]:
    try:
        proc = subprocess.run(
            ["journalctl", "-u", unit, "-n", str(max_lines), "--no-pager", "-q"],
            capture_output=True,
            text=True,
            timeout=2.0,
        )
        if proc.returncode == 0 and proc.stdout:
            return proc.stdout.splitlines()
    except Exception:
        pass
    return []


def collect_internet_noise(db: Session, exclude_ips: set[str] | None = None) -> dict:
    """Collect passive internet background-noise IPs from Debian/RHEL logs with GeoIP."""
    exclude_ips = exclude_ips or set()
    distro = detect_linux_family()
    source = "demo_sample"
    ip_counts = Counter()
    ip_reasons = {}

    # 1. Check Debian (/var/log/auth.log, /var/log/ufw.log) and RHEL (/var/log/secure) logs
    log_candidates = [
        (Path("/var/log/auth.log"), "debian_auth_log"),
        (Path("/var/log/ufw.log"), "debian_ufw_log"),
        (Path("/var/log/secure"), "rhel_secure_log"),
    ]

    lines_collected = []
    for log_path, src_name in log_candidates:
        lines = _tail_lines(log_path)
        if lines:
            lines_collected.extend(lines)
            source = src_name

    # 2. Fallback to systemd journalctl (ssh on Debian, sshd on RHEL/Fedora)
    if not lines_collected:
        unit = "sshd" if "RHEL" in distro else "ssh"
        j_lines = _read_journal_noise(unit)
        if not j_lines and unit == "ssh":
            j_lines = _read_journal_noise("sshd")
        if j_lines:
            lines_collected.extend(j_lines)
            source = f"journalctl_{unit}"

    for line in lines_collected:
        for pat in NOISE_LINE_PATTERNS:
            m = pat.search(line)
            if m:
                ip = m.group(1)
                if ip not in exclude_ips and _is_public_ip(ip):
                    ip_counts[ip] += 1
                    if ip not in ip_reasons:
                        ip_reasons[ip] = "Ruido de fondo en logs del sistema"
                break

    # 2b. Merge live sub-threshold network probes (< PORT_THRESHOLD ports)
    for item in get_observed_network_noise():
        ip = item["ip"]
        if ip not in exclude_ips and _is_public_ip(ip):
            ip_counts[ip] += item["count"]
            ip_reasons[ip] = item["reason"]
            if source == "demo_sample":
                source = "live_network_noise"

    # 3. If no real public noise IPs were found (e.g. local dev machine), provide realistic sample
    is_sample = False
    if not ip_counts:
        is_sample = True
        source = "demo_sample"
        for idx, (ip, reason) in enumerate(DEMO_NOISE_IPS):
            if ip not in exclude_ips:
                ip_counts[ip] = (idx % 3) + 1
                ip_reasons[ip] = reason

    noise_nodes = []
    remote_lookups = 0
    for ip, cnt in ip_counts.most_common(15):
        if is_sample and ip in DEMO_NOISE_GEO:
            geo = DEMO_NOISE_GEO[ip]
        else:
            geo = resolve_ip_geo(ip, db, allow_remote=remote_lookups < 10)
            remote_lookups += 1
            if geo.get("lat") is None and ip in DEMO_NOISE_GEO:
                geo = DEMO_NOISE_GEO[ip]

        if geo.get("lat") is None or geo.get("lon") is None:
            continue

        noise_nodes.append({
            "ip": ip,
            "country": geo["country"],
            "country_code": geo["country_code"],
            "city": geo.get("city", ""),
            "isp": geo.get("isp", ""),
            "lat": geo["lat"],
            "lon": geo["lon"],
            "count": cnt,
            "sample_event": ip_reasons.get(ip, "Tráfico de fondo de Internet"),
        })

    return {
        "distro": distro,
        "source": source,
        "is_sample": is_sample,
        "noise_nodes": noise_nodes,
    }
