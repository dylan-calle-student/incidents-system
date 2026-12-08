"""Network reconnaissance and port scan collector.

Monitors incoming TCP probes (via AF_PACKET raw socket when root, or dumpcap
when available) and kernel/firewall logs (UFW/iptables/journalctl) to detect
active port scans (e.g. nmap) while filtering sub-threshold internet
background noise.
"""

import asyncio
import ipaddress
import logging
import os
import re
import shutil
import socket
import struct
import subprocess
import time
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from sqlalchemy.orm import Session

from app.db.database import SessionLocal
from app.db.models import Incident, TrustedIP, Setting
from app.engine.analyzer import evaluate_incident_smart
from app.playbooks.dispatcher import execute_playbooks

logger = logging.getLogger("sentinel.collectors.network")

# Sliding-window correlation parameters
SCAN_WINDOW_SECONDS = 30
PORT_THRESHOLD = 5
MAX_NOISE_IPS = 200

# Linux packet types (from <linux/if_packet.h>)
PACKET_HOST = 0
PACKET_OUTGOING = 4

# Libpcap link-layer header types
LINKTYPE_ETHERNET = 1
LINKTYPE_LINUX_SLL = 113
LINKTYPE_LINUX_SLL2 = 276

# Tracking of probed ports per source IP: ip -> list of (port, timestamp)
_probed_ports: dict[str, list[tuple[int, datetime]]] = defaultdict(list)
_probed_scan_types: dict[str, set[str]] = defaultdict(set)
_recent_alert_until: dict[str, float] = {}

# Sub-threshold probes classified as passive internet background noise
# ip -> {"count": int, "ports": set[int], "last_seen": datetime}
_background_noise_probes: dict[str, dict] = {}

# Cached local IPv4 addresses
_local_ips_cache: tuple[float, set[str]] = (0.0, {"127.0.0.1"})

# Live collector status for diagnostics (/api/health)
_collector_status: dict[str, str] = {
    "packet_capture": "initializing",
    "firewall_log": "initializing",
    "reverse_shell": "initializing",
}

# Active reverse-shell tracking: (pid, peer_ip, peer_port)
_active_reverse_shells: set[tuple[int, str, int]] = set()

# Interactive shells & netcat/socat binaries that should never hold outbound ESTAB sockets
SHELL_BINARIES = {"bash", "sh", "dash", "zsh", "ksh", "ash", "csh", "tcsh", "nc", "ncat", "netcat", "socat"}
# Scripting/runtime interpreters flagged when stdin/stdout/stderr (fd 0/1/2) is bound to a TCP socket
INTERPRETER_BINARIES = {"python", "python3", "perl", "ruby", "php", "node", "java"}

SS_LINE_PATTERN = re.compile(
    r"^(?:\S+\s+)?\d+\s+\d+\s+(\S+):(\d+)\s+(\S+):(\d+)\s+users:\((.+)\)\s*$"
)
SS_PROC_PATTERN = re.compile(r'\("([^"]+)",pid=(\d+),fd=(\d+)\)')


def get_collector_status() -> dict[str, str]:
    """Returns the active mode of the port-scan collectors."""
    return dict(_collector_status)

# Firewall log pattern (UFW, iptables LOG, firewalld FINAL_REJECT)
FIREWALL_LOG_PATTERN = re.compile(
    r"(?:\[UFW BLOCK\]|FINAL_REJECT|IN=\S+).*?\bSRC=(\d{1,3}(?:\.\d{1,3}){3})\b.*?\bDPT=(\d{1,5})\b",
    re.IGNORECASE,
)

# BPF filter capturing TCP scan probes: SYN (without ACK), NULL, FIN, and XMAS
NMAP_BPF_FILTER = (
    "tcp and ("
    "(tcp[13] & 0x12 == 0x02) or "
    "(tcp[13] & 0x3f == 0x00) or "
    "(tcp[13] & 0x3f == 0x01) or "
    "(tcp[13] & 0x3f == 0x29)"
    ")"
)


def _is_public_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return not (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
        )
    except ValueError:
        return False


def get_local_ips() -> set[str]:
    """Returns local IPv4 addresses on this host (cached for 60s)."""
    global _local_ips_cache
    now = time.monotonic()
    if now - _local_ips_cache[0] < 60.0:
        return _local_ips_cache[1]

    ips = {"127.0.0.1"}
    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None, socket.AF_INET):
            ips.add(info[4][0])
    except Exception:
        pass

    try:
        proc = subprocess.run(
            ["ip", "-o", "-4", "addr", "show"],
            capture_output=True,
            text=True,
            timeout=1.5,
        )
        if proc.returncode == 0:
            for m in re.finditer(r"\binet\s+(\d{1,3}(?:\.\d{1,3}){3})/", proc.stdout):
                ips.add(m.group(1))
    except Exception:
        pass

    _local_ips_cache = (now, ips)
    return ips


def _record_background_noise(ip: str, port: int, now: datetime) -> None:
    """Stores a sub-threshold probe as internet background noise (public IPs only)."""
    if not _is_public_ip(ip):
        return

    entry = _background_noise_probes.get(ip)
    if entry is None:
        if len(_background_noise_probes) >= MAX_NOISE_IPS:
            oldest_ip = min(
                _background_noise_probes,
                key=lambda k: _background_noise_probes[k]["last_seen"],
            )
            _background_noise_probes.pop(oldest_ip, None)
        _background_noise_probes[ip] = {
            "count": 1,
            "ports": {port},
            "last_seen": now,
        }
    else:
        entry["count"] += 1
        entry["ports"].add(port)
        entry["last_seen"] = now


def get_observed_network_noise() -> list[dict]:
    """Returns sub-threshold public network probes observed in real time."""
    results = []
    for ip, data in _background_noise_probes.items():
        ports_sorted = sorted(data["ports"])
        results.append(
            {
                "ip": ip,
                "count": data["count"],
                "ports": ports_sorted,
                "last_seen": data["last_seen"].isoformat(),
                "reason": (
                    f"Sondeo aislado en puerto(s) {', '.join(str(p) for p in ports_sorted[:3])} "
                    f"(por debajo del umbral de escaneo)"
                ),
            }
        )
    return results


def parse_ipv4_tcp_probe(
    ip_packet: bytes,
    local_ips: set[str] | None = None,
) -> tuple[str, int, str] | None:
    """Parses an IPv4 TCP packet and returns (src_ip, dst_port, scan_type) if it is an incoming scan probe."""
    if len(ip_packet) < 20:
        return None

    version = ip_packet[0] >> 4
    if version != 4:
        return None

    ihl = (ip_packet[0] & 0x0F) * 4
    if ihl < 20 or len(ip_packet) < ihl + 14:
        return None

    protocol = ip_packet[9]
    if protocol != 6:  # TCP
        return None

    src_ip = socket.inet_ntoa(ip_packet[12:16])
    dst_ip = socket.inet_ntoa(ip_packet[16:20])

    # Only inspect packets destined for this host
    if local_ips is None:
        local_ips = get_local_ips()
    if dst_ip not in local_ips and not dst_ip.startswith("127."):
        return None

    dst_port = struct.unpack("!H", ip_packet[ihl + 2 : ihl + 4])[0]
    tcp_flags = ip_packet[ihl + 13]

    if (tcp_flags & 0x12) == 0x02:
        scan_type = "SYN"
    elif (tcp_flags & 0x3F) == 0x00:
        scan_type = "NULL"
    elif (tcp_flags & 0x3F) == 0x01:
        scan_type = "FIN"
    elif (tcp_flags & 0x3F) == 0x29:
        scan_type = "XMAS"
    else:
        return None

    return src_ip, dst_port, scan_type


def parse_link_layer_frame(
    frame: bytes,
    link_type: int,
    pkttype: int | None = None,
    local_ips: set[str] | None = None,
) -> tuple[str, int, str] | None:
    """Parses Ethernet, Linux SLL, or Linux SLL2 frames into an incoming TCP probe."""
    if pkttype == PACKET_OUTGOING:
        return None

    if link_type == LINKTYPE_ETHERNET:
        if len(frame) < 14:
            return None
        ethertype = struct.unpack("!H", frame[12:14])[0]
        if ethertype != 0x0800:
            return None
        payload = frame[14:]
    elif link_type == LINKTYPE_LINUX_SLL:
        if len(frame) < 16:
            return None
        sll_pkttype = struct.unpack("!H", frame[0:2])[0]
        if sll_pkttype == PACKET_OUTGOING:
            return None
        ethertype = struct.unpack("!H", frame[14:16])[0]
        if ethertype != 0x0800:
            return None
        payload = frame[16:]
    elif link_type == LINKTYPE_LINUX_SLL2:
        if len(frame) < 20:
            return None
        ethertype = struct.unpack("!H", frame[0:2])[0]
        sll2_pkttype = frame[10]
        if sll2_pkttype == PACKET_OUTGOING or ethertype != 0x0800:
            return None
        payload = frame[20:]
    else:
        return None

    return parse_ipv4_tcp_probe(payload, local_ips=local_ips)


def parse_firewall_log_line(line: str) -> tuple[str, int] | None:
    """Extracts (source_ip, destination_port) from UFW/iptables/firewalld kernel log lines."""
    match = FIREWALL_LOG_PATTERN.search(line)
    if not match:
        return None
    ip = match.group(1)
    try:
        port = int(match.group(2))
    except ValueError:
        return None
    if 1 <= port <= 65535:
        return ip, port
    return None


async def record_port_probe(
    ip: str,
    port: int,
    db: Session,
    scan_type: str = "SYN",
    source: str = "live_collector",
) -> Incident | None:
    """Records a port probe attempt, separating background noise from active port scans."""
    now = datetime.now(timezone.utc)
    now_ts = now.timestamp()
    cutoff = now_ts - SCAN_WINDOW_SECONDS

    # Clean old probes outside the sliding window
    _probed_ports[ip] = [(p, t) for p, t in _probed_ports[ip] if t.timestamp() > cutoff]
    if not _probed_ports[ip]:
        _probed_scan_types.pop(ip, None)

    _probed_ports[ip].append((port, now))
    _probed_scan_types[ip].add(scan_type)

    unique_ports = sorted({p for p, _ in _probed_ports[ip]})
    if len(unique_ports) < PORT_THRESHOLD:
        # Sub-threshold: treat as internet background noise, do not alert
        _record_background_noise(ip, port, now)
        return None

    # Escalated to active port scan: remove from passive background noise
    _background_noise_probes.pop(ip, None)

    # Fast in-memory cooldown check before hitting the database
    if _recent_alert_until.get(ip, 0.0) > now_ts:
        return None

    trusted_entry = db.query(TrustedIP).filter(TrustedIP.ip_address == ip).first()
    is_trusted = trusted_entry is not None

    recent_alert = db.query(Incident).filter(
        Incident.source_ip == ip,
        Incident.event_type == "PORT_SCAN",
        Incident.timestamp >= datetime.fromtimestamp(cutoff, tz=timezone.utc),
    ).first()

    if recent_alert:
        _recent_alert_until[ip] = now_ts + SCAN_WINDOW_SECONDS
        return None

    _recent_alert_until[ip] = now_ts + SCAN_WINDOW_SECONDS

    gemini_key = db.query(Setting).filter(Setting.key == "gemini_api_key").first()
    gemini_mod = db.query(Setting).filter(Setting.key == "gemini_model").first()
    scan_types = sorted(_probed_scan_types.get(ip, {scan_type}))

    score, severity, explanation = await evaluate_incident_smart(
        event_type="PORT_SCAN",
        source_ip=ip,
        user_attempted=None,
        is_trusted=is_trusted,
        metadata={
            "ports": unique_ports,
            "scan_types": scan_types,
            "window_seconds": SCAN_WINDOW_SECONDS,
            "source": source,
        },
        api_key=gemini_key.value if gemini_key else "",
        model=gemini_mod.value if gemini_mod else "gemini-1.5-flash",
    )

    incident = Incident(
        event_type="PORT_SCAN",
        source_ip=ip,
        user_attempted=None,
        severity=severity,
        risk_score=score,
        raw_log=(
            f"TCP Port scan detected ({source}, {'/'.join(scan_types)}): "
            f"{len(unique_ports)} distinct ports targeted in {SCAN_WINDOW_SECONDS}s "
            f"({unique_ports[:10]})"
        ),
        explanation=explanation,
    )
    db.add(incident)
    db.commit()
    db.refresh(incident)
    logger.warning(
        f"Recorded PORT_SCAN incident ID={incident.id} from {ip} "
        f"({len(unique_ports)} ports, type={'/'.join(scan_types)}, score={score})"
    )
    await execute_playbooks(incident, db)
    return incident


async def _dispatch_live_probe(ip: str, port: int, scan_type: str, source: str) -> None:
    """Fast-path handler that avoids opening a DB session until threshold is reached."""
    now = datetime.now(timezone.utc)
    now_ts = now.timestamp()
    cutoff = now_ts - SCAN_WINDOW_SECONDS

    _probed_ports[ip] = [(p, t) for p, t in _probed_ports[ip] if t.timestamp() > cutoff]
    if not _probed_ports[ip]:
        _probed_scan_types.pop(ip, None)

    unique_before = {p for p, _ in _probed_ports[ip]}
    if len(unique_before) + (0 if port in unique_before else 1) < PORT_THRESHOLD:
        _probed_ports[ip].append((port, now))
        _probed_scan_types[ip].add(scan_type)
        _record_background_noise(ip, port, now)
        return

    if _recent_alert_until.get(ip, 0.0) > now_ts:
        _probed_ports[ip].append((port, now))
        _probed_scan_types[ip].add(scan_type)
        _background_noise_probes.pop(ip, None)
        return

    db = SessionLocal()
    try:
        await record_port_probe(ip, port, db, scan_type=scan_type, source=source)
    except Exception as exc:
        logger.error(f"Error recording live port probe from {ip}:{port}: {exc}")
    finally:
        db.close()


async def _run_raw_socket_capture() -> None:
    """Captures incoming TCP scan probes via AF_PACKET raw socket (requires root / CAP_NET_RAW)."""
    raw_sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
    raw_sock.setblocking(False)
    loop = asyncio.get_running_loop()
    _collector_status["packet_capture"] = "active:raw_socket"
    logger.info("Live port-scan detector active via AF_PACKET raw socket.")

    try:
        while True:
            frame, addr = await loop.sock_recvfrom(raw_sock, 65535)
            pkttype = addr[2] if len(addr) > 2 else None
            probe = parse_link_layer_frame(frame, LINKTYPE_ETHERNET, pkttype=pkttype)
            if probe:
                src_ip, dst_port, scan_type = probe
                await _dispatch_live_probe(src_ip, dst_port, scan_type, source="raw_socket")
    finally:
        raw_sock.close()


async def _read_exact(stream: asyncio.StreamReader, n: int) -> bytes:
    return await stream.readexactly(n)


async def _run_pcap_subprocess(cmd: list[str], source_name: str) -> bool:
    """Runs a pcap-emitting capture subprocess (dumpcap or tcpdump) and parses probes.

    Returns True if at least the pcap header was read (meaning capture started).
    """
    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    started = False
    try:
        assert proc.stdout is not None
        global_hdr = await _read_exact(proc.stdout, 24)
        magic = global_hdr[:4]
        if magic in (b"\xd4\xc3\xb2\xa1", b"M<\xb2\xa1"):
            endian = "<"
        elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2<M"):
            endian = ">"
        else:
            raise RuntimeError(f"Unsupported pcap magic header: {magic!r}")

        started = True
        _collector_status["packet_capture"] = f"active:{source_name}"
        logger.info(f"Live port-scan detector active via {source_name}.")
        link_type = struct.unpack(f"{endian}I", global_hdr[20:24])[0]

        while True:
            pkt_hdr = await _read_exact(proc.stdout, 16)
            incl_len = struct.unpack(f"{endian}I", pkt_hdr[8:12])[0]
            if incl_len > 65535:
                raise RuntimeError(f"Unexpected pcap packet length: {incl_len}")
            frame = await _read_exact(proc.stdout, incl_len)
            probe = parse_link_layer_frame(frame, link_type)
            if probe:
                src_ip, dst_port, scan_type = probe
                await _dispatch_live_probe(src_ip, dst_port, scan_type, source=source_name)
    except asyncio.IncompleteReadError:
        stderr_out = ""
        if proc.stderr is not None:
            stderr_out = (await proc.stderr.read()).decode("utf-8", errors="ignore").strip()
        logger.warning(f"{source_name} stream ended ({stderr_out or 'EOF'}).")
    finally:
        if proc.returncode is None:
            proc.terminate()
            await proc.wait()
    return started


async def _run_dumpcap_capture(dumpcap_bin: str) -> bool:
    """Captures incoming TCP scan probes via dumpcap pcap stream."""
    return await _run_pcap_subprocess(
        [dumpcap_bin, "-i", "any", "-F", "pcap", "-f", NMAP_BPF_FILTER, "-q", "-w", "-"],
        source_name="dumpcap",
    )


async def monitor_network_packets() -> None:
    """Background task: monitors live incoming TCP scan probes (SYN/FIN/NULL/XMAS)."""
    if os.geteuid() == 0:
        try:
            await _run_raw_socket_capture()
            return
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.warning(f"AF_PACKET capture unavailable ({exc}); trying subprocess fallback.")

    dumpcap_bin = shutil.which("dumpcap")
    tcpdump_bin = shutil.which("tcpdump") or (
        "/usr/sbin/tcpdump" if Path("/usr/sbin/tcpdump").exists() else None
    )

    # Try dumpcap first (works in wireshark group without sudo)
    if dumpcap_bin:
        while True:
            try:
                started = await _run_dumpcap_capture(dumpcap_bin)
                if not started:
                    break
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.warning(f"dumpcap capture stopped ({exc}); retrying in 15s.")
            await asyncio.sleep(15)

    # Fallback: tcpdump via passwordless sudo (if configured)
    if tcpdump_bin and shutil.which("sudo"):
        cmd = ["sudo", "-n", tcpdump_bin, "-i", "any", "-U", "-n", "-q", "-w", "-", NMAP_BPF_FILTER]
        while True:
            try:
                started = await _run_pcap_subprocess(cmd, source_name="tcpdump")
                if not started:
                    break
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.warning(f"tcpdump capture stopped ({exc}); retrying in 15s.")
            await asyncio.sleep(15)

    _collector_status["packet_capture"] = "disabled:no_root_or_capture_perms"
    logger.warning(
        "Live packet capture disabled (not root, dumpcap unavailable, and sudo tcpdump unavailable). "
        "Run with 'sudo ./run.sh' or configure sudoers/dumpcap for live nmap detection."
    )


async def tail_firewall_logs() -> None:
    """Background task: tails UFW/iptables kernel logs for blocked port probes."""
    candidates = [
        Path("/var/log/ufw.log"),
        Path("/var/log/kern.log"),
        Path("/var/log/syslog"),
    ]
    log_path = next((p for p in candidates if p.exists() and os.access(p, os.R_OK)), None)

    if log_path is not None:
        logger.info(f"Tailing firewall log at {log_path} for port scan detection.")
        try:
            with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
                f.seek(0, os.SEEK_END)
                while True:
                    line = f.readline()
                    if not line:
                        await asyncio.sleep(0.5)
                        continue
                    parsed = parse_firewall_log_line(line)
                    if parsed:
                        ip, port = parsed
                        await _dispatch_live_probe(ip, port, "FIREWALL_LOG", source="firewall_log")
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.error(f"Error tailing firewall log {log_path}: {exc}")
        return

    # Fallback: stream kernel logs via journalctl -k -f
    if not shutil.which("journalctl"):
        logger.info("No readable firewall log or journalctl found; firewall log tailer idle.")
        return

    logger.info("Streaming kernel firewall logs via journalctl -k -f.")
    try:
        proc = await asyncio.create_subprocess_exec(
            "journalctl", "-k", "-f", "-n", "0", "--no-pager",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
        )
        assert proc.stdout is not None
        while True:
            line_bytes = await proc.stdout.readline()
            if not line_bytes:
                await asyncio.sleep(1)
                continue
            line = line_bytes.decode("utf-8", errors="ignore")
            parsed = parse_firewall_log_line(line)
            if parsed:
                ip, port = parsed
                await _dispatch_live_probe(ip, port, "FIREWALL_LOG", source="journalctl_kern")
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        logger.warning(f"journalctl -k stream unavailable: {exc}")


def parse_ss_reverse_shell_line(
    line: str,
    self_pid: int | None = None,
) -> tuple[str, int, int, str, int] | None:
    """Parses an `ss -tnp state established` line for reverse-shell indicators.

    Returns (peer_ip, peer_port, pid, process_name, fd) if suspicious, else None.
    """
    match = SS_LINE_PATTERN.match(line.strip())
    if not match:
        return None

    _local_ip, _local_port, peer_raw, peer_port_str, users_blob = match.groups()
    peer_ip = peer_raw.strip("[]")
    if peer_ip.startswith("::ffff:"):
        peer_ip = peer_ip[7:]

    try:
        peer_port = int(peer_port_str)
    except ValueError:
        return None

    own_pid = self_pid if self_pid is not None else os.getpid()

    for proc_name, pid_str, fd_str in SS_PROC_PATTERN.findall(users_blob):
        pid = int(pid_str)
        fd = int(fd_str)
        if pid == own_pid:
            continue

        proc_lower = proc_name.lower()
        # Any interactive shell / nc / socat with an established TCP socket is suspicious
        if proc_lower in SHELL_BINARIES:
            return peer_ip, peer_port, pid, proc_name, fd

        # Scripting interpreters with stdio (fd 0, 1, or 2) bound directly to a TCP socket
        if proc_lower in INTERPRETER_BINARIES and fd in (0, 1, 2):
            return peer_ip, peer_port, pid, proc_name, fd

    return None


async def record_reverse_shell(
    peer_ip: str,
    peer_port: int,
    pid: int,
    process_name: str,
    fd: int,
    db: Session,
) -> Incident | None:
    """Records a critical REVERSE_SHELL incident (risk_score=100) and runs playbooks."""
    trusted_entry = db.query(TrustedIP).filter(TrustedIP.ip_address == peer_ip).first()
    is_trusted = trusted_entry is not None

    gemini_key = db.query(Setting).filter(Setting.key == "gemini_api_key").first()
    gemini_mod = db.query(Setting).filter(Setting.key == "gemini_model").first()

    score, severity, explanation = await evaluate_incident_smart(
        event_type="REVERSE_SHELL",
        source_ip=peer_ip,
        user_attempted=process_name,
        is_trusted=is_trusted,
        metadata={
            "peer_port": peer_port,
            "pid": pid,
            "process_name": process_name,
            "fd": fd,
        },
        api_key=gemini_key.value if gemini_key else "",
        model=gemini_mod.value if gemini_mod else "gemini-1.5-flash",
    )

    # Enforce maximum criticality for reverse shells
    score = 100
    severity = "CRITICAL"

    incident = Incident(
        event_type="REVERSE_SHELL",
        source_ip=peer_ip,
        user_attempted=process_name,
        severity=severity,
        risk_score=score,
        raw_log=(
            f"Reverse shell detected: process '{process_name}' (PID={pid}, fd={fd}) "
            f"connected to {peer_ip}:{peer_port}"
        ),
        explanation=explanation,
    )
    db.add(incident)
    db.commit()
    db.refresh(incident)
    logger.critical(
        f"Recorded REVERSE_SHELL incident ID={incident.id}: {process_name} (PID={pid}) -> {peer_ip}:{peer_port}"
    )
    await execute_playbooks(incident, db)
    return incident


async def monitor_reverse_shells() -> None:
    """Background task: polls `ss -tnp state established` every 2s for reverse shells."""
    ss_bin = shutil.which("ss") or ("/usr/sbin/ss" if Path("/usr/sbin/ss").exists() else None)
    if not ss_bin:
        _collector_status["reverse_shell"] = "disabled:ss_not_found"
        logger.info("ss binary not found; reverse-shell monitor disabled.")
        return

    use_sudo = os.geteuid() != 0 and shutil.which("sudo") is not None
    _collector_status["reverse_shell"] = "active:ss"
    logger.info("Live reverse-shell detector active (ss -tnp state established).")

    while True:
        try:
            cmd = ["sudo", "-n", ss_bin, "-tnp", "state", "established"] if use_sudo else [ss_bin, "-tnp", "state", "established"]
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,
            )
            stdout, _ = await proc.communicate()
            if proc.returncode != 0 and use_sudo:
                # Fallback to non-sudo ss if passwordless sudo is not configured
                use_sudo = False
                proc = await asyncio.create_subprocess_exec(
                    ss_bin, "-tnp", "state", "established",
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.DEVNULL,
                )
                stdout, _ = await proc.communicate()

            current_keys: set[tuple[int, str, int]] = set()
            for line in stdout.decode("utf-8", errors="ignore").splitlines():
                parsed = parse_ss_reverse_shell_line(line)
                if not parsed:
                    continue
                peer_ip, peer_port, pid, proc_name, fd = parsed
                key = (pid, peer_ip, peer_port)
                current_keys.add(key)

                if key not in _active_reverse_shells:
                    _active_reverse_shells.add(key)
                    db = SessionLocal()
                    try:
                        await record_reverse_shell(peer_ip, peer_port, pid, proc_name, fd, db)
                    finally:
                        db.close()

            _active_reverse_shells.intersection_update(current_keys)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.debug(f"Reverse-shell monitor iteration error: {exc}")

        await asyncio.sleep(2.0)
