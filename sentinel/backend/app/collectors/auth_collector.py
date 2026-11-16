"""Authentication log and active session collector for SSH intrusion detection."""

import asyncio
import logging
import os
import re
from datetime import datetime, timezone
from collections import defaultdict
from sqlalchemy.orm import Session
from app.db.database import SessionLocal
from app.db.models import Incident, TrustedIP, Setting
from app.engine.analyzer import evaluate_incident_smart
from app.playbooks.dispatcher import execute_playbooks

logger = logging.getLogger("sentinel.collectors.auth")

def get_setting(db: Session, key: str, default: str = "") -> str:
    s = db.query(Setting).filter(Setting.key == key).first()
    return s.value if s and s.value else default

# Regex patterns for OpenSSH logs
ACCEPTED_PATTERN = re.compile(
    r"Accepted\s+(password|publickey)\s+for\s+(\S+)\s+from\s+([0-9a-fA-F\.:]+)"
)
FAILED_PATTERN = re.compile(
    r"Failed\s+(password|publickey)\s+for\s+(?:invalid\s+user\s+)?(\S+)\s+from\s+([0-9a-fA-F\.:]+)"
)

# Regex pattern for 'who' active interactive sessions: e.g. "dylan-gnu sshd pts/10 2026-11-15 18:51 (192.168.122.252)"
WHO_PATTERN = re.compile(r"^\s*(\S+)\s+(?:sshd\s+)?(\S+)\s+(.+?)\s+\(([\w\.\:]+)\)")

# Sliding window for brute force tracking: IP -> list of timestamps
_failed_attempts: dict[str, list[datetime]] = defaultdict(list)
BRUTE_FORCE_THRESHOLD = 5
BRUTE_FORCE_WINDOW_SECONDS = 60

# Track active interactive sessions to avoid duplicate alerts: "user:tty:login_time:ip"
_active_sessions: set[str] = set()

async def record_ssh_login(
    user: str,
    ip: str,
    auth_method: str,
    raw_info: str,
    db: Session
) -> Incident | None:
    """Evaluates an authenticated SSH login against allowlist and triggers response."""
    # Check if IP is in trusted allowlist
    trusted_entry = db.query(TrustedIP).filter(TrustedIP.ip_address == ip).first()
    is_trusted = trusted_entry is not None

    gemini_key = get_setting(db, "gemini_api_key", "")
    gemini_mod = get_setting(db, "gemini_model", "gemini-1.5-flash")

    score, severity, explanation = await evaluate_incident_smart(
        event_type="UNAUTHORIZED_SSH_LOGIN",
        source_ip=ip,
        user_attempted=user,
        is_trusted=is_trusted,
        metadata={"auth_method": auth_method, "raw_info": raw_info},
        api_key=gemini_key,
        model=gemini_mod
    )

    if not is_trusted or score > 20:
        incident = Incident(
            event_type="UNAUTHORIZED_SSH_LOGIN",
            source_ip=ip,
            user_attempted=user,
            severity=severity,
            risk_score=score,
            raw_log=raw_info.strip(),
            explanation=explanation
        )
        db.add(incident)
        db.commit()
        db.refresh(incident)

        logger.info(f"Recorded unauthorized SSH login incident ID={incident.id} from {ip} for {user} (score={score})")
        await execute_playbooks(incident, db)
        return incident

    logger.info(f"SSH login from trusted IP {ip} accepted (score={score}). No incident recorded.")
    return None

async def process_log_line(line: str, db: Session):
    """Parses a single log line and triggers analysis if relevant."""
    now = datetime.now(timezone.utc)

    # 1. Check for Accepted Login
    match_acc = ACCEPTED_PATTERN.search(line)
    if match_acc:
        auth_method, user, ip = match_acc.groups()
        logger.info(f"Detected successful SSH login log: user={user}, ip={ip}, method={auth_method}")
        await record_ssh_login(user=user, ip=ip, auth_method=auth_method, raw_info=line, db=db)
        return

    # 2. Check for Failed Login (Brute Force)
    match_fail = FAILED_PATTERN.search(line)
    if match_fail:
        auth_method, user, ip = match_fail.groups()

        cutoff = now.timestamp() - BRUTE_FORCE_WINDOW_SECONDS
        _failed_attempts[ip] = [t for t in _failed_attempts[ip] if t.timestamp() > cutoff]
        _failed_attempts[ip].append(now)

        attempt_count = len(_failed_attempts[ip])
        if attempt_count >= BRUTE_FORCE_THRESHOLD:
            trusted_entry = db.query(TrustedIP).filter(TrustedIP.ip_address == ip).first()
            is_trusted = trusted_entry is not None

            gemini_key = get_setting(db, "gemini_api_key", "")
            gemini_mod = get_setting(db, "gemini_model", "gemini-1.5-flash")

            score, severity, explanation = await evaluate_incident_smart(
                event_type="SSH_BRUTE_FORCE",
                source_ip=ip,
                user_attempted=user,
                is_trusted=is_trusted,
                metadata={"attempt_count": attempt_count, "auth_method": auth_method},
                api_key=gemini_key,
                model=gemini_mod
            )

            recent_alert = db.query(Incident).filter(
                Incident.source_ip == ip,
                Incident.event_type == "SSH_BRUTE_FORCE",
                Incident.timestamp >= datetime.fromtimestamp(cutoff, tz=timezone.utc)
            ).first()

            if not recent_alert:
                incident = Incident(
                    event_type="SSH_BRUTE_FORCE",
                    source_ip=ip,
                    user_attempted=user,
                    severity=severity,
                    risk_score=score,
                    raw_log=line.strip(),
                    explanation=explanation
                )
                db.add(incident)
                db.commit()
                db.refresh(incident)
                await execute_playbooks(incident, db)

async def monitor_active_sessions():
    """
    Continuously monitors active interactive SSH sessions via `loginctl` (Fedora/systemd) and `who` (traditional utmp).
    Requires zero root privileges and works natively across Fedora, RHEL, Amazon Linux, Ubuntu, and Debian.
    """
    logger.info("Starting active interactive SSH session monitor (loginctl + who)...")
    while True:
        try:
            current_sessions: set[str] = set()

            # 1. Check traditional terminal sessions via 'who' (Debian / Ubuntu)
            try:
                proc = await asyncio.create_subprocess_exec(
                    "who",
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.DEVNULL
                )
                stdout, _ = await proc.communicate()
                output = stdout.decode(errors="ignore")

                for line in output.strip().splitlines():
                    match = WHO_PATTERN.search(line)
                    if match:
                        user, tty, login_time, ip = match.groups()
                        clean_time = login_time.strip()
                        if ip.startswith(":") or ip in ("localhost", "127.0.0.1", "::1"):
                            continue

                        session_key = f"{user}:{tty}:{clean_time}:{ip}"
                        current_sessions.add(session_key)

                        if session_key not in _active_sessions:
                            logger.info(f"Detected new remote SSH interactive session: user={user}, ip={ip}, tty={tty}, time={clean_time}")
                            _active_sessions.add(session_key)

                            db = SessionLocal()
                            try:
                                already_recorded = db.query(Incident).filter(
                                    Incident.source_ip == ip,
                                    Incident.user_attempted == user,
                                    Incident.event_type == "UNAUTHORIZED_SSH_LOGIN",
                                    Incident.raw_log.like(f"%{tty}%{clean_time}%")
                                ).first()

                                if not already_recorded:
                                    await record_ssh_login(
                                        user=user,
                                        ip=ip,
                                        auth_method="interactive_session",
                                        raw_info=f"Active SSH session on {tty} at {clean_time} from {ip} for user {user}",
                                        db=db
                                    )
                            except Exception as session_err:
                                logger.error(f"Error handling session {session_key}: {session_err}")
                            finally:
                                db.close()
            except Exception as who_err:
                logger.debug(f"who command check error: {who_err}")

            # 2. Check systemd sessions via 'loginctl' (Fedora, RHEL, Amazon Linux 2023)
            try:
                lproc = await asyncio.create_subprocess_exec(
                    "loginctl", "list-sessions", "--no-legend", "--no-pager",
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.DEVNULL
                )
                lstdout, _ = await lproc.communicate()
                if lstdout:
                    for sline in lstdout.decode(errors="ignore").strip().splitlines():
                        sparts = sline.split()
                        if not sparts:
                            continue
                        sid = sparts[0]
                        sproc = await asyncio.create_subprocess_exec(
                            "loginctl", "show-session", sid,
                            "-p", "RemoteHost", "-p", "Remote", "-p", "Name", "-p", "TTY",
                            stdout=asyncio.subprocess.PIPE,
                            stderr=asyncio.subprocess.DEVNULL
                        )
                        sout, _ = await sproc.communicate()
                        sprops = {}
                        for spl in sout.decode(errors="ignore").strip().splitlines():
                            if "=" in spl:
                                k, v = spl.split("=", 1)
                                sprops[k.strip()] = v.strip()

                        rem_host = sprops.get("RemoteHost", "")
                        rem_user = sprops.get("Name", "")
                        rem_tty = sprops.get("TTY", "") or f"session-{sid}"

                        if rem_host and not rem_host.startswith(":") and rem_host not in ("localhost", "127.0.0.1", "::1"):
                            session_key = f"{rem_user}:{rem_tty}:{sid}:{rem_host}"
                            current_sessions.add(session_key)

                            if session_key not in _active_sessions:
                                logger.info(f"Detected remote SSH session via loginctl: user={rem_user}, ip={rem_host}, sid={sid}")
                                _active_sessions.add(session_key)

                                db = SessionLocal()
                                try:
                                    already_rec = db.query(Incident).filter(
                                        Incident.source_ip == rem_host,
                                        Incident.user_attempted == rem_user,
                                        Incident.event_type == "UNAUTHORIZED_SSH_LOGIN",
                                        Incident.is_resolved == False
                                    ).first()
                                    if not already_rec:
                                        await record_ssh_login(
                                            user=rem_user,
                                            ip=rem_host,
                                            auth_method="systemd_session",
                                            raw_info=f"Active SSH session {sid} on {rem_tty} from {rem_host} for user {rem_user}",
                                            db=db
                                        )
                                except Exception as lerr:
                                    logger.error(f"Error handling loginctl session {session_key}: {lerr}")
                                finally:
                                    db.close()
            except Exception as lexc:
                logger.debug(f"loginctl session monitor error: {lexc}")

            # Clean up sessions that disconnected
            _active_sessions.intersection_update(current_sessions)

        except asyncio.CancelledError:
            break
        except Exception as exc:
            logger.debug(f"Session monitor iteration error: {exc}")

        await asyncio.sleep(1.5)

async def tail_journalctl():
    """Tails sshd logs directly from systemd journal if journalctl is accessible."""
    try:
        proc = await asyncio.create_subprocess_exec(
            "journalctl", "-u", "ssh", "-u", "sshd", "-f", "-n", "0", "--no-pager",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL
        )
    except Exception as exc:
        logger.debug(f"journalctl not available or failed: {exc}")
        return

    logger.info("Starting journalctl real-time monitor for ssh/sshd...")
    try:
        while True:
            line_bytes = await proc.stdout.readline()
            if not line_bytes:
                break
            line = line_bytes.decode(errors="ignore")
            if line:
                db = SessionLocal()
                try:
                    await process_log_line(line, db)
                finally:
                    db.close()
    except asyncio.CancelledError:
        try:
            proc.terminate()
            await proc.wait()
        except Exception:
            pass
    except Exception as exc:
        logger.debug(f"journalctl tailer stopped: {exc}")

async def tail_auth_log(log_path: str):
    """Asynchronously tails traditional auth log file (e.g. /var/log/auth.log or /var/log/secure)."""
    if not os.path.isfile(log_path):
        logger.info(f"Auth log path '{log_path}' is not a regular file. File tailer in standby mode.")
        return

    logger.info(f"Starting real-time file monitoring on '{log_path}'")
    try:
        with open(log_path, "r", errors="ignore") as f:
            f.seek(0, os.SEEK_END)
            while True:
                line = f.readline()
                if line:
                    db = SessionLocal()
                    try:
                        await process_log_line(line, db)
                    finally:
                        db.close()
                else:
                    await asyncio.sleep(0.5)
    except asyncio.CancelledError:
        logger.info("Auth log tailer task cancelled.")
    except Exception as exc:
        logger.error(f"Error in auth log tailer: {exc}")
