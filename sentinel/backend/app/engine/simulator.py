"""Simulator module for generating synthetic security attacks."""

import logging
from sqlalchemy.orm import Session
from app.collectors.auth_collector import process_log_line
from app.collectors.network_collector import record_port_probe

logger = logging.getLogger("sentinel.engine.simulator")

async def simulate_unauthorized_login(ip: str, user: str, db: Session):
    """Simulates an external SSH successful login from an unknown IP."""
    log_line = f"sshd[45120]: Accepted password for {user} from {ip} port 52341 ssh2"
    logger.info(f"Simulating unauthorized SSH login: {log_line}")
    await process_log_line(log_line, db)

async def simulate_ssh_brute_force(ip: str, user: str, count: int, db: Session):
    """Simulates rapid failed SSH password attempts."""
    logger.info(f"Simulating {count} failed SSH attempts from {ip} against user '{user}'")
    for i in range(count):
        log_line = f"sshd[45121]: Failed password for invalid user {user} from {ip} port {50000 + i} ssh2"
        await process_log_line(log_line, db)

async def simulate_network_scan(ip: str, ports: list[int], db: Session):
    """Simulates a port sweep across multiple destination ports."""
    logger.info(f"Simulating port scan from {ip} across {len(ports)} ports")
    for port in ports:
        await record_port_probe(ip, port, db)
