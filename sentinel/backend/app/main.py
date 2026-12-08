"""Main FastAPI application entry point for Sentinel VPS."""

import asyncio
import logging
from contextlib import asynccontextmanager
from pathlib import Path
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse

from app.config import PORT, HOST, AUTH_LOG_PATH
from app.db.database import init_db
from app.collectors.auth_collector import monitor_active_sessions, tail_auth_log, tail_journalctl
from app.collectors.network_collector import (
    get_collector_status,
    monitor_network_packets,
    monitor_reverse_shells,
    tail_firewall_logs,
)
from app.playbooks.dispatcher import monitor_delayed_blocks
from app.api import incidents, trusted_ips, blocked_ips, settings, simulation, collectors, auth

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
)
logger = logging.getLogger("sentinel.main")

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup: Initialize SQLite database
    logger.info("Initializing Sentinel VPS database schema...")
    init_db()

    # Launch background collectors
    collector_tasks = [
        asyncio.create_task(monitor_active_sessions()),
        asyncio.create_task(tail_auth_log(AUTH_LOG_PATH)),
        asyncio.create_task(tail_journalctl()),
        asyncio.create_task(monitor_network_packets()),
        asyncio.create_task(tail_firewall_logs()),
        asyncio.create_task(monitor_reverse_shells()),
        asyncio.create_task(monitor_delayed_blocks()),
    ]
    logger.info(f"Sentinel VPS agent running on {HOST}:{PORT}")
    
    yield

    # Shutdown
    for task in collector_tasks:
        task.cancel()
    await asyncio.gather(*collector_tasks, return_exceptions=True)
    logger.info("Sentinel VPS agent shutdown complete.")

app = FastAPI(
    title="Sentinel VPS Security Prototype",
    description="Lightweight intelligent incident detection and automated response agent for VPS nodes.",
    version="1.0.0",
    lifespan=lifespan
)

# Enable CORS for local development
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Include API Routers
app.include_router(incidents.router)
app.include_router(trusted_ips.router)
app.include_router(blocked_ips.router)
app.include_router(settings.router)
app.include_router(simulation.router)
app.include_router(collectors.router)
app.include_router(auth.router)

@app.get("/api/health")
def health_check():
    return {
        "status": "healthy",
        "service": "sentinel-vps",
        "version": "1.0.0",
        "port": PORT,
        "port_scan_collector": get_collector_status(),
    }

# Serve compiled static frontend if present
STATIC_DIR = Path(__file__).resolve().parent.parent / "static"
if STATIC_DIR.exists():
    app.mount("/assets", StaticFiles(directory=str(STATIC_DIR / "assets")), name="assets")

    @app.get("/{full_path:path}")
    async def serve_spa(full_path: str):
        file_path = STATIC_DIR / full_path
        if file_path.exists() and file_path.is_file():
            return FileResponse(file_path)
        return FileResponse(STATIC_DIR / "index.html")

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app.main:app", host=HOST, port=PORT, reload=True)
