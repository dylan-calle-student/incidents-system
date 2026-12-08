"""Integration tests for FastAPI endpoints."""

import os
import tempfile
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

os.environ["AUTO_BLOCK_DEFAULT"] = "false"

from app.main import app
from app.db.database import Base, get_db
from app.db import models

from sqlalchemy.pool import StaticPool

# Use isolated in-memory SQLite database for test suite so real database is never wiped
test_engine = create_engine(
    "sqlite://",
    connect_args={"check_same_thread": False},
    poolclass=StaticPool
)
TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=test_engine)

def override_get_db():
    db = TestingSessionLocal()
    try:
        yield db
    finally:
        db.close()

app.dependency_overrides[get_db] = override_get_db

@pytest.fixture(autouse=True)
def clean_tables():
    Base.metadata.create_all(bind=test_engine)
    db = TestingSessionLocal()
    try:
        db.query(models.Incident).delete()
        db.query(models.TrustedIP).delete()
        db.query(models.BlockedIP).delete()
        db.commit()
    finally:
        db.close()
    yield

@pytest.fixture
def client():
    with TestClient(app) as test_client:
        yield test_client

def test_health_check(client):
    response = client.get("/api/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "healthy"
    assert data["port"] == 9000

def test_trusted_ip_crud(client):
    # Add trusted IP
    res = client.post("/api/trusted-ips", json={"ip_address": "192.168.1.50", "label": "Office Laptop"})
    assert res.status_code == 200
    trusted_id = res.json()["id"]

    # List trusted IPs
    res_list = client.get("/api/trusted-ips")
    assert res_list.status_code == 200
    assert any(item["ip_address"] == "192.168.1.50" for item in res_list.json())

    # Delete trusted IP
    res_del = client.delete(f"/api/trusted-ips/{trusted_id}")
    assert res_del.status_code == 200

def test_simulation_and_incident_flow(client):
    # Trigger unauthorized login simulation
    sim_res = client.post("/api/simulate/unauthorized-login", json={"ip_address": "198.51.100.77", "user": "root"})
    assert sim_res.status_code == 200

    # Verify incident appeared in list
    incidents_res = client.get("/api/incidents")
    assert incidents_res.status_code == 200
    incidents = incidents_res.json()
    assert len(incidents) >= 1

    target = incidents[0]
    assert target["source_ip"] == "198.51.100.77"
    assert target["severity"] == "CRITICAL"
    assert target["risk_score"] >= 85
    assert ("ALERTA CRÍTICA DE SEGURIDAD" in target["explanation"] or "[Análisis IA Gemini]" in target["explanation"])

    # Test stats endpoint
    stats_res = client.get("/api/incidents/stats")
    assert stats_res.status_code == 200
    stats = stats_res.json()
    assert stats["total_incidents"] >= 1
    assert stats["critical_count"] >= 1
    assert stats["system_status"] == "CRITICAL THREAT"

def test_ssh_collector_webhook(client):
    res = client.post("/api/collectors/ssh-login", json={
        "ip": "192.168.122.252",
        "user": "dylan-gnu",
        "auth_method": "interactive_session"
    })
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "alert_dispatched"
    assert data["severity"] == "CRITICAL"

def test_expel_and_blocked_ips_crud(client):
    # Expel IP
    expel_res = client.post("/api/blocked-ips/expel", json={
        "ip_address": "198.51.100.99",
        "reason": "Intrusión sospechosa"
    })
    assert expel_res.status_code == 200
    data = expel_res.json()
    assert data["success"] is True
    assert data["ip_address"] == "198.51.100.99"

    # List blocked IPs
    list_res = client.get("/api/blocked-ips")
    assert list_res.status_code == 200
    blocked_list = list_res.json()
    assert len(blocked_list) >= 1
    entry = blocked_list[0]
    assert entry["ip_address"] == "198.51.100.99"
    assert entry["is_active"] is True

    # Unblock
    unblock_res = client.post(f"/api/blocked-ips/{entry['id']}/unblock")
    assert unblock_res.status_code == 200

def test_incident_analytics_and_geoip(client):
    # Create simulated incidents from different origins
    client.post("/api/simulate/unauthorized-login", json={"ip_address": "198.51.100.42", "user": "root"})
    client.post("/api/simulate/brute-force", json={"ip_address": "203.0.113.88", "user": "admin", "attempts": 5})

    res_24h = client.get("/api/incidents/analytics?range=24h")
    assert res_24h.status_code == 200
    data = res_24h.json()
    assert data["range"] == "24h"
    assert len(data["timeline"]) == 24
    assert sum(b["total"] for b in data["timeline"]) >= 2
    assert len(data["by_type"]) >= 2
    assert len(data["top_countries"]) >= 2
    assert data["geo_map"]["198.51.100.42"]["country_code"] == "RU"
    assert data["geo_map"]["203.0.113.88"]["country_code"] == "CN"

    res_7d = client.get("/api/incidents/analytics?range=7d")
    assert res_7d.status_code == 200
    assert len(res_7d.json()["timeline"]) == 7

def test_system_health_and_report(client):
    client.post("/api/simulate/unauthorized-login", json={"ip_address": "192.0.2.77", "user": "root"})

    health_res = client.get("/api/incidents/system-health")
    assert health_res.status_code == 200
    health = health_res.json()
    assert 0 <= health["security_score"] <= 100
    assert "agent_ram_mb" in health
    assert isinstance(health["checks"], list)

    report_res = client.get("/api/incidents/report")
    assert report_res.status_code == 200
    report = report_res.json()
    assert "executive_summary" in report
    assert report["summary"]["total_incidents"] >= 1
    assert len(report["recent_incidents"]) >= 1

def test_internet_noise_endpoint(client):
    res = client.get("/api/incidents/internet-noise")
    assert res.status_code == 200
    data = res.json()
    assert "distro" in data
    assert "source" in data
    assert isinstance(data["noise_nodes"], list)
    assert len(data["noise_nodes"]) >= 1
    first = data["noise_nodes"][0]
    assert "ip" in first and "country" in first and "lat" in first and "lon" in first

def test_auth_login_roles(client):
    admin_res = client.post("/api/auth/login", json={"email": "admin@gmail.com", "password": "202103865"})
    assert admin_res.status_code == 200
    admin_user = admin_res.json()["user"]
    assert admin_user["role"] == "admin"
    assert admin_user["can_expel"] is True
    assert admin_user["can_edit_settings"] is True

    readonly_res = client.post("/api/auth/login", json={"email": "usuario@gmail.com", "password": "123456"})
    assert readonly_res.status_code == 200
    readonly_user = readonly_res.json()["user"]
    assert readonly_user["role"] == "usuario"
    assert readonly_user["can_expel"] is False

    bad_res = client.post("/api/auth/login", json={"email": "admin@gmail.com", "password": "wrong"})
    assert bad_res.status_code == 401
