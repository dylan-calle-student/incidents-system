"""Unit tests for the Intelligent Analysis & Explainability Engine."""

import pytest
from app.engine.analyzer import evaluate_incident_heuristic, evaluate_incident_smart

def test_untrusted_ssh_login_critical():
    score, severity, explanation = evaluate_incident_heuristic(
        event_type="UNAUTHORIZED_SSH_LOGIN",
        source_ip="198.51.100.99",
        user_attempted="root",
        is_trusted=False
    )
    assert severity == "CRITICAL"
    assert score >= 85
    assert "ALERTA CRÍTICA DE SEGURIDAD" in explanation
    assert "198.51.100.99" in explanation
    assert "root" in explanation

def test_trusted_ssh_login_low():
    score, severity, explanation = evaluate_incident_heuristic(
        event_type="UNAUTHORIZED_SSH_LOGIN",
        source_ip="10.0.0.5",
        user_attempted="dylan",
        is_trusted=True
    )
    assert severity == "LOW"
    assert score <= 20
    assert "Acceso legítimo" in explanation

def test_ssh_brute_force_high():
    score, severity, explanation = evaluate_incident_heuristic(
        event_type="SSH_BRUTE_FORCE",
        source_ip="203.0.113.15",
        user_attempted="admin",
        is_trusted=False,
        metadata={"attempt_count": 12}
    )
    assert severity in ("HIGH", "CRITICAL")
    assert score >= 65
    assert "Fuerza Bruta" in explanation

def test_port_scan_detection():
    score, severity, explanation = evaluate_incident_heuristic(
        event_type="PORT_SCAN",
        source_ip="192.0.2.44",
        user_attempted=None,
        is_trusted=False,
        metadata={"ports": [21, 22, 23, 80, 443, 3306]}
    )
    assert severity in ("MEDIUM", "HIGH")
    assert score >= 60
    assert "Escaneo y Reconocimiento" in explanation

@pytest.mark.anyio
async def test_smart_evaluation_fallback_without_key():
    score, severity, explanation = await evaluate_incident_smart(
        event_type="UNAUTHORIZED_SSH_LOGIN",
        source_ip="198.51.100.42",
        user_attempted="root",
        is_trusted=False,
        api_key=""
    )
    assert severity == "CRITICAL"
    assert score >= 85
