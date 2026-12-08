"""Tests for strict, medium (15-minute delayed block), and manual response modes."""

import asyncio
from datetime import datetime, timedelta, timezone
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import app.db.database  # noqa: F401
from app.db.models import Base, Incident, Setting, BlockedIP
from app.playbooks import dispatcher


def _make_db():
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    return sessionmaker(bind=engine)()


def _set_mode(db, mode: str):
    row = db.query(Setting).filter(Setting.key == "response_mode").first()
    if not row:
        row = Setting(key="response_mode", value=mode)
        db.add(row)
    else:
        row.value = mode
    db.commit()


def test_strict_mode_blocks_immediately(monkeypatch):
    db = _make_db()
    _set_mode(db, "strict")
    blocked_calls = []

    def fake_block_ip(ip, dry_run=False):
        blocked_calls.append(ip)
        return True, "blocked"

    monkeypatch.setattr(dispatcher, "block_ip", fake_block_ip)

    inc = Incident(
        event_type="PORT_SCAN",
        source_ip="203.0.113.50",
        severity="MEDIUM",
        risk_score=60,
        raw_log="test",
        explanation="test",
    )
    db.add(inc)
    db.commit()

    action = asyncio.run(dispatcher.execute_playbooks(inc, db))
    assert "FIREWALL_BLOCKED" in action
    assert blocked_calls == ["203.0.113.50"]
    assert db.query(BlockedIP).filter(BlockedIP.ip_address == "203.0.113.50").count() == 1


def test_manual_mode_never_blocks(monkeypatch):
    db = _make_db()
    _set_mode(db, "manual")
    blocked_calls = []

    def fake_block_ip(ip, dry_run=False):
        blocked_calls.append(ip)
        return True, "blocked"

    monkeypatch.setattr(dispatcher, "block_ip", fake_block_ip)

    inc = Incident(
        event_type="PORT_SCAN",
        source_ip="203.0.113.51",
        severity="HIGH",
        risk_score=85,
        raw_log="test",
        explanation="test",
    )
    db.add(inc)
    db.commit()

    action = asyncio.run(dispatcher.execute_playbooks(inc, db))
    assert "MANUAL_NOTIFY_ONLY" in action
    assert blocked_calls == []
    assert db.query(BlockedIP).count() == 0


def test_medium_mode_blocks_after_15_min_if_active(monkeypatch):
    db = _make_db()
    _set_mode(db, "medium")
    blocked_calls = []

    def fake_block_ip(ip, dry_run=False):
        blocked_calls.append(ip)
        return True, "blocked"

    monkeypatch.setattr(dispatcher, "block_ip", fake_block_ip)

    inc = Incident(
        event_type="PORT_SCAN",
        source_ip="203.0.113.52",
        severity="MEDIUM",
        risk_score=60,
        raw_log="test",
        explanation="test",
        is_resolved=False,
    )
    db.add(inc)
    db.commit()

    action = asyncio.run(dispatcher.execute_playbooks(inc, db))
    assert "PENDING_BLOCK_15M" in action
    assert blocked_calls == []

    # Before 15 minutes: should not block yet
    assert dispatcher.process_pending_blocks(db, now=datetime.now(timezone.utc)) == 0
    assert blocked_calls == []

    # After 16 minutes with no human action: should auto-block
    future = datetime.now(timezone.utc) + timedelta(minutes=16)
    assert dispatcher.process_pending_blocks(db, now=future) == 1
    assert blocked_calls == ["203.0.113.52"]
    assert "AUTO_BLOCKED_15M" in inc.action_taken


def test_strict_mode_expels_ssh_and_reverse_shell_connections(monkeypatch):
    db = _make_db()
    _set_mode(db, "strict")
    expelled_ips = []

    monkeypatch.setattr(dispatcher, "block_ip", lambda ip, dry_run=False: (True, "blocked"))
    monkeypatch.setattr(dispatcher, "expel_ip_sessions", lambda ip: (expelled_ips.append(ip) or 2, ["killed"]))

    for idx, ev_type in enumerate(("UNAUTHORIZED_SSH_LOGIN", "REVERSE_SHELL")):
        inc = Incident(
            event_type=ev_type,
            source_ip=f"198.51.100.{70 + idx}",
            severity="CRITICAL",
            risk_score=100,
            raw_log="test",
            explanation="test",
        )
        db.add(inc)
        db.commit()
        action = asyncio.run(dispatcher.execute_playbooks(inc, db))
        assert "FIREWALL_BLOCKED" in action
        assert "EXPELLED_2_CONNS" in action

    assert expelled_ips == ["198.51.100.70", "198.51.100.71"]
