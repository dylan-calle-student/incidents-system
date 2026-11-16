"""SQLAlchemy database models for Sentinel VPS."""

from datetime import datetime, timezone
from sqlalchemy import Column, Integer, String, Text, Boolean, DateTime
from app.db.database import Base

def utcnow():
    return datetime.now(timezone.utc)

class Incident(Base):
    __tablename__ = "incidents"

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime, default=utcnow, index=True)
    event_type = Column(String(50), index=True)  # UNAUTHORIZED_SSH_LOGIN, SSH_BRUTE_FORCE, PORT_SCAN
    source_ip = Column(String(45), index=True)
    user_attempted = Column(String(50), nullable=True)
    severity = Column(String(20), index=True)  # LOW, MEDIUM, HIGH, CRITICAL
    risk_score = Column(Integer)  # 0 to 100
    raw_log = Column(Text, nullable=True)
    explanation = Column(Text)  # Explainability reasoning
    action_taken = Column(String(100), default="NONE")  # NOTIFIED, BLOCKED, DRY_RUN
    is_resolved = Column(Boolean, default=False)

class TrustedIP(Base):
    __tablename__ = "trusted_ips"

    id = Column(Integer, primary_key=True, index=True)
    ip_address = Column(String(45), unique=True, index=True, nullable=False)
    label = Column(String(100), default="Trusted Device")
    created_at = Column(DateTime, default=utcnow)

class BlockedIP(Base):
    __tablename__ = "blocked_ips"

    id = Column(Integer, primary_key=True, index=True)
    ip_address = Column(String(45), unique=True, index=True, nullable=False)
    reason = Column(String(255))
    blocked_at = Column(DateTime, default=utcnow)
    is_active = Column(Boolean, default=True)

class Setting(Base):
    __tablename__ = "settings"

    key = Column(String(50), primary_key=True)
    value = Column(Text, default="")
    description = Column(String(255), nullable=True)
