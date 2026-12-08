"""SQLAlchemy database models for Sentinel VPS."""

from datetime import datetime, timezone
from sqlalchemy import Column, Integer, String, Text, Boolean, DateTime, Float, ForeignKey
from sqlalchemy.orm import relationship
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

class GeoIPCache(Base):
    __tablename__ = "geoip_cache"

    ip_address = Column(String(45), primary_key=True)
    country = Column(String(100), default="Desconocido")
    country_code = Column(String(10), default="UN")
    city = Column(String(100), default="")
    isp = Column(String(150), default="")
    lat = Column(Float, nullable=True)
    lon = Column(Float, nullable=True)
    updated_at = Column(DateTime, default=utcnow)

class Role(Base):
    __tablename__ = "roles"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(50), unique=True, nullable=False)  # admin | usuario
    description = Column(String(255), default="")
    can_expel = Column(Boolean, default=False)
    can_edit_settings = Column(Boolean, default=False)

    users = relationship("User", back_populates="role")

class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    email = Column(String(120), unique=True, index=True, nullable=False)
    password_hash = Column(String(255), nullable=False)
    role_id = Column(Integer, ForeignKey("roles.id"), nullable=False)
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime, default=utcnow)

    role = relationship("Role", back_populates="users")
