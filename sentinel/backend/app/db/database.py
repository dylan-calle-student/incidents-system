"""Database initialization and session management using SQLite."""

import hashlib
from sqlalchemy import create_engine
from sqlalchemy.orm import declarative_base, sessionmaker
from app.config import DATABASE_URL

def hash_password(password: str) -> str:
    """Return a deterministic SHA-256 hash for local user authentication."""
    return hashlib.sha256(f"sentinel:{password}".encode("utf-8")).hexdigest()

# Connect to SQLite. check_same_thread=False allows FastAPI multithreaded requests
engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False}
)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

Base = declarative_base()

def get_db():
    """Dependency for obtaining database sessions."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

def seed_auth_defaults(db_session=None):
    """Ensure default roles (admin, usuario) and admin user exist in SQLite."""
    from app.db.models import Role, User
    owns_session = db_session is None
    db = db_session or SessionLocal()
    try:
        admin_role = db.query(Role).filter(Role.name == "admin").first()
        if not admin_role:
            admin_role = Role(
                name="admin",
                description="Administrador con todos los permisos",
                can_expel=True,
                can_edit_settings=True,
            )
            db.add(admin_role)
            db.flush()

        user_role = db.query(Role).filter(Role.name == "usuario").first()
        if not user_role:
            user_role = Role(
                name="usuario",
                description="Usuario con permisos de solo lectura",
                can_expel=False,
                can_edit_settings=False,
            )
            db.add(user_role)
            db.flush()

        if not db.query(User).filter(User.email == "admin@gmail.com").first():
            db.add(User(
                email="admin@gmail.com",
                password_hash=hash_password("202103865"),
                role_id=admin_role.id,
                is_active=True,
            ))

        if not db.query(User).filter(User.email == "usuario@gmail.com").first():
            db.add(User(
                email="usuario@gmail.com",
                password_hash=hash_password("123456"),
                role_id=user_role.id,
                is_active=True,
            ))

        db.commit()
    except Exception:
        db.rollback()
    finally:
        if owns_session:
            db.close()

def init_db():
    """Create all tables and initialize schema if not present."""
    from app.db import models
    Base.metadata.create_all(bind=engine)
    seed_auth_defaults()

# Auto-ensure tables exist on import
init_db()
