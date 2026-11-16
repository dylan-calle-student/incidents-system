"""Database initialization and session management using SQLite."""

from sqlalchemy import create_engine
from sqlalchemy.orm import declarative_base, sessionmaker
from app.config import DATABASE_URL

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

def init_db():
    """Create all tables and initialize schema if not present."""
    from app.db import models
    Base.metadata.create_all(bind=engine)

# Auto-ensure tables exist on import
init_db()
