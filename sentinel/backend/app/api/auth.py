"""Simple authentication endpoint backed by SQLite users and roles."""

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session
from app.db.database import get_db, hash_password, seed_auth_defaults
from app.db.models import User

router = APIRouter(prefix="/api/auth", tags=["auth"])


class LoginRequest(BaseModel):
    email: str
    password: str


@router.post("/login")
def login(payload: LoginRequest, db: Session = Depends(get_db)):
    """Authenticate a user against SQLite and return role permissions for the frontend."""
    if db.query(User).count() == 0:
        seed_auth_defaults(db)

    email_clean = payload.email.strip().lower()
    user = db.query(User).filter(User.email == email_clean, User.is_active == True).first()
    if not user or user.password_hash != hash_password(payload.password):
        raise HTTPException(status_code=401, detail="Credenciales inválidas")

    role_name = user.role.name if user.role else "usuario"
    return {
        "user": {
            "id": user.id,
            "email": user.email,
            "role": role_name,
            "can_expel": bool(user.role.can_expel) if user.role else False,
            "can_edit_settings": bool(user.role.can_edit_settings) if user.role else False,
        }
    }
