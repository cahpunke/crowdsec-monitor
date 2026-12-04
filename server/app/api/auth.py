import datetime
from fastapi import APIRouter, Depends, Request, Response, HTTPException
from fastapi.responses import JSONResponse, RedirectResponse
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from ..database import get_db
from ..models import User, AuditLog
from ..services.auth import (
    verify_password, create_session_token, get_current_user_optional, seed_default_users
)

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])

class LoginRequest(BaseModel):
    username: str
    password: str
    remember: bool = False

@router.post("/login")
async def login(req: LoginRequest, response: Response, request: Request, db: AsyncSession = Depends(get_db)):
    """Authenticate user, set session cookie, and record audit log."""
    # Ensure default users exist
    await seed_default_users(db)

    username_clean = req.username.strip().lower()
    stmt = select(User).where((User.username == username_clean) | (User.email == username_clean))
    user = (await db.execute(stmt)).scalar_one_or_none()

    if not user or not verify_password(req.password, user.password_hash):
        # Audit log failed attempt
        try:
            audit = AuditLog(
                username=username_clean or "unknown",
                action="LOGIN_FAILED",
                target_info=f"IP: {request.client.host if request.client else 'unknown'}"
            )
            db.add(audit)
            await db.commit()
        except Exception:
            pass
        raise HTTPException(status_code=401, detail="Username atau password salah")

    if not user.is_active:
        raise HTTPException(status_code=403, detail="Akun dinonaktifkan oleh administrator")

    # Update last login
    user.last_login = datetime.datetime.utcnow()
    await db.commit()

    # Create signed session token with role
    token = create_session_token(user.id, user.username, role=user.role, remember=req.remember)

    # Max age: 7 days or 24h
    max_age = 7 * 86400 if req.remember else 86400

    # Set response cookie
    response.set_cookie(
        key="noc_session_token",
        value=token,
        max_age=max_age,
        expires=max_age,
        httponly=True,
        samesite="lax",
        path="/"
    )

    # Audit log success
    try:
        audit = AuditLog(
            username=user.username,
            action="LOGIN_SUCCESS",
            target_info=f"Role: {user.role} | IP: {request.client.host if request.client else 'unknown'}"
        )
        db.add(audit)
        await db.commit()
    except Exception:
        pass

    return {
        "status": "ok",
        "message": "Login berhasil",
        "token": token,
        "user": {
            "id": user.id,
            "username": user.username,
            "full_name": user.full_name,
            "role": user.role
        }
    }

@router.post("/logout")
async def logout(response: Response):
    """Clear session cookie and log out."""
    response.delete_cookie(key="noc_session_token", path="/")
    return {"status": "ok", "message": "Logout berhasil"}

@router.get("/me")
async def get_me(user: User = Depends(get_current_user_optional)):
    """Return currently authenticated user profile."""
    if not user:
        return {"authenticated": False, "user": None}
    return {
        "authenticated": True,
        "user": {
            "id": user.id,
            "username": user.username,
            "full_name": user.full_name,
            "email": user.email,
            "role": user.role,
            "last_login": user.last_login.strftime("%d/%m/%Y %H:%M") if user.last_login else None
        }
    }
