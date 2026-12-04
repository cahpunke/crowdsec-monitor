import re
import datetime
from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, and_

from ..database import get_db
from ..models import User, AuditLog
from ..services.auth import hash_password, require_admin

router = APIRouter(prefix="/api/v1/users", tags=["users"])

# --- Pydantic Schemas ---

class UserCreate(BaseModel):
    username: str = Field(..., min_length=3, max_length=50)
    full_name: str = Field(..., min_length=1, max_length=100)
    email: Optional[str] = None
    password: str = Field(..., min_length=6, max_length=128)
    role: str = Field(default="viewer", pattern="^(admin|viewer)$")
    is_active: bool = True

class UserUpdate(BaseModel):
    full_name: Optional[str] = Field(None, min_length=1, max_length=100)
    email: Optional[str] = None
    password: Optional[str] = None
    role: Optional[str] = Field(None, pattern="^(admin|viewer)$")
    is_active: Optional[bool] = None

class UserOut(BaseModel):
    id: int
    username: str
    full_name: str
    email: Optional[str] = None
    role: str
    is_active: bool
    created_at: Optional[str] = None
    last_login: Optional[str] = None

# --- Helpers ---

def format_user_dict(u: User) -> dict:
    return {
        "id": u.id,
        "username": u.username,
        "full_name": u.full_name,
        "email": u.email or "",
        "role": u.role,
        "is_active": u.is_active,
        "created_at": u.created_at.strftime("%Y-%m-%d %H:%M:%S") if u.created_at else "-",
        "last_login": u.last_login.strftime("%Y-%m-%d %H:%M:%S") if u.last_login else "Belum pernah"
    }

# --- Routes ---

@router.get("/")
async def list_users(
    db: AsyncSession = Depends(get_db),
    admin: User = Depends(require_admin)
):
    """List all registered users (Administrator only)."""
    stmt = select(User).order_by(User.id.asc())
    res = await db.execute(stmt)
    users = res.scalars().all()
    return {
        "status": "ok",
        "total": len(users),
        "users": [format_user_dict(u) for u in users]
    }

@router.post("/", status_code=status.HTTP_201_CREATED)
async def create_user(
    req: UserCreate,
    db: AsyncSession = Depends(get_db),
    admin: User = Depends(require_admin)
):
    """Create a new user (Administrator only). Role can be 'admin' or 'viewer'."""
    clean_username = req.username.strip().lower()
    if not re.match(r"^[a-zA-Z0-9_\-\.]+$", clean_username):
        raise HTTPException(
            status_code=400,
            detail="Username hanya boleh berisi huruf, angka, garis bawah, titik, atau strip."
        )

    # Check username existence
    stmt = select(User).where(User.username == clean_username)
    existing_user = (await db.execute(stmt)).scalar_one_or_none()
    if existing_user:
        raise HTTPException(
            status_code=400,
            detail=f"Username '{clean_username}' sudah digunakan. Silakan gunakan username lain."
        )

    clean_email = req.email.strip().lower() if req.email else None
    if clean_email:
        email_stmt = select(User).where(User.email == clean_email)
        existing_email = (await db.execute(email_stmt)).scalar_one_or_none()
        if existing_email:
            raise HTTPException(
                status_code=400,
                detail=f"Email '{clean_email}' sudah terdaftar pada pengguna lain."
            )

    role_clean = req.role.lower().strip()
    if role_clean not in ["admin", "viewer"]:
        raise HTTPException(
            status_code=400,
            detail="Peran tidak valid. Peran yang diizinkan hanya 'admin' atau 'viewer'."
        )

    new_user = User(
        username=clean_username,
        full_name=req.full_name.strip(),
        email=clean_email,
        password_hash=hash_password(req.password),
        role=role_clean,
        is_active=req.is_active,
        created_at=datetime.datetime.utcnow()
    )
    db.add(new_user)

    # Record AuditLog
    audit = AuditLog(
        action="USER_CREATED",
        target_info=f"User baru: {new_user.username} | Role: {new_user.role} | Nama: {new_user.full_name}",
        username=admin.username
    )
    db.add(audit)
    await db.commit()
    await db.refresh(new_user)

    return {
        "status": "ok",
        "message": f"Pengguna '{new_user.username}' dengan peran '{new_user.role}' berhasil dibuat.",
        "user": format_user_dict(new_user)
    }

@router.put("/{user_id}")
async def update_user(
    user_id: int,
    req: UserUpdate,
    db: AsyncSession = Depends(get_db),
    admin: User = Depends(require_admin)
):
    """Update user information, role, status, or reset password (Administrator only)."""
    stmt = select(User).where(User.id == user_id)
    target_user = (await db.execute(stmt)).scalar_one_or_none()
    if not target_user:
        raise HTTPException(status_code=404, detail="Pengguna tidak ditemukan.")

    # Guardrails: Self-demotion / Self-deactivation
    if target_user.id == admin.id:
        if req.role and req.role != "admin":
            raise HTTPException(
                status_code=400,
                detail="Anda tidak dapat menurunkan peran akun Anda sendiri dari Administrator."
            )
        if req.is_active is False:
            raise HTTPException(
                status_code=400,
                detail="Anda tidak dapat menonaktifkan akun Anda sendiri yang sedang digunakan."
            )

    # Guardrail: Last active administrator protection
    if target_user.role == "admin":
        will_demote = req.role and req.role != "admin"
        will_deactivate = req.is_active is False
        if will_demote or will_deactivate:
            count_stmt = select(func.count(User.id)).where(
                and_(User.role == "admin", User.is_active == True)
            )
            active_admin_count = (await db.execute(count_stmt)).scalar() or 0
            if active_admin_count <= 1:
                raise HTTPException(
                    status_code=400,
                    detail="Operasi ditolak: Sistem harus memiliki setidaknya satu Administrator yang aktif."
                )

    if req.full_name is not None:
        target_user.full_name = req.full_name.strip()

    if req.email is not None:
        clean_email = req.email.strip().lower() if req.email else None
        if clean_email and clean_email != target_user.email:
            email_stmt = select(User).where(User.email == clean_email, User.id != target_user.id)
            existing_email = (await db.execute(email_stmt)).scalar_one_or_none()
            if existing_email:
                raise HTTPException(
                    status_code=400,
                    detail=f"Email '{clean_email}' sudah terdaftar pada pengguna lain."
                )
        target_user.email = clean_email

    if req.role is not None:
        role_clean = req.role.lower().strip()
        if role_clean not in ["admin", "viewer"]:
            raise HTTPException(
                status_code=400,
                detail="Peran tidak valid. Peran yang diizinkan hanya 'admin' atau 'viewer'."
            )
        target_user.role = role_clean

    if req.is_active is not None:
        target_user.is_active = req.is_active

    if req.password and req.password.strip():
        if len(req.password.strip()) < 6:
            raise HTTPException(
                status_code=400,
                detail="Password baru minimal terdiri dari 6 karakter."
            )
        target_user.password_hash = hash_password(req.password.strip())

    audit = AuditLog(
        action="USER_UPDATED",
        target_info=f"Update user: {target_user.username} | Role: {target_user.role} | Active: {target_user.is_active}",
        username=admin.username
    )
    db.add(audit)
    await db.commit()
    await db.refresh(target_user)

    return {
        "status": "ok",
        "message": f"Data pengguna '{target_user.username}' berhasil diperbarui.",
        "user": format_user_dict(target_user)
    }

@router.delete("/{user_id}")
async def delete_user(
    user_id: int,
    db: AsyncSession = Depends(get_db),
    admin: User = Depends(require_admin)
):
    """Delete a user account (Administrator only)."""
    stmt = select(User).where(User.id == user_id)
    target_user = (await db.execute(stmt)).scalar_one_or_none()
    if not target_user:
        raise HTTPException(status_code=404, detail="Pengguna tidak ditemukan.")

    if target_user.id == admin.id:
        raise HTTPException(
            status_code=400,
            detail="Anda tidak dapat menghapus akun Anda sendiri yang sedang aktif."
        )

    if target_user.role == "admin":
        count_stmt = select(func.count(User.id)).where(
            and_(User.role == "admin", User.is_active == True)
        )
        active_admin_count = (await db.execute(count_stmt)).scalar() or 0
        if active_admin_count <= 1:
            raise HTTPException(
                status_code=400,
                detail="Operasi ditolak: Tidak dapat menghapus Administrator aktif terakhir."
            )

    username_deleted = target_user.username
    await db.delete(target_user)

    audit = AuditLog(
        action="USER_DELETED",
        target_info=f"Hapus user: {username_deleted}",
        username=admin.username
    )
    db.add(audit)
    await db.commit()

    return {
        "status": "ok",
        "message": f"Pengguna '{username_deleted}' berhasil dihapus dari sistem."
    }

@router.post("/{user_id}/toggle-status")
async def toggle_user_status(
    user_id: int,
    db: AsyncSession = Depends(get_db),
    admin: User = Depends(require_admin)
):
    """Toggle user active / inactive status (Administrator only)."""
    stmt = select(User).where(User.id == user_id)
    target_user = (await db.execute(stmt)).scalar_one_or_none()
    if not target_user:
        raise HTTPException(status_code=404, detail="Pengguna tidak ditemukan.")

    if target_user.id == admin.id:
        raise HTTPException(
            status_code=400,
            detail="Anda tidak dapat mengubah status aktif akun Anda sendiri."
        )

    if target_user.role == "admin" and target_user.is_active:
        count_stmt = select(func.count(User.id)).where(
            and_(User.role == "admin", User.is_active == True)
        )
        active_admin_count = (await db.execute(count_stmt)).scalar() or 0
        if active_admin_count <= 1:
            raise HTTPException(
                status_code=400,
                detail="Operasi ditolak: Tidak dapat menonaktifkan Administrator aktif terakhir."
            )

    target_user.is_active = not target_user.is_active
    audit = AuditLog(
        action="USER_STATUS_TOGGLED",
        target_info=f"Toggle status user: {target_user.username} -> Active: {target_user.is_active}",
        username=admin.username
    )
    db.add(audit)
    await db.commit()
    await db.refresh(target_user)

    status_str = "diaktifkan" if target_user.is_active else "dinonaktifkan"
    return {
        "status": "ok",
        "message": f"Pengguna '{target_user.username}' berhasil {status_str}.",
        "user": format_user_dict(target_user)
    }
