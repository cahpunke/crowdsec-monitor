import hashlib
import hmac
import secrets
import base64
import json
import time
import datetime
from typing import Optional, Dict, Any
from fastapi import Request, Depends
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from ..database import get_db
from ..models import User

# Secret key for signing session tokens (fallback to fixed random if not set)
AUTH_SECRET_KEY = b"upgripnk-crowdsec-noc-auth-secret-key-2026"

def hash_password(password: str) -> str:
    """Hash password using PBKDF2-HMAC-SHA256 with random salt."""
    salt = secrets.token_bytes(16)
    iterations = 100_000
    key = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    # Store format: pbkdf2_sha256$iterations$salt_b64$key_b64
    salt_b64 = base64.b64encode(salt).decode("ascii")
    key_b64 = base64.b64encode(key).decode("ascii")
    return f"pbkdf2_sha256${iterations}${salt_b64}${key_b64}"

def verify_password(password: str, hashed: str) -> bool:
    """Verify password against stored PBKDF2 hash or legacy sha256."""
    try:
        if hashed.startswith("pbkdf2_sha256$"):
            parts = hashed.split("$")
            if len(parts) != 4:
                return False
            _, iters_str, salt_b64, key_b64 = parts
            iterations = int(iters_str)
            salt = base64.b64decode(salt_b64.encode("ascii"))
            expected_key = base64.b64decode(key_b64.encode("ascii"))
            computed_key = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
            return hmac.compare_digest(computed_key, expected_key)
        else:
            # Fallback simple sha256 check
            expected = hashlib.sha256(password.encode("utf-8")).hexdigest()
            return hmac.compare_digest(expected, hashed)
    except Exception:
        return False

def create_session_token(user_id: int, username: str, role: str = "admin", remember: bool = False) -> str:
    """Creates a signed, URL-safe session token with expiration."""
    # 7 days if remember, otherwise 24 hours
    lifetime = 7 * 86400 if remember else 86400
    payload = {
        "uid": user_id,
        "usr": username,
        "role": role,
        "exp": int(time.time()) + lifetime,
        "rnd": secrets.token_hex(8)
    }
    raw_json = json.dumps(payload, separators=(',', ':')).encode('utf-8')
    payload_b64 = base64.urlsafe_b64encode(raw_json).decode('ascii').rstrip('=')
    
    # Compute signature
    sig = hmac.new(AUTH_SECRET_KEY, payload_b64.encode('ascii'), hashlib.sha256).digest()
    sig_b64 = base64.urlsafe_b64encode(sig).decode('ascii').rstrip('=')
    
    return f"{payload_b64}.{sig_b64}"

def verify_session_token(token: str) -> Optional[Dict[str, Any]]:
    """Verifies HMAC signature and expiration of session token."""
    if not token or "." not in token:
        return None
    try:
        payload_b64, sig_b64 = token.split(".", 1)
        expected_sig = hmac.new(AUTH_SECRET_KEY, payload_b64.encode('ascii'), hashlib.sha256).digest()
        
        # Add padding back if necessary
        pad = len(sig_b64) % 4
        sig_str = sig_b64 + ('=' * ((4 - pad) % 4))
        actual_sig = base64.urlsafe_b64decode(sig_str.encode('ascii'))
        
        if not hmac.compare_digest(expected_sig, actual_sig):
            return None
        
        p_pad = len(payload_b64) % 4
        p_str = payload_b64 + ('=' * ((4 - p_pad) % 4))
        raw_json = base64.urlsafe_b64decode(p_str.encode('ascii'))
        data = json.loads(raw_json.decode('utf-8'))
        
        if data.get("exp", 0) < int(time.time()):
            return None
            
        return data
    except Exception:
        return None

async def seed_default_users(db: AsyncSession):
    """Ensure initial admin and viewer users exist in the database."""
    try:
        # Check admin user
        admin_res = await db.execute(select(User).where(User.username == "admin"))
        if not admin_res.scalar_one_or_none():
            admin_user = User(
                username="admin",
                email="admin@noc.upgripnk.ac.id",
                password_hash=hash_password("admin123"),
                full_name="NOC Administrator",
                role="admin",
                is_active=True,
                created_at=datetime.datetime.utcnow()
            )
            db.add(admin_user)

        # Check noc user
        noc_res = await db.execute(select(User).where(User.username == "noc"))
        if not noc_res.scalar_one_or_none():
            noc_user = User(
                username="noc",
                email="noc@upgripnk.ac.id",
                password_hash=hash_password("nocikip"),
                full_name="NOC Operator",
                role="admin",
                is_active=True,
                created_at=datetime.datetime.utcnow()
            )
            db.add(noc_user)

        # Check default viewer / monitoring user
        viewer_res = await db.execute(select(User).where(User.username == "monitor"))
        if not viewer_res.scalar_one_or_none():
            monitor_user = User(
                username="monitor",
                email="monitor@noc.upgripnk.ac.id",
                password_hash=hash_password("monitor123"),
                full_name="Petugas Monitoring NOC",
                role="viewer",
                is_active=True,
                created_at=datetime.datetime.utcnow()
            )
            db.add(monitor_user)

        await db.commit()
    except Exception as e:
        # Table might not exist yet or race condition
        pass

async def get_current_user_optional(request: Request, db: AsyncSession = Depends(get_db)) -> Optional[User]:
    """Helper to get user from cookie or authorization header without raising error."""
    token = request.cookies.get("noc_session_token")
    if not token:
        auth_hdr = request.headers.get("Authorization", "")
        if auth_hdr.startswith("Bearer "):
            token = auth_hdr[7:].strip()
            
    if not token:
        return None
        
    data = verify_session_token(token)
    if not data or "uid" not in data:
        return None
        
    user = (await db.execute(select(User).where(User.id == data["uid"]))).scalar_one_or_none()
    if user and user.is_active:
        return user
    return None

async def get_current_user_required(request: Request, db: AsyncSession = Depends(get_db)) -> User:
    """Dependency that requires an authenticated, active user."""
    from fastapi import HTTPException
    user = await get_current_user_optional(request, db)
    if not user:
        raise HTTPException(
            status_code=401,
            detail="Autentikasi diperlukan. Silakan login terlebih dahulu."
        )
    return user

async def require_admin(user: User = Depends(get_current_user_required)) -> User:
    """Dependency that requires an administrator user."""
    from fastapi import HTTPException
    if user.role != "admin":
        raise HTTPException(
            status_code=403,
            detail="Akses ditolak: Akun Anda memiliki peran 'viewer' (hanya monitoring) dan tidak diizinkan melakukan tindakan atau perubahan konfigurasi."
        )
    return user

