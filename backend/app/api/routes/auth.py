"""
Auth routes.

Note that /register always creates an ANALYST. There is deliberately no way
to self-register as admin through the API — privilege escalation must never
be a public, unauthenticated action. The first admin is created via
scripts/create_admin.py — a deliberate manual step, not an oversight.

Registration is closed by default (ALLOW_SELF_REGISTRATION=false): only an
admin's bearer token can create accounts. Turning it on lets anyone who can
reach the API become an analyst, which is fine on a laptop and wrong
anywhere else.

Login and register are rate-limited per client IP (see core/rate_limit.py).
"""

import uuid
from functools import lru_cache

import jwt
from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, get_optional_current_user, require_role
from app.core import rate_limit
from app.core.config import settings
from app.core.database import get_db
from app.core.security import (
    TOKEN_TYPE_REFRESH,
    create_access_token,
    create_refresh_token,
    decode_token,
    hash_password,
    verify_password,
)
from app.models.user import User, UserRole
from app.schemas.user import RefreshRequest, Token, UserCreate, UserOut

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


@lru_cache(maxsize=1)
def _dummy_password_hash() -> str:
    # Checked against when the email doesn't exist, so an unknown email
    # costs the same bcrypt work as a wrong password and response timing
    # doesn't reveal which emails have accounts.
    return hash_password("dummy-password-for-timing-equalization")


@router.post("/register", response_model=UserOut, status_code=status.HTTP_201_CREATED)
def register(
    payload: UserCreate,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User | None = Depends(get_optional_current_user),
) -> User:
    is_admin = current_user is not None and current_user.role == UserRole.ADMIN

    if not is_admin:
        if not settings.allow_self_registration:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Self-registration is disabled. Ask an admin to create your account.",
            )
        key = rate_limit.make_key("register", _client_ip(request))
        rate_limit.ensure_not_limited(key, settings.register_max_attempts)
        rate_limit.record_hit(key, settings.register_window_seconds)

    existing = db.query(User).filter(User.email == payload.email).first()
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A user with this email already exists",
        )

    user = User(
        email=payload.email,
        hashed_password=hash_password(payload.password),
        role=UserRole.ANALYST,
    )
    db.add(user)
    db.commit()
    db.refresh(user)  # loads server-generated fields (created_at) back onto the object
    return user


@router.post("/login", response_model=Token)
def login(
    request: Request,
    form_data: OAuth2PasswordRequestForm = Depends(),
    db: Session = Depends(get_db),
) -> Token:
    # OAuth2PasswordRequestForm names the field "username" even though we're
    # treating it as an email — this is the standard OAuth2 password-grant
    # shape FastAPI's Swagger UI expects, not a design choice specific to us.
    client_ip = _client_ip(request)
    account_key = rate_limit.make_key(
        "login", client_ip, form_data.username.strip().lower()
    )
    ip_key = rate_limit.make_key("login-ip", client_ip)
    rate_limit.ensure_not_limited(account_key, settings.login_max_failures)
    rate_limit.ensure_not_limited(ip_key, settings.login_ip_max_failures)

    user = db.query(User).filter(User.email == form_data.username).first()
    invalid_credentials = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Incorrect email or password",
        headers={"WWW-Authenticate": "Bearer"},
    )
    password_hash = user.hashed_password if user else _dummy_password_hash()
    # bcrypt rejects inputs over 72 bytes with ValueError (a 500). No stored
    # password can be that long (UserCreate enforces it), so it's simply wrong.
    password_ok = len(form_data.password.encode("utf-8")) <= 72 and verify_password(
        form_data.password, password_hash
    )
    if not user or not password_ok:
        window = settings.login_failure_window_seconds
        rate_limit.record_hit(account_key, window)
        rate_limit.record_hit(ip_key, window)
        raise invalid_credentials
    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN, detail="Account is disabled"
        )

    rate_limit.reset(account_key)
    return Token(
        access_token=create_access_token(user.id, user.role.value),
        refresh_token=create_refresh_token(user.id, user.role.value),
    )


@router.post("/refresh", response_model=Token)
def refresh(payload: RefreshRequest, db: Session = Depends(get_db)) -> Token:
    invalid_token = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or expired refresh token",
    )
    try:
        decoded = decode_token(payload.refresh_token)
    except jwt.PyJWTError:
        raise invalid_token from None

    if decoded.get("type") != TOKEN_TYPE_REFRESH:
        raise invalid_token

    try:
        user_id = uuid.UUID(decoded["sub"])
    except (KeyError, ValueError):
        raise invalid_token from None

    user = db.get(User, user_id)
    if user is None or not user.is_active:
        raise invalid_token

    # Only a new access token is issued — the original refresh token stays
    # valid until its own expiry. Rotating refresh tokens on every use (and
    # revoking the old one) is a real hardening step worth naming in an
    # interview as a deliberate v1 vs v2 trade-off, not something we didn't
    # know about.
    return Token(
        access_token=create_access_token(user.id, user.role.value),
        refresh_token=payload.refresh_token,
    )


@router.get("/me", response_model=UserOut)
def me(current_user: User = Depends(get_current_user)) -> User:
    return current_user


@router.get("/admin-check")
def admin_check(current_user: User = Depends(require_role([UserRole.ADMIN]))) -> dict:
    """Demonstrates RBAC actually blocks non-admins — not just that the
    dependency exists, but that a real analyst-role token gets a 403 here."""
    return {"message": f"Welcome, admin {current_user.email}"}
