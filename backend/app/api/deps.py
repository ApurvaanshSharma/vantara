"""
Shared dependencies used across route modules.

get_current_user: decodes the bearer token, loads the user from Postgres,
rejects anything invalid, expired, or the wrong token type (a refresh token
presented where an access token belongs).

require_role: a dependency *factory* — call it with the roles allowed for a
given route, and it returns a dependency FastAPI can inject. This is the seam
where the full 6-role RBAC from the original spec would plug in later:
new routes just declare `Depends(require_role([UserRole.ADMIN]))`, no changes
needed here.
"""

import hmac
import uuid

import jwt
from fastapi import Depends, HTTPException, Security, status
from fastapi.security import OAuth2PasswordBearer
from fastapi.security.api_key import APIKeyHeader
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.database import get_db
from app.core.security import TOKEN_TYPE_ACCESS, decode_token
from app.models.user import User, UserRole

# tokenUrl is where Swagger UI's "Authorize" button sends credentials — it's
# documentation metadata, not a redirect; the actual login logic lives in
# routes/auth.py.
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="api/v1/auth/login")

# Same scheme, but a missing Authorization header yields None instead of a
# 401 — for routes that behave differently for anonymous vs. signed-in
# callers (currently only /auth/register).
oauth2_scheme_optional = OAuth2PasswordBearer(
    tokenUrl="api/v1/auth/login", auto_error=False
)


def get_current_user(
    token: str = Depends(oauth2_scheme), db: Session = Depends(get_db)
) -> User:
    credentials_error = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = decode_token(token)
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token has expired",
            headers={"WWW-Authenticate": "Bearer"},
        ) from None
    except jwt.InvalidTokenError:
        raise credentials_error from None

    if payload.get("type") != TOKEN_TYPE_ACCESS:
        raise credentials_error

    user_id = payload.get("sub")
    if user_id is None:
        raise credentials_error

    user = db.get(User, uuid.UUID(user_id))
    if user is None or not user.is_active:
        raise credentials_error

    return user


def get_optional_current_user(
    token: str | None = Depends(oauth2_scheme_optional),
    db: Session = Depends(get_db),
) -> User | None:
    """None when no bearer token was sent. A token that IS sent must still
    be valid — an expired or forged token is a 401, not "anonymous"."""
    if token is None:
        return None
    return get_current_user(token, db)


def require_role(allowed_roles: list[UserRole]):
    def _check(current_user: User = Depends(get_current_user)) -> User:
        if current_user.role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="You do not have permission to perform this action",
            )
        return current_user

    return _check


# Log shippers (syslog forwarders, Filebeat-style agents) are machines with
# a long-lived credential, not humans logging in — a separate auth
# mechanism from the OAuth2/JWT flow above is the correct design, not
# a shortcut.
_ingest_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)


def verify_ingest_key(api_key: str = Security(_ingest_key_header)) -> None:
    # Constant-time comparison so response timing doesn't reveal how many
    # leading characters of a guessed key were correct. Compared as bytes
    # because compare_digest rejects non-ASCII str input.
    if not api_key or not hmac.compare_digest(
        api_key.encode("utf-8"), settings.ingest_api_key.encode("utf-8")
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing ingest API key",
        )
