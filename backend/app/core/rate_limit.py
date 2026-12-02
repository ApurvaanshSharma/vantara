"""
Redis-backed fixed-window counters for the auth endpoints.

Why not slowapi: the only thing that needs limiting is /auth/login and
/auth/register, and Redis is already a hard dependency (Streams, Celery).
A counter per key with a TTL is a few lines and adds no new package.

Keys hash their identifiers (email, IP) so Redis never stores raw emails
and an oversized "username" field can't create oversized keys.

Fail-open on Redis errors: if Redis is down, login keeps working and a
warning is logged. Ingestion already stops when Redis is down, so this
trades brute-force protection for not locking every analyst out during
an outage — a deliberate availability choice, documented in SECURITY.md.

Client IP is request.client.host. Behind a reverse proxy that is the
proxy's address, so run uvicorn with --proxy-headers and a trusted
--forwarded-allow-ips list in that setup.
"""

import hashlib
import logging

from fastapi import HTTPException, status
from redis.exceptions import RedisError

from app.core.redis_client import redis_client

logger = logging.getLogger(__name__)

KEY_PREFIX = "vantara:ratelimit:"


def make_key(scope: str, *parts: str) -> str:
    digest = hashlib.sha256("\x00".join(parts).encode("utf-8")).hexdigest()
    return f"{KEY_PREFIX}{scope}:{digest}"


def ensure_not_limited(key: str, limit: int) -> None:
    """Raises 429 if `key` has already reached `limit` in its window."""
    try:
        count = redis_client.get(key)
        if count is None or int(count) < limit:
            return
        ttl = redis_client.ttl(key)
    except RedisError:
        logger.warning("Rate limiter unavailable (Redis error); allowing request")
        return

    raise HTTPException(
        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
        detail="Too many attempts. Try again later.",
        headers={"Retry-After": str(ttl if ttl and ttl > 0 else 1)},
    )


def record_hit(key: str, window_seconds: int) -> None:
    """Counts one attempt. The window starts at the first hit (EXPIRE NX),
    so repeated hits don't keep extending it."""
    try:
        pipe = redis_client.pipeline()
        pipe.incr(key)
        pipe.expire(key, window_seconds, nx=True)
        pipe.execute()
    except RedisError:
        logger.warning("Rate limiter unavailable (Redis error); attempt not counted")


def reset(key: str) -> None:
    try:
        redis_client.delete(key)
    except RedisError:
        logger.warning("Rate limiter unavailable (Redis error); counter not reset")
