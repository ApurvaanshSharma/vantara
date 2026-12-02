"""
Create the first admin, or promote an existing user to ADMIN. Run manually —
never exposed via the API.

Usage (from backend/, with the venv or container's Python):
    python -m scripts.create_admin user@example.com
    docker compose exec backend python -m scripts.create_admin user@example.com

If the user exists, their role is flipped to admin. If not, you're prompted
for a password (not echoed, never passed on the command line where it would
land in shell history) and the account is created as an admin.

Self-registration is off by default (ALLOW_SELF_REGISTRATION=false), so this
script is how a fresh deployment gets its first account. After that, admins
create analyst accounts through POST /api/v1/auth/register with their own
bearer token.
"""

import sys
from getpass import getpass

from pydantic import ValidationError

from app.core.database import SessionLocal
from app.core.security import hash_password
from app.models.user import User, UserRole
from app.schemas.user import UserCreate


def _prompt_new_password(email: str) -> UserCreate:
    password = getpass(f"Password for new admin {email}: ")
    if password != getpass("Repeat password: "):
        print("Passwords don't match.")
        sys.exit(1)
    try:
        # Same rules as the API: valid email, 8-72 characters.
        return UserCreate(email=email, password=password)
    except ValidationError as exc:
        for error in exc.errors():
            print(f"{error['loc'][0]}: {error['msg']}")
        sys.exit(1)


def create_or_promote_admin(email: str) -> None:
    db = SessionLocal()
    try:
        user = db.query(User).filter(User.email == email).first()
        if user is None:
            new_user = _prompt_new_password(email)
            db.add(
                User(
                    email=new_user.email,
                    hashed_password=hash_password(new_user.password),
                    role=UserRole.ADMIN,
                )
            )
            db.commit()
            print(f"Created admin account {email}.")
            return
        user.role = UserRole.ADMIN
        db.commit()
        print(f"{email} is now an admin.")
    finally:
        db.close()


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python -m scripts.create_admin <email>")
        sys.exit(1)
    create_or_promote_admin(sys.argv[1])
