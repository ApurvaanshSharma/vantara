import pytest
from pydantic import ValidationError
from redis.exceptions import ConnectionError as RedisConnectionError

import app.core.rate_limit as rate_limit_module
from app.core.config import Settings, settings
from app.models.user import User, UserRole

TEST_EMAIL = "analyst@example.com"
TEST_PASSWORD = "correcthorsebattery"


def register(client, email=TEST_EMAIL, password=TEST_PASSWORD):
    return client.post(
        "/api/v1/auth/register", json={"email": email, "password": password}
    )


def login(client, email=TEST_EMAIL, password=TEST_PASSWORD):
    # OAuth2PasswordRequestForm expects form-encoded data, not JSON.
    return client.post(
        "/api/v1/auth/login", data={"username": email, "password": password}
    )


def test_register_creates_analyst_by_default(client):
    response = register(client)
    assert response.status_code == 201
    body = response.json()
    assert body["email"] == TEST_EMAIL
    assert body["role"] == "analyst"
    assert "hashed_password" not in body  # schema must never leak this


def test_register_duplicate_email_rejected(client):
    register(client)
    response = register(client)
    assert response.status_code == 409


def test_login_success_returns_both_tokens(client):
    register(client)
    response = login(client)
    assert response.status_code == 200
    body = response.json()
    assert body["token_type"] == "bearer"
    assert body["access_token"]
    assert body["refresh_token"]


def test_login_wrong_password_rejected(client):
    register(client)
    response = login(client, password="wrong-password")
    assert response.status_code == 401


def test_me_rejects_missing_token(client):
    response = client.get("/api/v1/auth/me")
    assert response.status_code == 401


def test_me_returns_current_user_with_valid_token(client):
    register(client)
    token = login(client).json()["access_token"]
    response = client.get(
        "/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"}
    )
    assert response.status_code == 200
    assert response.json()["email"] == TEST_EMAIL


def test_refresh_issues_new_access_token(client):
    register(client)
    refresh_token = login(client).json()["refresh_token"]
    response = client.post(
        "/api/v1/auth/refresh", json={"refresh_token": refresh_token}
    )
    assert response.status_code == 200
    assert response.json()["access_token"]


def test_refresh_rejects_an_access_token_used_as_refresh(client):
    register(client)
    access_token = login(client).json()["access_token"]
    response = client.post("/api/v1/auth/refresh", json={"refresh_token": access_token})
    assert response.status_code == 401


def test_admin_check_blocks_analyst(client):
    register(client)
    token = login(client).json()["access_token"]
    response = client.get(
        "/api/v1/auth/admin-check", headers={"Authorization": f"Bearer {token}"}
    )
    assert response.status_code == 403


def test_admin_check_allows_admin(client, db_session):
    register(client)
    # Simulates what scripts/create_admin.py does — flips the role directly,
    # proving the RBAC dependency reads role from the DB correctly.
    user = db_session.query(User).filter(User.email == TEST_EMAIL).first()
    user.role = UserRole.ADMIN
    db_session.commit()

    token = login(client).json()["access_token"]
    response = client.get(
        "/api/v1/auth/admin-check", headers={"Authorization": f"Bearer {token}"}
    )
    assert response.status_code == 200
    assert "Welcome, admin" in response.json()["message"]


# ── Registration is closed by default ───────────────────────────


def _make_admin_token(client, db_session, email="admin@example.com"):
    register(client, email=email)
    user = db_session.query(User).filter(User.email == email).first()
    user.role = UserRole.ADMIN
    db_session.commit()
    return login(client, email=email).json()["access_token"]


def test_self_registration_setting_defaults_to_off():
    assert Settings.model_fields["allow_self_registration"].default is False


def test_anonymous_register_rejected_when_self_registration_off(client, monkeypatch):
    monkeypatch.setattr(settings, "allow_self_registration", False)
    response = register(client)
    assert response.status_code == 403


def test_analyst_cannot_register_users_when_self_registration_off(client, monkeypatch):
    register(client)
    token = login(client).json()["access_token"]
    monkeypatch.setattr(settings, "allow_self_registration", False)
    response = client.post(
        "/api/v1/auth/register",
        json={"email": "new@example.com", "password": TEST_PASSWORD},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert response.status_code == 403


def test_admin_can_register_analyst_when_self_registration_off(
    client, db_session, monkeypatch
):
    token = _make_admin_token(client, db_session)
    monkeypatch.setattr(settings, "allow_self_registration", False)
    response = client.post(
        "/api/v1/auth/register",
        json={"email": "new@example.com", "password": TEST_PASSWORD},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert response.status_code == 201
    assert response.json()["role"] == "analyst"


def test_register_with_invalid_token_is_401_not_anonymous(client):
    response = client.post(
        "/api/v1/auth/register",
        json={"email": "new@example.com", "password": TEST_PASSWORD},
        headers={"Authorization": "Bearer not-a-real-token"},
    )
    assert response.status_code == 401


# ── Rate limiting ───────────────────────────────────────────────


def test_login_locked_after_repeated_failures(client):
    register(client)
    for _ in range(settings.login_max_failures):
        assert login(client, password="wrong-password").status_code == 401

    # Even the correct password is refused until the window expires.
    response = login(client)
    assert response.status_code == 429
    assert int(response.headers["Retry-After"]) > 0


def test_successful_login_resets_failure_count(client):
    register(client)
    for _ in range(settings.login_max_failures - 1):
        login(client, password="wrong-password")
    assert login(client).status_code == 200
    for _ in range(settings.login_max_failures - 1):
        assert login(client, password="wrong-password").status_code == 401


def test_lockout_is_per_account(client):
    register(client)
    register(client, email="other@example.com")
    for _ in range(settings.login_max_failures):
        login(client, password="wrong-password")
    assert login(client).status_code == 429
    assert login(client, email="other@example.com").status_code == 200


def test_unknown_email_failures_are_counted(client):
    for _ in range(settings.login_max_failures):
        assert login(client, email="nobody@example.com").status_code == 401
    assert login(client, email="nobody@example.com").status_code == 429


def test_per_ip_limit_across_accounts(client, monkeypatch):
    monkeypatch.setattr(settings, "login_ip_max_failures", 3)
    for i in range(3):
        login(client, email=f"spray{i}@example.com")
    register(client)
    assert login(client).status_code == 429


def test_register_rate_limited(client, monkeypatch):
    monkeypatch.setattr(settings, "register_max_attempts", 2)
    assert register(client, email="a@example.com").status_code == 201
    assert register(client, email="b@example.com").status_code == 201
    assert register(client, email="c@example.com").status_code == 429


def test_login_still_works_when_redis_is_down(client, monkeypatch):
    register(client)

    class DownRedis:
        def __getattr__(self, _name):
            def _fail(*_args, **_kwargs):
                raise RedisConnectionError("redis is down")

            return _fail

    monkeypatch.setattr(rate_limit_module, "redis_client", DownRedis())
    assert login(client).status_code == 200


def test_overlong_password_on_login_is_401_not_500(client):
    register(client)
    assert login(client, password="x" * 200).status_code == 401


# ── Startup secret validation ───────────────────────────────────


def _settings_kwargs(**overrides):
    values = dict(
        database_url="postgresql+psycopg2://u:p@localhost/vantara_test",
        jwt_secret_key="a" * 64,
        ingest_api_key="b" * 64,
    )
    values.update(overrides)
    return values


def test_placeholder_jwt_secret_rejected():
    placeholder = "changeme_generate_a_real_secret_with_openssl_rand"
    with pytest.raises(ValidationError) as exc_info:
        Settings(_env_file=None, **_settings_kwargs(jwt_secret_key=placeholder))
    # The rejected value must not be echoed into logs.
    assert placeholder not in str(exc_info.value)


def test_short_ingest_key_rejected():
    with pytest.raises(ValidationError):
        Settings(_env_file=None, **_settings_kwargs(ingest_api_key="short-key"))


def test_strong_secrets_accepted():
    Settings(_env_file=None, **_settings_kwargs())
