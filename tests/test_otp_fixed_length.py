"""Fixed OTP code lengths (owner order 2026-12-05).

Verification codes are ALWAYS 6 digits and reset codes ALWAYS
8 digits — hard-coded in app.auth (OTP_VERIFICATION_LENGTH /
OTP_RESET_LENGTH). There is no length setting any more: stale
site_settings rows for the old keys are ignored, every response that
leads to an OTP screen carries the fixed code_length, and the verify
endpoints reject any other length.
"""

import asyncio
from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

from test_auth import (  # noqa: F401
    VALID_PASSWORD, csrf, db_write, env_client, post, register, sign_in,
)
from test_otp_captcha import _seed_otp, _set_otp_created


def _seed_stale_length_rows(client):
    """Leftover rows from before the removal — must be ignored."""
    def _fn(s):
        from app.models import SiteSetting

        for key, value in (("otp_verification_length", 8),
                           ("otp_reset_length", 4)):
            row = s.get(SiteSetting, key)
            if row is None:
                s.add(SiteSetting(key=key, value=value))
            else:
                row.value = value
    db_write(client.db_path, _fn)


def _user_id(client, email):
    out = []

    def _fn(s):
        from app.models import User

        out.append(s.query(User).filter_by(email=email).first().id)
    db_write(client.db_path, _fn)
    return out[0]


def _seed_reset_otp(client, user_id, code="12345678"):
    from app.passwords import hash_token

    def _fn(s):
        from app.models import EmailOtp

        s.add(EmailOtp(
            user_id=user_id,
            purpose="reset",
            code_hash=hash_token(code),
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=10),
        ))
    db_write(client.db_path, _fn)


def test_issue_otp_uses_fixed_lengths(env_client, monkeypatch):
    from app import auth
    from app.deps import get_sessionmaker
    from app.models import User
    from sqlalchemy import select

    assert register(env_client).status_code == 200
    # Even with stale length rows in the DB, the lengths stay fixed.
    _seed_stale_length_rows(env_client)

    async def fake_send(db, key, to_email, subject, body, html_body=None, **values):
        return True

    monkeypatch.setattr(auth, "send_template_email", fake_send)

    async def _run():
        async with get_sessionmaker()() as db:
            user = (await db.execute(
                select(User).where(User.email == "alice@example.com"))).scalar_one()
            v_code, _ = await auth._issue_otp(db, user)
            r_code, _ = await auth._issue_reset_otp(db, user)
            return v_code, r_code

    v_code, r_code = asyncio.run(_run())
    assert len(v_code) == 6 and v_code.isdigit()
    assert len(r_code) == 8 and r_code.isdigit()


def test_code_length_in_register_login_forgot(env_client):
    c = env_client
    resp = register(c)
    assert resp.status_code == 200, resp.text
    assert resp.json()["code_length"] == 6
    # Login is blocked for the unverified account and reports the
    # fixed verification length.
    from app.main import create_app

    fresh = TestClient(create_app())
    r = post(fresh, "/v1/auth/login",
             {"email": "alice@example.com", "password": VALID_PASSWORD})
    assert r.status_code == 403, r.text
    assert r.json()["error"]["code"] == "email_not_verified"
    assert r.json()["code_length"] == 6
    assert "6-digit" in r.json()["error"]["message"]
    assert "qic_session" not in r.cookies
    # Forgot reports the fixed reset length — never the code.
    r = post(c, "/v1/auth/forgot-password", {"email": "alice@example.com"})
    assert r.status_code == 200, r.text
    assert r.json()["code_length"] == 8
    assert "8-digit" in r.json()["message"]
    assert "code" not in r.json()


def test_verify_otp_uses_fixed_length(env_client):
    c = env_client
    assert register(c).status_code == 200
    # A 7-digit code is rejected with the fixed 6-digit wording.
    r = post(c, "/v1/auth/verify-otp",
             {"email": "alice@example.com", "code": "1234567"})
    assert r.status_code == 400, r.text
    assert r.json()["error"]["code"] == "invalid_code"
    assert "6-digit" in r.json()["error"]["message"]
    # A 6-digit seeded code verifies.
    _seed_otp(c, _user_id(c, "alice@example.com"), code="123456")
    r = post(c, "/v1/auth/verify-otp",
             {"email": "alice@example.com", "code": "123456"})
    assert r.status_code == 200, r.text
    assert r.json()["ok"] is True


def test_verify_reset_otp_uses_fixed_length(env_client):
    c = env_client
    assert register(c).status_code == 200
    # A 6-digit code is rejected with the fixed 8-digit wording.
    r = post(c, "/v1/auth/verify-reset-otp",
             {"email": "alice@example.com", "code": "123456"})
    assert r.status_code == 400, r.text
    assert r.json()["error"]["code"] == "invalid_code"
    assert "8-digit" in r.json()["error"]["message"]
    # An 8-digit seeded reset code verifies.
    _seed_reset_otp(c, _user_id(c, "alice@example.com"), code="12345678")
    r = post(c, "/v1/auth/verify-reset-otp",
             {"email": "alice@example.com", "code": "12345678"})
    assert r.status_code == 200, r.text
    assert r.json()["ok"] is True
    assert r.json()["reset_token"]


def test_resend_endpoints_include_code_length(env_client):
    c = env_client
    assert register(c).status_code == 200
    _set_otp_created(c, seconds_ago=61)
    r = post(c, "/v1/auth/resend-otp", {"email": "alice@example.com"})
    assert r.status_code == 200, r.text
    assert r.json()["code_length"] == 6
    # Registration creates no verify token any more (OTP only), so the
    # link resend works at once — no token to age past the cooldown.
    # (resend-verification needs a signed-in user.)
    sign_in(c)
    r = post(c, "/v1/auth/resend-verification", {})
    assert r.status_code == 200, r.text
    assert r.json()["code_length"] == 6
