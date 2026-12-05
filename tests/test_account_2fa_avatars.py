"""Account page build: 2FA (TOTP + recovery codes), avatars (defaults +
custom upload), history download/preview/expiry, retention setting,
change-password-via-reset.

Contract (frontend commit cbaeb1d): /v1/auth/2fa/verify IS the enable
step; the login challenge is /v1/auth/2fa/login {two_factor_token,
code} (TOTP or recovery code in ONE prompt; login itself returns 401
{error: {code: "two_factor_required", two_factor_token}}) per the
owner's 04:49 order — no email OTP at login except the 04:52/04:54
"email OTP verify" text-line alternative (POST /v1/auth/2fa/
email-otp/send + /verify, purpose "2fa_email"). GET /v1/history
honours the days param. GET /v1/site exposes history_retention_days
(code default 1 in tests — the live value 7 is set manually in the
database).
"""

from __future__ import annotations

import io
import os
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from test_auth import (  # noqa: F401
    csrf, db_write, env_client, login, post, register, user_id_for,
    VALID_PASSWORD,
)

from app.two_factor import _totp_code


# ---------------------------------------------------------------- helpers

def _seed_verify_otp(db_path, user_id, code="123456"):
    from app.models import EmailOtp
    from app.passwords import hash_token

    def _fn(s):
        s.add(EmailOtp(
            user_id=user_id, purpose="verify", code_hash=hash_token(code),
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=10),
        ))

    db_write(db_path, _fn)


def _seed_reset_otp(db_path, user_id, code="12345678"):
    from app.models import EmailOtp
    from app.passwords import hash_token

    def _fn(s):
        s.add(EmailOtp(
            user_id=user_id, purpose="reset", code_hash=hash_token(code),
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=10),
        ))

    db_write(db_path, _fn)


def sign_in(c, email="alice@example.com", password=VALID_PASSWORD):
    """Register + verify-otp (real endpoint) -> signed-in client."""
    assert register(c, email=email, password=password).status_code == 200
    user_id = user_id_for(c.db_path, email)
    _seed_verify_otp(c.db_path, user_id)
    r = post(c, "/v1/auth/verify-otp", {"email": email, "code": "123456"})
    assert r.status_code == 200, r.text
    return user_id


def patch_me(c, payload):
    """PATCH /v1/me with a fresh CSRF token (test_auth.post is POST-only)."""
    return c.patch("/v1/me", json=payload,
                   headers={"X-CSRF-Token": csrf(c)})


def _png_bytes(width, height, color=(200, 30, 30)):
    from PIL import Image

    buf = io.BytesIO()
    Image.new("RGB", (width, height), color).save(buf, format="PNG")
    return buf.getvalue()


def _enable_2fa(c):
    """Setup + enable 2FA for the signed-in user. Returns (secret, codes)."""
    r = post(c, "/v1/auth/2fa/setup", {})
    assert r.status_code == 200, r.text
    secret = r.json()["secret"]
    assert r.json()["otpauth_url"].startswith("otpauth://totp/")
    r = post(c, "/v1/auth/2fa/verify", {"code": _totp_code(secret)})
    assert r.status_code == 200, r.text
    codes = r.json()["recovery_codes"]
    assert len(codes) == 3
    assert len(set(codes)) == 3
    assert all(len(code) >= 20 for code in codes)
    return secret, codes


# ---------------------------------------------------------------- 2FA

def test_2fa_status_setup_verify_wrong_then_right(env_client):
    c = env_client
    sign_in(c)
    assert c.get("/v1/auth/2fa/status").json() == {"enabled": False}
    r = post(c, "/v1/auth/2fa/setup", {})
    assert r.status_code == 200, r.text
    secret = r.json()["secret"]
    # Wrong code is rejected and 2FA stays off.
    r = post(c, "/v1/auth/2fa/verify", {"code": "000000"})
    assert r.status_code == 400, r.text
    assert c.get("/v1/auth/2fa/status").json() == {"enabled": False}
    # Right code enables + returns exactly 3 recovery codes.
    r = post(c, "/v1/auth/2fa/verify", {"code": _totp_code(secret)})
    assert r.status_code == 200, r.text
    assert len(r.json()["recovery_codes"]) == 3
    assert c.get("/v1/auth/2fa/status").json() == {"enabled": True}
    # The secret is stored encrypted, never plaintext.
    from app.models import User

    def _fn(s):
        user = s.query(User).filter_by(email="alice@example.com").one()
        assert user.totp_secret and user.totp_secret != secret
        assert user.totp_enabled is True

    db_write(c.db_path, _fn)


def _login_2fa_required(fresh, email="alice@example.com",
                         password=VALID_PASSWORD):
    """Login with a 2FA-enabled account: 401 two_factor_required with
    the short-lived two_factor_token, no session, no email OTP."""
    r = post(fresh, "/v1/auth/login", {"email": email, "password": password})
    assert r.status_code == 401, r.text
    assert r.json()["error"]["code"] == "two_factor_required"
    token = r.json()["error"]["two_factor_token"]
    assert token
    assert "qic_session" not in r.cookies
    return token


def test_2fa_login_gate_totp_and_recovery(env_client, monkeypatch):
    c = env_client
    sign_in(c)
    _secret, codes = _enable_2fa(c)
    # Log out: a fresh client has no session.
    from app.main import create_app

    # NO email OTP is sent for a 2FA login challenge: patch the mail
    # sender and prove the login attempt sends nothing.
    sent = []
    monkeypatch.setattr(
        "app.mail.send_mail",
        lambda *a, **k: sent.append(a) or True)
    fresh = TestClient(create_app())
    token = _login_2fa_required(fresh)
    assert sent == []
    # Wrong code fails at the unified /2fa/login prompt.
    r = post(fresh, "/v1/auth/2fa/login",
             {"two_factor_token": token, "code": "000000"})
    assert r.status_code == 401, r.text
    # Right TOTP code signs in (same prompt, same endpoint).
    r = post(fresh, "/v1/auth/2fa/login",
             {"two_factor_token": token, "code": _totp_code(_secret)})
    assert r.status_code == 200, r.text
    assert "qic_session" in r.cookies
    assert r.json()["user"]["two_factor_enabled"] is True

    # Recovery code path: fresh login -> 401, consume one code at the
    # SAME /2fa/login prompt ("2FA ya passkey").
    fresh2 = TestClient(create_app())
    token2 = _login_2fa_required(fresh2)
    r = post(fresh2, "/v1/auth/2fa/login",
             {"two_factor_token": token2, "code": codes[0]})
    assert r.status_code == 200, r.text
    assert "qic_session" in r.cookies
    # The same recovery code is single-use: reuse fails.
    fresh3 = TestClient(create_app())
    token3 = _login_2fa_required(fresh3)
    r = post(fresh3, "/v1/auth/2fa/login",
             {"two_factor_token": token3, "code": codes[0]})
    assert r.status_code == 401, r.text
    # The other codes still work (only the used one is consumed).
    fresh4 = TestClient(create_app())
    token4 = _login_2fa_required(fresh4)
    r = post(fresh4, "/v1/auth/2fa/login",
             {"two_factor_token": token4, "code": codes[1]})
    assert r.status_code == 200, r.text


def test_2fa_prompt_not_shown_when_off(env_client):
    # Owner order 04:52: the 2FA prompt appears ONLY when 2FA is
    # active. A user without 2FA signs in normally — 200, session,
    # no two_factor_required anywhere in the response.
    c = env_client
    sign_in(c)
    from app.main import create_app

    fresh = TestClient(create_app())
    r = post(fresh, "/v1/auth/login",
             {"email": "alice@example.com", "password": VALID_PASSWORD})
    assert r.status_code == 200, r.text
    assert "qic_session" in r.cookies
    assert "two_factor_required" not in r.text


def test_2fa_email_otp_alternative(env_client, monkeypatch):
    # Owner order 04:52/04:54: the "email OTP verify" text line below
    # the 2FA prompt. While in the 2FA pending state, send emails a
    # 6-digit OTP and verify completes the login — no session until
    # the code is verified, and the code is single-use.
    c = env_client
    sign_in(c)
    _secret, _codes = _enable_2fa(c)
    from app.main import create_app

    # Capture the emailed code (mail is stubbed; nothing is sent).
    captured = {}

    async def _fake_send(*args, **kwargs):
        captured["code"] = kwargs.get("code")
        return True

    monkeypatch.setattr("app.auth.send_template_email", _fake_send)
    fresh = TestClient(create_app())
    token = _login_2fa_required(fresh)
    r = post(fresh, "/v1/auth/2fa/email-otp/send",
             {"two_factor_token": token})
    assert r.status_code == 200, r.text
    assert r.json()["sent"] is True
    assert r.json()["code_length"] == 6
    assert "qic_session" not in r.cookies  # still no session
    code = captured.get("code")
    assert code and len(code) == 6 and code.isdigit()
    # Wrong code fails with 401.
    r = post(fresh, "/v1/auth/2fa/email-otp/verify",
             {"two_factor_token": token, "code": "000000"})
    assert r.status_code == 401, r.text
    # The 2FA email OTP is NOT a registration-verification code:
    # verify-otp (purpose "verify") must not accept it.
    r = post(fresh, "/v1/auth/verify-otp",
             {"email": "alice@example.com", "code": code})
    assert r.status_code == 400, r.text
    # Right code signs in.
    r = post(fresh, "/v1/auth/2fa/email-otp/verify",
             {"two_factor_token": token, "code": code})
    assert r.status_code == 200, r.text
    assert "qic_session" in r.cookies
    # Single-use: the same code cannot complete another login.
    fresh2 = TestClient(create_app())
    token2 = _login_2fa_required(fresh2)
    r = post(fresh2, "/v1/auth/2fa/email-otp/verify",
             {"two_factor_token": token2, "code": code})
    assert r.status_code == 401, r.text


def test_2fa_login_aliases_still_work(env_client):
    # /2fa/login-verify (TOTP-only) and /2fa/recovery (recovery-only)
    # are kept as aliases for the Security-tab frontend.
    c = env_client
    sign_in(c)
    secret, codes = _enable_2fa(c)
    from app.main import create_app

    fresh = TestClient(create_app())
    token = _login_2fa_required(fresh)
    r = post(fresh, "/v1/auth/2fa/login-verify",
             {"two_factor_token": token, "code": _totp_code(secret)})
    assert r.status_code == 200, r.text
    fresh2 = TestClient(create_app())
    token2 = _login_2fa_required(fresh2)
    r = post(fresh2, "/v1/auth/2fa/recovery",
             {"two_factor_token": token2, "code": codes[0]})
    assert r.status_code == 200, r.text


def test_2fa_regenerate_invalidates_old_codes(env_client):
    c = env_client
    sign_in(c)
    _secret, codes = _enable_2fa(c)
    r = post(c, "/v1/auth/2fa/recovery-codes/regenerate", {})
    assert r.status_code == 200, r.text
    new_codes = r.json()["recovery_codes"]
    assert len(new_codes) == 3
    assert set(new_codes) != set(codes)
    # An old code no longer works at the login challenge.
    from app.main import create_app

    fresh = TestClient(create_app())
    token = _login_2fa_required(fresh)
    r = post(fresh, "/v1/auth/2fa/login",
             {"two_factor_token": token, "code": codes[0]})
    assert r.status_code == 401, r.text
    # A new code works.
    fresh2 = TestClient(create_app())
    token2 = _login_2fa_required(fresh2)
    r = post(fresh2, "/v1/auth/2fa/login",
             {"two_factor_token": token2, "code": new_codes[0]})
    assert r.status_code == 200, r.text


def test_2fa_disable_with_password(env_client):
    c = env_client
    sign_in(c)
    _secret, _codes = _enable_2fa(c)
    r = post(c, "/v1/auth/2fa/disable", {"password": VALID_PASSWORD})
    assert r.status_code == 200, r.text
    assert r.json()["enabled"] is False
    assert c.get("/v1/auth/2fa/status").json() == {"enabled": False}
    # Login works without a second factor again (no 401 gate).
    from app.main import create_app

    fresh = TestClient(create_app())
    r = post(fresh, "/v1/auth/login",
             {"email": "alice@example.com", "password": VALID_PASSWORD})
    assert r.status_code == 200, r.text


def test_2fa_disable_wrong_code_rejected(env_client):
    c = env_client
    sign_in(c)
    _secret, _codes = _enable_2fa(c)
    r = post(c, "/v1/auth/2fa/disable", {"code": "000000"})
    assert r.status_code == 401, r.text
    assert c.get("/v1/auth/2fa/status").json() == {"enabled": True}


# ---------------------------------------------------------------- avatars

def test_public_avatars_seeded(env_client):
    c = env_client
    r = c.get("/v1/avatars")
    assert r.status_code == 200, r.text
    rows = r.json()["avatars"]
    assert [row["key"] for row in rows] == [
        "avatar-jpg", "avatar-png", "avatar-webp", "avatar-gif",
        "avatar-pdf", "avatar-svg", "avatar-bmp", "avatar-tiff",
        "avatar-avif", "avatar-heic",
    ]
    assert [row["label"] for row in rows] == [
        "JPG", "PNG", "WEBP", "GIF", "PDF", "SVG", "BMP", "TIFF",
        "AVIF", "HEIC",
    ]
    assert all(row["active"] for row in rows)
    assert all(row["image_url"] for row in rows)
    defaults = [row for row in rows if row["is_default"]]
    assert len(defaults) == 1 and defaults[0]["key"] == "avatar-jpg"
    assert all("default" in row for row in rows)


def test_patch_me_avatar_key_and_blank_name(env_client):
    c = env_client
    sign_in(c)
    # Unknown key is rejected.
    r = patch_me(c, {"avatar_key": "avatar-nope"})
    assert r.status_code == 400, r.text
    # Valid key sets the avatar + URL.
    r = patch_me(c, {"avatar_key": "avatar-png"})
    assert r.status_code == 200, r.text
    assert r.json()["user"]["avatar_key"] == "avatar-png"
    assert r.json()["user"]["avatar_url"] == "/v1/avatars/avatar-png/image"
    # Blank display name is rejected (B9).
    r = patch_me(c, {"display_name": "   "})
    assert r.status_code == 400, r.text
    # Null clears the avatar.
    r = patch_me(c, {"avatar_key": None})
    assert r.status_code == 200, r.text
    assert r.json()["user"]["avatar_key"] is None
    assert r.json()["user"]["avatar_url"] is None


def test_me_notification_preferences(env_client):
    # Notifications tab (owner order 04:56): both email toggles are
    # real backend fields on GET /v1/me and PATCH /v1/me.
    # marketing_opt_in was accepted by PATCH but missing from
    # _public_user (toggle read false on every load); email_
    # notifications is new (column users.email_notifications,
    # default TRUE). The frontend saves both in one PATCH call.
    c = env_client
    sign_in(c)
    me = c.get("/v1/me").json()["user"]
    assert me["marketing_opt_in"] is False  # register default
    assert me["email_notifications"] is True  # column default
    # One save call persists both.
    r = patch_me(c, {"marketing_opt_in": True,
                     "email_notifications": False})
    assert r.status_code == 200, r.text
    assert r.json()["user"]["marketing_opt_in"] is True
    assert r.json()["user"]["email_notifications"] is False
    # A fresh GET reads them back (the toggle no longer resets).
    me = c.get("/v1/me").json()["user"]
    assert me["marketing_opt_in"] is True
    assert me["email_notifications"] is False
    # Toggling back works too.
    r = patch_me(c, {"email_notifications": True})
    assert r.status_code == 200, r.text
    assert r.json()["user"]["email_notifications"] is True
    assert r.json()["user"]["marketing_opt_in"] is True


def test_custom_avatar_upload_and_exclusion(env_client):
    c = env_client
    sign_in(c)
    # Non-image is rejected.
    r = c.post("/v1/me/avatar", files={"file": ("x.txt", b"not an image")},
               headers={"X-CSRF-Token": csrf(c)})
    assert r.status_code == 400, r.text
    # A NON-square image is stored as-is (frontend crops client-side).
    r = c.post("/v1/me/avatar",
               files={"file": ("me.png", _png_bytes(512, 1024))},
               headers={"X-CSRF-Token": csrf(c)})
    assert r.status_code == 200, r.text
    assert r.json()["avatar_custom"] is True
    assert r.json()["avatar_key"] is None
    # Versioned by file mtime (?v=...) so a re-upload busts the cache.
    assert r.json()["avatar_url"].startswith("/v1/me/avatar/image")
    assert "?v=" in r.json()["avatar_url"]
    # The custom image serves inline.
    r = c.get("/v1/me/avatar/image")
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("image/png")
    # Picking a default clears the custom upload (mutually exclusive).
    r = patch_me(c, {"avatar_key": "avatar-gif"})
    assert r.status_code == 200, r.text
    assert r.json()["user"]["avatar_custom"] is False
    assert r.json()["user"]["avatar_key"] == "avatar-gif"
    assert c.get("/v1/me/avatar/image").status_code == 404


def test_avatar_image_serve_route(env_client):
    c = env_client
    sign_in(c)
    # Seeded rows have no uploaded file yet: 404 (frontend falls back
    # to initials) until the admin uploads the image.
    assert c.get("/v1/avatars/avatar-jpg/image").status_code == 404
    # Point the row at a real file: the route serves it.
    data_dir = os.path.join(os.path.dirname(c.db_path), "data")
    path = os.path.join(data_dir, "avatars", "avatar-jpg.png")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as fh:
        fh.write(_png_bytes(1024, 1024))

    def _fn(s):
        from app.models import Avatar

        row = s.query(Avatar).filter_by(key="avatar-jpg").one()
        row.storage_path = path

    db_write(c.db_path, _fn)
    r = c.get("/v1/avatars/avatar-jpg/image")
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("image/png")


# ---------------------------------------------------------------- history / download / preview / retention

def _seed_job(db_path, user_id, owner_key, job_id, out_path, created_days_ago=0,
              expires_days=7):
    now = datetime.now(timezone.utc)
    created = now - timedelta(days=created_days_ago)

    def _fn(s):
        from app.models import Job, Upload

        s.add(Upload(
            id=f"up-{job_id}", owner_key=owner_key, filename="photo.jpg",
            original_filename="my-photo.jpg", size=1234,
            detected_format="jpg", category="image", path=out_path,
            created_at=created,
            expires_at=now + timedelta(days=expires_days),
        ))
        s.add(Job(
            id=job_id, owner_key=owner_key, user_id=user_id,
            upload_id=f"up-{job_id}", pair_slug="jpg-to-png",
            from_slug="jpg", to_slug="png", category="image",
            status="done", out_name="photo.png", out_path=out_path,
            in_size=1234, out_size=999,
            created_at=created,
            expires_at=now + timedelta(days=expires_days),
        ))

    db_write(db_path, _fn)


def test_history_days_param_download_preview_expiry(env_client):
    c = env_client
    user_id = sign_in(c)
    owner_key = f"user:{user_id}"
    tmp = os.path.dirname(c.db_path)
    fresh_path = os.path.join(tmp, "fresh-out.png")
    old_path = os.path.join(tmp, "old-out.png")
    with open(fresh_path, "wb") as fh:
        fh.write(_png_bytes(64, 64))
    with open(old_path, "wb") as fh:
        fh.write(_png_bytes(64, 64))
    _seed_job(c.db_path, user_id, owner_key, "job-fresh", fresh_path, 0)
    _seed_job(c.db_path, user_id, owner_key, "job-old", old_path, 5)

    # days=1 returns only the fresh job; days=30 returns both — the
    # param is honoured (it used to be hardcoded to 90).
    r = c.get("/v1/history?days=1")
    assert r.status_code == 200, r.text
    assert [j["id"] for j in r.json()["jobs"]] == ["job-fresh"]
    r = c.get("/v1/history?days=30")
    assert r.status_code == 200, r.text
    assert [j["id"] for j in r.json()["jobs"]] == ["job-fresh", "job-old"]

    item = r.json()["jobs"][0]
    # B2/Q3: working download + preview URLs, original filename, and
    # NO internal fields.
    assert item["download_url"] and item["download_url"].startswith(
        "/v1/jobs/job-fresh/download?token=")
    assert item["preview_url"] == item["download_url"]
    assert item["filename"] == "my-photo.jpg"
    assert "out_path" not in item and "settings" not in item
    assert "quota_keys" not in item
    # The URL serves INLINE (preview-friendly, not attachment).
    r = c.get(item["download_url"])
    assert r.status_code == 200, r.text
    assert "inline" in r.headers.get("content-disposition", "")
    assert r.headers["content-type"].startswith("image/png")
    # ?download=1 forces an attachment download.
    r = c.get(item["download_url"] + "&download=1")
    assert r.status_code == 200, r.text
    assert "attachment" in r.headers.get("content-disposition", "")

    # Q3 expiry: move expires_at into the past — the SAME url 404s.
    def _expire(s):
        from app.models import Job

        row = s.query(Job).filter_by(id="job-fresh").one()
        row.expires_at = datetime.now(timezone.utc) - timedelta(hours=1)

    db_write(c.db_path, _expire)
    r = c.get(item["download_url"])
    assert r.status_code == 404, r.text


def test_site_exposes_retention_default(env_client):
    c = env_client
    r = c.get("/v1/site")
    assert r.status_code == 200, r.text
    # Seeded code default is 1 day (the live value 7 is set manually
    # in the database, never in the code).
    assert r.json()["history_retention_days"] == 1


def test_me_daily_limit_pro_without_daily_key(env_client):
    c = env_client
    user_id = sign_in(c)

    def _fn(s):
        from app.models import Plan, User

        user = s.query(User).filter_by(id=user_id).one()
        user.plan = "pro"
        plan = s.query(Plan).filter_by(id="pro").one()
        plan.limits = {"batch": 100}  # no "daily" key at all

    db_write(c.db_path, _fn)
    r = c.get("/v1/me")
    assert r.status_code == 200, r.text
    # B3: pro keeps its seeded 2000/day, NOT the old hard 25.
    assert r.json()["limits"]["daily"] == 2000
    assert r.json()["usage"]["limit"] == 2000

    def _fn2(s):
        from app.models import Plan

        plan = s.query(Plan).filter_by(id="pro").one()
        plan.limits = {"daily": None, "batch": 100}

    db_write(c.db_path, _fn2)
    r = c.get("/v1/me")
    assert r.status_code == 200, r.text
    # B13: daily: null must not 500 — it falls back to the seeded 2000.
    assert r.json()["limits"]["daily"] == 2000


def test_me_payments_link_and_notifications_pagination(env_client):
    c = env_client
    sign_in(c)
    r = c.get("/v1/me")
    assert r.status_code == 200, r.text
    # B12: /v1/me links to the full (paginated) payments history.
    assert r.json()["payments_url"] == "/v1/payments/history"
    assert r.json()["payments_total"] == 0
    r = c.get("/v1/payments/history")
    assert r.status_code == 200, r.text
    assert r.json()["total"] == 0
    # B10: notifications list is paginated with a total.
    r = c.get("/v1/notifications?limit=1&offset=0")
    assert r.status_code == 200, r.text
    assert r.json()["total"] == 1
    assert len(r.json()["notifications"]) == 1
    # B7: notification mutations require CSRF.
    note_id = r.json()["notifications"][0]["id"]
    r = c.post("/v1/notifications/read", json={"id": note_id})
    assert r.status_code == 403, r.text
    r = post(c, "/v1/notifications/read", {"id": note_id})
    assert r.status_code == 200, r.text


def test_change_password_via_forgot_reset_flow(env_client):
    """Item 4: the existing forgot/reset OTP flow works for a LOGGED-IN
    user changing their password (forgot accepts their own email,
    reset sets the new password + revokes sessions)."""
    c = env_client
    user_id = sign_in(c)
    new_password = "another correct horse staple"
    r = post(c, "/v1/auth/forgot-password", {"email": "alice@example.com"})
    assert r.status_code == 200, r.text
    assert r.json()["code_length"] == 8
    _seed_reset_otp(c.db_path, user_id)
    r = post(c, "/v1/auth/verify-reset-otp",
             {"email": "alice@example.com", "code": "12345678"})
    assert r.status_code == 200, r.text
    token = r.json()["reset_token"]
    r = post(c, "/v1/auth/reset-password",
             {"token": token, "password": new_password})
    assert r.status_code == 200, r.text
    # Reset revokes ALL sessions (including the current one): the old
    # session no longer works, and the user signs in with the new
    # password; the old password fails.
    assert c.get("/v1/me").status_code == 401
    from app.main import create_app

    fresh = TestClient(create_app())
    r = post(fresh, "/v1/auth/login",
             {"email": "alice@example.com", "password": VALID_PASSWORD})
    assert r.status_code == 401, r.text
    r = post(fresh, "/v1/auth/login",
             {"email": "alice@example.com", "password": new_password})
    assert r.status_code == 200, r.text
