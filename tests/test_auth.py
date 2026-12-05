"""Auth tests (v5 section 8): register/login/logout, CSRF, throttling,
banned users, password rules, forgot/reset, verify/resend, change
password/email, sessions, Google-off, export, delete.

Each test gets a fresh SQLite file + seeded app. No production code
branches on a test environment; the tests only drive the public API
(plus direct DB rows for tokens the API never reveals in cleartext).
"""

from __future__ import annotations

import asyncio
import os
import tempfile

import pytest
from fastapi.testclient import TestClient

VALID_PASSWORD = "correct horse battery staple"


# ---------------------------------------------------------------- harness

@pytest.fixture()
def env_client():
    tmp = tempfile.TemporaryDirectory()
    db_path = os.path.join(tmp.name, "test.db")
    data_dir = os.path.join(tmp.name, "data")
    os.environ["DATABASE_URL"] = f"sqlite+aiosqlite:///{db_path}"
    os.environ["SECRET_KEY"] = "test-secret-key-0123456789abcdef-test"
    os.environ["APP_SECRET"] = "test-app-secret-0123456789abcdef-test"
    os.environ["SITE_URL"] = "http://localhost:3000"
    os.environ["SMTP_HOST"] = ""
    os.environ["GOOGLE_CLIENT_ID"] = ""
    os.environ["DATA_DIR"] = data_dir
    os.environ["API_DOCS"] = "false"

    from app import deps
    from app.rate_limit import reset_rate_limits

    deps.reset_settings()
    deps.reset_engine()
    reset_rate_limits()

    async def _setup():
        from app.deps import get_engine, get_sessionmaker
        from app.models import Base
        from app.seed import seed

        engine = get_engine()
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        async with get_sessionmaker()() as db:
            await seed(db)
        await engine.dispose()

    asyncio.run(_setup())
    deps.reset_engine()
    reset_rate_limits()

    from app.main import create_app

    client = TestClient(create_app())
    client.db_path = db_path  # type: ignore[attr-defined]
    client.tmp = tmp  # type: ignore[attr-defined]
    yield client
    client.close()
    tmp.cleanup()
    deps.reset_engine()
    deps.reset_settings()


def csrf(client: TestClient) -> str:
    r = client.get("/v1/auth/csrf")
    assert r.status_code == 200, r.text
    return r.json()["csrf_token"]


def post(client: TestClient, url: str, payload: dict | None = None):
    return client.post(url, json=payload or {},
                       headers={"X-CSRF-Token": csrf(client)})


def register(client: TestClient, email="alice@example.com",
             password=VALID_PASSWORD, name="Alice"):
    return post(client, "/v1/auth/register", {
        "name": name, "email": email, "password": password,
        "terms_accepted": True,
    })


def login(client: TestClient, email="alice@example.com", password=VALID_PASSWORD):
    return post(client, "/v1/auth/login", {"email": email, "password": password})


def db_write(db_path: str, fn) -> None:
    """Run fn(sync_session) against the test DB file and commit."""
    from sqlalchemy import create_engine
    from sqlalchemy.orm import Session as SyncSession

    engine = create_engine(f"sqlite:///{db_path}")
    with SyncSession(engine) as session:
        fn(session)
        session.commit()
    engine.dispose()


def insert_email_token(db_path: str, user_id: str, kind: str, token: str,
                       new_email: str | None = None) -> None:
    from datetime import datetime, timedelta, timezone

    from app.models import EmailToken
    from app.passwords import hash_token

    def _fn(s):
        s.add(EmailToken(
            user_id=user_id, kind=kind, token_hash=hash_token(token),
            new_email=new_email,
            expires_at=datetime.now(timezone.utc) + timedelta(hours=2),
        ))

    db_write(db_path, _fn)


def mark_verified(db_path: str, email: str = "alice@example.com") -> None:
    """Set email_verified_at directly (what a verified OTP would do)."""
    from datetime import datetime, timezone

    def _fn(s):
        from app.models import User

        user = s.query(User).filter_by(email=email).one()
        user.email_verified_at = datetime.now(timezone.utc)

    db_write(db_path, _fn)


def sign_in(client: TestClient, email: str = "alice@example.com",
            password: str = VALID_PASSWORD):
    """Mark the user verified, then log in.

    Register creates NO session any more (owner rule 2026-12-05: not
    a user until verified), so tests that need a signed-in client
    sign in this way instead of relying on the register response."""
    mark_verified(client.db_path, email)
    r = login(client, email, password)
    assert r.status_code == 200, r.text
    return r


def user_id_for(db_path: str, email: str = "alice@example.com") -> str:
    """The user's id from the DB (register no longer signs in, so
    tests that only need the id read it here instead of /v1/me)."""
    out = []

    def _fn(s):
        from app.models import User

        out.append(s.query(User).filter_by(email=email).one().id)

    db_write(db_path, _fn)
    return out[0]


def seed_reset_otp(db_path: str, user_id: str, code: str = "12345678") -> None:
    """Insert one active reset OTP row with a known code (the API never
    reveals the code in cleartext any more)."""
    from datetime import datetime, timedelta, timezone

    from app.models import EmailOtp
    from app.passwords import hash_token

    def _fn(s):
        s.add(EmailOtp(
            user_id=user_id, purpose="reset", code_hash=hash_token(code),
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=10),
        ))

    db_write(db_path, _fn)


# ---------------------------------------------------------------- register / login

def test_register_login_me_logout(env_client):
    c = env_client
    r = register(c)
    assert r.status_code == 200, r.text
    assert r.json()["user"]["plan"] == "free"
    assert r.json()["email_verified"] is False
    # Register creates NO session (owner rule 2026-12-05: not a user
    # until verified) — /v1/me is 401 until the user signs in, which
    # happens at verify-otp (or login once verified).
    assert "qic_session" not in r.cookies
    assert c.get("/v1/me").status_code == 401

    sign_in(c)
    me = c.get("/v1/me")
    assert me.status_code == 200, me.text
    assert me.json()["user"]["email"] == "alice@example.com"
    assert me.json()["usage"]["limit"] == 25
    assert me.json()["usage"]["used"] == 0

    out = post(c, "/v1/auth/logout")
    assert out.status_code == 200
    assert c.get("/v1/me").status_code == 401


def test_register_sends_otp_only_no_verification_link(env_client):
    # Owner order 2026-12-05: the account is created via OTP only —
    # register sends the verify_otp code email and NO verify_email
    # link email. The link send creates an EmailToken (kind "verify");
    # the OTP send creates an EmailOtp (purpose "verify"). No SMTP in
    # this harness, so this asserts on the rows, not the mail itself.
    c = env_client
    r = register(c)
    assert r.status_code == 200, r.text
    # otp_sent is False here (no mail provider in the harness), so
    # the rows — not the flag — prove which email was issued.

    def _count(s):
        from app.models import EmailOtp, EmailToken
        return (
            s.query(EmailOtp).filter_by(purpose="verify").count(),
            s.query(EmailToken).filter_by(kind="verify").count(),
        )
    out = []
    db_write(c.db_path, lambda s: out.append(_count(s)))
    assert out[0] == (1, 0)  # one OTP code row, zero verification-link tokens


def test_register_duplicate_email(env_client):
    c = env_client
    assert register(c).status_code == 200
    # Same email while still unverified REPLACES the row (owner rule
    # 2026-12-05: an unverified row is not a user) — no 409.
    assert register(c).status_code == 200
    # Once verified, the email is taken.
    mark_verified(c.db_path)
    r = register(c)
    assert r.status_code == 409
    assert r.json()["error"]["code"] == "email_taken"


def test_register_requires_terms(env_client):
    c = env_client
    r = post(c, "/v1/auth/register", {
        "name": "Alice", "email": "alice@example.com",
        "password": VALID_PASSWORD, "terms_accepted": False,
    })
    assert r.status_code == 400
    assert r.json()["error"]["code"] == "terms_required"


def test_register_rejects_short_common_and_too_long_passwords(env_client):
    c = env_client
    for bad in ["short12", "password123", "1234567890", "x" * 129]:
        r = register(c, email=f"u{len(bad)}-{bad[:4]}@example.com", password=bad)
        assert r.status_code == 400, (bad, r.text)
        assert r.json()["error"]["code"] == "weak_password"


def test_password_length_boundaries(env_client):
    c = env_client
    assert register(c, email="eight@example.com", password="eight888").status_code == 200
    assert register(c, email="max@example.com", password="A" * 128).status_code == 200


def test_login_wrong_password_is_generic(env_client):
    c = env_client
    assert register(c).status_code == 200
    # Fresh client (no session) attempting login with a wrong password.
    from app.main import create_app

    fresh = TestClient(create_app())
    r = post(fresh, "/v1/auth/login", {"email": "alice@example.com", "password": "wrong password here"})
    assert r.status_code == 401
    assert r.json()["error"]["message"] == "Email or password is incorrect."
    r2 = post(fresh, "/v1/auth/login", {"email": "nobody@example.com", "password": "wrong password here"})
    assert r2.status_code == 401
    assert r2.json()["error"]["message"] == "Email or password is incorrect."


def test_csrf_required_on_mutations(env_client):
    c = env_client
    r = c.post("/v1/auth/register", json={
        "name": "Alice", "email": "alice@example.com",
        "password": VALID_PASSWORD, "terms_accepted": True,
    })
    assert r.status_code == 403
    assert r.json()["error"]["code"] == "csrf_required"


def test_login_lockout_after_repeated_failures(env_client):
    c = env_client
    assert register(c).status_code == 200
    from app.main import create_app

    fresh = TestClient(create_app())
    for _ in range(5):
        r = post(fresh, "/v1/auth/login", {"email": "alice@example.com", "password": "wrong password here"})
        assert r.status_code == 401
    r = post(fresh, "/v1/auth/login", {"email": "alice@example.com", "password": "wrong password here"})
    assert r.status_code == 429, r.text
    assert r.json()["error"]["code"] == "login_locked"


def test_banned_user_blocked_on_login_and_api(env_client):
    c = env_client
    assert register(c).status_code == 200
    sign_in(c)  # the session on c is created BEFORE the ban

    def _ban(s):
        from app.models import User

        user = s.query(User).filter_by(email="alice@example.com").one()
        user.banned = True
        user.ban_reason = "Abuse of the service."

    db_write(c.db_path, _ban)
    from app.main import create_app

    fresh = TestClient(create_app())
    r = post(fresh, "/v1/auth/login", {"email": "alice@example.com", "password": VALID_PASSWORD})
    assert r.status_code == 403
    assert r.json()["error"]["code"] == "account_banned"
    assert "Abuse of the service." in r.json()["error"]["message"]
    # A session created before the ban is also blocked on every call.
    assert c.get("/v1/me").status_code == 403


# ---------------------------------------------------------------- forgot / reset / verify

def test_forgot_password_unknown_email(env_client):
    # TEMP flow (owner order 2026-11-27): an unknown email gets 400
    # account_not_found so the frontend knows not to advance to the
    # OTP step (the old flow always returned the same 200 message).
    c = env_client
    r = post(c, "/v1/auth/forgot-password", {"email": "ghost@example.com"})
    assert r.status_code == 400
    assert r.json()["error"]["code"] == "account_not_found"
    assert r.json()["error"]["message"] == "No account found for this email."


def test_forgot_password_returns_reset_code(env_client):
    # Real email OTP (owner order 2026-12-04): a known email gets a
    # reset code EMAILED — the code is never returned in the response
    # any more. No SMTP in this harness, so email_sent is False, but
    # the code row is still stored.
    c = env_client
    assert register(c).status_code == 200
    r = post(c, "/v1/auth/forgot-password", {"email": "alice@example.com"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["ok"] is True
    assert "code" not in body  # the code only exists in the email now
    assert body["email_sent"] is False  # no SMTP configured in tests

    def _count(s):
        from app.models import EmailOtp, EmailToken
        return (
            s.query(EmailOtp).filter_by(purpose="reset").count(),
            s.query(EmailToken).filter_by(kind="reset").count(),
        )
    out = []
    db_write(c.db_path, lambda s: out.append(_count(s)))
    assert out[0] == (1, 0)  # one reset code stored, no link token


def test_verify_reset_otp_flow_resets_password(env_client):
    c = env_client
    assert register(c).status_code == 200
    user_id = user_id_for(c.db_path)
    # The API never reveals the reset code; seed the row directly.
    seed_reset_otp(c.db_path, user_id)
    code = "12345678"
    r = post(c, "/v1/auth/verify-reset-otp",
             {"email": "alice@example.com", "code": code})
    assert r.status_code == 200, r.text
    token = r.json()["reset_token"]
    assert token
    r2 = post(c, "/v1/auth/reset-password",
              {"token": token, "password": "reset password 99"})
    assert r2.status_code == 200, r2.text
    # The reset token is single-use, and the new password works.
    r3 = post(c, "/v1/auth/reset-password",
              {"token": token, "password": "another new password"})
    assert r3.status_code == 400
    from app.main import create_app

    fresh = TestClient(create_app())
    # Login is gated on verification now: verify the email first.
    mark_verified(c.db_path)
    assert post(fresh, "/v1/auth/login",
                {"email": "alice@example.com",
                 "password": "reset password 99"}).status_code == 200


def test_verify_reset_otp_wrong_and_expired(env_client):
    from datetime import datetime, timedelta, timezone

    c = env_client
    assert register(c).status_code == 200
    user_id = user_id_for(c.db_path)
    seed_reset_otp(c.db_path, user_id)
    code = "12345678"
    wrong = "00000000" if code != "00000000" else "11111111"
    r = post(c, "/v1/auth/verify-reset-otp",
             {"email": "alice@example.com", "code": wrong})
    assert r.status_code == 400
    assert r.json()["error"]["code"] == "invalid_code"
    # Expire the code; the right code is then refused as expired.
    def _expire(s):
        from app.models import EmailOtp
        row = (s.query(EmailOtp).filter_by(purpose="reset")
               .order_by(EmailOtp.created_at.desc()).first())
        row.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
    db_write(c.db_path, _expire)
    r2 = post(c, "/v1/auth/verify-reset-otp",
              {"email": "alice@example.com", "code": code})
    assert r2.status_code == 400
    assert r2.json()["error"]["code"] == "expired_code"


def test_password_minimum_is_8(env_client):
    # Owner order 2026-11-27: minimum 8 (was 10).
    c = env_client
    r = register(c, password="short12")  # 7 characters
    assert r.status_code == 400
    assert r.json()["error"]["code"] == "weak_password"
    assert "at least 8" in r.json()["error"]["message"]
    r2 = register(c, email="bob@example.com", password="eight888")  # 8 characters
    assert r2.status_code == 200, r2.text


def test_reset_password_flow(env_client):
    c = env_client
    assert register(c).status_code == 200
    sign_in(c)  # c's session is the one the reset must revoke
    user_id = user_id_for(c.db_path)
    insert_email_token(c.db_path, user_id, "reset", "reset-token-123")
    r = post(c, "/v1/auth/reset-password",
             {"token": "reset-token-123", "password": "brand new password here"})
    assert r.status_code == 200, r.text
    # Token is single-use.
    r2 = post(c, "/v1/auth/reset-password",
              {"token": "reset-token-123", "password": "another new password"})
    assert r2.status_code == 400
    # Old session was revoked by the reset; new password works.
    from app.main import create_app

    fresh = TestClient(create_app())
    mark_verified(c.db_path)  # login is gated on verification now
    assert post(fresh, "/v1/auth/login",
                {"email": "alice@example.com", "password": "brand new password here"}).status_code == 200
    assert c.get("/v1/me").status_code == 401


def test_verify_email_flow(env_client):
    c = env_client
    assert register(c).status_code == 200
    user_id = user_id_for(c.db_path)
    insert_email_token(c.db_path, user_id, "verify", "verify-token-123")
    r = post(c, "/v1/auth/verify-email", {"token": "verify-token-123"})
    assert r.status_code == 200, r.text
    # Sign in after the verify: the email is verified now, so login works.
    assert login(c).status_code == 200
    assert c.get("/v1/me").json()["user"]["email_verified"] is True


def test_resend_verification_no_cooldown_while_off(env_client):
    # Email verification is ON (owner order 2026-12-04): the endpoint
    # sends a fresh verification link email and the 60-second cooldown
    # applies. Registration no longer creates a verify token (owner
    # order 2026-12-05: OTP only on register), so the FIRST resend
    # succeeds; the next immediate one is 429; after the window
    # passes, a resend works again.
    from datetime import datetime, timedelta, timezone

    c = env_client
    assert register(c).status_code == 200
    sign_in(c)  # resend-verification needs a signed-in user
    r = post(c, "/v1/auth/resend-verification")
    assert r.status_code == 200, r.text

    r2 = post(c, "/v1/auth/resend-verification")
    assert r2.status_code == 429, r2.text
    assert r2.json()["error"]["code"] == "resend_cooldown"

    def _age(s):
        from app.models import EmailToken

        row = (s.query(EmailToken).filter_by(kind="verify")
               .order_by(EmailToken.created_at.desc()).first())
        row.created_at = datetime.now(timezone.utc) - timedelta(seconds=61)
    db_write(c.db_path, _age)

    r3 = post(c, "/v1/auth/resend-verification")
    assert r3.status_code == 200, r3.text
    r4 = post(c, "/v1/auth/resend-verification")
    assert r4.status_code == 429, r4.text

    def _count(s):
        from app.models import EmailToken
        return s.query(EmailToken).filter_by(kind="verify").count()
    out = []
    db_write(c.db_path, lambda s: out.append(_count(s)))
    # Both tokens came from resends — registration sends no link.
    assert out[0] == 2


def test_login_blocked_until_email_verified(env_client):
    # Option A (owner-confirmed): an unverified account cannot sign
    # in, even with the right password. Login returns 403
    # email_not_verified and issues a fresh OTP row.
    c = env_client
    assert register(c).status_code == 200
    from app.main import create_app

    fresh = TestClient(create_app())
    r = post(fresh, "/v1/auth/login",
             {"email": "alice@example.com", "password": VALID_PASSWORD})
    assert r.status_code == 403, r.text
    assert r.json()["error"]["code"] == "email_not_verified"
    assert "qic_session" not in r.cookies  # no session was created

    def _count(s):
        from app.models import EmailOtp
        return s.query(EmailOtp).filter_by(purpose="verify").count()
    out = []
    db_write(c.db_path, lambda s: out.append(_count(s)))
    # Registration issued one code; the blocked login issued a fresh one.
    assert out[0] == 2
    # Once verified, the same login works.
    mark_verified(c.db_path)
    r2 = post(fresh, "/v1/auth/login",
              {"email": "alice@example.com", "password": VALID_PASSWORD})
    assert r2.status_code == 200, r2.text
    assert "qic_session" in r2.cookies


def test_verify_otp_signs_in_after_login_block(env_client):
    # The full gate flow on a fresh client: register, sign out, login
    # is blocked, verify the OTP, and the verify step itself signs the
    # user in (session cookie set, /v1/me works).
    c = env_client
    assert register(c).status_code == 200
    user_id = user_id_for(c.db_path)
    from app.main import create_app

    fresh = TestClient(create_app())
    r = post(fresh, "/v1/auth/login",
             {"email": "alice@example.com", "password": VALID_PASSWORD})
    assert r.status_code == 403
    assert r.json()["error"]["code"] == "email_not_verified"
    # The blocked login issued a fresh code; seed the known one last
    # so it is the active row (the API never reveals codes in cleartext).
    from datetime import datetime, timedelta, timezone

    def _seed(s):
        from app.models import EmailOtp
        from app.passwords import hash_token

        s.add(EmailOtp(
            user_id=user_id, code_hash=hash_token("123456"),
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=10),
        ))
    db_write(c.db_path, _seed)
    r2 = post(fresh, "/v1/auth/verify-otp",
              {"email": "alice@example.com", "code": "123456"})
    assert r2.status_code == 200, r2.text
    assert r2.json()["ok"] is True
    assert r2.json()["user"]["email"] == "alice@example.com"
    assert "qic_session" in r2.cookies
    assert fresh.get("/v1/me").status_code == 200
    assert fresh.get("/v1/me").json()["user"]["email_verified"] is True


def test_change_password_revokes_other_sessions(env_client):
    c = env_client
    assert register(c).status_code == 200
    sign_in(c)  # c's session is the current one that must survive
    from app.main import create_app

    other = TestClient(create_app())
    mark_verified(c.db_path)  # login is gated on verification now
    assert post(other, "/v1/auth/login",
                {"email": "alice@example.com", "password": VALID_PASSWORD}).status_code == 200
    r = post(c, "/v1/auth/change-password", {
        "current_password": VALID_PASSWORD, "new_password": "a totally different password"})
    assert r.status_code == 200, r.text
    assert c.get("/v1/me").status_code == 200  # current session survives
    assert other.get("/v1/me").status_code == 401  # other session revoked


def test_change_email_token_click_swaps_email(env_client):
    # Verification is OFF in the code (user order 2026-11-26), so the
    # change-email endpoint applies the new address immediately and
    # issues no token — that half is covered by
    # test_change_email_applies_immediately_when_verification_off.
    # This test covers the other half directly: clicking a change_email
    # token still swaps the address (the link handler stays live for
    # the re-enable), using a token seeded the way the endpoint does.
    c = env_client
    assert register(c).status_code == 200
    sign_in(c)  # change-email needs a signed-in user; the session
    # stays valid across the swap (it is keyed by user id)
    user_id = user_id_for(c.db_path)
    insert_email_token(c.db_path, user_id, "change_email", "change-token-1",
                       new_email="alice.new@example.com")
    r2 = post(c, "/v1/auth/verify-email", {"token": "change-token-1"})
    assert r2.status_code == 200, r2.text
    assert c.get("/v1/me").json()["user"]["email"] == "alice.new@example.com"


def test_sessions_list_and_revoke(env_client):
    c = env_client
    assert register(c).status_code == 200
    sign_in(c)  # the one session listed first is this sign-in
    r = c.get("/v1/auth/sessions")
    assert r.status_code == 200, r.text
    sessions = r.json()["sessions"]
    assert len(sessions) == 1
    assert sessions[0]["current"] is True
    assert "***" in sessions[0]["ip"] or sessions[0]["ip"] == "—"

    from app.main import create_app

    other = TestClient(create_app())
    mark_verified(c.db_path)  # login is gated on verification now
    assert post(other, "/v1/auth/login",
                {"email": "alice@example.com", "password": VALID_PASSWORD}).status_code == 200
    assert len(c.get("/v1/auth/sessions").json()["sessions"]) == 2
    other_id = [s for s in c.get("/v1/auth/sessions").json()["sessions"]
                if not s["current"]][0]["id"]
    revoke = c.delete(f"/v1/auth/sessions/{other_id}",
                      headers={"X-CSRF-Token": csrf(c)})
    assert revoke.status_code == 200
    assert other.get("/v1/me").status_code == 401


def test_google_signin_removed(env_client):
    # Google sign-in was removed completely (owner order 2026-12-05):
    # the route no longer exists — 404, not the old 503
    # google_not_configured. Email/password auth is unaffected.
    c = env_client
    r = post(c, "/v1/auth/google", {"id_token": "fake"})
    assert r.status_code == 404, r.text


# ---------------------------------------------------------------- export / delete

def test_export_download(env_client):
    c = env_client
    assert register(c).status_code == 200
    sign_in(c)
    r = c.get("/v1/me/export")
    assert r.status_code == 200
    assert "attachment" in r.headers["content-disposition"]
    payload = r.json()
    assert payload["profile"]["email"] == "alice@example.com"
    assert "conversion_history" in payload and "payments" in payload


def test_delete_account(env_client):
    c = env_client
    assert register(c).status_code == 200
    sign_in(c)
    r = post(c, "/v1/me/delete", {"password": VALID_PASSWORD, "confirmation": "delete"})
    assert r.status_code == 400  # must type DELETE exactly
    r = post(c, "/v1/me/delete", {"password": VALID_PASSWORD, "confirmation": "DELETE"})
    assert r.status_code == 200, r.text
    assert c.get("/v1/me").status_code == 401
    from app.main import create_app

    fresh = TestClient(create_app())
    r = post(fresh, "/v1/auth/login", {"email": "alice@example.com", "password": VALID_PASSWORD})
    assert r.status_code == 401  # anonymized email no longer matches
