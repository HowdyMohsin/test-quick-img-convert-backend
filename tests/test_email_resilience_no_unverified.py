"""Round-3 backend tests (2026-12-05).

B1 — ``send_template_email`` never raises (a render failure used to
500 the caller, several of which send mail AFTER ``db.commit()``).
B2 — template save validates the subject too, and rejects a template
that cannot render (save-time render check with sample values).
B3 — ``verify_otp`` sends the welcome email once (OTP-verified users
never got it, unlike link-verified users).

"No unverified" rule (owner order 2026-12-05) — a user is only a real
user once verified:
- register with an existing UNVERIFIED email replaces the row (no
  409) and creates NO session; register with a VERIFIED email still
  409s;
- stale unverified rows (> 24h) are cleaned up lazily on register;
- the admin user list returns only verified users, and the admin
  detail endpoint 404s for an unverified id.
"""

import asyncio
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app import auth, mail
from app.models import Base, EmailOtp, EmailTemplate, User
from test_auth import (  # noqa: F401
    db_write, env_client, login, mark_verified, post, register,
)


# ---------------------------------------------------------------- B1 helpers

@pytest.fixture()
def tmpl_factory():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    factory = async_sessionmaker(bind=engine, expire_on_commit=False)

    async def build():
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)

    asyncio.run(build())
    yield factory
    asyncio.run(engine.dispose())


def _send(factory, key, **values):
    async def _run():
        async with factory() as db:
            return await auth.send_template_email(
                db, key, "user@example.com",
                "Fallback subject", "Fallback {code}",
                **values)

    return asyncio.run(_run())


def test_send_template_email_never_raises_on_render_failure(
        tmpl_factory, monkeypatch):
    # A template whose rendering blows up (the 2026-12-05 register 500
    # was exactly this) must come back as False, never raise — the
    # caller already committed and must keep working.
    async def _set():
        async with tmpl_factory() as db:
            db.add(EmailTemplate(
                key="verify_otp", subject="Your code {code}",
                body="Hi {name}, your code is {code}."))
            await db.commit()

    asyncio.run(_set())

    def _boom(*args, **kwargs):
        raise RuntimeError("simulated render failure")

    monkeypatch.setattr(mail, "render_template", _boom)
    assert _send(tmpl_factory, "verify_otp", name="Alice", code="123456") is False


def test_send_template_email_never_raises_on_template_lookup_failure(
        tmpl_factory, monkeypatch):
    async def _boom(*args, **kwargs):
        raise RuntimeError("simulated DB failure")

    monkeypatch.setattr(auth, "get_template", _boom)
    assert _send(tmpl_factory, "verify_otp", name="Alice", code="123456") is False


def test_send_template_email_never_raises_on_fallback_render_failure(
        tmpl_factory, monkeypatch):
    # No template row at all: the hard-coded fallback renders — and a
    # failure there must also return False, not raise.
    def _boom(*args, **kwargs):
        raise RuntimeError("simulated render failure")

    monkeypatch.setattr(mail, "render_template", _boom)
    assert _send(tmpl_factory, "missing_key", name="Alice", code="123456") is False


# ---------------------------------------------------------------- B2

def test_template_save_rejects_unknown_placeholder_in_subject(client):
    from conftest import csrf_headers, login_super

    login_super(client)
    resp = client.patch(
        "/admin/settings/email",
        json={"templates": [
            {"key": "welcome", "subject": "Welcome {unknown}",
             "body": "Hi {name}, welcome."}
        ]},
        headers=csrf_headers(client),
    )
    assert resp.status_code == 422, resp.text
    assert resp.json()["error"]["code"] == "invalid_placeholder"


def test_template_save_rejects_unrenderable_body(client, monkeypatch):
    from conftest import csrf_headers, login_super

    login_super(client)

    def _boom(*args, **kwargs):
        raise RuntimeError("simulated render failure")

    # The save-time render check calls mail.render_template — if it
    # raises, the save is rejected and nothing is stored.
    monkeypatch.setattr("app.mail.render_template", _boom)
    resp = client.patch(
        "/admin/settings/email",
        json={"templates": [
            {"key": "welcome", "subject": "Welcome {name}",
             "body": "Hi {name}, welcome."}
        ]},
        headers=csrf_headers(client),
    )
    assert resp.status_code == 422, resp.text
    assert resp.json()["error"]["code"] == "unrenderable_template"

    # Nothing was saved: the live template still has no such body.
    templates = {t["key"]: t for t in
                 client.get("/admin/settings/email").json()["templates"]}
    assert templates.get("welcome", {}).get("body") != "Hi {name}, welcome."


def test_template_save_accepts_css_braces_that_render(client):
    # A body with literal CSS braces renders fine (render_template only
    # substitutes bare {placeholders}), so the save-time check must not
    # reject it.
    from conftest import csrf_headers, login_super

    login_super(client)
    resp = client.patch(
        "/admin/settings/email",
        json={"templates": [
            {"key": "welcome", "subject": "Welcome {name}",
             "body": "<style>.x{color:#1e40af;}</style>Hi {name}."}
        ]},
        headers=csrf_headers(client),
    )
    assert resp.status_code == 200, resp.text


# ---------------------------------------------------------------- B3

def _seed_verify_otp(db_path, user_id, code="123456"):
    from app.passwords import hash_token

    def _fn(s):
        s.add(EmailOtp(
            user_id=user_id, purpose="verify", code_hash=hash_token(code),
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=10),
        ))

    db_write(db_path, _fn)


def _user_id(db_path, email):
    out = []

    def _fn(s):
        out.append(s.query(User).filter_by(email=email).one().id)

    db_write(db_path, _fn)
    return out[0]


def _capture_mail(monkeypatch):
    calls = []

    async def fake_send(to_email, subject, body, html_body=None, attachment=None,
                        *, email_settings=None, template_key=None):
        calls.append({"to": to_email, "subject": subject, "body": body,
                      "html": html_body, "template_key": template_key})
        return True

    monkeypatch.setattr("app.mail.send_mail", fake_send)
    return calls


def test_verify_otp_sends_welcome_once(env_client, monkeypatch):
    c = env_client
    assert register(c).status_code == 200
    calls = _capture_mail(monkeypatch)
    user_id = _user_id(c.db_path, "alice@example.com")
    _seed_verify_otp(c.db_path, user_id)
    r = post(c, "/v1/auth/verify-otp",
             {"email": "alice@example.com", "code": "123456"})
    assert r.status_code == 200, r.text
    assert "qic_session" in r.cookies  # verify-otp is where sign-in happens
    welcome = [call for call in calls
               if call["subject"] == "Welcome to Quick IMG Convert"]
    assert len(welcome) == 1
    assert welcome[0]["to"] == "alice@example.com"
    # A second verify-otp with another live code must NOT send a
    # second welcome: the user was already verified before that call.
    _seed_verify_otp(c.db_path, user_id)
    r2 = post(c, "/v1/auth/verify-otp",
              {"email": "alice@example.com", "code": "123456"})
    assert r2.status_code == 200, r2.text
    welcome = [call for call in calls
               if call["subject"] == "Welcome to Quick IMG Convert"]
    assert len(welcome) == 1


# ---------------------------------------------------------------- "no unverified"

def test_register_creates_no_session(env_client):
    c = env_client
    r = register(c)
    assert r.status_code == 200, r.text
    assert "qic_session" not in r.cookies  # not a user until verified
    assert c.get("/v1/me").status_code == 401


def test_register_replaces_unverified_email(env_client):
    c = env_client
    r1 = register(c)
    assert r1.status_code == 200, r1.text
    # Same email again: the first row was never verified, so it is
    # not a user — the re-register replaces it instead of 409ing.
    r2 = register(c)
    assert r2.status_code == 200, r2.text
    assert "qic_session" not in r2.cookies

    def _count(s):
        return (
            s.query(User).filter_by(email="alice@example.com").count(),
            s.query(EmailOtp).filter_by(purpose="verify").count(),
        )

    out = []
    db_write(c.db_path, lambda s: out.append(_count(s)))
    assert out[0][0] == 1  # exactly one row for the email
    assert out[0][1] == 1  # the old OTP row went with the old row


def test_register_verified_email_still_409s(env_client):
    c = env_client
    assert register(c).status_code == 200
    mark_verified(c.db_path)
    r = register(c)
    assert r.status_code == 409, r.text
    assert r.json()["error"]["code"] == "email_taken"


def _make_unverified(db_path, email, hours_old):
    def _fn(s):
        user = User(
            email=email, display_name="Stale", plan="free",
            created_at=datetime.now(timezone.utc) - timedelta(hours=hours_old),
        )
        s.add(user)
        s.flush()
        s.add(EmailOtp(
            user_id=user.id, purpose="verify",
            code_hash="0" * 64,
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=10),
            created_at=datetime.now(timezone.utc) - timedelta(hours=hours_old),
        ))

    db_write(db_path, _fn)


def test_register_lazy_cleanup_removes_stale_unverified(env_client):
    c = env_client
    _make_unverified(c.db_path, "stale@example.com", hours_old=25)
    _make_unverified(c.db_path, "fresh@example.com", hours_old=1)
    # Any register triggers the lazy cleanup (24h window).
    assert register(c, email="new@example.com").status_code == 200

    def _count(s):
        return (
            s.query(User).filter_by(email="stale@example.com").count(),
            s.query(User).filter_by(email="fresh@example.com").count(),
            s.query(EmailOtp).join(User, EmailOtp.user_id == User.id)
            .filter(User.email == "stale@example.com").count(),
        )

    out = []
    db_write(c.db_path, lambda s: out.append(_count(s)))
    assert out[0][0] == 0  # > 24h unverified: gone with its OTP row
    assert out[0][1] == 1  # < 24h unverified: still pending
    assert out[0][2] == 0


def _insert_unverified_admin_user(db_path, email="pending@example.com"):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import Session as SyncSession

    engine = create_engine(f"sqlite:///{db_path}")
    with SyncSession(engine) as s:
        user = User(email=email, display_name="Pending", plan="free")
        s.add(user)
        s.commit()
        user_id = user.id
    engine.dispose()
    return user_id


def test_admin_list_returns_only_verified_users(client):
    from conftest import login_super

    pending_id = _insert_unverified_admin_user(client.db_path)
    login_super(client)
    resp = client.get("/admin/users")
    assert resp.status_code == 200, resp.text
    body = resp.json()
    emails = [u["email"] for u in body["items"]]
    assert "user@example.com" in emails  # seeded verified user
    assert "pending@example.com" not in emails
    assert body["total"] == 1  # footer count: real users only


def test_admin_detail_404s_for_unverified_user(client):
    from conftest import login_super

    pending_id = _insert_unverified_admin_user(client.db_path)
    login_super(client)
    resp = client.get(f"/admin/users/{pending_id}")
    assert resp.status_code == 404, resp.text
    assert resp.json()["error"]["code"] == "user_not_found"
    # The verified user still resolves.
    resp = client.get(f"/admin/users/{client.user_id}")
    assert resp.status_code == 200, resp.text
