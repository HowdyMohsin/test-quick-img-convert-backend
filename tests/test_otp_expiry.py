"""Admin-configurable OTP expiry (owner order 2026-12-05).

``otp_expiry_minutes`` (site_settings, default 10, valid range 1-60,
DB only, no env vars) is shared by the verify and reset codes: it
sets ``EmailOtp.expires_at``, the "It expires in N minutes" wording
in the backend messages and the email bodies, and the
``{expiry_minutes}`` template placeholder (added to the placeholder
list so the admin-saved verify_otp / reset_otp bodies can use it).
"""

import asyncio
from datetime import datetime, timezone

from test_auth import VALID_PASSWORD, db_write, env_client, post, register  # noqa: F401


def _set_expiry(client, value):
    def _fn(s):
        from app.models import SiteSetting

        row = s.get(SiteSetting, "otp_expiry_minutes")
        if row is None:
            s.add(SiteSetting(key="otp_expiry_minutes", value=value))
        else:
            row.value = value
    db_write(client.db_path, _fn)


def _latest_otp_expires_at(client, purpose):
    out = []

    def _fn(s):
        from app.models import EmailOtp

        row = (s.query(EmailOtp).filter_by(purpose=purpose)
               .order_by(EmailOtp.created_at.desc()).first())
        out.append(row.expires_at if row else None)
    db_write(client.db_path, _fn)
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


def test_get_email_settings_default_expiry_10(client):
    from conftest import csrf_headers, login_super

    login_super(client)
    resp = client.get("/admin/settings/email")
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["otp_expiry_minutes"] == 10
    assert "{expiry_minutes}" in body["placeholders"]


def test_patch_expiry_validation(client):
    from conftest import csrf_headers, login_super

    login_super(client)
    headers = csrf_headers(client)
    # A valid value sticks and GET shows it.
    resp = client.patch("/admin/settings/email",
                        json={"otp_expiry_minutes": 25}, headers=headers)
    assert resp.status_code == 200, resp.text
    assert resp.json()["otp_expiry_minutes"] == 25
    # Out of range (both ends) is a clear 400, and the stored value
    # is untouched.
    for bad in (0, 61, -5, 120):
        resp = client.patch("/admin/settings/email",
                            json={"otp_expiry_minutes": bad}, headers=headers)
        assert resp.status_code == 400, resp.text
        assert resp.json()["error"]["code"] == "invalid_otp_expiry"
    assert client.get("/admin/settings/email").json()["otp_expiry_minutes"] == 25
    # Both range boundaries are accepted.
    for ok in (1, 60):
        resp = client.patch("/admin/settings/email",
                            json={"otp_expiry_minutes": ok}, headers=headers)
        assert resp.status_code == 200, resp.text
        assert resp.json()["otp_expiry_minutes"] == ok


def test_issue_otp_uses_configured_expiry(env_client, monkeypatch):
    from app import auth
    from app.deps import ensure_aware, get_sessionmaker
    from app.models import User
    from sqlalchemy import select

    assert register(env_client).status_code == 200
    _set_expiry(env_client, 25)
    calls = _capture_mail(monkeypatch)

    async def _run():
        async with get_sessionmaker()() as db:
            user = (await db.execute(
                select(User).where(User.email == "alice@example.com"))).scalar_one()
            return await auth._issue_otp(db, user)

    code, sent = asyncio.run(_run())
    assert sent is True
    assert len(calls) == 1
    # expires_at is ~25 minutes out, not the old hard-coded 10.
    expires_at = ensure_aware(_latest_otp_expires_at(env_client, "verify"))
    delta = (expires_at - datetime.now(timezone.utc)).total_seconds() / 60
    assert 23 <= delta <= 26, delta
    # The seeded template's {expiry_minutes} placeholder is replaced.
    assert "It expires in 25 minutes." in calls[0]["body"]
    assert "{expiry_minutes}" not in calls[0]["body"]
    # And the designed-HTML fallback _issue_otp passes to
    # send_template_email carries the same expiry — and NO copy hint
    # (owner order 2026-12-05: "(click to copy)" removed entirely).
    html_calls = []

    async def fake_send(db, key, to_email, subject, body, html_body=None, **values):
        html_calls.append(html_body)
        return True

    monkeypatch.setattr(auth, "send_template_email", fake_send)
    asyncio.run(_run())
    assert len(html_calls) == 1
    assert "expires in 25 minutes" in (html_calls[0] or "")
    assert "(click to copy)" not in (html_calls[0] or "")
    assert "<style" not in (html_calls[0] or "")


def test_issue_reset_otp_uses_configured_expiry(env_client, monkeypatch):
    from app import auth
    from app.deps import ensure_aware, get_sessionmaker
    from app.models import User
    from sqlalchemy import select

    assert register(env_client).status_code == 200
    _set_expiry(env_client, 45)
    calls = _capture_mail(monkeypatch)

    async def _run():
        async with get_sessionmaker()() as db:
            user = (await db.execute(
                select(User).where(User.email == "alice@example.com"))).scalar_one()
            return await auth._issue_reset_otp(db, user)

    code, sent = asyncio.run(_run())
    assert sent is True
    assert len(calls) == 1
    expires_at = ensure_aware(_latest_otp_expires_at(env_client, "reset"))
    delta = (expires_at - datetime.now(timezone.utc)).total_seconds() / 60
    assert 43 <= delta <= 46, delta
    assert "It expires in 45 minutes." in calls[0]["body"]
    html_calls = []

    async def fake_send(db, key, to_email, subject, body, html_body=None, **values):
        html_calls.append(html_body)
        return True

    monkeypatch.setattr(auth, "send_template_email", fake_send)
    asyncio.run(_run())
    assert len(html_calls) == 1
    assert "expires in 45 minutes" in (html_calls[0] or "")
    assert "(click to copy)" not in (html_calls[0] or "")
    assert "<style" not in (html_calls[0] or "")


def test_forgot_password_message_uses_configured_expiry(env_client):
    assert register(env_client).status_code == 200
    _set_expiry(env_client, 30)
    r = post(env_client, "/v1/auth/forgot-password",
             {"email": "alice@example.com"})
    assert r.status_code == 200, r.text
    assert "It expires in 30 minutes." in r.json()["message"]
    assert "code" not in r.json()
