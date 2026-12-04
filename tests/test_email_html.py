"""Designed OTP email HTML + SMTP-only admin surface tests.

The OTP emails (verification code + reset code) are sent as designed
HTML (built in code) with the DB template body as the plain-text
fallback. SMTP is the only mail setup: the admin panel reports the
environment values read-only and no longer stores SMTP in the DB.
"""

import asyncio

from test_auth import env_client, post, register  # noqa: F401


def test_render_otp_email_html_shell():
    from app.email_html import render_otp_email_html

    html = render_otp_email_html(
        title="Verify your email", heading="Verify your email",
        intro="Use the code below to verify your email address.",
        code="123456", site_url="https://test-quick-img-convert-frontend.vercel.app",
    )
    # Login-page gradient band + brand.
    assert "#0a4aa6" in html and "#1b78e6" in html and "#2b9bff" in html
    assert "Quick IMG Convert" in html
    assert "https://test-quick-img-convert-frontend.vercel.app/logo-mark.svg" in html
    # Code in the big centered box.
    assert "123456" in html
    assert "#eef2ff" in html  # light blue box background
    assert "#1e40af" in html  # dark blue digits
    # Copy + footer.
    assert "expires in 10 minutes" in html
    assert "If you didn" in html and "ignore this email" in html
    assert "support@quickimgconvert.com" in html
    # Email-safe: inline styles only, no external CSS or style block.
    assert "<link" not in html and "<style" not in html


def test_issue_otp_sends_designed_html(env_client, monkeypatch):
    from app import auth
    from app.deps import get_sessionmaker
    from app.models import User
    from sqlalchemy import select

    assert register(env_client).status_code == 200
    calls = []

    async def fake_send(db, key, to_email, subject, body, html_body=None, **values):
        calls.append({"key": key, "to": to_email, "html": html_body, "values": values})
        return True

    monkeypatch.setattr(auth, "send_template_email", fake_send)

    async def _run():
        async with get_sessionmaker()() as db:
            user = (await db.execute(
                select(User).where(User.email == "alice@example.com"))).scalar_one()
            return await auth._issue_otp(db, user)

    code, sent = asyncio.run(_run())
    assert len(code) == 6 and code.isdigit()
    assert sent is True
    assert len(calls) == 1
    assert calls[0]["key"] == "verify_otp"
    html = calls[0]["html"]
    assert html is not None
    assert code in html  # the HTML carries the same code as the text
    assert "#0a4aa6" in html
    assert "Verify your email" in html


def test_issue_reset_otp_emails_code_and_never_returns_it_in_response(env_client, monkeypatch):
    from app import auth
    from app.deps import get_sessionmaker
    from app.models import User
    from sqlalchemy import select

    assert register(env_client).status_code == 200
    calls = []

    async def fake_send(db, key, to_email, subject, body, html_body=None, **values):
        calls.append({"key": key, "to": to_email, "html": html_body, "values": values})
        return True

    monkeypatch.setattr(auth, "send_template_email", fake_send)

    async def _run():
        async with get_sessionmaker()() as db:
            user = (await db.execute(
                select(User).where(User.email == "alice@example.com"))).scalar_one()
            return await auth._issue_reset_otp(db, user)

    code, sent = asyncio.run(_run())
    assert len(code) == 8 and code.isdigit()
    assert sent is True
    assert len(calls) == 1
    assert calls[0]["key"] == "reset_otp"
    html = calls[0]["html"]
    assert html is not None
    assert code in html
    assert "Reset your password" in html
    # And the HTTP response never contains the code.
    resp = post(env_client, "/v1/auth/forgot-password", {"email": "alice@example.com"})
    assert resp.status_code == 200, resp.text
    assert "code" not in resp.json()


def test_admin_email_settings_smtp_is_read_only(client):
    from conftest import csrf_headers, login_super

    login_super(client)
    headers = csrf_headers(client)
    resp = client.get("/admin/settings/email")
    assert resp.status_code == 200, resp.text
    body = resp.json()
    # SMTP comes from the environment only, read-only, password masked.
    assert body["smtp_read_only"] is True
    assert body["smtp_source"] == "environment"
    assert body["smtp"]["smtp_host"] is None  # no SMTP_HOST in this env
    assert body["smtp"]["smtp_password"] is None
    # PATCHing smtp_* fields stores nothing: the values still read
    # from the environment afterwards.
    resp = client.patch(
        "/admin/settings/email",
        json={"smtp_host": "smtp.example.com", "smtp_user": "someone@example.com"},
        headers=headers,
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["smtp"]["smtp_host"] is None
    assert resp.json()["smtp"]["smtp_user"] is None
    # Templates can still be edited through the same endpoint.
    resp = client.patch(
        "/admin/settings/email",
        json={"templates": [
            {"key": "reset_otp", "subject": "Code {code}",
             "body": "Hi {name}, your code is {code}."}
        ]},
        headers=headers,
    )
    assert resp.status_code == 200, resp.text
    templates = {t["key"]: t for t in resp.json()["templates"]}
    assert templates["reset_otp"]["subject"] == "Code {code}"
