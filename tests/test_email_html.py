"""Designed OTP email HTML + admin-panel email surface tests.

The OTP callers still pass the designed HTML (built in code) to
``send_template_email`` as the FALLBACK — it is only sent when no
admin template row exists for that email type (see
test_admin_template_send.py); when an admin-saved template exists,
that template is what the user receives.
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
    # "(click to copy)" sits between the code box and the expiry line,
    # blue via an INLINE style — and it is a visual affordance only:
    # NO JavaScript / onclick / clipboard handler anywhere (email
    # clients strip JavaScript, so a true one-tap copy cannot run
    # inside the sent email; the code stays plain selectable text).
    # There is deliberately NO <style> block any more (2026-12-05:
    # the CSS braces in the <style> block were parsed as a format
    # specifier by render_template and 500ed register) and no hover
    # underline — it never worked reliably in email clients anyway.
    assert "(click to copy)" in html
    assert html.index("123456") < html.index("(click to copy)") \
        < html.index("expires in 10 minutes")
    assert "onclick" not in html.lower() and "<script" not in html.lower()
    assert 'style="color:#1e40af' in html
    assert "<style" not in html
    assert ".otp-copy" not in html
    # Email-safe: inline styles only; no external CSS, no <link>.
    assert "<link" not in html
    # A custom expiry renders in the expiry line.
    custom = render_otp_email_html(
        title="Verify your email", heading="Verify your email",
        intro="Use the code below to verify your email address.",
        code="123456", site_url="https://test-quick-img-convert-frontend.vercel.app",
        expiry_minutes=25,
    )
    assert "expires in 25 minutes" in custom
    assert "(click to copy)" in custom


def test_issue_otp_sends_designed_html(env_client, monkeypatch):
    # The caller passes the designed HTML to send_template_email as
    # the fallback (it is only actually sent when no admin template
    # row exists for verify_otp — see test_admin_template_send.py).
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
    # As above: the designed HTML is passed as the fallback argument;
    # send_template_email decides whether it is actually sent.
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


def test_admin_email_settings_editable_in_panel(client, monkeypatch):
    from conftest import csrf_headers, login_super
    from test_admin_api import _read_setting

    login_super(client)
    headers = csrf_headers(client)
    resp = client.get("/admin/settings/email")
    assert resp.status_code == 200, resp.text
    body = resp.json()
    # The form starts EMPTY by design: nothing configured yet in this
    # harness, and stored values are never surfaced (no env vars).
    assert body["smtp"] == {k: "" for k in (
        "smtp_host", "smtp_port", "smtp_user", "smtp_password",
        "smtp_from", "smtp_use_tls")}
    assert body["resend"] == {"resend_api_key": "", "resend_from": ""}
    assert body["smtp_password_set"] is False
    assert body["resend_api_key_set"] is False
    # OTP lengths are FIXED (owner order 2026-12-05): no length keys
    # in the GET response any more.
    assert "otp_verification_length" not in body
    assert "otp_reset_length" not in body
    # Saving SMTP + Resend settings in the panel stores them, and GET
    # then shows the REAL stored values (owner order: the admin sees
    # his own password, not stars) — so a saved Resend key survives a
    # GET after the save (and the "Saved" badge survives a reload).
    resp = client.patch(
        "/admin/settings/email",
        json={"smtp_host": "smtp.example.com", "smtp_user": "someone@example.com",
              "smtp_password": "app-pass", "smtp_from": "someone@example.com",
              "resend_api_key": "re_test_123"},
        headers=headers,
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["smtp"]["smtp_host"] == "smtp.example.com"
    assert body["smtp"]["smtp_password"] == "app-pass"
    assert body["resend"]["resend_api_key"] == "re_test_123"
    assert body["smtp_password_set"] is True
    assert body["resend_api_key_set"] is True
    assert _read_setting(client, "smtp_host") == "smtp.example.com"
    assert _read_setting(client, "smtp_password") == "app-pass"
    assert _read_setting(client, "resend_api_key") == "re_test_123"
    # Sending the masked value (or an empty one) back keeps the stored
    # secret — and the stored key is what the test send actually uses.
    resp = client.patch(
        "/admin/settings/email",
        json={"smtp_password": "********", "resend_api_key": "********",
              "smtp_host": ""},
        headers=headers,
    )
    assert resp.status_code == 200, resp.text
    assert _read_setting(client, "smtp_password") == "app-pass"
    assert _read_setting(client, "resend_api_key") == "re_test_123"
    assert _read_setting(client, "smtp_host") == "smtp.example.com"
    assert resp.json()["smtp"]["smtp_password"] == "app-pass"
    assert resp.json()["resend"]["resend_api_key"] == "re_test_123"
    assert resp.json()["smtp_password_set"] is True
    assert resp.json()["resend_api_key_set"] is True
    # Switch the active provider to Resend: the stored key is what the
    # test send actually uses.
    resp = client.patch("/admin/settings/email",
                        json={"email_provider": "resend"}, headers=headers)
    assert resp.status_code == 200, resp.text
    assert resp.json()["email_provider"] == "resend"
    monkeypatch.setattr("app.mail.send_mail_sync", lambda *a, **k: None)
    resp = client.post("/admin/settings/email/test",
                       json={"to_email": "check@example.com"}, headers=headers)
    assert resp.status_code == 200, resp.text
    assert resp.json() == {"sent": True, "to": "check@example.com", "via": "resend"}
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
