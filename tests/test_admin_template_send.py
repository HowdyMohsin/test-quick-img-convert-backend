"""Admin-saved email templates are what the user receives.

Every email type the system sends (OTP codes, welcome, payment
notices, grace notices, ...) is rendered from its ``email_templates``
DB row — the row the owner edits in the admin panel (Settings ->
Email templates). A saved body containing HTML is sent as the HTML
part (with a tag-stripped plain-text version alongside); a plain-text
body is sent as plain text only. The hard-coded designed HTML
(``app.email_html``) is only a fallback when no template row exists
for that type or the saved body is blank, so mail never goes out
empty — and it is never sent when an admin template exists.
"""

import asyncio

import pytest
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app import auth, mail
from app.models import Base, EmailTemplate
from test_auth import (  # noqa: F401
    db_write, env_client, insert_email_token, login, post, register,
    sign_in, user_id_for,
)


def test_body_looks_like_html():
    assert mail.body_looks_like_html("<p>Hi {name}</p>") is True
    assert mail.body_looks_like_html('<a href="https://example.com">go</a>') is True
    assert mail.body_looks_like_html("Hi {name}, your code is {code}.") is False
    assert mail.body_looks_like_html("5 < 10, so the code is short") is False
    assert mail.body_looks_like_html("") is False


def test_html_to_text():
    text = mail.html_to_text("<p>Hi Alice,</p><p>Your code is <b>123456</b></p>")
    assert "Hi Alice," in text
    assert "Your code is 123456" in text
    assert "<" not in text and ">" not in text
    assert mail.html_to_text("<p>Tom &amp; Jerry</p>") == "Tom & Jerry"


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


def _set_template(factory, key, subject, body):
    async def _run():
        async with factory() as db:
            row = await db.get(EmailTemplate, key)
            if row is None:
                db.add(EmailTemplate(key=key, subject=subject, body=body))
            else:
                row.subject = subject
                row.body = body
            await db.commit()

    asyncio.run(_run())


def _capture(monkeypatch):
    calls = []

    async def fake_send(to_email, subject, body, html_body=None, attachment=None,
                        *, email_settings=None, template_key=None):
        calls.append({"to": to_email, "subject": subject, "body": body,
                      "html": html_body, "attachment": attachment,
                      "template_key": template_key})
        return True

    monkeypatch.setattr("app.mail.send_mail", fake_send)
    return calls


def _send(factory, key, fallback_subject, fallback_body, html_body="<DESIGNED>",
          attachment=None, **values):
    async def _run():
        async with factory() as db:
            return await auth.send_template_email(
                db, key, "user@example.com", fallback_subject,
                fallback_body, html_body=html_body,
                attachment=attachment, **values)

    return asyncio.run(_run())


def test_admin_template_html_body_sent_as_html(tmpl_factory, monkeypatch):
    _set_template(tmpl_factory, "verify_otp", "Your code is {code}",
                  "<p>Hi {name},</p><p>Your code is <b>{code}</b></p>")
    calls = _capture(monkeypatch)
    sent = _send(tmpl_factory, "verify_otp", "Fallback subject", "Fallback {code}",
                 name="Alice", code="123456")
    assert sent is True
    assert len(calls) == 1
    assert calls[0]["subject"] == "Your code is 123456"
    assert calls[0]["html"] == "<p>Hi Alice,</p><p>Your code is <b>123456</b></p>"
    assert "Hi Alice," in calls[0]["body"]
    assert "Your code is 123456" in calls[0]["body"]
    assert "<" not in calls[0]["body"]
    # The hard-coded designed HTML is never sent when an admin template exists.
    assert "<DESIGNED>" not in (calls[0]["html"] or "")
    assert "#0a4aa6" not in (calls[0]["html"] or "")


def test_admin_template_plain_body_sent_as_text_only(tmpl_factory, monkeypatch):
    _set_template(tmpl_factory, "verify_otp", "Your code is {code}",
                  "Hi {name}, your code is {code}.")
    calls = _capture(monkeypatch)
    _send(tmpl_factory, "verify_otp", "Fallback subject", "Fallback {code}",
          name="Alice", code="123456")
    assert len(calls) == 1
    assert calls[0]["subject"] == "Your code is 123456"
    assert calls[0]["body"] == "Hi Alice, your code is 123456."
    assert calls[0]["html"] is None  # no designed HTML when a template exists


def test_admin_template_blank_subject_falls_back(tmpl_factory, monkeypatch):
    _set_template(tmpl_factory, "reset_otp", "", "Hi {name}, your code is {code}.")
    calls = _capture(monkeypatch)
    _send(tmpl_factory, "reset_otp",
          "Your password reset code — Quick IMG Convert", "Fallback {code}",
          name="Alice", code="12345678")
    assert len(calls) == 1
    assert calls[0]["subject"] == "Your password reset code — Quick IMG Convert"
    assert calls[0]["body"] == "Hi Alice, your code is 12345678."
    assert calls[0]["html"] is None


def test_no_template_row_sends_designed_html_fallback(tmpl_factory, monkeypatch):
    # No row at all for reset_otp: the fallback subject/body AND the
    # designed HTML are sent, so mail never goes out empty.
    calls = _capture(monkeypatch)
    _send(tmpl_factory, "reset_otp",
          "Your password reset code — Quick IMG Convert",
          "Hi {name}, your code is {code}.", name="Alice", code="12345678")
    assert len(calls) == 1
    assert calls[0]["subject"] == "Your password reset code — Quick IMG Convert"
    assert calls[0]["body"] == "Hi Alice, your code is 12345678."
    assert calls[0]["html"] == "<DESIGNED>"


def test_blank_template_body_sends_designed_html_fallback(tmpl_factory, monkeypatch):
    _set_template(tmpl_factory, "verify_otp", "Your code is {code}", "   ")
    calls = _capture(monkeypatch)
    _send(tmpl_factory, "verify_otp", "Fallback subject", "Fallback {code}",
          name="Alice", code="123456")
    assert len(calls) == 1
    assert calls[0]["subject"] == "Fallback subject"
    assert calls[0]["body"] == "Fallback 123456"
    assert calls[0]["html"] == "<DESIGNED>"


def test_payment_template_with_receipt_attachment(tmpl_factory, monkeypatch):
    _set_template(tmpl_factory, "payment_approved",
                  "Payment approved — receipt {receipt_no}",
                  "<p>Hi {name},</p><p>Your {plan} payment was approved.</p>")
    calls = _capture(monkeypatch)
    _send(tmpl_factory, "payment_approved", "Fallback subject", "Fallback body",
          attachment=("receipt-QIC-2026-000001.pdf", b"%PDF-fake"),
          name="Buyer", plan="Basic", reference="TXN-1",
          amount="PKR 1120", receipt_no="QIC-2026-000001")
    assert len(calls) == 1
    assert calls[0]["subject"] == "Payment approved — receipt QIC-2026-000001"
    assert "Your Basic payment was approved." in (calls[0]["html"] or "")
    assert calls[0]["attachment"] == ("receipt-QIC-2026-000001.pdf", b"%PDF-fake")


def test_past_due_template_plain(tmpl_factory, monkeypatch):
    _set_template(tmpl_factory, "past_due", "Payment failed — 7 days to fix it",
                  "Hi {name},\n\nYour {plan} subscription payment is past due.")
    calls = _capture(monkeypatch)
    _send(tmpl_factory, "past_due", "Fallback subject", "Fallback body",
          name="Buyer", plan="basic")
    assert len(calls) == 1
    assert calls[0]["subject"] == "Payment failed — 7 days to fix it"
    assert calls[0]["body"] == "Hi Buyer,\n\nYour basic subscription payment is past due."
    assert calls[0]["html"] is None


def test_issue_otp_uses_admin_template(env_client, monkeypatch):
    from sqlalchemy import select

    from app.deps import get_sessionmaker
    from app.models import User

    assert register(env_client).status_code == 200

    def _set_tpl(s):
        row = s.query(EmailTemplate).filter_by(key="verify_otp").one()
        row.subject = "Your code is {code}"
        row.body = "<p>Hi {name},</p><p>Your code is <b>{code}</b></p>"

    db_write(env_client.db_path, _set_tpl)
    calls = _capture(monkeypatch)

    async def _run():
        async with get_sessionmaker()() as db:
            user = (await db.execute(
                select(User).where(User.email == "alice@example.com"))).scalar_one()
            return await auth._issue_otp(db, user)

    code, sent = asyncio.run(_run())
    assert len(code) == 6 and code.isdigit()
    assert sent is True
    assert len(calls) == 1
    assert calls[0]["subject"] == f"Your code is {code}"
    assert f"<b>{code}</b>" in (calls[0]["html"] or "")
    assert "#0a4aa6" not in (calls[0]["html"] or "")  # no designed HTML


def test_welcome_email_sent_on_verification(env_client, monkeypatch):
    c = env_client
    assert register(c).status_code == 200
    user_id = user_id_for(c.db_path)
    insert_email_token(c.db_path, user_id, "verify", "welcome-token-1")
    calls = _capture(monkeypatch)
    r = post(c, "/v1/auth/verify-email", {"token": "welcome-token-1"})
    assert r.status_code == 200, r.text
    # Sign in after the verify to read /v1/me (register signs in no longer).
    assert login(c).status_code == 200
    assert c.get("/v1/me").json()["user"]["email_verified"] is True
    welcome = [call for call in calls
               if call["subject"] == "Welcome to Quick IMG Convert"]
    assert len(welcome) == 1
    assert "Hi Alice," in welcome[0]["body"]
    assert "25 free conversions" in welcome[0]["body"]
    assert welcome[0]["html"] is None  # seed welcome body is plain text


def test_email_change_notice_passes_old_email(env_client, monkeypatch):
    """The change-email notice goes to the OLD address and its sender
    passes {old_email}, so a saved template can say which address the
    account moved from and which it moved to."""
    c = env_client
    assert register(c).status_code == 200

    def _set_tpl(s):
        row = s.query(EmailTemplate).filter_by(key="email_change_notice").one()
        row.subject = "Your email address was changed"
        row.body = ("Hi {name}, your email address was changed from "
                    "{old_email} to {new_email}. This same email was also "
                    "sent to your old email address.")

    db_write(c.db_path, _set_tpl)
    sign_in(c)  # change-email verify needs the session for the /v1/me check
    user_id = user_id_for(c.db_path)
    insert_email_token(c.db_path, user_id, "change_email", "change-token-1",
                       new_email="alice.new@example.com")
    calls = _capture(monkeypatch)
    r = post(c, "/v1/auth/verify-email", {"token": "change-token-1"})
    assert r.status_code == 200, r.text
    assert c.get("/v1/me").json()["user"]["email"] == "alice.new@example.com"
    assert len(calls) == 1
    assert calls[0]["to"] == "alice@example.com"
    assert "alice@example.com" in calls[0]["body"]
    assert "alice.new@example.com" in calls[0]["body"]
