"""Regression tests for the 2026-12-05 register 500.

Root cause: commit 52af5f3 added a ``<style>`` block to the verify_otp
+ reset_otp templates (a :hover underline for "(click to copy)"). Its
CSS braces (``.otp-copy { color:#1e40af; ... }``) were parsed by
``str.format_map`` in ``app.mail.render_template`` as a replacement
field, raising ``ValueError: Invalid format specifier`` — and the
saved DB templates had been re-filled WITH that block, so every
register with a NEW email 500ed (POST /v1/auth/register).

The fix: (1) no <style> block in the OTP email HTML or the saved
template files (inline styles only); (2) ``render_template`` now
substitutes only bare ``{name}`` placeholders and leaves every other
brace untouched, so a template body carrying CSS braces can never
raise again; (3) register catches any OTP-mail failure and still
returns 200 with ``otp_sent=false`` (the user can use Resend OTP).
Owner order 2026-12-05 02:16: the "(click to copy)" hint itself is
removed entirely from the OTP emails (text + <style> block) — the
current templates carry neither. The tests below still feed the OLD
poisoned row (with the <style> block) to ``render_template`` on
purpose: a DB row saved before the re-fill must not crash anything.
"""

import asyncio

from test_auth import db_write, env_client, post, register  # noqa: F401

# The exact CSS that used to crash render_template, as it sat in the
# saved verify_otp template before the fix.
OLD_CSS_BRACES = ".otp-copy{color:#1e40af;text-decoration:none;}" \
    ".otp-copy:hover{text-decoration:underline;}"


def test_render_template_css_braces_do_not_raise():
    from app.mail import render_template

    subject, body = render_template(
        "Your code {code}",
        "<style>" + OLD_CSS_BRACES + "</style>"
        "<p>Hi {name}, your code is {code}.</p>"
        "<p>This code expires in {expiry_minutes} minutes.</p>"
        "<p>{unknown_placeholder} stays put.</p>",
        name="Alice", code="123456", expiry_minutes=10,
    )
    assert subject == "Your code 123456"
    # Known placeholders are substituted; the CSS braces survive
    # untouched; an unknown placeholder stays put verbatim.
    assert OLD_CSS_BRACES in body
    assert "<style>" + OLD_CSS_BRACES + "</style>" in body
    assert "your code is 123456" in body
    assert "expires in 10 minutes" in body
    assert "{unknown_placeholder}" in body


def test_render_template_plain_text_unchanged():
    from app.mail import render_template

    subject, body = render_template(
        "Hi {name}", "Your code is {code}. 5 < 10 and a } brace.",
        name="Bob", code="654321")
    assert subject == "Hi Bob"
    assert body == "Your code is 654321. 5 < 10 and a } brace."


def test_issue_otp_with_old_style_block_template_does_not_raise(env_client):
    # The saved DB template STILL carries the old <style> block until
    # it is re-filled from the fixed HTML files — _issue_otp must not
    # crash on it (it did before: ValueError -> register 500).
    from app import auth
    from app.deps import get_sessionmaker
    from app.models import EmailTemplate, User
    from sqlalchemy import select

    assert register(env_client).status_code == 200

    def _overwrite(s):
        row = s.query(EmailTemplate).filter_by(key="verify_otp").one()
        row.body = (
            "<style>" + OLD_CSS_BRACES + "</style>"
            "<p>Hi {name}, your code is {code}.</p>"
            "<p>(click to copy)</p>"
            "<p>This code expires in {expiry_minutes} minutes.</p>"
        )

    db_write(env_client.db_path, _overwrite)

    async def _run():
        async with get_sessionmaker()() as db:
            user = (await db.execute(
                select(User).where(User.email == "alice@example.com"))).scalar_one()
            return await auth._issue_otp(db, user)

    # No mail provider is configured in the harness, so sent is False —
    # but the call must NOT raise.
    code, sent = asyncio.run(_run())
    assert len(code) == 6 and code.isdigit()
    assert sent is False


def test_register_returns_200_when_otp_email_raises(env_client, monkeypatch):
    # Even a hard failure inside the OTP mail path must not 500
    # register: the account + OTP row are created and the response is
    # 200 with otp_sent=false, so the user can use Resend OTP.
    from app import auth

    async def _boom(*args, **kwargs):
        raise RuntimeError("simulated mail render failure")

    monkeypatch.setattr(auth, "send_template_email", _boom)
    r = register(env_client, email="bob@example.com")
    assert r.status_code == 200, r.text
    assert r.json()["otp_sent"] is False
    assert r.json()["user"]["email"] == "bob@example.com"

    def _count(s):
        from app.models import EmailOtp, User
        user = s.query(User).filter_by(email="bob@example.com").one()
        return s.query(EmailOtp).filter_by(
            user_id=user.id, purpose="verify").count()

    out = []
    db_write(env_client.db_path, lambda s: out.append(_count(s)))
    assert out[0] == 1  # the OTP row exists, so Resend OTP works
