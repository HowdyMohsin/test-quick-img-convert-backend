"""Transactional mail (v5 section 9): SMTP + Resend, settings from the
admin panel (database), stdlib only.

Email settings live ONLY in the ``site_settings`` table, entered by
the owner in the admin panel (Settings → Email). There are NO
environment variables for email: the owner deleted the Render SMTP
variables, and mail never reads SMTP_* or RESEND_* from the
environment.

Transport: ONE provider is active at a time (owner order). The
``email_provider`` admin setting ("smtp" | "resend", default "smtp")
selects it; mail goes through that provider ONLY — there is no
fallback. If the active provider is not configured (Resend without a
key, SMTP without a host), the send fails best-effort (False), it does
NOT fall back to the other transport. Resend uses its HTTPS API (port
443 — the one channel Render's free tier does not block); SMTP uses
the admin-panel settings (STARTTLS on 587).

All sending is synchronous, executed in a thread (via
``asyncio.to_thread``) so the async API never blocks. Templates are
rendered from the ``email_templates`` table with ``{name} {plan}
{reference} {amount} {reason} {date} {link} {code}`` placeholders; the
seed data supplies the default copy. The row the owner saves in the
admin panel IS the email that goes out: when its body contains HTML
it is sent as the HTML part (with a tag-stripped plain-text version
alongside); a plain-text body is sent as plain text only. The
hard-coded designed HTML (``app.email_html``) is only a fallback for
a missing or blank template row, so mail never goes out empty.

Callers pass the settings explicitly (``email_settings=...``, loaded
with :func:`load_email_settings` from a DB session they already have),
so there is no global cache and no stale-config risk: the admin panel
saves settings, and the very next send uses them.
"""

from __future__ import annotations

import asyncio
import base64
import html as _html
import json
import logging
import re
import smtplib
import urllib.error
import urllib.request
from email.message import EmailMessage

from .brand import BRAND_FROM_NAME

log = logging.getLogger(__name__)

RESEND_API_URL = "https://api.resend.com/emails"
# Resend (behind Cloudflare) rejects API calls with a 403 error code 1010
# when the request carries no valid User-Agent, so direct urllib calls
# must send a product agent instead of urllib's Python-urllib default.
RESEND_USER_AGENT = "Quick-IMG-Convert/1.0"
# Resend's sender that needs no domain verification; the owner sets
# resend_from to their own verified domain sender when ready.
DEFAULT_RESEND_FROM = "onboarding@resend.dev"

# Every email setting key stored in the site_settings table.
EMAIL_SETTING_KEYS = (
    "smtp_host", "smtp_port", "smtp_user", "smtp_password",
    "smtp_from", "smtp_use_tls", "resend_api_key", "resend_from",
    "email_provider",
)

EMAIL_PROVIDERS = ("smtp", "resend")
DEFAULT_EMAIL_PROVIDER = "smtp"


_PLACEHOLDER_RE = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")


def render_template(subject: str, body: str, **values: object) -> tuple[str, str]:
    """Substitute ``{placeholder}`` values; unknown placeholders stay put.

    Only bare ``{name}`` placeholders are substituted — every other
    brace is left untouched. Template bodies are admin-editable and
    may legitimately contain literal braces (e.g. a CSS rule such as
    ``.otp-copy { color:#1e40af; }``); the old ``str.format_map``
    implementation parsed those as replacement fields and raised
    ``ValueError: Invalid format specifier`` — which 500ed register
    (2026-12-05) because the saved verify_otp template carried a
    ``<style>`` block. This must never raise for brace content again.
    """
    mapping = {k: "" if v is None else str(v) for k, v in values.items()}

    def _sub(text: str) -> str:
        return _PLACEHOLDER_RE.sub(
            lambda m: mapping.get(m.group(1), m.group(0)), text or "")

    return _sub(subject), _sub(body)


_HTML_TAG_RE = re.compile(r"<[a-zA-Z][^>]*>")


def body_looks_like_html(body: str) -> bool:
    """True when the body contains an HTML tag (``<p>``, ``<div>``,
    ``<a href=...>`` ...). A stray ``<`` in plain text (``5 < 10``) does
    not count — a tag must start with a letter right after ``<``."""
    return bool(_HTML_TAG_RE.search(body or ""))


def html_to_text(html: str) -> str:
    """Plain-text rendering of a small HTML body: ``<br>`` and block
    closes become newlines, remaining tags are stripped and entities
    unescaped, so the plain-text part of a multipart email stays
    readable when the admin's template body is HTML."""
    text = re.sub(r"(?i)<br\s*/?>", "\n", html or "")
    text = re.sub(r"(?i)</(p|div|li|tr|h[1-6]|blockquote|section|table)>", "\n", text)
    text = re.sub(r"<[^>]+>", "", text)
    text = _html.unescape(text)
    lines, blanks = [], 0
    for line in text.splitlines():
        line = line.strip()
        if line == "":
            blanks += 1
            if blanks <= 2:
                lines.append(line)
        else:
            blanks = 0
            lines.append(line)
    return "\n".join(lines).strip()


async def load_email_settings(db) -> dict:
    """Read the admin-panel email settings from the settings table.

    Missing keys come back as None (resend_from defaults to
    DEFAULT_RESEND_FROM); the port is coerced to int, smtp_use_tls
    defaults to True, and email_provider defaults to "smtp" (any other
    stored value is treated as "smtp" — the admin PATCH only ever
    stores "smtp" or "resend"). Never raises for a bad stored value.
    Old smtp_* rows stored before the 909a69c cleanup are reused as-is.
    """
    from .models import SiteSetting

    settings: dict = {}
    for key in EMAIL_SETTING_KEYS:
        row = await db.get(SiteSetting, key)
        settings[key] = None if row is None else row.value
    try:
        settings["smtp_port"] = int(settings.get("smtp_port") or 587)
    except (TypeError, ValueError):
        settings["smtp_port"] = 587
    if settings.get("smtp_use_tls") is None:
        settings["smtp_use_tls"] = True
    else:
        settings["smtp_use_tls"] = bool(settings["smtp_use_tls"])
    if not (settings.get("resend_from") or "").strip():
        settings["resend_from"] = DEFAULT_RESEND_FROM
    provider = (settings.get("email_provider") or "").strip().lower() \
        if isinstance(settings.get("email_provider"), str) \
        else DEFAULT_EMAIL_PROVIDER
    settings["email_provider"] = (
        provider if provider in EMAIL_PROVIDERS else DEFAULT_EMAIL_PROVIDER)
    return settings


def mail_via(email_settings: dict | None) -> str | None:
    """Which transport these settings select: "resend", "smtp", or None.

    ONLY the active provider (email_provider, default "smtp") is ever
    used — a set Resend key does not make mail go via Resend while
    SMTP is active, and vice versa. None means the active provider is
    not configured (Resend without a key, SMTP without host/from)."""
    if not email_settings:
        return None
    provider = (email_settings.get("email_provider") or "smtp")
    if isinstance(provider, str):
        provider = provider.strip().lower()
    if provider not in EMAIL_PROVIDERS:
        provider = "smtp"
    if provider == "resend":
        return "resend" if (email_settings.get("resend_api_key") or "").strip() else None
    if ((email_settings.get("smtp_host") or "").strip()
            and (email_settings.get("smtp_from") or "").strip()):
        return "smtp"
    return None


def mail_configured(email_settings: dict | None = None) -> bool:
    """True when the given settings can send via the ACTIVE provider."""
    return mail_via(email_settings) is not None


def _send_via_resend(settings: dict, to_email: str, subject: str, body: str,
                     html_body: str | None,
                     attachment: tuple[str, bytes] | None) -> None:
    """One message via the Resend HTTPS API. Raises on failure (caller
    logs). The API key is never included in any error message."""
    api_key = (settings.get("resend_api_key") or "").strip()
    if not api_key:
        raise RuntimeError("Resend is not configured (no API key in the admin panel).")
    payload: dict = {
        "from": f"{BRAND_FROM_NAME} <{settings.get('resend_from') or DEFAULT_RESEND_FROM}>",
        "to": [to_email],
        "subject": subject,
        "text": body,
    }
    if html_body:
        payload["html"] = html_body
    if attachment is not None:
        filename, data = attachment
        payload["attachments"] = [{
            "filename": filename,
            "content": base64.b64encode(data).decode("ascii"),
        }]
    req = urllib.request.Request(
        RESEND_API_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "User-Agent": RESEND_USER_AGENT,
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            resp.read()
    except urllib.error.HTTPError as exc:
        detail = ""
        try:
            detail = exc.read().decode("utf-8", "replace")[:300]
        except Exception:
            pass
        raise RuntimeError(f"Resend send failed (HTTP {exc.code}): {detail}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Resend send failed: {exc.reason}") from exc


def _send_via_smtp(settings: dict, to_email: str, subject: str, body: str,
                   html_body: str | None,
                   attachment: tuple[str, bytes] | None) -> None:
    """One message with smtplib. Raises on SMTP failure (caller logs)."""
    host = (settings.get("smtp_host") or "").strip()
    port = settings.get("smtp_port") or 587
    if not host:
        raise RuntimeError("SMTP is not configured (no host in the admin panel).")
    msg = EmailMessage()
    msg["From"] = f"{BRAND_FROM_NAME} <{settings.get('smtp_from') or ''}>"
    msg["To"] = to_email
    msg["Subject"] = subject
    msg.set_content(body)
    if html_body:
        msg.add_alternative(html_body, subtype="html")
    if attachment is not None:
        filename, data = attachment
        msg.add_attachment(data, maintype="application", subtype="pdf",
                           filename=filename)
    if port == 465:
        server: smtplib.SMTP = smtplib.SMTP_SSL(host, port, timeout=20)
    else:
        server = smtplib.SMTP(host, port, timeout=20)
    try:
        server.ehlo()
        if port == 587 and settings.get("smtp_use_tls", True):
            server.starttls()
            server.ehlo()
        if settings.get("smtp_user"):
            server.login(settings["smtp_user"], settings.get("smtp_password") or "")
        server.send_message(msg)
    finally:
        try:
            server.quit()
        except Exception:
            pass


def send_mail_sync(to_email: str, subject: str, body: str, html_body: str | None = None,
                   attachment: tuple[str, bytes] | None = None, *,
                   email_settings: dict | None = None) -> None:
    """Send one message via the ACTIVE provider only (email_provider).
    Raises on failure or when the active provider is not configured
    (caller logs). There is no fallback to the other provider."""
    via = mail_via(email_settings)
    if via == "resend":
        _send_via_resend(email_settings or {}, to_email, subject, body,
                         html_body, attachment)
    elif via == "smtp":
        _send_via_smtp(email_settings or {}, to_email, subject, body,
                       html_body, attachment)
    else:
        raise RuntimeError(
            "Email is not configured (add SMTP details or a Resend API key "
            "in the admin panel).")


async def send_mail(to_email: str, subject: str, body: str, html_body: str | None = None,
                   attachment: tuple[str, bytes] | None = None, *,
                   email_settings: dict | None = None,
                   template_key: str | None = None) -> bool:
    """Best-effort async send. Returns False (never raises) when mail is
    not configured or delivery fails, so auth flows are not blocked by
    a mail outage; the caller logs the failure.

    Every failure is logged here at ERROR level with the full detail
    (provider, recipient, template key, provider error text and
    traceback) so a failed send can be diagnosed from the server
    (Render) logs alone — the user-facing message stays generic.
    Only the error is logged: never a credential, the subject or the
    body (a subject can carry an OTP code)."""
    via = mail_via(email_settings)
    if via is None:
        log.error(
            "email send failed: email is not configured "
            "(no active provider) to=%s template=%s",
            to_email, template_key or "-")
        return False
    try:
        await asyncio.to_thread(send_mail_sync, to_email, subject, body,
                                html_body, attachment,
                                email_settings=email_settings)
        return True
    except Exception as exc:
        log.error(
            "email send failed via=%s to=%s template=%s: %s",
            via, to_email, template_key or "-", exc, exc_info=True)
        return False
