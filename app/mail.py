"""Transactional mail (v5 section 9): Resend HTTPS API, stdlib only.

Render's free tier blocks outbound SMTP ports (25/465/587) — proven by
a live admin SMTP test failing with "[Errno 101] Network is
unreachable" even with correct SMTP credentials — so the old smtplib
transport could never deliver from this service. Sending now goes
through Resend's HTTPS API (port 443) with stdlib urllib only, no new
dependency. Templates are rendered from the ``email_templates`` table
with ``{name} {plan} {reference} {amount} {reason} {date} {link}``
placeholders; the seed data supplies the default copy.
"""

from __future__ import annotations

import asyncio
import base64
import json
import urllib.error
import urllib.request

from .brand import BRAND_FROM_NAME
from .deps import get_settings

RESEND_API_URL = "https://api.resend.com/emails"
# Resend's sender that needs no domain verification; the owner sets
# RESEND_FROM to their own verified domain sender when ready.
DEFAULT_RESEND_FROM = "onboarding@resend.dev"


def render_template(subject: str, body: str, **values: object) -> tuple[str, str]:
    """Substitute ``{placeholder}`` values; unknown placeholders stay put."""
    mapping = {k: "" if v is None else str(v) for k, v in values.items()}

    class _SafeDict(dict):
        def __missing__(self, key):
            return "{" + key + "}"

    return subject.format_map(_SafeDict(mapping)), body.format_map(_SafeDict(mapping))


def _resend_from(settings) -> str:
    """Configured sender, falling back to Resend's onboarding sender."""
    return settings.resend_from or DEFAULT_RESEND_FROM


def send_mail_sync(to_email: str, subject: str, body: str, html_body: str | None = None,
                    attachment: tuple[str, bytes] | None = None) -> None:
    """Send one message via the Resend HTTPS API. Raises on failure
    (caller logs). The API key is never included in any error message."""
    settings = get_settings()
    api_key = settings.resend_api_key
    if not api_key:
        raise RuntimeError("Resend is not configured (RESEND_API_KEY is empty).")
    payload: dict = {
        "from": f"{BRAND_FROM_NAME} <{_resend_from(settings)}>",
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


async def send_mail(to_email: str, subject: str, body: str, html_body: str | None = None,
                    attachment: tuple[str, bytes] | None = None) -> bool:
    """Best-effort async send. Returns False (never raises) when mail is
    not configured or delivery fails, so auth flows are not blocked by
    a mail outage; the caller logs the failure."""
    settings = get_settings()
    if not settings.resend_api_key:
        return False
    try:
        await asyncio.to_thread(send_mail_sync, to_email, subject, body,
                                html_body, attachment)
        return True
    except Exception:
        return False


def mail_configured() -> bool:
    settings = get_settings()
    return bool(settings.resend_api_key)
