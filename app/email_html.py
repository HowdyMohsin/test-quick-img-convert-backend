"""Designed transactional email HTML for the login OTP emails.

One shared shell for the two OTP emails (email verification code and
password reset code). The plain-text body still comes from the
``email_templates`` DB rows (admin-editable in the admin panel); this
HTML is built in code so the design stays identical for both emails.

Email-safe: table layout + inline styles only, no <style> block, no
external CSS, no web fonts. There used to be one small <style> block
in <head> carrying a :hover rule for the "(click to copy)" hint; it
was removed 2026-12-05 because the saved DB templates are rendered
with ``str.format_map``-style substitution and the CSS braces
(``.otp-copy { color:#1e40af; }``) were parsed as a format specifier
and 500ed register. The hint keeps its blue inline style; the hover
underline is dropped (it never worked reliably in email clients
anyway). No literal ``{`` or ``}`` may appear in a template body
again — see ``app.mail.render_template``. The top band is the login
page's blue gradient
(#0a4aa6 -> #1b78e6 -> #2b9bff) with the logo mark + "Quick IMG
Convert"; the code sits in a big centered box (large letter-spaced
digits, light blue background #eef2ff, dark blue text). The logo is
loaded from the site itself ({site_url}/logo-mark.svg) with the brand
name as text underneath, so the email still reads fine when images
are blocked.
"""

from __future__ import annotations

from .brand import BRAND_NAME, BRAND_SUPPORT_EMAIL, BRAND_TAGLINE

_GRADIENT = "linear-gradient(135deg, #0a4aa6 0%, #1b78e6 55%, #2b9bff 100%)"


def render_otp_email_html(*, title: str, heading: str, intro: str,
                          code: str, site_url: str,
                          expiry_minutes: int = 10) -> str:
    """Full HTML for one OTP email. ``code`` is the digits the user types.

    ``expiry_minutes`` is the admin-configured OTP expiry (default 10).
    The "(click to copy)" line under the code box is a visual affordance
    only: it has NO onclick / JavaScript / clipboard handler, because
    email clients strip JavaScript — the code itself stays plain
    selectable text the user can copy by hand.
    """
    site = site_url.rstrip("/")
    # letter-spacing adds space after the last digit too, which would
    # push the centered code left; the extra left padding compensates.
    return f"""<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title} &mdash; {BRAND_NAME}</title>
</head>
<body style="margin:0;padding:0;background-color:#f1f5f9;font-family:Arial,Helvetica,sans-serif;">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background-color:#f1f5f9;">
<tr><td align="center" style="padding:28px 16px;">
<table role="presentation" width="600" cellpadding="0" cellspacing="0" style="width:100%;max-width:600px;background-color:#ffffff;border-radius:14px;overflow:hidden;">
<tr><td align="center" style="background:{_GRADIENT};padding:30px 24px 26px;">
<img src="{site}/logo-mark.svg" alt="{BRAND_NAME}" width="48" height="48" style="display:block;border:0;border-radius:50%;background-color:#ffffff;padding:6px;">
<div style="color:#ffffff;font-size:22px;font-weight:700;line-height:28px;margin-top:14px;">{BRAND_NAME}</div>
<div style="color:#dbeafe;font-size:13px;line-height:18px;margin-top:6px;">{BRAND_TAGLINE}</div>
</td></tr>
<tr><td align="center" style="padding:32px 32px 8px;">
<div style="color:#0f172a;font-size:22px;font-weight:700;line-height:28px;">{heading}</div>
<p style="color:#64748b;font-size:15px;line-height:22px;margin:14px 0 0;">{intro}</p>
</td></tr>
<tr><td align="center" style="padding:20px 32px 8px;">
<div style="background-color:#eef2ff;border-radius:10px;padding:20px 16px 20px 28px;font-family:'Courier New',Courier,monospace;font-size:34px;font-weight:700;letter-spacing:12px;color:#1e40af;">{code}</div>
<p style="color:#1e40af;font-size:13px;line-height:19px;margin:12px 0 0;">(click to copy)</p>
<p style="color:#64748b;font-size:13px;line-height:19px;margin:16px 0 0;">This code expires in {expiry_minutes} minutes.</p>
</td></tr>
<tr><td align="center" style="padding:8px 32px 8px;">
<p style="color:#64748b;font-size:13px;line-height:19px;margin:0;">If you didn&rsquo;t ask for this, ignore this email.</p>
</td></tr>
<tr><td align="center" style="padding:16px 32px 32px;">
<table role="presentation" cellpadding="0" cellspacing="0" style="margin:0 auto;"><tr><td align="center" style="background-color:#4f46e5;border-radius:10px;">
<a href="{site}/" style="display:inline-block;padding:12px 28px;color:#ffffff;font-size:15px;font-weight:700;line-height:20px;text-decoration:none;">Start converting</a>
</td></tr></table>
</td></tr>
<tr><td align="center" style="border-top:1px solid #e2e8f0;padding:18px 24px;">
<p style="color:#94a3b8;font-size:12px;line-height:18px;margin:0;">{BRAND_NAME} &middot; <a href="mailto:{BRAND_SUPPORT_EMAIL}" style="color:#4f46e5;text-decoration:none;">{BRAND_SUPPORT_EMAIL}</a> &middot; <a href="{site}/privacy-policy" style="color:#4f46e5;text-decoration:none;">Privacy Policy</a></p>
</td></tr>
</table>
</td></tr>
</table>
</body>
</html>"""
