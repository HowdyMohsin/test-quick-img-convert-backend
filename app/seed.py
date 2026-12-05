"""Seed (v5 section 16): idempotent, real defaults only.

Inserts 3 plans + anonymous rules, 8 payment providers (ALL DISABLED
until configured), default ad slots, 5 popups + announcement, 10 email
templates and default site settings. Creates NO users, NO coupons and
NO demo data. Existing rows are never overwritten, so re-running seed
after an admin edits a value is safe — with one exception: limit keys
that do not exist yet on a row are added from the seeded defaults (a
new feature flag must reach plan rows that were created before it
existed). Values already present on a row, including an explicit
False an admin set, are never changed.
"""

from __future__ import annotations

from sqlalchemy.ext.asyncio import AsyncSession

from .models import (
    AdSlot,
    Announcement,
    Avatar,
    EmailTemplate,
    PaymentProvider,
    Plan,
    Popup,
    SiteSetting,
)

ANONYMOUS_LIMITS = {
    "daily": 5, "batch": 10, "img_mb": 200, "aud_mb": 100,
    "vid_mb": 500, "vid_min": 30, "parallel": 1, "priority": False, "ads": True,
    "editor": False,
    "gps_remover": False, "compare": False, "batch_rename": False, "target_size": False,
    "compress_toggle": False, "ai_data_remover": False,
}

PLANS = [
    {
        "id": "free", "name": "Free", "price_cents": 0, "price_yearly_cents": 0,
        "limits": {
            "daily": 25, "batch": 10, "img_mb": 200, "aud_mb": 100,
            "vid_mb": 500, "vid_min": 30, "parallel": 2, "priority": False, "ads": True,
            "editor": False,
            "gps_remover": False, "compare": False, "batch_rename": False, "target_size": False,
            "compress_toggle": False, "ai_data_remover": False,
        },
        "featured": 0, "sort": 1,
    },
    {
        "id": "basic", "name": "Basic", "price_cents": 400, "price_yearly_cents": 4000,
        "limits": {
            "daily": 100, "batch": 30, "img_mb": 500, "aud_mb": 250,
            "vid_mb": 1024, "vid_min": 60, "parallel": 3, "priority": False, "ads": False,
            "editor": True,
            "gps_remover": True, "compare": True, "batch_rename": True, "target_size": True,
            "compress_toggle": True, "ai_data_remover": True,
        },
        "featured": 1, "sort": 2,
    },
    {
        "id": "pro", "name": "Pro", "price_cents": 900, "price_yearly_cents": 9000,
        "limits": {
            "daily": 2000, "batch": 100, "img_mb": 2048, "aud_mb": 1024,
            "vid_mb": 4096, "vid_min": 120, "parallel": 6, "priority": True, "ads": False,
            "editor": True,
            "gps_remover": True, "compare": True, "batch_rename": True, "target_size": True,
            "compress_toggle": True, "ai_data_remover": True,
        },
        "featured": 0, "sort": 3,
    },
]

PROVIDERS = [
    ("manual_jazzcash", "JazzCash", "manual"),
    ("manual_easypaisa", "EasyPaisa", "manual"),
    ("manual_bank", "Bank Transfer", "manual"),
    ("manual_usdt", "USDT (TRC20)", "manual"),
    ("payoneer_link", "Payoneer", "link"),
    ("lemonsqueezy", "Lemon Squeezy", "auto"),
    ("paddle", "Paddle", "auto"),
    ("stripe", "Stripe", "auto"),
]

AD_SLOTS = [
    ("home_top", "Home — top", "home_top", "responsive", "all", True, 1),
    ("home_mid", "Home — middle", "home_mid", "responsive", "all", True, 2),
    ("home_bottom", "Home — bottom", "home_bottom", "responsive", "all", True, 3),
    ("pair_top", "Pair — below tool", "pair_top", "responsive", "all", True, 4),
    ("pair_mid", "Pair — middle", "pair_mid", "responsive", "all", True, 5),
    ("pair_bottom", "Pair — bottom", "pair_bottom", "responsive", "all", True, 6),
    ("mobile_anchor", "Mobile anchor", "mobile_anchor", "320x50", "mobile", False, 7),
    ("pair_sidebar", "Pair — sidebar", "pair_sidebar", "300x250", "all", True, 8),
]

POPUPS = [
    {
        "key": "limit_popup", "title": "Daily limit reached",
        "body": "You have used all your free conversions for today. Upgrade to keep converting without waiting.",
        "cta_text": "See plans", "cta_href": "/pricing",
        "frequency": "once per session", "pages": ["/", "/convert"],
    },
    {
        "key": "batch_popup", "title": "Need to convert more files at once?",
        "body": "Your plan allows a limited number of files per batch. Upgrade to convert up to 100 files in one go.",
        "cta_text": "See plans", "cta_href": "/pricing",
        "frequency": "once per session", "pages": ["/convert"],
    },
    {
        "key": "exit_popup", "title": "Before you go — go ad-free",
        "body": "Upgrade to Pro for unlimited-feeling conversions: 2,000 files a day, no ads, priority queue.",
        "cta_text": "See Pro", "cta_href": "/pricing",
        "frequency": "once per 7 days per visitor", "pages": ["/", "/pricing"],
    },
    {
        "key": "success_toast", "title": "Conversion complete",
        "body": "Enjoying Quick IMG Convert? Go ad-free with Pro.",
        "cta_text": "See Pro", "cta_href": "/pricing",
        "frequency": "once per session", "pages": ["/convert"],
    },
    {
        "key": "announce_bar", "title": "Announcement",
        "body": "Welcome to Quick IMG Convert — fast, free and private file conversion.",
        "cta_text": "", "cta_href": "",
        "frequency": "always while scheduled", "pages": ["/"],
    },
]

EMAIL_TEMPLATES = [
    ("welcome", "Welcome to Quick IMG Convert",
     "Hi {name},\n\nWelcome to Quick IMG Convert. Your account is ready — you get 25 free conversions every day.\n\nHappy converting!"),
    ("verify_email", "Verify your email — Quick IMG Convert",
     "Hi {name},\n\nPlease verify your email by opening this link:\n{link}\n\nThe link works for 24 hours."),
    ("verify_otp", "Your verification code — Quick IMG Convert",
     "Hi {name},\n\nYour verification code is: {code}\n\nIt expires in {expiry_minutes} minutes. If you did not ask for this code, ignore this email."),
    ("reset_password", "Reset your password — Quick IMG Convert",
     "Hi {name},\n\nReset your password by opening this link:\n{link}\n\nThe link works for 60 minutes."),
    ("reset_otp", "Your password reset code — Quick IMG Convert",
     "Hi {name},\n\nYour password reset code is: {code}\n\nIt expires in {expiry_minutes} minutes. If you did not ask for this code, ignore this email."),
    ("password_changed", "Your password was changed — Quick IMG Convert",
     "Hi {name},\n\nYour password was changed. All other devices were signed out.\n\nIf this was not you, contact support right away."),
    ("email_change_notice", "Your email address was changed — Quick IMG Convert",
     "Hi {name},\n\nThe email address on your account was changed to {new_email}.\n\nIf this was not you, contact support right away."),
    ("payment_submitted", "We received your payment — Quick IMG Convert",
     "Hi {name},\n\nWe received your payment for the {plan} plan (reference {reference}, amount {amount}). We will review it within 24 hours."),
    ("payment_approved", "Your payment was approved — Quick IMG Convert",
     "Hi {name},\n\nYour payment for the {plan} plan was approved (reference {reference}, amount {amount}). Your receipt is {receipt_no} and your plan is now active."),
    ("payment_rejected", "Your payment could not be approved — Quick IMG Convert",
     "Hi {name},\n\nYour payment for the {plan} plan (reference {reference}) could not be approved. Reason: {reason}\n\nPlease contact support if you need help."),
    ("past_due", "Your subscription payment is past due — Quick IMG Convert",
     "Hi {name},\n\nYour {plan} subscription payment is past due. Please update your payment details within 7 days to keep your plan."),
    ("subscription_ended", "Your subscription has ended — Quick IMG Convert",
     "Hi {name},\n\nYour {plan} subscription has ended. You are now on the Free plan. You can upgrade again any time."),
    ("test_email", "Test email — Quick IMG Convert",
     """<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Test email &mdash; Quick IMG Convert</title></head>
<body style="margin:0;padding:0;background-color:#f1f5f9;font-family:Arial,Helvetica,sans-serif;">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background-color:#f1f5f9;">
<tr><td align="center" style="padding:28px 16px;">
<table role="presentation" width="600" cellpadding="0" cellspacing="0" style="width:100%;max-width:600px;background-color:#ffffff;border-radius:14px;overflow:hidden;">
<tr><td align="center" style="background:linear-gradient(135deg, #0a4aa6 0%, #1b78e6 55%, #2b9bff 100%);padding:30px 24px 26px;">
<svg xmlns="http://www.w3.org/2000/svg" width="48" height="48" viewBox="0 0 40 40" style="display:block;border-radius:50%;background-color:#ffffff;padding:6px;" role="img" aria-label="Quick IMG Convert"><rect x="1" y="1" width="38" height="38" rx="10" fill="#4F46E5"/><path d="M22 6 L12 22 h6 L16 34 L28 17 h-6 z" fill="#fff"/></svg>
<div style="color:#ffffff;font-size:22px;font-weight:700;line-height:28px;margin-top:14px;">Quick IMG Convert</div>
<div style="color:#dbeafe;font-size:13px;line-height:18px;margin-top:6px;">Convert images, RAW, audio, video and PDF &mdash; fast, free and secure.</div>
</td></tr>
<tr><td align="center" style="padding:32px 32px 8px;">
<div style="color:#0f172a;font-size:22px;font-weight:700;line-height:28px;">Test email</div>
<p style="color:#64748b;font-size:15px;line-height:22px;margin:14px 0 0;">Hi {name}, this is a test email from Quick IMG Convert. If you received this, your email settings are working.</p>
</td></tr>
<tr><td align="center" style="padding:16px 32px 32px;">
<table role="presentation" cellpadding="0" cellspacing="0" style="margin:0 auto;"><tr><td align="center" style="background-color:#4f46e5;border-radius:10px;">
<a href="https://test-quick-img-convert-frontend.vercel.app/" style="display:inline-block;padding:12px 28px;color:#ffffff;font-size:15px;font-weight:700;line-height:20px;text-decoration:none;">Start converting</a>
</td></tr></table>
</td></tr>
<tr><td align="center" style="border-top:1px solid #e2e8f0;padding:18px 24px;">
<p style="color:#94a3b8;font-size:12px;line-height:18px;margin:0;">Quick IMG Convert &middot; <a href="mailto:support@quickimgconvert.com" style="color:#4f46e5;text-decoration:none;">support@quickimgconvert.com</a> &middot; <a href="https://test-quick-img-convert-frontend.vercel.app/privacy-policy" style="color:#4f46e5;text-decoration:none;">Privacy Policy</a></p>
</td></tr>
</table>
</td></tr>
</table>
</body>
</html>"""),
]

SITE_SETTINGS = {
    "site_name": "Quick IMG Convert",
    "tagline": "Convert images, RAW, audio, video and PDF — fast, free and private.",
    "support_email": "support@quickimgconvert.com",
    "pkr_per_usd": 280,
    "quota_timezone": "Asia/Karachi",
    "approval_window_hours": 24,
    "approval_window_text": "Manual payments are reviewed within 24 hours.",
    "maintenance_mode": False,
    "retention_hours": 24,
    # History retention in DAYS (owner order 2026-12-05 04:29): admin
    # setting, code default 1 day when unset. The live value (7) is set
    # manually in the database / admin panel — never in the code.
    "history_retention_days": 1,
    "anonymous_limits": ANONYMOUS_LIMITS,
    "consent_required": True,
    "cmp_configured": False,
}

# Default avatars (owner order 2026-12-05 04:28): illustrated FILE
# FORMATS, not people. Keys avatar-jpg ... avatar-heic, ordered by
# sort. The image files (1024x1024 PNG, 1:1) are uploaded through the
# admin later — seeded rows carry the /v1/avatars/{key}/image
# serve-route URL as a placeholder image_url. avatar-jpg is the
# default. Existing rows are never overwritten (an admin's uploaded
# image_url / label survives every redeploy).
AVATARS = [
    ("avatar-jpg", "JPG", 1),
    ("avatar-png", "PNG", 2),
    ("avatar-webp", "WEBP", 3),
    ("avatar-gif", "GIF", 4),
    ("avatar-pdf", "PDF", 5),
    ("avatar-svg", "SVG", 6),
    ("avatar-bmp", "BMP", 7),
    ("avatar-tiff", "TIFF", 8),
    ("avatar-avif", "AVIF", 9),
    ("avatar-heic", "HEIC", 10),
]


async def _insert_if_missing(db: AsyncSession, model, key, obj) -> None:
    existing = await db.get(model, key)
    if existing is None:
        db.add(obj)


async def seed(db: AsyncSession) -> dict[str, int]:
    """Insert all defaults that are missing. Returns counts inserted."""
    counts = {"plans": 0, "providers": 0, "ad_slots": 0, "popups": 0,
              "announcements": 0, "email_templates": 0, "site_settings": 0,
              "avatars": 0}
    for key, label, sort in AVATARS:
        if await db.get(Avatar, key) is None:
            db.add(Avatar(
                key=key, label=label,
                image_url=f"/v1/avatars/{key}/image",
                sort=sort, active=True, is_default=(key == "avatar-jpg"),
            ))
            counts["avatars"] += 1
    for p in PLANS:
        if await db.get(Plan, p["id"]) is None:
            db.add(Plan(**p))
            counts["plans"] += 1
    # Backfill limit keys that are missing on existing plan rows. A row
    # seeded before a flag existed (e.g. the four converter-feature
    # flags) has no such key in its stored limits JSON, so the admin
    # panel — which reads the raw row — shows the flag OFF even though
    # the code default is ON for Basic/Pro. Only ABSENT keys are added,
    # from the seeded defaults above; a value already on the row is
    # never overwritten, so an admin's explicit choice survives every
    # redeploy. Same in-place-update mechanism as the Stripe rename
    # below: no migration needed, the next deploy heals old databases.
    for p in PLANS:
        row = await db.get(Plan, p["id"])
        if row is not None and isinstance(row.limits, dict):
            missing = {k: v for k, v in p["limits"].items() if k not in row.limits}
            if missing:
                row.limits = {**row.limits, **missing}
    # The Stripe row used to be seeded as "stripe-reserved" (test mode
    # only now, key "stripe"). Rename the old row in place so existing
    # databases gain the usable row without a duplicate.
    old_stripe = await db.get(PaymentProvider, "stripe-reserved")
    if old_stripe is not None and await db.get(PaymentProvider, "stripe") is None:
        old_stripe.key = "stripe"
        old_stripe.label = "Stripe"
    for idx, (key, label, flow) in enumerate(PROVIDERS):
        if await db.get(PaymentProvider, key) is None:
            db.add(PaymentProvider(key=key, label=label, flow=flow, enabled=False, sort=idx))
            counts["providers"] += 1
    for key, label, placement, size, device, enabled, sort in AD_SLOTS:
        if await db.get(AdSlot, key) is None:
            db.add(AdSlot(key=key, label=label, placement=placement, size=size,
                          device=device, enabled=enabled, network="custom", sort=sort))
            counts["ad_slots"] += 1
    for pop in POPUPS:
        if await db.get(Popup, pop["key"]) is None:
            db.add(Popup(**pop))
            counts["popups"] += 1
    existing_ann = (await db.execute(
        __import__("sqlalchemy").select(Announcement))).scalars().all()
    if not existing_ann:
        db.add(Announcement(
            text="Welcome to Quick IMG Convert — fast, free and private file conversion.",
            enabled=False,
        ))
        counts["announcements"] += 1
    for key, subject, body in EMAIL_TEMPLATES:
        row = await db.get(EmailTemplate, key)
        if row is None:
            db.add(EmailTemplate(key=key, subject=subject, body=body))
            counts["email_templates"] += 1
        elif key == "test_email" and "logo-mark.svg" in (row.body or ""):
            # The test_email seed now carries the logo as inline SVG
            # (email clients block the external logo file). Heal a row
            # seeded before that change so the live default template
            # shows the logo. A body the admin already edited to
            # something else is never overwritten — seed() runs on
            # every deploy, so an admin's explicit choice must survive
            # redeploys, like every other backfill in this function.
            row.body = body
    for key, value in SITE_SETTINGS.items():
        if await db.get(SiteSetting, key) is None:
            db.add(SiteSetting(key=key, value=value))
            counts["site_settings"] += 1
    # Same backfill for the anonymous limits setting: a row seeded
    # before a flag existed lacks the key, so anonymous visitors would
    # show the flag from the code default only. Absent keys are added
    # from ANONYMOUS_LIMITS; present values are never overwritten. The
    # value may be the plain limits dict (seeded shape) or wrapped in
    # {"limits": {...}} (both shapes are accepted at read time).
    anon = await db.get(SiteSetting, "anonymous_limits")
    if anon is not None and isinstance(anon.value, dict):
        wrapped = isinstance(anon.value.get("limits"), dict)
        inner = anon.value["limits"] if wrapped else anon.value
        missing = {k: v for k, v in ANONYMOUS_LIMITS.items() if k not in inner}
        if missing:
            if wrapped:
                anon.value = {**anon.value, "limits": {**inner, **missing}}
            else:
                anon.value = {**anon.value, **missing}
    await db.commit()
    return counts
