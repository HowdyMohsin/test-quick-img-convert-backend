"""First-party authentication (v5 section 8). Own system, own database.

Flows: register, login, logout, Google OIDC, forgot/reset password,
verify email (+ resend), change password, change email, session list /
revoke, all behind the ``qic_session`` cookie (random 256-bit token,
only its SHA-256 hash stored) and a CSRF token bound to the session.

Account states: active / banned (403 ``account_banned`` with the
reason on login, the account page and every API call) / deleted.
Banning revokes all sessions.
"""

from __future__ import annotations

import logging
import secrets
import unicodedata
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import delete, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from . import email_html, mail, passwords
from .deps import (
    ensure_aware,
    SESSION_BROWSER_HOURS,
    SESSION_ABSOLUTE_DAYS,
    SESSION_COOKIE,
    SESSION_SLIDING_DAYS,
    api_error,
    client_ip,
    csrf_token_for,
    get_current_session,
    get_current_user,
    get_db,
    get_session_and_user,
    get_settings,
    hash_session_token,
    new_session_token,
    parse_user_agent,
    require_csrf,
)
from .models import (
    AuthIdentity, EmailOtp, EmailToken, Job, Notification, PaymentRequest,
    Session, SiteSetting, Subscription, User,
)
from .pipeline import get_default_store, reassign_owner
from .quotas import device_owner_key, get_or_create_device_id, user_owner_key
from .rate_limit import (
    ip_key,
    login_locked,
    rate_limit_or_429,
    record_auth_attempt,
)
from .security import hash_email, mask_ip

log = logging.getLogger(__name__)

router = APIRouter(prefix="/v1/auth", tags=["auth"])

GENERIC_LOGIN_ERROR = "Email or password is incorrect."


# ---------------------------------------------------------------- helpers

def normalize_email(email: str) -> str:
    return unicodedata.normalize("NFC", email or "").strip().lower()


def _now() -> datetime:
    return datetime.now(timezone.utc)


# ---------------------------------------------------------------- "no unverified" rule
# Owner order 2026-12-05: there is NO "unverified" user state — a user
# is only a real user once verified; if not verified, they are NOT a
# user. The user row IS created at register (the EmailOtp rows need
# the FK, and the OTP flow needs a row to attach to), but it is only
# a pending row until verify-otp marks it verified: it never blocks
# a new registration with the same email, it never appears in the
# admin user list, and it is cleaned up if it stays unverified.
# No pending-registration table, no worker/cron — the cleanup below
# runs lazily on register/login. Window: 24 hours.
UNVERIFIED_CLEANUP_HOURS = 24


async def _delete_unverified_user(db: AsyncSession, user: User) -> None:
    """Delete one unverified (not-a-user) row and everything that
    references it, so PostgreSQL accepts the user-row delete (the
    user-id FKs have no cascade). That is the auth artifacts
    (EmailOtp, EmailToken, sessions, auth identities), the welcome
    notification register itself created, and — for the same reason —
    subscriptions and payment requests, which an unverified row
    should never have but would block the delete if it did. Job rows
    keep their history but lose the user link (``user_id`` is
    nullable); uploads are keyed by ``owner_key`` (no FK) and are
    left alone. Does NOT commit — the caller commits."""
    for model in (EmailOtp, EmailToken, Session, Notification,
                  AuthIdentity, Subscription, PaymentRequest):
        await db.execute(delete(model).where(model.user_id == user.id))
    await db.execute(
        update(Job).where(Job.user_id == user.id).values(user_id=None))
    await db.delete(user)


async def cleanup_stale_unverified_users(db: AsyncSession) -> int:
    """Lazy cleanup: delete unverified users older than
    ``UNVERIFIED_CLEANUP_HOURS`` (24h) with their auth artifacts.
    One row that cannot be deleted (e.g. an unexpected FK left over)
    is skipped and logged — it must never break the register/login
    that triggered the cleanup. Returns how many rows were removed."""
    cutoff = _now() - timedelta(hours=UNVERIFIED_CLEANUP_HOURS)
    result = await db.execute(
        select(User).where(
            User.email_verified_at.is_(None),
            User.created_at < cutoff,
            User.deleted_at.is_(None),
        )
    )
    removed = 0
    for user in result.scalars().all():
        try:
            await _delete_unverified_user(db, user)
            removed += 1
        except Exception:
            log.warning(
                "cleanup: could not delete stale unverified user %s; "
                "leaving the row in place", user.email, exc_info=True)
    if removed:
        await db.commit()
        log.info("cleanup: removed %d stale unverified user(s) older "
                 "than %dh", removed, UNVERIFIED_CLEANUP_HOURS)
    return removed


async def get_template(db: AsyncSession, key: str) -> tuple[str, str] | None:
    from .models import EmailTemplate

    row = await db.get(EmailTemplate, key)
    if row is None:
        return None
    return row.subject, row.body


async def send_template_email(
    db: AsyncSession, key: str, to_email: str, fallback_subject: str,
    fallback_body: str, html_body: str | None = None,
    attachment: tuple[str, bytes] | None = None, **values: object,
) -> bool:
    """Send one templated email from the ADMIN-saved template.

    The template (subject + body) comes from the ``email_templates``
    DB row the owner edits in the admin panel (Settings -> Email
    templates); placeholders (``{code}`` ``{name}`` ``{plan}``
    ``{reference}`` ``{amount}`` ``{reason}`` ``{date}`` ``{link}``
    ...) are replaced. When the saved body contains HTML it is sent
    as the HTML part (with a tag-stripped plain-text version
    alongside); a plain-text saved body is sent as plain text only.
    The hard-coded designed HTML (``html_body``, built by the caller
    from ``app.email_html``) is ONLY the fallback: it is sent when no
    template row exists for ``key`` or the saved body is blank, so
    mail never goes out empty — and it is never sent when an admin
    template exists. A blank saved subject falls back to
    ``fallback_subject``. An ``attachment`` (e.g. the receipt PDF)
    rides along with whichever body is sent.

    NEVER raises (2026-12-05, B1): a render failure used to 500 the
    caller — the render happened here with no try/except, while only
    the *send* was best-effort — and several callers send mail AFTER
    ``db.commit()``, so the user saw an error although the change had
    already happened. Any failure (template lookup, render, settings
    load, send) is logged (no secrets: never the subject or body —
    a subject can carry an OTP code) and returns False, so every
    caller keeps working."""
    try:
        tpl = await get_template(db, key)
        site_url = get_settings().site_url.rstrip("/")
        if tpl is not None and (tpl[1] or "").strip():
            raw_subject, raw_body = tpl
            subject = raw_subject if (raw_subject or "").strip() else fallback_subject
            subject, body = mail.render_template(subject, raw_body, **values)
            body = body.replace("{site_url}", site_url)
            if mail.body_looks_like_html(body):
                html_body = body
                body = mail.html_to_text(body)
            else:
                html_body = None
        else:
            subject, body = mail.render_template(fallback_subject, fallback_body, **values)
            body = body.replace("{site_url}", site_url)
            # html_body stays as the caller passed it: the designed-HTML
            # fallback, used only because no admin template is saved.
        # Email settings come from the admin panel (DB), never the
        # environment — load them here so every OTP/notice email uses the
        # settings the owner just saved.
        email_settings = await mail.load_email_settings(db)
        return await mail.send_mail(to_email, subject, body, html_body=html_body,
                                    attachment=attachment,
                                    email_settings=email_settings,
                                    template_key=key)
    except Exception:
        # Never let a mail failure (render included) break the caller.
        log.exception("send_template_email failed for template=%s to=%s",
                      key, to_email)
        return False


async def add_notification(
    db: AsyncSession, user_id: str, kind: str, title: str,
    body: str = "", href: str | None = None,
) -> None:
    db.add(Notification(user_id=user_id, kind=kind, title=title, body=body, href=href))
    await db.commit()


async def create_email_token(
    db: AsyncSession, user: User, kind: str, minutes: int,
    new_email: str | None = None,
) -> str:
    token = passwords.random_token()
    db.add(EmailToken(
        user_id=user.id,
        kind=kind,
        token_hash=passwords.hash_token(token),
        new_email=new_email,
        expires_at=_now() + timedelta(minutes=minutes),
    ))
    await db.commit()
    return token


async def find_email_token(db: AsyncSession, token: str, kind: str) -> EmailToken | None:
    result = await db.execute(
        select(EmailToken).where(
            EmailToken.token_hash == passwords.hash_token(token),
            EmailToken.kind == kind,
        )
    )
    return result.scalar_one_or_none()


async def revoke_all_sessions(db: AsyncSession, user_id: str, except_id: str | None = None) -> None:
    result = await db.execute(
        select(Session).where(Session.user_id == user_id, Session.revoked_at.is_(None))
    )
    for s in result.scalars().all():
        if except_id is not None and s.id == except_id:
            continue
        s.revoked_at = _now()
    await db.commit()


async def create_session(
    db: AsyncSession, user: User, request: Request, remember: bool,
) -> tuple[str, Session]:
    token = new_session_token()
    now = _now()
    if remember:
        expires = now + timedelta(days=SESSION_SLIDING_DAYS)
    else:
        expires = now + timedelta(hours=SESSION_BROWSER_HOURS)
    device, _browser = parse_user_agent(request)
    session = Session(
        user_id=user.id,
        token_hash=hash_session_token(token),
        csrf_secret=secrets.token_hex(32),
        ip=client_ip(request),
        user_agent=request.headers.get("user-agent", ""),
        remember=remember,
        expires_at=expires,
        last_seen_at=now,
    )
    db.add(session)
    await db.commit()
    return token, session


def _adopt_device_uploads(request: Request, user: User) -> None:
    """Move this browser's recent guest uploads/jobs to the just-signed-in user.

    A guest's files belong to the device key (``device:<id>`` from the
    signed ``qic_device`` cookie); after sign-in the owner key becomes
    ``user:<id>``, so converting a guest upload would fail with "This
    upload belongs to someone else." Adopting the rows at sign-in keeps
    the upload working. Best-effort: a failure here must never break
    sign-in — the user can always re-upload, but the common case
    (upload as guest, then sign in to convert) must keep working.

    Bounded by ``reassign_owner``: only rows created within the last
    60 minutes move, and a job moves only with its upload — a stale
    device-owned job from an earlier anonymous session never lands in
    a fresh account's history.
    """
    try:
        device_id, is_new = get_or_create_device_id(request)
        if is_new:
            return  # no device cookie yet — nothing was uploaded as guest
        store = getattr(request.app.state, "pipeline_store", None) or get_default_store()
        moved = reassign_owner(store, device_owner_key(device_id), user_owner_key(user.id), user_id=user.id)
        if moved:
            log.info("adopted %d guest records for user %s", moved, user.id)
    except Exception:  # noqa: BLE001 - adoption must never break sign-in
        log.warning("adopting guest uploads failed", exc_info=True)


def set_session_cookie(response: Response, token: str | None, remember: bool) -> None:
    settings = get_settings()
    if token is None:
        response.delete_cookie(SESSION_COOKIE, path="/")
        return
    kwargs: dict = {
        "key": SESSION_COOKIE,
        "value": token,
        "httponly": True,
        "secure": settings.is_https,
        "samesite": "lax",
        "path": "/",
    }
    if remember:
        kwargs["max_age"] = SESSION_SLIDING_DAYS * 86400
    response.set_cookie(**kwargs)


def _verification_link(token: str) -> str:
    return f"{get_settings().site_url.rstrip('/')}/verify-email?token={token}"


async def _send_verification(db: AsyncSession, user: User) -> None:
    token = await create_email_token(db, user, "verify", 24 * 60)
    await send_template_email(
        db, "verify_email", user.email,
        "Verify your email — Quick IMG Convert",
        "Hi {name},\n\nPlease verify your email by opening this link:\n{link}\n\n"
        "The link works for 24 hours.",
        name=user.display_name or "there", link=_verification_link(token),
    )


# ---------------------------------------------------------------- email OTP
# Verification codes (the register flow sends the OTP code only — no
# verification link on register, owner order 2026-12-05) and reset
# codes. The lengths are FIXED (owner order 2026-12-05): verification
# codes are 6 digits, reset codes are 8 digits — never env vars,
# never admin settings. The expiry is an admin setting
# (otp_expiry_minutes, default 10, valid range 1-60), shared by both
# code types. Only the SHA-256 hash is stored; one active code
# per user; 5 failed attempts voids the code. Sending
# is best-effort (mail.send_mail returns False without SMTP) and never
# breaks registration — the caller reports otp_sent so the UI knows.
OTP_MAX_ATTEMPTS = 5
OTP_RESEND_COOLDOWN_SECONDS = 60
OTP_VERIFICATION_LENGTH = 6
OTP_RESET_LENGTH = 8
OTP_EXPIRY_MIN = 1
OTP_EXPIRY_MAX = 60
OTP_EXPIRY_MINUTES_DEFAULT = 10


def _otp_code(length: int) -> str:
    """A digits-only code of exactly ``length`` digits (0-9)."""
    return f"{secrets.randbelow(10 ** length):0{length}d}"


async def otp_expiry_minutes(db: AsyncSession) -> int:
    """Effective OTP expiry in minutes: the stored admin setting, or
    the default 10 when unset, unreadable or out of range (the admin
    PATCH rejects out-of-range values, so this is only a safety net)."""
    row = await db.get(SiteSetting, "otp_expiry_minutes")
    if row is None or row.value is None:
        return OTP_EXPIRY_MINUTES_DEFAULT
    try:
        n = int(row.value)
    except (TypeError, ValueError):
        return OTP_EXPIRY_MINUTES_DEFAULT
    return n if OTP_EXPIRY_MIN <= n <= OTP_EXPIRY_MAX else OTP_EXPIRY_MINUTES_DEFAULT


async def _active_otp(db: AsyncSession, user: User, purpose: str = "verify") -> EmailOtp | None:
    result = await db.execute(
        select(EmailOtp).where(
            EmailOtp.user_id == user.id,
            EmailOtp.purpose == purpose,
            EmailOtp.used_at.is_(None),
        ).order_by(EmailOtp.created_at.desc())
    )
    return result.scalars().first()


async def _issue_otp(db: AsyncSession, user: User,
                     length: int | None = None) -> tuple[str, bool]:
    """Create a fresh code (invalidating any earlier unused one) and
    email it. Returns (code, sent). ``length`` is the fixed
    verification length (6); callers pass the value they already read so
    the code they report matches the code that was emailed."""
    old = await db.execute(
        select(EmailOtp).where(
            EmailOtp.user_id == user.id,
            EmailOtp.purpose == "verify",
            EmailOtp.used_at.is_(None),
        )
    )
    for row in old.scalars().all():
        row.used_at = _now()
    if length is None:
        length = OTP_VERIFICATION_LENGTH
    code = _otp_code(length)
    expiry = await otp_expiry_minutes(db)
    db.add(EmailOtp(
        user_id=user.id,
        purpose="verify",
        code_hash=passwords.hash_token(code),
        expires_at=_now() + timedelta(minutes=expiry),
    ))
    await db.commit()
    sent = await send_template_email(
        db, "verify_otp", user.email,
        "Your verification code — Quick IMG Convert",
        "Hi {name},\n\nYour verification code is: {code}\n\n"
        f"It expires in {expiry} minutes. If you did not ask for this, ignore this email.",
        html_body=email_html.render_otp_email_html(
            title="Verify your email", heading="Verify your email",
            intro="Use the code below to verify your email address.",
            code=code, site_url=get_settings().site_url,
            expiry_minutes=expiry,
        ),
        name=user.display_name or "there", code=code,
        expiry_minutes=expiry,
    )
    return code, sent


async def _issue_reset_otp(db: AsyncSession, user: User,
                           length: int | None = None) -> tuple[str, bool]:
    """Mint a password-reset code (purpose "reset"), store only its
    SHA-256 hash, and email it to the user (the admin-saved template;
    the designed HTML is only the fallback when no template is saved).
    Issuing a new code invalidates any earlier unused reset
    code for the user. The code is NEVER returned to the caller — the
    only way to get it is the email. Returns (code, sent); sending is
    best-effort (mail.send_mail returns False without SMTP) and never
    raises. ``length`` is the fixed reset length (8, see _issue_otp)."""
    old = await db.execute(
        select(EmailOtp).where(
            EmailOtp.user_id == user.id,
            EmailOtp.purpose == "reset",
            EmailOtp.used_at.is_(None),
        )
    )
    for row in old.scalars().all():
        row.used_at = _now()
    if length is None:
        length = OTP_RESET_LENGTH
    code = _otp_code(length)
    expiry = await otp_expiry_minutes(db)
    db.add(EmailOtp(
        user_id=user.id,
        purpose="reset",
        code_hash=passwords.hash_token(code),
        expires_at=_now() + timedelta(minutes=expiry),
    ))
    await db.commit()
    sent = await send_template_email(
        db, "reset_otp", user.email,
        "Your password reset code — Quick IMG Convert",
        "Hi {name},\n\nYour password reset code is: {code}\n\n"
        f"It expires in {expiry} minutes. If you did not ask for this, ignore this email.",
        html_body=email_html.render_otp_email_html(
            title="Reset your password", heading="Reset your password",
            intro="Use the code below to reset your password.",
            code=code, site_url=get_settings().site_url,
            expiry_minutes=expiry,
        ),
        name=user.display_name or "there", code=code,
        expiry_minutes=expiry,
    )
    return code, sent


def _device_browser(user_agent: str) -> tuple[str, str]:
    """Best-effort (device, browser) labels from a stored User-Agent."""
    ua_low = user_agent.lower()
    if "iphone" in ua_low:
        device = "iPhone"
    elif "ipad" in ua_low:
        device = "iPad"
    elif "android" in ua_low:
        device = "Android device"
    elif "macintosh" in ua_low or "mac os" in ua_low:
        device = "Mac"
    elif "windows" in ua_low:
        device = "Windows PC"
    elif "linux" in ua_low:
        device = "Linux PC"
    else:
        device = "Unknown device"
    if "edg/" in ua_low:
        browser = "Edge"
    elif "chrome/" in ua_low:
        browser = "Chrome"
    elif "firefox/" in ua_low:
        browser = "Firefox"
    elif "safari/" in ua_low and "chrome" not in ua_low:
        browser = "Safari"
    else:
        browser = "Unknown browser"
    return device, browser


# ---------------------------------------------------------------- schemas

class RegisterBody(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    email: str = Field(min_length=3, max_length=255)
    password: str
    terms_accepted: bool = False
    remember_me: bool = False


class LoginBody(BaseModel):
    email: str
    password: str
    remember_me: bool = False


class GoogleBody(BaseModel):
    id_token: str
    remember_me: bool = False


class ForgotBody(BaseModel):
    email: str


class ResetBody(BaseModel):
    token: str
    password: str


class VerifyBody(BaseModel):
    token: str


class ChangePasswordBody(BaseModel):
    current_password: str
    new_password: str


class ChangeEmailBody(BaseModel):
    password: str
    new_email: str


class DeleteMeBody(BaseModel):
    password: str | None = None
    confirmation: str = ""


# ---------------------------------------------------------------- CSRF

@router.get("/csrf")
async def get_csrf(request: Request, db: AsyncSession = Depends(get_db)):
    """Return a CSRF token bound to the session (or, when signed out,
    to an anonymous secret cookie)."""
    session, _user = await get_session_and_user(request, db)
    if session is not None:
        return {"csrf_token": csrf_token_for(session.csrf_secret)}
    from fastapi.responses import JSONResponse

    secret = request.cookies.get("qic_csrf_secret", "")
    if not secret:
        secret = secrets.token_hex(16)
    resp = JSONResponse({"csrf_token": csrf_token_for(secret)})
    settings = get_settings()
    resp.set_cookie(
        "qic_csrf_secret", secret, httponly=True, secure=settings.is_https,
        samesite="lax", path="/", max_age=86400,
    )
    return resp


# ---------------------------------------------------------------- register

@router.post("/register")
async def register(
    body: RegisterBody, request: Request, response: Response,
    db: AsyncSession = Depends(get_db),
):
    session, _ = await get_session_and_user(request, db)
    require_csrf(request, session)
    rate_limit_or_429(ip_key(request, "register"), 5, 3600, "registration")
    ip = client_ip(request)
    email = normalize_email(body.email)
    if not body.terms_accepted:
        raise api_error(400, "terms_required",
                        "Please accept the Terms and Privacy Policy to create an account.",
                        "Tick the checkbox for the Terms and Privacy Policy.")
    pw_error = passwords.validate_password(body.password)
    if pw_error:
        await record_auth_attempt(db, "register", email, ip, False)
        raise api_error(400, "weak_password", pw_error, "Choose a stronger password.")
    # Lazy cleanup first (24h window): stale unverified rows go
    # before the lookup below, so they can never block a register.
    await cleanup_stale_unverified_users(db)
    existing = await db.execute(select(User).where(User.email == email))
    existing_user = existing.scalar_one_or_none()
    if existing_user is not None:
        if existing_user.email_verified_at is not None:
            await record_auth_attempt(db, "register", email, ip, False)
            raise api_error(409, "email_taken",
                            "An account with this email already exists.",
                            "Sign in instead, or reset your password.")
        # An UNVERIFIED row is not a user: delete it (and its OTP /
        # token rows) and create a fresh row below. This also fixes
        # the 409-after-500: a register that failed midway left an
        # unverified row that used to block every retry.
        try:
            await _delete_unverified_user(db, existing_user)
            await db.commit()
        except Exception:
            await db.rollback()
            log.warning(
                "register: could not remove unverified row for %s; "
                "keeping the 409", email, exc_info=True)
            await record_auth_attempt(db, "register", email, ip, False)
            raise api_error(409, "email_taken",
                            "An account with this email already exists.",
                            "Sign in instead, or reset your password.") from None
    user = User(
        email=email,
        display_name=body.name.strip(),
        password_hash=passwords.hash_password(body.password),
        plan="free",
    )
    db.add(user)
    await db.commit()
    await record_auth_attempt(db, "register", email, ip, True)
    # NO session at register (owner rule 2026-12-05: the user is not a
    # user until verified). No session cookie is set and guest uploads
    # are NOT adopted here — sign-in happens at POST /v1/auth/verify-otp,
    # which creates the session and adopts the uploads. (remember_me
    # is therefore honoured at verify-otp, not here.)
    await add_notification(
        db, user.id, "welcome",
        "Welcome to Quick IMG Convert",
        "Your account is ready. You get 25 free conversions every day.",
        href="/account",
    )
    # Email verification is ON in the code (owner order 2026-12-04):
    # the OTP code email is the only verification mail sent on
    # register — the account is created via OTP only (owner order
    # 2026-12-05: no verification link on register). The frontend
    # shows the OTP screen after registration; the account is usable
    # once the code is verified (and login blocks unverified accounts
    # until then). code_length is the fixed verification length (6),
    # so the frontend renders the right number of input boxes.
    code_length = OTP_VERIFICATION_LENGTH
    otp_sent = False
    if get_settings().require_email_verification:
        # An email failure must NEVER 500 register (2026-12-05: a
        # template render error in _issue_otp turned every register
        # into a 500). The account and the OTP row are already
        # created; if the mail fails the user just uses Resend OTP.
        try:
            _otp_code, otp_sent = await _issue_otp(db, user, code_length)
        except Exception:
            log.exception(
                "register: OTP email failed for %s; account created, "
                "user can use Resend OTP", email)
            otp_sent = False
    return {
        "user": _public_user(user),
        "email_verified": False,
        "otp_sent": otp_sent,
        "code_length": code_length,
        "require_email_verification": get_settings().require_email_verification,
        "message": "Account created. Check your inbox to verify your email.",
    }


def _public_user(user: User) -> dict:
    return {
        "id": user.id,
        "email": user.email,
        "display_name": user.display_name,
        "plan": user.plan,
        "plan_id": user.plan,
        "email_verified": user.email_verified_at is not None,
        "email_verified_at": user.email_verified_at.isoformat() if user.email_verified_at else None,
        "banned": user.banned,
        "created_at": user.created_at.isoformat() if user.created_at else None,
    }


# ---------------------------------------------------------------- login/logout

@router.post("/login")
async def login(
    body: LoginBody, request: Request, response: Response,
    db: AsyncSession = Depends(get_db),
):
    session, _ = await get_session_and_user(request, db)
    require_csrf(request, session)
    ip = client_ip(request)
    email = normalize_email(body.email)
    rate_limit_or_429(ip_key(request, "login"), 10, 900, "login")
    locked = await login_locked(db, email, ip)
    if locked is not None:
        raise api_error(429, "login_locked",
                        f"Too many failed sign-in attempts. Try again in {locked} seconds.",
                        f"Wait {locked} seconds and try again.")
    # Lazy cleanup (24h window) runs BEFORE the lookup, so a stale
    # unverified row can never be the row this login then acts on.
    await cleanup_stale_unverified_users(db)
    result = await db.execute(select(User).where(User.email == email))
    user = result.scalar_one_or_none()
    ok = False
    if user is not None and user.deleted_at is None:
        ok = passwords.verify_password(user.password_hash, body.password)
    if not ok:
        await record_auth_attempt(db, "login", email, ip, False)
        raise api_error(401, "invalid_credentials", GENERIC_LOGIN_ERROR,
                        "Check your email and password and try again.")
    if user.banned:
        await record_auth_attempt(db, "login", email, ip, False)
        raise api_error(403, "account_banned",
                        f"Your account is banned. {user.ban_reason or ''}".strip(),
                        "Contact support if you think this is a mistake.")
    await record_auth_attempt(db, "login", email, ip, True)
    # Email verification is ON (owner order 2026-12-04, option A): an
    # unverified account cannot sign in. The password was correct, so
    # no session is created — instead a fresh code is emailed and the
    # frontend shows the OTP screen for this email; after POST
    # /v1/auth/verify-otp succeeds the user is signed in. code_length
    # is the fixed verification length (6), so the frontend renders
    # the right number of input boxes.
    if get_settings().require_email_verification and user.email_verified_at is None:
        length = OTP_VERIFICATION_LENGTH
        await _issue_otp(db, user, length)
        raise api_error(403, "email_not_verified",
                        f"Please verify your email first. We sent a {length}-digit code to your email.",
                        f"Enter the {length}-digit code from your email.",
                        extra={"code_length": length})
    if passwords.needs_rehash(user.password_hash):
        user.password_hash = passwords.hash_password(body.password)
    user.last_login_at = _now()
    await db.commit()
    token, _sess = await create_session(db, user, request, body.remember_me)
    set_session_cookie(response, token, body.remember_me)
    _adopt_device_uploads(request, user)
    return {"user": _public_user(user), "message": "Signed in."}


@router.post("/logout")
async def logout(
    request: Request, response: Response, db: AsyncSession = Depends(get_db),
):
    session, _ = await get_session_and_user(request, db)
    require_csrf(request, session)
    if session is not None:
        session.revoked_at = _now()
        await db.commit()
    set_session_cookie(response, None, False)
    return {"message": "Signed out."}


# ---------------------------------------------------------------- Google OIDC

@router.post("/google")
async def google_signin(
    body: GoogleBody, request: Request, response: Response,
    db: AsyncSession = Depends(get_db),
):
    session, _ = await get_session_and_user(request, db)
    require_csrf(request, session)
    settings = get_settings()
    if not settings.google_client_id:
        raise api_error(503, "google_not_configured",
                        "Sign in with Google is not set up yet.",
                        "Use email and password instead.")
    try:
        from google.auth.transport import requests as google_requests
        from google.oauth2 import id_token as google_id_token

        info = google_id_token.verify_oauth2_token(
            body.id_token, google_requests.Request(), settings.google_client_id
        )
    except Exception:
        raise api_error(401, "invalid_google_token",
                        "Google could not verify this sign-in. Please try again.",
                        "Try signing in with Google again, or use email and password.")
    if info.get("iss") not in ("https://accounts.google.com", "accounts.google.com"):
        raise api_error(401, "invalid_google_token",
                        "Google could not verify this sign-in. Please try again.",
                        "Try signing in again.")
    if not info.get("email_verified"):
        raise api_error(401, "google_email_unverified",
                        "Your Google email address is not verified.",
                        "Verify your email with Google first.")
    email = normalize_email(info.get("email", ""))
    subject = str(info.get("sub", ""))
    if not email or not subject:
        raise api_error(401, "invalid_google_token",
                        "Google did not return an email address.",
                        "Try signing in again.")
    result = await db.execute(
        select(AuthIdentity).where(
            AuthIdentity.provider == "google", AuthIdentity.subject == subject
        )
    )
    identity = result.scalar_one_or_none()
    user: User | None = None
    if identity is not None:
        user = await db.get(User, identity.user_id)
    if user is None:
        result = await db.execute(select(User).where(User.email == email))
        user = result.scalar_one_or_none()
    is_new = False
    if user is None:
        user = User(
            email=email,
            display_name=str(info.get("name") or email.split("@")[0]),
            password_hash=None,
            plan="free",
            email_verified_at=_now(),
        )
        db.add(user)
        await db.commit()
        is_new = True
    if identity is None:
        db.add(AuthIdentity(user_id=user.id, provider="google", subject=subject, email=email))
        await db.commit()
    if user.email_verified_at is None:
        user.email_verified_at = _now()
        await db.commit()
    if user.banned:
        raise api_error(403, "account_banned",
                        f"Your account is banned. {user.ban_reason or ''}".strip(),
                        "Contact support if you think this is a mistake.")
    if is_new:
        await add_notification(
            db, user.id, "welcome", "Welcome to Quick IMG Convert",
            "Your account is ready. You get 25 free conversions every day.",
            href="/account",
        )
    token, _sess = await create_session(db, user, request, body.remember_me)
    set_session_cookie(response, token, body.remember_me)
    _adopt_device_uploads(request, user)
    return {"user": _public_user(user), "message": "Signed in with Google."}


# ---------------------------------------------------------------- forgot / reset

@router.post("/forgot-password")
async def forgot_password(
    body: ForgotBody, request: Request, db: AsyncSession = Depends(get_db),
):
    """Forgot password (owner order 2026-12-04 — real email OTP): the
    reset code is emailed to the user (the admin-saved template; the
    designed HTML is only the fallback when no template is saved) and
    is NEVER returned in the response. Unknown / deleted / Google-only
    emails get 400 ``account_not_found`` so the frontend knows not to
    advance; banned accounts get 403. Per-email hourly rate limits
    still apply. code_length is the configured reset length, so the
    frontend renders the right number of input boxes."""
    session, _ = await get_session_and_user(request, db)
    require_csrf(request, session)
    ip = client_ip(request)
    email = normalize_email(body.email)
    rate_limit_or_429(ip_key(request, "forgot"), 5, 3600, "password reset")
    rate_limit_or_429(f"forgot:email:{hash_email(email)}", 3, 3600, "password reset")
    result = await db.execute(select(User).where(User.email == email))
    user = result.scalar_one_or_none()
    if user is None or user.deleted_at is not None or user.password_hash is None:
        raise api_error(400, "account_not_found",
                        "No account found for this email.",
                        "Check the email address, or create an account.")
    if user.banned:
        raise api_error(403, "account_banned",
                        f"Your account is banned. {user.ban_reason or ''}".strip(),
                        "Contact support if you think this is a mistake.")
    length = OTP_RESET_LENGTH
    expiry = await otp_expiry_minutes(db)
    _code, sent = await _issue_reset_otp(db, user, length)
    return {
        "ok": True,
        "email_sent": sent,
        "code_length": length,
        "message": f"We sent a {length}-digit code to your email. It expires in {expiry} minutes.",
    }


@router.post("/reset-password")
async def reset_password(
    body: ResetBody, request: Request, db: AsyncSession = Depends(get_db),
):
    session, _ = await get_session_and_user(request, db)
    require_csrf(request, session)
    pw_error = passwords.validate_password(body.password)
    if pw_error:
        raise api_error(400, "weak_password", pw_error, "Choose a stronger password.")
    record = await find_email_token(db, body.token, "reset")
    if record is None or record.used_at is not None or (ensure_aware(record.expires_at) or _now()) <= _now():
        raise api_error(400, "invalid_token",
                        "This reset link is invalid or has expired.",
                        "Request a new reset code.")
    user = await db.get(User, record.user_id)
    if user is None or user.deleted_at is not None:
        raise api_error(400, "invalid_token",
                        "This reset link is invalid or has expired.",
                        "Request a new reset code.")
    record.used_at = _now()
    user.password_hash = passwords.hash_password(body.password)
    await db.commit()
    await revoke_all_sessions(db, user.id)
    await send_template_email(
        db, "password_changed", user.email,
        "Your password was changed — Quick IMG Convert",
        "Hi {name},\n\nYour password was changed. All other devices were signed out.\n\n"
        "If this was not you, contact support right away.",
        name=user.display_name or "there",
    )
    return {"message": "Your password has been reset. Please sign in."}


# ---------------------------------------------------------------- verify email

@router.post("/verify-email")
async def verify_email(
    body: VerifyBody, request: Request, db: AsyncSession = Depends(get_db),
):
    session, _ = await get_session_and_user(request, db)
    require_csrf(request, session)
    for kind in ("verify", "change_email"):
        record = await find_email_token(db, body.token, kind)
        if record is None or record.used_at is not None or (ensure_aware(record.expires_at) or _now()) <= _now():
            continue
        user = await db.get(User, record.user_id)
        if user is None or user.deleted_at is not None:
            continue
        record.used_at = _now()
        if kind == "change_email" and record.new_email:
            old_email = user.email
            user.email = normalize_email(record.new_email)
            user.email_verified_at = _now()
            await db.commit()
            await send_template_email(
                db, "email_change_notice", old_email,
                "Your email address was changed — Quick IMG Convert",
                "Hi {name},\n\nThe email address on your account was changed to {new_email}.\n\n"
                "If this was not you, contact support right away.",
                name=user.display_name or "there", new_email=user.email,
                old_email=old_email,
            )
            return {"message": "Your email address has been changed."}
        user.email_verified_at = _now()
        await db.commit()
        # Welcome email (owner order: every email type uses its
        # admin-saved template): sent once when the email is verified —
        # the account is ready at this point. Best-effort, like the
        # other sends here; a mail failure never blocks verification.
        await send_template_email(
            db, "welcome", user.email,
            "Welcome to Quick IMG Convert",
            "Hi {name},\n\nWelcome to Quick IMG Convert. Your account is ready — you get 25 free conversions every day.\n\nHappy converting!",
            name=user.display_name or "there",
        )
        return {"message": "Your email is verified."}
    raise api_error(400, "invalid_token",
                    "This verification link is invalid or has expired.",
                    "Request a new verification email.")


@router.post("/resend-verification")
async def resend_verification(
    request: Request, db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
):
    session, _ = await get_session_and_user(request, db)
    require_csrf(request, session)
    rate_limit_or_429(f"resend:{user.id}", 3, 3600, "verification email")
    # Email verification is ON (owner order 2026-12-04): a fresh
    # verification link email is sent (60-second cooldown below).
    recent = await db.execute(
        select(EmailToken).where(
            EmailToken.user_id == user.id,
            EmailToken.kind == "verify",
            EmailToken.created_at >= _now() - timedelta(seconds=60),
        )
    )
    if recent.scalar_one_or_none() is not None:
        raise api_error(429, "resend_cooldown",
                        "Please wait 60 seconds before requesting another verification email.",
                        "Wait a minute and try again.")
    await _send_verification(db, user)
    return {"message": "Verification email sent.",
            "code_length": OTP_VERIFICATION_LENGTH}


class VerifyOtpBody(BaseModel):
    email: str = Field(min_length=3, max_length=255)
    code: str = Field(min_length=1, max_length=12)
    remember_me: bool = False


class VerifyResetOtpBody(BaseModel):
    email: str = Field(min_length=3, max_length=255)
    code: str = Field(min_length=1, max_length=12)


class ResendOtpBody(BaseModel):
    email: str = Field(min_length=3, max_length=255)


@router.post("/verify-otp")
async def verify_otp(
    body: VerifyOtpBody, request: Request, response: Response,
    db: AsyncSession = Depends(get_db),
):
    """Verify the email code. On success the email is marked verified
    (same as the verification link) AND the user is signed in: a
    session is created, the ``qic_session`` cookie is set (honouring
    ``remember_me``), and the user is returned — this is the step that
    lets a login blocked by ``email_not_verified`` through. Wrong /
    expired / exhausted codes return a clear 400, never a 500. The
    code length is the fixed verification length (6)."""
    session, _ = await get_session_and_user(request, db)
    require_csrf(request, session)
    rate_limit_or_429(ip_key(request, "verify-otp"), 10, 900, "verification code")
    email = normalize_email(body.email)
    code = (body.code or "").strip()
    user = (await db.execute(select(User).where(User.email == email))).scalar_one_or_none()
    if user is None or user.deleted_at is not None:
        raise api_error(400, "invalid_code",
                        "No verification code is active for this email. Request a new code.",
                        "Request a new code and try again.")
    if user.banned:
        raise api_error(403, "account_banned",
                        f"Your account is banned. {user.ban_reason or ''}".strip(),
                        "Contact support if you think this is a mistake.")
    length = OTP_VERIFICATION_LENGTH
    if len(code) != length or not code.isdigit():
        raise api_error(400, "invalid_code",
                        f"Enter the {length}-digit code we sent to your email.",
                        f"Check the email and enter all {length} digits.")
    record = await _active_otp(db, user)
    if record is None:
        raise api_error(400, "invalid_code",
                        "No verification code is active for this email. Request a new code.",
                        "Request a new code and try again.")
    if record.attempts >= OTP_MAX_ATTEMPTS:
        record.used_at = _now()
        await db.commit()
        raise api_error(400, "too_many_attempts",
                        "Too many wrong attempts. This code is void — request a new one.",
                        "Request a new code.")
    if (ensure_aware(record.expires_at) or _now()) <= _now():
        record.used_at = _now()
        await db.commit()
        raise api_error(400, "expired_code",
                        "This code has expired. Request a new one.",
                        "Request a new code.")
    if not passwords.constant_time_equal(passwords.hash_token(code), record.code_hash):
        record.attempts += 1
        await db.commit()
        raise api_error(400, "invalid_code",
                        "That code is not correct. Check the email and try again.",
                        "Check the email and try again.")
    record.used_at = _now()
    # The welcome email is sent ONLY on the first verification: the
    # link-verify endpoint can only fire once because its token is
    # single-use; the OTP code path has no such token, so the guard
    # here is "was not already verified before this call" — a second
    # verify-otp with another live code must not send a second welcome.
    # Best-effort via send_template_email (never raises), so mail can
    # never 500 the verify.
    was_verified = user.email_verified_at is not None
    user.email_verified_at = _now()
    await db.commit()
    token, _sess = await create_session(db, user, request, body.remember_me)
    set_session_cookie(response, token, body.remember_me)
    _adopt_device_uploads(request, user)
    if not was_verified:
        await send_template_email(
            db, "welcome", user.email,
            "Welcome to Quick IMG Convert",
            "Hi {name},\n\nWelcome to Quick IMG Convert. Your account is ready — you get 25 free conversions every day.\n\nHappy converting!",
            name=user.display_name or "there",
        )
    return {"ok": True, "message": "Your email is verified.",
            "user": _public_user(user)}


@router.post("/verify-reset-otp")
async def verify_reset_otp(
    body: VerifyResetOtpBody, request: Request, db: AsyncSession = Depends(get_db),
):
    """Verify the reset code issued by POST /v1/auth/forgot-password
    (sent to the user by email). On success the code is consumed and a
    60-minute reset token is issued for POST /v1/auth/reset-password.
    Error shapes mirror verify-otp (invalid_code / expired_code /
    too_many_attempts). The code length is the fixed reset length (8)."""
    session, _ = await get_session_and_user(request, db)
    require_csrf(request, session)
    rate_limit_or_429(ip_key(request, "verify-reset-otp"), 10, 900, "verification code")
    email = normalize_email(body.email)
    code = (body.code or "").strip()
    user = (await db.execute(select(User).where(User.email == email))).scalar_one_or_none()
    if user is None or user.deleted_at is not None:
        raise api_error(400, "invalid_code",
                        "No reset code is active for this email. Request a new code.",
                        "Request a new code and try again.")
    if user.banned:
        raise api_error(403, "account_banned",
                        f"Your account is banned. {user.ban_reason or ''}".strip(),
                        "Contact support if you think this is a mistake.")
    length = OTP_RESET_LENGTH
    if len(code) != length or not code.isdigit():
        raise api_error(400, "invalid_code",
                        f"Enter the {length}-digit code we sent to your email.",
                        f"Enter all {length} digits.")
    record = await _active_otp(db, user, purpose="reset")
    if record is None:
        raise api_error(400, "invalid_code",
                        "No reset code is active for this email. Request a new code.",
                        "Request a new code and try again.")
    if record.attempts >= OTP_MAX_ATTEMPTS:
        record.used_at = _now()
        await db.commit()
        raise api_error(400, "too_many_attempts",
                        "Too many wrong attempts. This code is void — request a new one.",
                        "Request a new code.")
    if (ensure_aware(record.expires_at) or _now()) <= _now():
        record.used_at = _now()
        await db.commit()
        raise api_error(400, "expired_code",
                        "This code has expired. Request a new one.",
                        "Request a new code.")
    if not passwords.constant_time_equal(passwords.hash_token(code), record.code_hash):
        record.attempts += 1
        await db.commit()
        raise api_error(400, "invalid_code",
                        "That code is not correct. Check the code and try again.",
                        "Check the code and try again.")
    record.used_at = _now()
    token = await create_email_token(db, user, "reset", 60)
    return {"ok": True, "reset_token": token}


@router.post("/resend-otp")
async def resend_otp(
    body: ResendOtpBody, request: Request, db: AsyncSession = Depends(get_db),
):
    """Issue a fresh code (invalidates the previous one). 60-second
    server-side cooldown: too soon returns 429 with retry_after."""
    from fastapi import HTTPException

    session, _ = await get_session_and_user(request, db)
    require_csrf(request, session)
    rate_limit_or_429(ip_key(request, "resend-otp"), 5, 3600, "verification code")
    email = normalize_email(body.email)
    length = OTP_VERIFICATION_LENGTH
    user = (await db.execute(select(User).where(User.email == email))).scalar_one_or_none()
    if user is None or user.deleted_at is not None:
        # Do not reveal whether the email has an account.
        return {"ok": True, "code_length": length,
                "message": "If that email has an account, a new code was sent."}
    if user.email_verified_at is not None:
        return {"ok": True, "code_length": length,
                "message": "Your email is already verified."}
    recent = await db.execute(
        select(EmailOtp).where(
            EmailOtp.user_id == user.id,
            EmailOtp.purpose == "verify",
            EmailOtp.created_at >= _now() - timedelta(seconds=OTP_RESEND_COOLDOWN_SECONDS),
        ).order_by(EmailOtp.created_at.desc())
    )
    last = recent.scalars().first()
    if last is not None:
        elapsed = (_now() - (ensure_aware(last.created_at) or _now())).total_seconds()
        wait = max(1, OTP_RESEND_COOLDOWN_SECONDS - int(elapsed))
        raise HTTPException(status_code=429, detail={
            "error": {"code": "resend_cooldown",
                      "message": f"Please wait {wait} seconds before requesting another code.",
                      "hint": "Wait a minute and try again."},
            "retry_after": wait,
        })
    # Email verification is ON (owner order 2026-12-04): a fresh code
    # is emailed (60-second cooldown above); the success shape is the
    # same whether or not mail was delivered.
    await _issue_otp(db, user, length)
    return {"ok": True, "code_length": length,
            "message": "A new verification code was sent."}


# ---------------------------------------------------------------- change password/email

@router.post("/change-password")
async def change_password(
    body: ChangePasswordBody, request: Request, db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
):
    session, _ = await get_session_and_user(request, db)
    require_csrf(request, session)
    if not passwords.verify_password(user.password_hash, body.current_password):
        raise api_error(401, "invalid_credentials",
                        "Your current password is incorrect.",
                        "Check your current password and try again.")
    pw_error = passwords.validate_password(body.new_password)
    if pw_error:
        raise api_error(400, "weak_password", pw_error, "Choose a stronger password.")
    user.password_hash = passwords.hash_password(body.new_password)
    await db.commit()
    await revoke_all_sessions(db, user.id, except_id=session.id if session else None)
    await send_template_email(
        db, "password_changed", user.email,
        "Your password was changed — Quick IMG Convert",
        "Hi {name},\n\nYour password was changed. All other devices were signed out.\n\n"
        "If this was not you, contact support right away.",
        name=user.display_name or "there",
    )
    return {"message": "Your password has been changed."}


@router.post("/change-email")
async def change_email(
    body: ChangeEmailBody, request: Request, db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
):
    session, _ = await get_session_and_user(request, db)
    require_csrf(request, session)
    if not passwords.verify_password(user.password_hash, body.password):
        raise api_error(401, "invalid_credentials",
                        "Your password is incorrect.",
                        "Check your password and try again.")
    new_email = normalize_email(body.new_email)
    if new_email == user.email:
        raise api_error(400, "same_email",
                        "That is already your email address.",
                        "Enter a different email address.")
    existing = await db.execute(select(User).where(User.email == new_email))
    if existing.scalar_one_or_none() is not None:
        raise api_error(409, "email_taken",
                        "An account with this email already exists.",
                        "Choose a different email address.")
    # Email verification is ON in the code (owner order 2026-12-04):
    # the new email is verified first — a link is sent to it and the
    # address only swaps when the link is clicked (POST
    # /v1/auth/verify-email with kind "change_email").
    token = await create_email_token(db, user, "change_email", 24 * 60, new_email=new_email)
    await send_template_email(
        db, "verify_email", new_email,
        "Verify your new email — Quick IMG Convert",
        "Hi {name},\n\nPlease verify your new email address by opening this link:\n{link}\n\n"
        "The link works for 24 hours.",
        name=user.display_name or "there", link=_verification_link(token),
    )
    return {"message": "We sent a verification link to your new email address."}


# ---------------------------------------------------------------- sessions

@router.get("/sessions")
async def list_sessions(
    request: Request, db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
):
    current, _ = await get_session_and_user(request, db)
    result = await db.execute(
        select(Session).where(
            Session.user_id == user.id, Session.revoked_at.is_(None)
        ).order_by(Session.last_seen_at.desc())
    )
    out = []
    for s in result.scalars().all():
        device, browser = _device_browser(s.user_agent or "")
        out.append({
            "id": s.id,
            "device": device,
            "browser": browser,
            "ip": mask_ip(s.ip),
            "current": current is not None and s.id == current.id,
            "remember": s.remember,
            "last_seen_at": s.last_seen_at.isoformat() if s.last_seen_at else None,
            "created_at": s.created_at.isoformat() if s.created_at else None,
            "expires_at": s.expires_at.isoformat() if s.expires_at else None,
        })
    return {"sessions": out}


@router.delete("/sessions/{session_id}")
async def revoke_session(
    session_id: str, request: Request, response: Response,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
):
    current, _ = await get_session_and_user(request, db)
    require_csrf(request, current)
    target = await db.get(Session, session_id)
    if target is None or target.user_id != user.id:
        raise api_error(404, "not_found", "That session was not found.", "It may already be revoked.")
    target.revoked_at = _now()
    await db.commit()
    if current is not None and target.id == current.id:
        set_session_cookie(response, None, False)
    return {"message": "Session revoked."}


@router.post("/sessions/revoke-others")
async def revoke_others(
    request: Request, db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
):
    current, _ = await get_session_and_user(request, db)
    require_csrf(request, current)
    await revoke_all_sessions(db, user.id, except_id=current.id if current else None)
    return {"message": "All other devices have been signed out."}
