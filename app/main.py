"""FastAPI application (v5 sections 11 and 15).

Single error shape everywhere: ``{"error": {code, message, hint}}``.
``GET /healthz`` for container health checks. ``/docs`` only when
``API_DOCS=true``. Security headers per section 15; HSTS + secure
cookies derive from the ``SITE_URL`` scheme.

Sibling routers are mounted DEFENSIVELY (try/except ImportError) so
this app boots before the pipeline/payments/ads/admin routers exist;
the coordinator verifies all routers mounted at integration.
"""

from __future__ import annotations

import json
import os
import uuid
from pathlib import Path
from datetime import datetime, timedelta, timezone

from fastapi import Depends, FastAPI, File, Request, Response, UploadFile
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from . import auth as auth_module
from . import mail, passwords
from .brand import BRAND_NAME, BRAND_TAGLINE
from .deps import (
    SESSION_COOKIE,
    api_error,
    client_ip,
    get_current_user,
    get_db,
    get_optional_user,
    get_session_and_user,
    get_settings,
    require_csrf,
)
from .models import (
    Announcement,
    Base,
    Job,
    Notification,
    PaymentProvider,
    PaymentRequest,
    Plan,
    Popup,
    Session,
    SiteSetting,
    Subscription,
    Upload,
    User,
)
from .notifications import unread_count as notifications_unread_count
from .pipeline import job_download_url, merge_plan_limits
from .quotas import (
    ANONYMOUS_DAILY_LIMIT,
    usage_for,
    user_owner_key,
)
from .retention import get_history_retention_days
from .rate_limit import ip_key, rate_limit_or_429
from .seed import ANONYMOUS_LIMITS

__all__ = ["app", "create_app"]


# ---------------------------------------------------------------- errors

def _error_payload(code: str, message: str, hint: str = "") -> dict:
    return {"error": {"code": code, "message": message, "hint": hint or message}}


# ---------------------------------------------------------------- app factory

def _startup_health_check_once() -> None:
    """Run the pair health check once, in the background, on first boot.

    Only when the pair_health table is empty (first boot), never blocking
    startup, never in tests (``PYTEST_CURRENT_TEST``), opt-out via
    ``QIC_STARTUP_HEALTH_CHECK=0``. Results land in the shared pipeline
    store (database pair_health table) so the API and admin read the
    same health state. A failure here must never break boot.
    """
    import logging

    if os.environ.get("PYTEST_CURRENT_TEST"):
        return
    if os.environ.get("QIC_STARTUP_HEALTH_CHECK", "1") == "0":
        return
    logger = logging.getLogger("quick-img-convert.health")
    try:
        from .health import SAMPLES_DIR, health_check
        from .pipeline import MemoryStore, get_default_store

        store = get_default_store()
        if isinstance(store, MemoryStore):
            return
        if store.get_pair_health():
            return
        health_check(store, SAMPLES_DIR)
        logger.info("startup pair health check complete")
    except Exception as exc:  # noqa: BLE001 - health check must never break boot
        logger.warning("startup pair health check failed: %s", exc)


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title="Quick IMG Convert API",
        docs_url="/docs" if settings.api_docs else None,
        redoc_url=None,
        openapi_url="/openapi.json" if settings.api_docs else None,
    )

    from fastapi import HTTPException

    # Billing / payments / ads routers raise app.billing.ApiError; without
    # this handler every one of those becomes a 500 instead of the
    # standard {error:{code,message,hint}} shape (spec section 11).
    from .billing import ApiError, api_error_handler

    app.add_exception_handler(ApiError, api_error_handler)

    @app.exception_handler(HTTPException)
    async def _http_exception_handler(request: Request, exc: HTTPException):
        detail = exc.detail
        if isinstance(detail, dict) and "error" in detail:
            return JSONResponse(status_code=exc.status_code, content=detail)
        return JSONResponse(
            status_code=exc.status_code,
            content=_error_payload("error", str(detail), ""),
        )

    @app.exception_handler(Exception)
    async def _unhandled_exception_handler(request: Request, exc: Exception):
        return JSONResponse(
            status_code=500,
            content=_error_payload("internal_error",
                                   "Something went wrong. Please try again.",
                                   "Try again in a moment."),
        )

    @app.exception_handler(RequestValidationError)
    async def _validation_handler(request: Request, exc: RequestValidationError):
        first = exc.errors()[0] if exc.errors() else {}
        field = ".".join(str(p) for p in first.get("loc", []) if p != "body")
        return JSONResponse(
            status_code=422,
            content=_error_payload(
                "validation_error",
                f"Invalid value for {field or 'request'}.",
                "Check the highlighted field and try again.",
            ),
        )

    @app.middleware("http")
    async def _security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        # CSP: self only, plus enabled ad networks (added by the ads
        # router when it exists; the base policy stays locked down).
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; font-src 'self'; frame-ancestors 'none'; "
            "base-uri 'self'; form-action 'self'"
        )
        if settings.is_https:
            response.headers["Strict-Transport-Security"] = (
                "max-age=31536000; includeSubDomains"
            )
        return response

    @app.on_event("startup")
    async def _startup() -> None:
        # SQLite dev convenience: create tables automatically. Production
        # (PostgreSQL) must use Alembic migrations.
        if settings.database_url.startswith("sqlite"):
            from .deps import get_engine

            engine = get_engine()
            async with engine.begin() as conn:
                await conn.run_sync(Base.metadata.create_all)
        # First-boot pair health check, in a daemon thread, never blocking.
        import threading

        threading.Thread(target=_startup_health_check_once, daemon=True).start()

    @app.get("/healthz")
    async def healthz():
        return {"status": "ok", "service": "quick-img-convert-api"}

    # Core routers owned by this agent.
    app.include_router(auth_module.router)
    from .avatars import admin_router as avatars_admin_router
    from .avatars import router as avatars_router

    app.include_router(avatars_router)
    app.include_router(avatars_admin_router)
    from .routers_admin_plans import router as plans_router

    app.include_router(plans_router)

    # Sibling routers (other agents) — defensive mounting.
    for _mod, _attr in [
        ("admin_auth", "router"),
        ("routers_pipeline", "router"),
        ("routers_payments", "router"),
        ("routers_payments", "webhook_router"),
        ("routers_ads", "router"),
        ("routers_marketing", "router"),
        ("routers_marketing", "notifications_router"),
        ("routers_admin", "router"),
        ("routers_admin_payments", "router"),
        ("routers_admin_ads", "router"),
        ("routers_admin_ads", "router_admin"),
        ("routers_admin_formats", "router"),
        ("routers_captcha", "router"),
    ]:
        try:
            _imported = __import__(f"app.{_mod}", fromlist=[_attr])
            app.include_router(getattr(_imported, _attr))
        except ImportError:
            pass

    _register_account_routes(app)
    return app


# ---------------------------------------------------------------- account routes

class MePatch(BaseModel):
    display_name: str | None = Field(default=None, min_length=1, max_length=200)
    marketing_opt_in: bool | None = None
    # "Email notifications for conversions and plan updates" toggle
    # (Notifications tab). Default True; saved in the same call as
    # marketing_opt_in.
    email_notifications: bool | None = None
    # Default avatar key (avatars.key, e.g. "avatar-jpg"); null clears
    # the avatar entirely (default AND custom upload). Validated
    # against the avatars table; unknown/inactive keys are rejected.
    avatar_key: str | None = None


class DeleteMeBody(BaseModel):
    password: str | None = None
    confirmation: str = ""


class ContactBody(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    email: str = Field(min_length=3, max_length=255)
    topic: str = Field(min_length=1, max_length=200)
    message: str = Field(min_length=1, max_length=5000)
    website: str = ""  # honeypot: real users leave this empty


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _register_account_routes(app: FastAPI) -> None:

    @app.get("/v1/me")
    async def get_me(request: Request, response: Response, db: AsyncSession = Depends(get_db),
                     user: User = Depends(get_current_user)):
        # Per-user data resolved from the session cookie: never let a
        # cache serve one account's profile to another browser.
        response.headers["Cache-Control"] = "no-store, private"
        response.headers["Vary"] = "Cookie"
        plan = await db.get(Plan, user.plan) if user.plan != "anonymous" else None
        # B3/B13: one source of truth with the converter
        # (routers_pipeline._plan_limits): seeded PLAN_LIMITS overlaid
        # with the DB row, nulls ignored — a pro user never falls back
        # to 25 when the row lacks "daily", and daily: null never 500s.
        limits = (merge_plan_limits(user.plan, plan.limits)
                  if plan else dict(ANONYMOUS_LIMITS))
        limit = int(limits.get("daily", 25))
        usage = await usage_for(db, [user_owner_key(user.id)], limit)
        sub = None
        result = await db.execute(
            select(Subscription).where(
                Subscription.user_id == user.id,
                Subscription.status.in_(["active", "past_due", "trialing"]),
            ).order_by(Subscription.created_at.desc())
        )
        row = result.scalars().first()
        grace_banner = None
        if row is not None:
            sub = {
                "plan_id": row.plan_id, "provider_key": row.provider_key,
                "interval": row.interval, "status": row.status,
                "cancel_at_period_end": row.cancel_at_period_end,
                "current_period_end": row.current_period_end.isoformat() if row.current_period_end else None,
                "grace_ends_at": row.grace_ends_at.isoformat() if row.grace_ends_at else None,
            }
            if row.status == "past_due" and row.grace_ends_at:
                grace_banner = {
                    "message": "Your subscription payment is past due. Update your payment details to keep your plan.",
                    "grace_ends_at": row.grace_ends_at.isoformat(),
                }
        from sqlalchemy import func as _func

        payments_total = int((await db.execute(
            select(_func.count()).select_from(PaymentRequest).where(
                PaymentRequest.user_id == user.id)
        )).scalar_one() or 0)
        payments_result = await db.execute(
            select(PaymentRequest).where(PaymentRequest.user_id == user.id)
            .order_by(PaymentRequest.created_at.desc()).limit(20)
        )
        payments = [{
            "id": p.id, "plan_id": p.plan_id, "interval": p.interval,
            "provider_key": p.provider_key, "amount_cents": p.amount_cents,
            "currency": p.currency, "display_amount": p.display_amount,
            "reference": p.reference, "status": p.status,
            "receipt_no": p.receipt_no,
            "created_at": p.created_at.isoformat() if p.created_at else None,
        } for p in payments_result.scalars().all()]
        # B8: COUNT(*) via the helper — never load all rows to count.
        from . import models as _models_module

        unread_count = await notifications_unread_count(db, _models_module, user.id)
        return {
            "user": auth_module._public_user(user),
            "plan": {"id": user.plan, "limits": limits,
                     "price_cents": plan.price_cents if plan else 0,
                     "price_yearly_cents": plan.price_yearly_cents if plan else 0},
            "usage": usage,
            "limits": limits,
            "subscription": sub,
            "payments": payments,
            # B12: the full history lives at GET /v1/payments/history
            # (paginated); /v1/me keeps the latest 20 + the total.
            "payments_total": payments_total,
            "payments_url": "/v1/payments/history",
            "unread_notifications": unread_count,
            "grace_banner": grace_banner,
        }

    @app.patch("/v1/me")
    async def patch_me(body: MePatch, request: Request,
                       db: AsyncSession = Depends(get_db),
                       user: User = Depends(get_current_user)):
        session, _ = await get_session_and_user(request, db)
        require_csrf(request, session)
        # B9: reject a blank display name — a whitespace-only name
        # used to pass validation and save as "".
        if body.display_name is not None:
            if not body.display_name.strip():
                raise api_error(400, "blank_display_name",
                                "Display name cannot be blank.",
                                "Enter a display name.")
            user.display_name = body.display_name.strip()
        if body.marketing_opt_in is not None:
            user.marketing_opt_in = body.marketing_opt_in
        if body.email_notifications is not None:
            user.email_notifications = body.email_notifications
        if "avatar_key" in body.model_fields_set:
            from app.models import Avatar as _Avatar

            if body.avatar_key is None:
                # Clear the avatar entirely: default AND custom upload
                # (mutually exclusive — one avatar at a time).
                if user.avatar_custom_path:
                    try:
                        os.remove(user.avatar_custom_path)
                    except OSError:
                        pass
                    user.avatar_custom_path = None
                user.avatar_key = None
            else:
                key = body.avatar_key.strip()
                row = await db.get(_Avatar, key)
                if row is None or not row.active:
                    raise api_error(400, "invalid_avatar",
                                    "That avatar is not available.",
                                    "Pick one of the avatars from the list.")
                # Picking a default clears the custom upload (and its
                # file) — one avatar at a time.
                if user.avatar_custom_path:
                    try:
                        os.remove(user.avatar_custom_path)
                    except OSError:
                        pass
                    user.avatar_custom_path = None
                user.avatar_key = key
        await db.commit()
        return {"user": auth_module._public_user(user)}

    @app.post("/v1/me/avatar")
    async def upload_my_avatar(request: Request, file: UploadFile = File(...),
                               db: AsyncSession = Depends(get_db),
                               user: User = Depends(get_current_user)):
        """Q7: custom avatar upload (multipart image). The frontend
        uploads the FINAL cropped square image (the user adjusts
        position/zoom in the picker client-side), so the backend just
        stores what it receives — but still validates it is an image
        (PNG/JPEG/WebP, <= 5 MB). A non-square image is stored as-is;
        the frontend renders it with object-fit cover, centred by
        default. Uploading a custom avatar clears the default avatar
        key (mutually exclusive — one avatar at a time)."""
        from app.avatars import optimize_avatar_image, validate_image_file

        session, _ = await get_session_and_user(request, db)
        require_csrf(request, session)
        data = await file.read()
        try:
            ext, _w, _h = validate_image_file(data)
        except ValueError as exc:
            raise api_error(400, "invalid_avatar", str(exc),
                            "Upload a PNG, JPEG or WebP image.")
        # Optimize for fast loading (owner 2026-12-05 20:46): resize
        # to at most 256 px + compress, so the served avatar is a few
        # KB instead of the full 512x512 crop. Extension unchanged.
        try:
            data, ext = optimize_avatar_image(data)
        except ValueError as exc:
            raise api_error(400, "invalid_avatar", str(exc),
                            "Upload a PNG, JPEG or WebP image.")
        folder = Path(get_settings().data_dir) / "avatars" / "custom"
        folder.mkdir(parents=True, exist_ok=True)
        # One file per user: drop any previous custom file (any ext).
        for old in folder.glob(f"{user.id}.*"):
            try:
                old.unlink()
            except OSError:
                pass
        dest = folder / f"{user.id}.{ext}"
        dest.write_bytes(data)
        os.chmod(dest, 0o600)
        user.avatar_custom_path = str(dest)
        user.avatar_key = None
        await db.commit()
        return {"user": auth_module._public_user(user),
                "avatar_url": auth_module.avatar_url_for(user),
                "avatar_custom": True, "avatar_key": None}

    @app.get("/v1/me/avatar/image")
    async def my_avatar_image(request: Request,
                              db: AsyncSession = Depends(get_db),
                              user: User = Depends(get_current_user)):
        """Serve the signed-in user's own custom avatar (inline, so
        <img> renders it). 404 when no custom avatar is set."""
        if not user.avatar_custom_path:
            raise api_error(404, "not_found",
                            "No custom avatar is set.",
                            "Upload a photo or pick a default avatar.")
        path = Path(user.avatar_custom_path)
        if not path.is_file():
            raise api_error(404, "not_found",
                            "The custom avatar file is missing.",
                            "Upload your photo again.")
        media = {"png": "image/png", "jpg": "image/jpeg",
                 "webp": "image/webp"}.get(path.suffix.lstrip(".").lower(),
                                           "application/octet-stream")
        return FileResponse(path, media_type=media,
                            headers={"Cache-Control": "private, max-age=86400"})

    @app.get("/v1/me/export")
    async def export_me(request: Request, db: AsyncSession = Depends(get_db),
                        user: User = Depends(get_current_user)):
        jobs_result = await db.execute(
            select(Job).where(Job.user_id == user.id)
            .order_by(Job.created_at.desc()).limit(1000)
        )
        # B14: filenames + download links in the exported history.
        history = []
        for j in jobs_result.scalars().all():
            filename = None
            if j.upload_id:
                up = await db.get(Upload, j.upload_id)
                if up is not None:
                    filename = up.original_filename or up.filename
            # Signed URL, valid until the job's expires_at (Q3).
            download_url = job_download_url(j)
            history.append({
                "id": j.id, "pair_slug": j.pair_slug, "status": j.status,
                "filename": filename, "out_name": j.out_name,
                "download_url": download_url,
                "in_size": j.in_size, "out_size": j.out_size,
                "created_at": j.created_at.isoformat() if j.created_at else None,
                "finished_at": j.finished_at.isoformat() if j.finished_at else None,
            })
        payments_result = await db.execute(
            select(PaymentRequest).where(PaymentRequest.user_id == user.id)
            .order_by(PaymentRequest.created_at.desc())
        )
        payments = [{
            "id": p.id, "plan_id": p.plan_id, "provider_key": p.provider_key,
            "amount_cents": p.amount_cents, "currency": p.currency,
            "reference": p.reference, "status": p.status,
            "receipt_no": p.receipt_no,
            "created_at": p.created_at.isoformat() if p.created_at else None,
        } for p in payments_result.scalars().all()]
        payload = {
            "exported_at": _now().isoformat(),
            "profile": auth_module._public_user(user),
            "conversion_history": history,
            "payments": payments,
        }
        return Response(
            content=json.dumps(payload, indent=2),
            media_type="application/json",
            headers={"Content-Disposition": 'attachment; filename="quick-img-convert-export.json"'},
        )

    @app.post("/v1/me/delete")
    async def delete_me(body: DeleteMeBody, request: Request, response: Response,
                        db: AsyncSession = Depends(get_db),
                        user: User = Depends(get_current_user)):
        session, _ = await get_session_and_user(request, db)
        require_csrf(request, session)
        if body.confirmation.strip() != "DELETE":
            raise api_error(400, "confirmation_required",
                            "To delete your account, type DELETE to confirm.",
                            "Type DELETE in the confirmation field.")
        if user.password_hash is not None:
            if not body.password or not passwords.verify_password(user.password_hash, body.password):
                raise api_error(401, "invalid_credentials",
                                "Your password is incorrect.",
                                "Check your password and try again.")
        # Cancel any active subscription.
        result = await db.execute(
            select(Subscription).where(
                Subscription.user_id == user.id,
                Subscription.status.in_(["active", "past_due", "trialing"]),
            )
        )
        for sub in result.scalars().all():
            sub.status = "canceled"
            sub.cancel_at_period_end = False
        # Delete uploads + jobs and their files immediately.
        data_dir = get_settings().data_dir
        jobs_result = await db.execute(select(Job).where(Job.user_id == user.id))
        for job in jobs_result.scalars().all():
            if job.out_path:
                try:
                    os.remove(os.path.join(data_dir, os.path.basename(job.out_path)))
                except OSError:
                    pass
            await db.delete(job)
        uploads_result = await db.execute(
            select(Upload).where(Upload.owner_key == user_owner_key(user.id)))
        for up in uploads_result.scalars().all():
            try:
                os.remove(os.path.join(data_dir, os.path.basename(up.path)))
            except OSError:
                pass
            await db.delete(up)
        await auth_module.revoke_all_sessions(db, user.id)
        # Anonymize the account; payment records are kept anonymized
        # for accounting (they reference the user id only).
        anon = f"deleted-{uuid.uuid4().hex[:12]}@deleted.invalid"
        user.email = anon
        user.display_name = "Deleted user"
        user.password_hash = None
        user.email_verified_at = None
        user.deleted_at = _now()
        user.marketing_opt_in = False
        await db.commit()
        response.delete_cookie(SESSION_COOKIE, path="/")
        return {"message": "Your account has been deleted."}

    @app.get("/v1/site")
    async def get_site(request: Request, db: AsyncSession = Depends(get_db),
                       user: User | None = Depends(get_optional_user)):
        settings_rows = await db.execute(select(SiteSetting))
        site_settings = {row.key: row.value for row in settings_rows.scalars().all()}
        plans_result = await db.execute(
            select(Plan).where(Plan.active.is_(True), Plan.archived.is_(False))
            .order_by(Plan.sort)
        )
        plans = [{
            "id": p.id, "name": p.name, "price_cents": p.price_cents,
            "price_yearly_cents": p.price_yearly_cents, "currency": p.currency,
            "limits": p.limits or {}, "featured": p.featured,
        } for p in plans_result.scalars().all()]
        anonymous_limits = site_settings.get("anonymous_limits") or dict(ANONYMOUS_LIMITS)
        plans.insert(0, {
            "id": "anonymous", "name": "Anonymous", "price_cents": 0,
            "price_yearly_cents": 0, "currency": "USD",
            "limits": anonymous_limits, "featured": 0,
        })
        providers_result = await db.execute(
            select(PaymentProvider).where(PaymentProvider.enabled.is_(True))
            .order_by(PaymentProvider.sort)
        )
        providers = [{
            "key": p.key, "label": p.label, "flow": p.flow,
        } for p in providers_result.scalars().all() if p.config]
        now = _now()
        ann_result = await db.execute(
            select(Announcement).where(Announcement.enabled.is_(True))
            .order_by(Announcement.starts_at)
        )
        announcement = None
        for ann in ann_result.scalars().all():
            starts = ann.starts_at
            ends = ann.ends_at
            if starts is not None and starts.tzinfo is None:
                starts = starts.replace(tzinfo=timezone.utc)
            if ends is not None and ends.tzinfo is None:
                ends = ends.replace(tzinfo=timezone.utc)
            if starts is not None and starts > now:
                continue
            if ends is not None and ends <= now:
                continue
            announcement = {"text": ann.text}
            break
        popups_result = await db.execute(
            select(Popup).where(Popup.enabled.is_(True)))
        popups = [{
            "key": p.key, "title": p.title, "body": p.body,
            "cta_text": p.cta_text, "cta_href": p.cta_href,
            "frequency": p.frequency, "pages": p.pages,
        } for p in popups_result.scalars().all()]
        return {
            "site_name": BRAND_NAME,
            "tagline": BRAND_TAGLINE,
            "support_email": site_settings.get("support_email", "support@quickimgconvert.com"),
            "pkr_per_usd": site_settings.get("pkr_per_usd", get_settings().pkr_per_usd),
            "approval_window_hours": site_settings.get(
                "approval_window_hours", get_settings().approval_window_hours),
            "approval_window_text": site_settings.get(
                "approval_window_text", "Manual payments are reviewed within 24 hours."),
            "maintenance_mode": bool(site_settings.get("maintenance_mode", False)),
            # TEMPORARY (test-only): the frontend reads this to decide
            # whether to show the OTP screen after registration and the
            # "Verify your email first" gate on checkout. Default true.
            "require_email_verification": get_settings().require_email_verification,
            "plans": plans,
            "providers": providers,
            "announcement": announcement,
            "popups": popups,
            "consent": {
                "consent_required": bool(site_settings.get("consent_required", True)),
                "cmp_configured": bool(site_settings.get("cmp_configured", False)),
            },
            "anonymous_daily_limit": ANONYMOUS_DAILY_LIMIT,
            # History retention in days (admin setting; code default
            # 1 when unset — the frontend shows it in the retention
            # note on the account page).
            "history_retention_days": await get_history_retention_days(db),
        }

    @app.post("/v1/contact")
    async def contact(body: ContactBody, request: Request,
                      db: AsyncSession = Depends(get_db)):
        session, _ = await get_session_and_user(request, db)
        require_csrf(request, session)
        rate_limit_or_429(ip_key(request, "contact"), 3, 3600, "contact message")
        if body.website.strip():
            # Honeypot filled: pretend success, send nothing.
            return {"message": "Thanks for your message. We will reply soon."}
        # Recipient: the support_email site setting, else the SMTP sender
        # from the admin panel, else the default support address. The
        # message itself is sent with the admin-panel email settings.
        email_settings = await mail.load_email_settings(db)
        support = (email_settings.get("smtp_from") or "").strip() or "support@quickimgconvert.com"
        site_rows = await db.execute(
            select(SiteSetting).where(SiteSetting.key == "support_email"))
        row = site_rows.scalar_one_or_none()
        if row is not None and isinstance(row.value, str):
            support = row.value
        subject = f"Contact: {body.topic} — {body.name}"
        text = (f"From: {body.name} <{body.email}>\nTopic: {body.topic}\n\n{body.message}")
        await mail.send_mail(support, subject, text, email_settings=email_settings)
        return {"message": "Thanks for your message. We will reply soon."}


app = create_app()
