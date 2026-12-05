"""Default avatars (account page build, owner orders 2026-12-05).

- Public: GET /v1/avatars (active only, ordered by sort) and
  GET /v1/avatars/{key}/image (serves the uploaded file).
- Admin: GET /admin/avatars, POST /admin/avatars (multipart image
  upload), PATCH /admin/avatars/{key}, DELETE /admin/avatars/{key}.

Style (Q2, owner 04:28): illustrated FILE FORMATS — the 10 defaults
are avatar-jpg, avatar-png, avatar-webp, avatar-gif, avatar-svg,
avatar-svg, avatar-pdf, avatar-bmp, avatar-tiff, avatar-avif, avatar-heic. The
image files (1024x1024 PNG, 1:1) are uploaded through the admin, never
created by the backend: seeded rows carry the serve-route URL as a
placeholder image_url until the admin uploads the real file.

Upload rules: the image must be square (1:1 — non-square is rejected
400); PNG/JPEG/WebP only; stored on the local volume under
``{data_dir}/avatars/`` like uploads. Deleting an avatar NEVER deletes
users (no FK, no cascade — ``users.avatar_key`` just keeps pointing at
the key, and the image route 404s so the frontend falls back to
initials). ``is_default`` is a single flag: setting one avatar as
default clears the flag on all others. Rows carry both ``is_default``
and ``default`` (same value) — the admin page reads either.
"""
from __future__ import annotations

import io
import os
import re
from pathlib import Path

from fastapi import APIRouter, Depends, File, Form, Request, UploadFile
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.admin_auth import (
    admin_error,
    get_current_admin,
    get_db as admin_get_db,
    require_admin,
    require_csrf as admin_require_csrf,
)
from app.audit import audit as audit_log_write
from app.deps import api_error, get_db, get_settings
from app.models import Avatar

router = APIRouter(prefix="/v1/avatars", tags=["avatars"])
admin_router = APIRouter(prefix="/admin/avatars", tags=["admin-avatars"])

KEY_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,99}$")
ALLOWED_FORMATS = {"PNG": "png", "JPEG": "jpg", "WEBP": "webp"}
MAX_IMAGE_BYTES = 5 * 1024 * 1024  # 5 MB: a 1024x1024 PNG is far smaller


def avatar_payload(row: Avatar) -> dict:
    is_default = bool(getattr(row, "is_default", False))
    return {
        "key": row.key,
        "label": row.label,
        "image_url": row.image_url,
        "storage_path": row.storage_path,
        "sort": row.sort,
        "active": bool(row.active),
        "is_default": is_default,
        "default": is_default,
    }


def _avatars_dir() -> Path:
    path = Path(get_settings().data_dir) / "avatars"
    path.mkdir(parents=True, exist_ok=True)
    return path


def validate_image_file(data: bytes) -> tuple[str, int, int]:
    """Validate an uploaded image file: PNG/JPEG/WebP, <= 5 MB.

    Returns (extension, width, height). Raises ValueError with a
    plain message on any failure. No squareness rule here — the
    admin default-avatar upload adds the 1:1 check on top, while a
    user's custom avatar may be any shape (the frontend crops
    client-side and renders with object-fit cover, centred).
    """
    from PIL import Image

    if not data:
        raise ValueError("The image file is empty.")
    if len(data) > MAX_IMAGE_BYTES:
        raise ValueError("The image is too large (maximum 5 MB).")
    try:
        image = Image.open(io.BytesIO(data))
        image.verify()
    except Exception:
        raise ValueError("That file is not a valid image.") from None
    image = Image.open(io.BytesIO(data))
    fmt = (image.format or "").upper()
    if fmt not in ALLOWED_FORMATS:
        raise ValueError("The avatar must be a PNG, JPEG or WebP image.")
    width, height = image.size
    return ALLOWED_FORMATS[fmt], width, height


def optimize_avatar_image(data: bytes, max_side: int = 256) -> tuple[bytes, str]:
    """Optimize an uploaded avatar for fast loading (owner order
    2026-12-05 20:46: images take too long to load, optimize after
    upload to the server).

    Avatars are displayed at most ~100 px (header ~36 px, picker
    tiles ~100 px), so a 1024x1024 or 512x512 source is far larger
    than ever shown. Resize to at most 256 px on the long side
    (Lanczos, never upscale) and re-encode in the original format
    with compression (PNG optimize, JPEG/WebP quality 82). Returns
    (optimized_bytes, extension). Raises ValueError if the data is
    not a valid image. The caller validates first; this only
    shrinks, never rejects.
    """
    from PIL import Image

    try:
        image = Image.open(io.BytesIO(data))
        image.load()
    except Exception:
        raise ValueError("That file is not a valid image.") from None
    fmt = (image.format or "").upper()
    if fmt not in ALLOWED_FORMATS:
        raise ValueError("The avatar must be a PNG, JPEG or WebP image.")
    ext = ALLOWED_FORMATS[fmt]
    if image.mode not in ("RGB", "RGBA", "L", "LA", "P"):
        image = image.convert("RGBA" if "A" in image.mode else "RGB")
    width, height = image.size
    if max(width, height) > max_side:
        scale = max_side / max(width, height)
        image = image.resize(
            (max(1, round(width * scale)), max(1, round(height * scale))),
            Image.LANCZOS)
    buf = io.BytesIO()
    if fmt == "PNG":
        image.save(buf, format="PNG", optimize=True)
    elif fmt == "JPEG":
        if image.mode in ("RGBA", "LA", "P"):
            image = image.convert("RGB")
        image.save(buf, format="JPEG", quality=82, optimize=True)
    else:  # WEBP
        image.save(buf, format="WEBP", quality=82, method=6)
    return buf.getvalue(), ext


def _validate_square_image(data: bytes) -> tuple[str, int]:
    """Validate an uploaded avatar: PNG/JPEG/WebP, square (1:1).

    Returns (extension, side_px). Raises ValueError with a plain
    message on any failure. 1024x1024 is the target size (owner
    order); any square size is accepted — the admin uploads the
    1024x1024 files, and rejecting a 512x512 square would only
    block a legitimate re-upload.
    """
    ext, width, height = validate_image_file(data)
    if width != height:
        raise ValueError(
            f"The avatar must be square (1:1); this image is {width}x{height}.")
    return ext, width


# ---------------------------------------------------------------- public

@router.get("")
async def list_avatars(db: AsyncSession = Depends(get_db)):
    """Active avatars, ordered by sort. Shape {"avatars": [...]} (the
    frontend also accepts a bare array)."""
    rows = (await db.execute(
        select(Avatar).where(Avatar.active.is_(True)).order_by(Avatar.sort)
    )).scalars().all()
    return {"avatars": [avatar_payload(r) for r in rows]}


@router.get("/{key}/image")
async def avatar_image(key: str, db: AsyncSession = Depends(get_db)):
    """Serve an avatar's uploaded file. 404 while the admin has not
    uploaded the image yet (seeded rows) — the frontend falls back to
    the user's initials."""
    row = await db.get(Avatar, key)
    if row is None or not row.storage_path:
        raise api_error(404, "not_found", "That avatar image is not available yet.",
                        "The admin has not uploaded this avatar's image yet.")
    path = Path(row.storage_path)
    if not path.is_file():
        raise api_error(404, "not_found", "That avatar image is not available yet.",
                        "The admin has not uploaded this avatar's image yet.")
    media = {"png": "image/png", "jpg": "image/jpeg",
             "webp": "image/webp"}.get(path.suffix.lstrip(".").lower(),
                                       "application/octet-stream")
    return FileResponse(path, media_type=media,
                        headers={"Cache-Control": "public, max-age=86400"})


# ---------------------------------------------------------------- admin

@admin_router.get("")
async def admin_list_avatars(
    db: AsyncSession = Depends(admin_get_db),
    admin=Depends(require_admin("users", "read")),
):
    """All avatars (including inactive), ordered by sort."""
    rows = (await db.execute(select(Avatar).order_by(Avatar.sort))).scalars().all()
    return {"avatars": [avatar_payload(r) for r in rows]}


@admin_router.post("")
async def admin_create_avatar(
    request: Request,
    label: str = Form(...),
    file: UploadFile = File(...),
    key: str | None = Form(None),
    sort: int | None = Form(None),
    is_default: bool | None = Form(None),
    db: AsyncSession = Depends(admin_get_db),
    admin=Depends(require_admin("users", "write")),
    _csrf: bool = Depends(admin_require_csrf),
):
    """Upload an avatar image (multipart). Upsert by key: uploading
    for a seeded key (e.g. avatar-jpg) replaces its image instead of
    409ing, so the admin can fill in the 10 defaults one by one."""
    label = (label or "").strip()
    if not label or len(label) > 100:
        raise admin_error(400, "invalid_avatar",
                          "A label of 1-100 characters is required.",
                          "Enter a short label such as JPG.")
    key = (key or "").strip().lower()
    if not key:
        key = re.sub(r"[^a-z0-9_-]+", "-",
                     label.lower()).strip("-") or "avatar"
        if not key.startswith("avatar-"):
            key = f"avatar-{key}"
    if not KEY_RE.match(key):
        raise admin_error(400, "invalid_avatar",
                          "The avatar key must be lowercase letters, digits, - or _.",
                          "Use a key such as avatar-jpg.")
    data = await file.read()
    try:
        ext, _side = _validate_square_image(data)
    except ValueError as exc:
        raise admin_error(400, "invalid_avatar", str(exc),
                          "Upload a square (1:1) PNG, JPEG or WebP image.")
    # Optimize for fast loading (owner 2026-12-05 20:46): resize to
    # at most 256 px + compress, so the served file is a few KB, not
    # the full 1024x1024 upload. The stored extension stays the same.
    try:
        data, ext = optimize_avatar_image(data)
    except ValueError as exc:
        raise admin_error(400, "invalid_avatar", str(exc),
                          "Upload a square (1:1) PNG, JPEG or WebP image.")
    dest = _avatars_dir() / f"{key}.{ext}"
    # Remove a previous file with a different extension for this key.
    for old in _avatars_dir().glob(f"{key}.*"):
        if old != dest:
            try:
                old.unlink()
            except OSError:
                pass
    dest.write_bytes(data)
    os.chmod(dest, 0o600)
    row = await db.get(Avatar, key)
    if row is None:
        row = Avatar(key=key, label=label,
                     image_url=f"/v1/avatars/{key}/image",
                     sort=sort if sort is not None else 99,
                     active=True, is_default=False)
        db.add(row)
    else:
        row.label = label
        if sort is not None:
            row.sort = sort
    row.storage_path = str(dest)
    row.image_url = f"/v1/avatars/{key}/image"
    if is_default:
        others = (await db.execute(
            select(Avatar).where(Avatar.key != key,
                                 Avatar.is_default.is_(True)))).scalars().all()
        for other in others:
            other.is_default = False
        row.is_default = True
    await db.commit()
    await audit_log_write(db, admin.email, "avatars.upload", key,
                          None, avatar_payload(row), None)
    await db.commit()
    return avatar_payload(row)


class AvatarPatchBody(BaseModel):
    label: str | None = Field(default=None, min_length=1, max_length=100)
    sort: int | None = None
    active: bool | None = None
    is_default: bool | None = None
    default: bool | None = None  # alias: the admin page may send either
    image_url: str | None = None


@admin_router.patch("/{key}")
async def admin_patch_avatar(
    key: str, body: AvatarPatchBody, request: Request,
    db: AsyncSession = Depends(admin_get_db),
    admin=Depends(require_admin("users", "write")),
    _csrf: bool = Depends(admin_require_csrf),
):
    """Patch label / sort / active / default. ``is_default: true``
    sets this avatar as the single default (clears the flag on all
    others). ``default`` is accepted as an alias for ``is_default``."""
    row = await db.get(Avatar, key)
    if row is None:
        raise admin_error(404, "not_found", "That avatar was not found.",
                          "Check the avatar key and try again.")
    before = avatar_payload(row)
    if body.label is not None:
        row.label = body.label.strip()
    if body.sort is not None:
        row.sort = body.sort
    if body.active is not None:
        row.active = body.active
    if body.image_url is not None:
        row.image_url = body.image_url
    want_default = body.is_default if body.is_default is not None else body.default
    if want_default is True:
        others = (await db.execute(
            select(Avatar).where(Avatar.key != key,
                                 Avatar.is_default.is_(True)))).scalars().all()
        for other in others:
            other.is_default = False
        row.is_default = True
    elif want_default is False:
        row.is_default = False
    await db.commit()
    await audit_log_write(db, admin.email, "avatars.update", key,
                          before, avatar_payload(row), None)
    await db.commit()
    return avatar_payload(row)


@admin_router.delete("/{key}")
async def admin_delete_avatar(
    key: str, request: Request,
    db: AsyncSession = Depends(admin_get_db),
    admin=Depends(require_admin("users", "write")),
    _csrf: bool = Depends(admin_require_csrf),
):
    """Delete an avatar row and its file. NEVER deletes users: there
    is no FK from users.avatar_key, so accounts that chose this avatar
    keep their key and render the initials fallback."""
    row = await db.get(Avatar, key)
    if row is None:
        raise admin_error(404, "not_found", "That avatar was not found.",
                          "Check the avatar key and try again.")
    before = avatar_payload(row)
    if row.storage_path:
        try:
            Path(row.storage_path).unlink(missing_ok=True)
        except OSError:
            pass
    await db.delete(row)
    await db.commit()
    await audit_log_write(db, admin.email, "avatars.delete", key,
                          before, None, None)
    await db.commit()
    return {"deleted": True, "key": key}
