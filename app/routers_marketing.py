"""Marketing + notifications endpoints (spec sections 6, 11).

- GET /v1/marketing — announcement, popup configs, consent.
- GET /v1/notifications, POST /v1/notifications/read,
  POST /v1/notifications/read-all.
"""
from __future__ import annotations

import logging

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel
from sqlalchemy import select

from app.billing import err, get_current_user, get_db, resolve_models
from app.deps import get_session_and_user, require_csrf
from app.notifications import (
    count_notifications, list_notifications, mark_all_read, mark_read,
    notification_payload, unread_count,
)
from app.popups import get_marketing_payload

logger = logging.getLogger(__name__)

router = APIRouter(tags=["marketing"])
notifications_router = APIRouter(prefix="/v1/notifications",
                                 tags=["notifications"])


class ReadBody(BaseModel):
    id: str


@router.get("/v1/marketing")
async def marketing(page: str = "/", db=Depends(get_db)):
    models = resolve_models()
    return await get_marketing_payload(db, models, page=page)


@notifications_router.get("")
async def get_notifications(unread_only: bool = False, limit: int = 50,
                            offset: int = 0,
                            user=Depends(get_current_user), db=Depends(get_db)):
    """B10: paginated (limit/offset, clamped) with a COUNT(*) total so
    the account Notifications tab can page instead of fetching all."""
    models = resolve_models()
    limit = min(100, max(1, limit))
    offset = max(0, offset)
    notes = await list_notifications(db, models, user.id, limit=limit,
                                     offset=offset, unread_only=unread_only)
    payloads = []
    for n in notes:
        try:
            payloads.append(notification_payload(n))
        except Exception:
            # One bad row must never take down the whole list.
            logger.warning("skipping unserializable notification %s",
                           getattr(n, "id", "?"), exc_info=True)
    return {
        "notifications": payloads,
        "unread": await unread_count(db, models, user.id),
        "total": await count_notifications(db, models, user.id,
                                           unread_only=unread_only),
        "limit": limit,
        "offset": offset,
    }


@notifications_router.post("/read")
async def read_notification(body: ReadBody, request: Request,
                            user=Depends(get_current_user),
                            db=Depends(get_db)):
    # B7: CSRF on notification mutations (was missing entirely).
    session, _ = await get_session_and_user(request, db)
    require_csrf(request, session)
    models = resolve_models()
    if not await mark_read(db, models, user.id, body.id):
        raise err(404, "not_found", "That notification was not found.",
                  "Check the notification and try again.")
    await db.commit()
    return {"id": body.id, "read": True}


@notifications_router.post("/read-all")
async def read_all_notifications(request: Request,
                                 user=Depends(get_current_user),
                                 db=Depends(get_db)):
    # B7: CSRF on notification mutations (was missing entirely).
    session, _ = await get_session_and_user(request, db)
    require_csrf(request, session)
    models = resolve_models()
    count = await mark_all_read(db, models, user.id)
    await db.commit()
    return {"read": count}
