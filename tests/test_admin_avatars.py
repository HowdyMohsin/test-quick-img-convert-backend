"""Admin side of the account page build: avatar manager + retention
setting validation. Uses the admin-app harness (tests/conftest.py),
which seeds one super admin + one user.

- GET /admin/avatars lists the 10 seeded format avatars.
- PATCH /admin/avatars/{key} {is_default: true} sets the single
  default (admin page contract, commit 63474c7).
- POST /admin/avatars (multipart) validates 1:1 square images.
- DELETE /admin/avatars/{key} removes the row, never users.
- PATCH /admin/settings/limits validates history_retention_days 1-90.
"""

from __future__ import annotations

import io

from conftest import csrf_headers, login_super  # noqa: F401

from test_account_2fa_avatars import _png_bytes  # noqa: F401  (test helper)


def test_admin_avatars_list_seeded(client):
    login_super(client)
    r = client.get("/admin/avatars")
    assert r.status_code == 200, r.text
    rows = r.json()["avatars"]
    assert [row["key"] for row in rows] == [
        "avatar-jpg", "avatar-png", "avatar-webp", "avatar-gif",
        "avatar-pdf", "avatar-svg", "avatar-bmp", "avatar-tiff",
        "avatar-avif", "avatar-heic",
    ]
    assert sum(1 for row in rows if row["is_default"]) == 1


def test_admin_avatars_set_default_moves_flag(client):
    login_super(client)
    r = client.patch("/admin/avatars/avatar-png", json={"is_default": True},
                     headers=csrf_headers(client))
    assert r.status_code == 200, r.text
    assert r.json()["is_default"] is True
    rows = client.get("/admin/avatars").json()["avatars"]
    defaults = [row["key"] for row in rows if row["is_default"]]
    assert defaults == ["avatar-png"]
    # The "default" alias reads the same value.
    assert all(row["default"] == row["is_default"] for row in rows)


def test_admin_avatars_upload_validates_square(client):
    login_super(client)
    # Non-square is rejected.
    r = client.post(
        "/admin/avatars",
        data={"key": "avatar-jpg", "label": "JPG"},
        files={"file": ("wide.png", _png_bytes(1024, 512))},
        headers=csrf_headers(client))
    assert r.status_code == 400, r.text
    # Square uploads (upsert onto the seeded row) succeed.
    r = client.post(
        "/admin/avatars",
        data={"key": "avatar-jpg", "label": "JPG"},
        files={"file": ("jpg.png", _png_bytes(1024, 1024))},
        headers=csrf_headers(client))
    assert r.status_code == 200, r.text
    assert r.json()["key"] == "avatar-jpg"
    assert r.json()["storage_path"]
    # Non-image is rejected.
    r = client.post(
        "/admin/avatars",
        data={"key": "avatar-png", "label": "PNG"},
        files={"file": ("x.txt", b"not an image")},
        headers=csrf_headers(client))
    assert r.status_code == 400, r.text


def test_admin_avatars_delete_never_deletes_users(client):
    login_super(client)
    # A user has chosen avatar-png; deleting the avatar must not
    # touch the user row (no FK, no cascade).
    from sqlalchemy import create_engine
    from sqlalchemy.orm import Session as SyncSession

    from app.models import User

    engine = create_engine(f"sqlite:///{client.db_path}")
    with SyncSession(engine) as session:
        user = session.query(User).filter_by(email="user@example.com").one()
        user.avatar_key = "avatar-png"
        session.commit()
    engine.dispose()
    r = client.delete("/admin/avatars/avatar-png",
                      headers=csrf_headers(client))
    assert r.status_code == 200, r.text
    assert r.json() == {"deleted": True, "key": "avatar-png"}
    engine = create_engine(f"sqlite:///{client.db_path}")
    with SyncSession(engine) as session:
        user = session.query(User).filter_by(email="user@example.com").one()
        assert user.avatar_key == "avatar-png"  # untouched
        assert session.query(User).count() == 1
    engine.dispose()


def test_admin_settings_retention_validation(client):
    login_super(client)
    # Out of range -> 400 (both below and above 1-90).
    for bad in (0, 91, -5):
        r = client.patch("/admin/settings/limits",
                         json={"history_retention_days": bad},
                         headers=csrf_headers(client))
        assert r.status_code == 400, (bad, r.text)
    # Valid value persists and reads back effective.
    r = client.patch("/admin/settings/limits",
                     json={"history_retention_days": 7},
                     headers=csrf_headers(client))
    assert r.status_code == 200, r.text
    assert r.json()["history_retention_days"] == 7
    r = client.get("/admin/settings/limits")
    assert r.status_code == 200, r.text
    assert r.json()["history_retention_days"] == 7
    # The aggregate settings endpoint carries it too.
    r = client.get("/admin/settings")
    assert r.status_code == 200, r.text
    assert r.json()["history_retention_days"] == 7
