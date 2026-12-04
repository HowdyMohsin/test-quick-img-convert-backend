"""Admin DELETE /admin/users/{user_id}.

A regular user can be deleted: the user row goes away together with
their sessions, jobs (+ output files), uploads (+ files),
notifications and auth artifacts, payment requests, and subscription
rows (deleted, not just canceled — subscriptions.user_id is a NOT
NULL FK to users.id with no cascade, so keeping the rows makes
PostgreSQL refuse the user delete with a 500). The deletion is
audit-logged. Deleting the signed-in admin themself or another admin
account is refused (403), and a missing user is a 404.
"""

import json
import sqlite3
import uuid
from types import SimpleNamespace

import pytest

import app.routers_admin as routers_admin
from tests.conftest import (
    SUPER_EMAIL,
    STAFF_EMAIL,
    USER_EMAIL,
    csrf_headers,
    login_as,
    login_super,
)


def _db(client):
    return sqlite3.connect(client.db_path)


def _row_count(client, table, where="", params=()):
    with _db(client) as conn:
        return conn.execute(
            f"SELECT COUNT(*) FROM {table} {where}", params
        ).fetchone()[0]


def _insert_user(client, email):
    user_id = str(uuid.uuid4())
    with _db(client) as conn:
        conn.execute(
            "INSERT INTO users (id, email, display_name, plan, banned, marketing_opt_in, created_at)"
            " VALUES (?, ?, ?, 'free', 0, 0, '2026-01-01T00:00:00+00:00')",
            (user_id, email, "Admin As User"),
        )
    return user_id


def test_delete_regular_user_cleans_up(client, tmp_path, monkeypatch):
    """Seeded user (session, active sub, 2 payment requests, 7 jobs)
    plus one notification, one upload and one job with real files:
    all gone afterwards, subscription ROW deleted, audit row written.
    A whole-DB foreign_key_check proves no orphan row referencing the
    deleted user survives (SQLite does not enforce FKs on delete by
    default, so the row-count assertions alone would not catch a
    regression that PostgreSQL would refuse live)."""
    user_id = client.user_id
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    (data_dir / "out1.bin").write_bytes(b"converted")
    (data_dir / "up1.bin").write_bytes(b"upload")
    with _db(client) as conn:
        conn.execute(
            "INSERT INTO notifications (id, user_id, kind, title, read, created_at)"
            " VALUES (?, ?, 'info', 'Hello', 0, '2026-01-01T00:00:00+00:00')",
            (str(uuid.uuid4()), user_id),
        )
        conn.execute(
            "INSERT INTO uploads (id, owner_key, filename, path, size, created_at)"
            " VALUES (?, ?, 'up.png', 'up1.bin', 6, '2026-01-01T00:00:00+00:00')",
            (str(uuid.uuid4()), f"user:{user_id}"),
        )
        conn.execute(
            "INSERT INTO jobs (id, user_id, owner_key, pair_slug, status, progress, cancel_requested, out_path, created_at)"
            " VALUES (?, ?, ?, 'jpg-to-png', 'done', 0, 0, 'out1.bin', '2026-01-01T00:00:00+00:00')",
            (str(uuid.uuid4()), user_id, user_id),
        )
    monkeypatch.setattr(
        routers_admin, "get_settings",
        lambda: SimpleNamespace(data_dir=str(data_dir)),
    )
    login_super(client)
    resp = client.delete(f"/admin/users/{user_id}", headers=csrf_headers(client))
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body == {"ok": True, "user_id": user_id, "email": USER_EMAIL}

    assert _row_count(client, "users", "WHERE id = ?", (user_id,)) == 0
    assert _row_count(client, "sessions", "WHERE user_id = ?", (user_id,)) == 0
    assert _row_count(client, "jobs", "WHERE user_id = ?", (user_id,)) == 0
    assert _row_count(client, "uploads", "WHERE owner_key = ?", (f"user:{user_id}",)) == 0
    assert _row_count(client, "notifications", "WHERE user_id = ?", (user_id,)) == 0
    assert _row_count(client, "payment_requests", "WHERE user_id = ?", (user_id,)) == 0
    # Subscriptions are DELETED with the user (FIX A): keeping the row
    # would leave a NOT NULL FK to a gone users.id row, which
    # PostgreSQL refuses live. The seeded user had 1 active sub.
    assert _row_count(client, "subscriptions", "WHERE user_id = ?", (user_id,)) == 0
    with _db(client) as conn:
        audit = conn.execute(
            "SELECT action, target, \"after\" FROM audit_log WHERE action = 'users.delete'"
        ).fetchone()
        violations = conn.execute("PRAGMA foreign_key_check").fetchall()
    assert audit is not None and audit[1] == user_id
    assert json.loads(audit[2])["subscriptions_deleted"] == 1
    # No orphan row anywhere may reference the deleted user.
    assert violations == [], violations
    assert not (data_dir / "out1.bin").exists()
    assert not (data_dir / "up1.bin").exists()

    # Second delete: the user is gone now.
    resp = client.delete(f"/admin/users/{user_id}", headers=csrf_headers(client))
    assert resp.status_code == 404
    assert resp.json()["error"]["code"] == "user_not_found"


def test_delete_user_with_active_pro_subscription_removes_it(client):
    """FIX A regression test, mirroring the live failure: a user with an
    ACTIVE 'pro' subscription must delete cleanly (200), with the
    subscription row gone — merely canceling it leaves a NOT NULL FK
    to the deleted user row, which PostgreSQL refuses (500)."""
    user_id = _insert_user(client, "pro-subscriber@example.com")
    sub_id = str(uuid.uuid4())
    with _db(client) as conn:
        conn.execute(
            "INSERT INTO subscriptions (id, user_id, plan_id, provider_key,"
            " interval, status, cancel_at_period_end, created_at, updated_at)"
            " VALUES (?, ?, 'pro', 'manual_jazzcash', 'monthly', 'active', 0,"
            " '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:00+00:00')",
            (sub_id, user_id),
        )
    login_super(client)
    resp = client.delete(f"/admin/users/{user_id}", headers=csrf_headers(client))
    assert resp.status_code == 200, resp.text
    assert _row_count(client, "users", "WHERE id = ?", (user_id,)) == 0
    assert _row_count(client, "subscriptions", "WHERE user_id = ?", (user_id,)) == 0
    with _db(client) as conn:
        violations = conn.execute("PRAGMA foreign_key_check").fetchall()
    assert violations == [], violations


def test_delete_self_returns_403(client):
    self_id = _insert_user(client, SUPER_EMAIL)
    login_super(client)
    resp = client.delete(f"/admin/users/{self_id}", headers=csrf_headers(client))
    assert resp.status_code == 403, resp.text
    assert resp.json()["error"]["code"] == "cannot_delete_self"
    assert _row_count(client, "users", "WHERE id = ?", (self_id,)) == 1


def test_delete_admin_returns_403(client):
    admin_as_user_id = _insert_user(client, STAFF_EMAIL)
    login_super(client)
    resp = client.delete(
        f"/admin/users/{admin_as_user_id}", headers=csrf_headers(client)
    )
    assert resp.status_code == 403, resp.text
    assert resp.json()["error"]["code"] == "cannot_delete_admin"
    assert _row_count(client, "users", "WHERE id = ?", (admin_as_user_id,)) == 1


def test_delete_missing_user_returns_404(client):
    login_super(client)
    resp = client.delete(
        f"/admin/users/{uuid.uuid4()}", headers=csrf_headers(client)
    )
    assert resp.status_code == 404
    assert resp.json()["error"]["code"] == "user_not_found"


def test_delete_requires_users_write_permission(client):
    login_as(client, STAFF_EMAIL, "StaffAdminPass123")
    resp = client.delete(
        f"/admin/users/{client.user_id}", headers=csrf_headers(client)
    )
    assert resp.status_code == 403
    assert resp.json()["error"]["code"] == "admin_forbidden"
    assert _row_count(client, "users", "WHERE id = ?", (client.user_id,)) == 1
