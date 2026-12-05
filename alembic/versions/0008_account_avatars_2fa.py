"""Account page build: avatars + user 2FA + history indexes.

- ``users.avatar_key`` VARCHAR(100) NULL (chosen default avatar key;
  NO foreign key to avatars.key on purpose — deleting/deactivating an
  avatar must never delete users or break their profile).
- ``users.totp_secret`` TEXT NULL (AES-GCM encrypted TOTP secret) and
  ``users.totp_enabled`` BOOL NOT NULL DEFAULT FALSE.
- New table ``avatars`` (key PK, label, image_url, storage_path, sort,
  active, is_default, created_at), seeded with the 10 illustrated
  file-format defaults (owner order 2026-12-05 04:28): avatar-jpg,
  avatar-png, avatar-webp, avatar-gif, avatar-svg, avatar-pdf,
  avatar-bmp, avatar-tiff, avatar-avif, avatar-heic. The image files
  (1024x1024 PNG, 1:1) are uploaded through the admin later — seeded
  rows carry the /v1/avatars/{key}/image serve-route URL as a
  placeholder image_url. avatar-jpg is seeded as the default.
- New table ``user_recovery_codes`` (id, user_id FK, code_hash,
  used_at, created_at) — hashes only, never plaintext.
- D1 indexes on the hot tables: jobs(owner_key, created_at),
  jobs(user_id, created_at), notifications(user_id, created_at),
  notifications(user_id, read), uploads(owner_key),
  subscriptions(user_id), payment_requests(user_id, created_at).
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0008"
down_revision = "0007"
branch_labels = None
depends_on = None

# (key, label, sort) — format-based keys per owner order Q2.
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

INDEXES = [
    ("ix_jobs_owner_key_created_at", "jobs", ["owner_key", "created_at"]),
    ("ix_jobs_user_id_created_at", "jobs", ["user_id", "created_at"]),
    ("ix_notifications_user_id_created_at", "notifications", ["user_id", "created_at"]),
    ("ix_notifications_user_id_read", "notifications", ["user_id", "read"]),
    ("ix_uploads_owner_key", "uploads", ["owner_key"]),
    ("ix_subscriptions_user_id", "subscriptions", ["user_id"]),
    ("ix_payment_requests_user_id_created_at", "payment_requests", ["user_id", "created_at"]),
    ("ix_user_recovery_codes_user_id", "user_recovery_codes", ["user_id"]),
]


def upgrade() -> None:
    op.add_column("users", sa.Column("avatar_key", sa.String(100), nullable=True))
    op.add_column("users", sa.Column("avatar_custom_path", sa.Text(), nullable=True))
    op.add_column("users", sa.Column("totp_secret", sa.Text(), nullable=True))
    op.add_column(
        "users",
        sa.Column("totp_enabled", sa.Boolean(), nullable=False, server_default=sa.false()),
    )
    op.create_table(
        "avatars",
        sa.Column("key", sa.String(100), primary_key=True),
        sa.Column("label", sa.String(100), nullable=False),
        sa.Column("image_url", sa.Text(), nullable=False, server_default=""),
        sa.Column("storage_path", sa.Text(), nullable=True),
        sa.Column("sort", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("is_default", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.func.now()),
    )
    op.create_table(
        "user_recovery_codes",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("user_id", sa.String(36), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("code_hash", sa.String(64), nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.func.now()),
    )
    for name, table, columns in INDEXES:
        op.create_index(name, table, columns)
    # Seed the 10 default avatars (idempotent: skip keys that exist).
    conn = op.get_bind()
    existing = {row[0] for row in conn.execute(
        sa.text("SELECT key FROM avatars"))}
    for key, label, sort in AVATARS:
        if key in existing:
            continue
        conn.execute(
            sa.text(
                "INSERT INTO avatars (key, label, image_url, sort, active, "
                "is_default) VALUES (:key, :label, :image_url, :sort, :active, "
                ":is_default)"
            ),
            {
                "key": key,
                "label": label,
                "image_url": f"/v1/avatars/{key}/image",
                "sort": sort,
                "active": True,
                "is_default": key == "avatar-jpg",
            },
        )


def downgrade() -> None:
    for name, table, _columns in INDEXES:
        op.drop_index(name, table_name=table)
    op.drop_table("user_recovery_codes")
    op.drop_table("avatars")
    op.drop_column("users", "totp_enabled")
    op.drop_column("users", "totp_secret")
    op.drop_column("users", "avatar_custom_path")
    op.drop_column("users", "avatar_key")
