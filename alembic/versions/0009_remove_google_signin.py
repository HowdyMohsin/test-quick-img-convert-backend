"""Remove Google sign-in completely (owner order 2026-12-05 04:36).

- Deletes any auth_identities rows (Google was the only provider) and
  drops the ``auth_identities`` table.
- Deletes any site_settings keys for Google OAuth (key LIKE 'google%').
- There was never a ``google_id`` column on users (verified: no such
  column exists), so nothing to drop there.
- Live-database counts taken before this removal (2026-12-05):
  auth_identities rows 0 (google 0); users without a password_hash 1,
  which was a soft-deleted anonymized row
  (deleted-*@deleted.invalid), NOT a Google-only user; 0 verified
  users without a password. No Google-only user is locked out by this.
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0009"
down_revision = "0008"
branch_labels = None
depends_on = None


def upgrade() -> None:
    conn = op.get_bind()
    conn.execute(sa.text("DELETE FROM auth_identities WHERE provider = 'google'"))
    conn.execute(sa.text("DELETE FROM site_settings WHERE key LIKE 'google%'"))
    op.drop_table("auth_identities")


def downgrade() -> None:
    op.create_table(
        "auth_identities",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("user_id", sa.String(36), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("provider", sa.String(50), nullable=False),
        sa.Column("subject", sa.String(255), nullable=False),
        sa.Column("email", sa.String(255), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.func.now()),
        sa.UniqueConstraint("provider", "subject",
                            name="uq_auth_identities_provider_subject"),
    )
