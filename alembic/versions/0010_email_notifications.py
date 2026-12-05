"""Add users.email_notifications (Notifications-tab toggle).

Owner order 2026-12-05 04:56: the "Email notifications for
conversions and plan updates" toggle moved from Settings →
Preferences to the Notifications tab, and it had NO backend field
(it was display-only). This migration adds the column:

- ``users.email_notifications`` BOOLEAN NOT NULL DEFAULT TRUE.
  Existing rows get TRUE from the server default (a new account
  receives conversion/plan emails unless it opts out).

Distinct from ``users.marketing_opt_in`` (marketing emails;
transactional emails are always on).
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0010"
down_revision = "0009"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "users",
        sa.Column("email_notifications", sa.Boolean(), nullable=False,
                  server_default=sa.true()),
    )


def downgrade() -> None:
    op.drop_column("users", "email_notifications")
