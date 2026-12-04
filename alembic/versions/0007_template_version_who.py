"""Record who saved each email template version; test_email default.

Adds ``changed_by`` (the admin's email) and ``role`` (their admin
role, e.g. "super_admin") to email_template_versions, so the Settings
Email tab can show, per version, who changed the template. Both are
nullable: rows written before this migration have no author recorded.
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0007"
down_revision = "0006"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "email_template_versions",
        sa.Column("changed_by", sa.String(255), nullable=True),
    )
    op.add_column(
        "email_template_versions",
        sa.Column("role", sa.String(32), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("email_template_versions", "role")
    op.drop_column("email_template_versions", "changed_by")
