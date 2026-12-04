"""Add email_template_versions (recoverable template history).

Before an email template is overwritten or deleted, its previous
content is saved here (action "updated" / "deleted"), so the old
version can be recovered from the Settings Email tab. ``version`` is
a per-key sequence starting at 1. See app/models.py
EmailTemplateVersion and app/routers_admin.py (PATCH
/settings/email, DELETE /settings/email-templates/{key}, GET/POST
.../versions...).
"""

from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0006"
down_revision = "0005"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "email_template_versions",
        sa.Column("id", sa.BigInteger(), nullable=False),
        sa.Column("template_key", sa.String(100), nullable=False),
        sa.Column("subject", sa.String(255), nullable=False),
        sa.Column("body", sa.Text(), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("action", sa.String(20), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_email_template_versions_key_version",
        "email_template_versions", ["template_key", "version"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_email_template_versions_key_version",
        table_name="email_template_versions",
    )
    op.drop_table("email_template_versions")
