"""add external_resource_alerts

Revision ID: 6f2548f54877
Revises: scan_account_in_progress_index
"""

from alembic import op
import sqlalchemy as sa


revision = "6f2548f54877"
down_revision = "scan_account_in_progress_index"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "external_resource_alerts",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("account_id", sa.Integer(), nullable=False),
        sa.Column("resource_id", sa.String(length=255), nullable=False),
        sa.Column("resource_type", sa.String(length=255), nullable=False),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_emailed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["account_id"], ["aws_accounts.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "account_id",
            "resource_id",
            name="uq_ext_alert_account_resource",
        ),
    )
    op.create_index(
        op.f("ix_external_resource_alerts_account_id"),
        "external_resource_alerts",
        ["account_id"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index(
        op.f("ix_external_resource_alerts_account_id"),
        table_name="external_resource_alerts",
    )
    op.drop_table("external_resource_alerts")
