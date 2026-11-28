"""Mark and track seeded demonstration data.

Revision ID: 0004_demo_data
"""

from alembic import op
import sqlalchemy as sa


revision = "0004_demo_data"
down_revision = "0003_ai_assistant"
branch_labels = None
depends_on = None


def upgrade() -> None:
    for table_name in (
        "targets",
        "scans",
        "vulnerabilities",
        "test_results",
        "ml_predictions",
        "ml_training_history",
    ):
        op.add_column(
            table_name,
            sa.Column("is_demo", sa.Boolean(), server_default=sa.false(), nullable=False),
        )

    op.create_table(
        "demo_report_history",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("target_id", sa.String(length=36), nullable=False),
        sa.Column("report_type", sa.String(length=16), nullable=False),
        sa.Column("generated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("summary", sa.Text(), nullable=False),
        sa.Column("is_demo", sa.Boolean(), server_default=sa.false(), nullable=False),
        sa.ForeignKeyConstraint(["target_id"], ["targets.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_demo_report_history_target_id", "demo_report_history", ["target_id"])


def downgrade() -> None:
    op.drop_index("ix_demo_report_history_target_id", table_name="demo_report_history")
    op.drop_table("demo_report_history")
    for table_name in reversed(
        (
            "targets",
            "scans",
            "vulnerabilities",
            "test_results",
            "ml_predictions",
            "ml_training_history",
        )
    ):
        op.drop_column(table_name, "is_demo")
