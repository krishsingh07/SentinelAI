"""Use the finding review statuses exposed by the API."""

from alembic import op


revision = "0006_finding_review_statuses"
down_revision = "0005_project_ml_evaluation"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("vulnerabilities") as batch_op:
        batch_op.drop_constraint("ck_vulnerability_status", type_="check")

    op.execute("UPDATE vulnerabilities SET status = 'resolved' WHERE status = 'fixed'")
    op.execute("UPDATE vulnerabilities SET status = 'open' WHERE status = 'needs_review'")

    with op.batch_alter_table("vulnerabilities") as batch_op:
        batch_op.create_check_constraint(
            "ck_vulnerability_status",
            "status IN ('open', 'confirmed', 'false_positive', 'resolved')",
        )


def downgrade() -> None:
    with op.batch_alter_table("vulnerabilities") as batch_op:
        batch_op.drop_constraint("ck_vulnerability_status", type_="check")

    op.execute("UPDATE vulnerabilities SET status = 'needs_review' WHERE status = 'confirmed'")
    op.execute("UPDATE vulnerabilities SET status = 'fixed' WHERE status = 'resolved'")

    with op.batch_alter_table("vulnerabilities") as batch_op:
        batch_op.create_check_constraint(
            "ck_vulnerability_status",
            "status IN ('open', 'fixed', 'false_positive', 'needs_review')",
        )
