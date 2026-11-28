"""Scans, findings, test history, AI records, and model metrics.

Revision ID: 0002_assessments
"""

from alembic import op
import sqlalchemy as sa


revision = "0002_assessments"
down_revision = "0001_initial"
branch_labels = None
depends_on = None


_test_cases = [
    ("HTTPS-001", "HTTPS availability", "Check whether the approved target URL uses HTTPS.", ["Inspect the registered target scheme."], "HTTPS is used."),
    ("HTTPS-002", "HTTP to HTTPS redirection", "Check whether an HTTP response redirects to HTTPS without following it.", ["Observe one HTTP response and its Location header."], "A redirect points to HTTPS."),
    ("CSP-001", "Content-Security-Policy", "Check for the Content-Security-Policy response header.", ["Inspect response headers."], "A Content-Security-Policy header is present."),
    ("HSTS-001", "Strict-Transport-Security", "Check HSTS on HTTPS responses.", ["Inspect HTTPS response headers."], "Strict-Transport-Security is present on HTTPS."),
    ("XCTO-001", "X-Content-Type-Options", "Check MIME sniffing protection.", ["Inspect response headers."], "X-Content-Type-Options is set."),
    ("XFO-001", "X-Frame-Options", "Check clickjacking framing protection.", ["Inspect X-Frame-Options and CSP frame-ancestors."], "X-Frame-Options or CSP frame-ancestors is set."),
    ("REF-001", "Referrer-Policy", "Check referrer handling policy.", ["Inspect response headers."], "Referrer-Policy is set."),
    ("PERM-001", "Permissions-Policy", "Check browser feature restrictions.", ["Inspect response headers."], "Permissions-Policy is set."),
    ("COOKIE-001", "Cookie security flags", "Inspect Set-Cookie flags without storing cookie values.", ["Check for Secure, HttpOnly, and SameSite attributes."], "Session cookies use appropriate security attributes."),
    ("INFO-001", "Server information exposure", "Check common server technology headers.", ["Inspect Server and X-Powered-By response headers."], "Unnecessary technology details are not disclosed."),
    ("RBAC-ADMIN", "Administrator role permissions", "Verify admin-only policy grants access only to administrators.", ["Compare the configured roles against the admin policy."], "Only administrators are allowed."),
    ("RBAC-ANALYST", "Analyst role permissions", "Verify analyst permissions allow analysts and administrators.", ["Compare the configured roles against the analysis policy."], "Analysts and administrators are allowed."),
    ("RBAC-VIEWER", "Viewer role restrictions", "Verify viewer policy is limited to read-only access.", ["Check the read-only viewer role policy."], "Only viewers are allowed by the viewer policy."),
    ("RBAC-ANON", "Unauthenticated access blocked", "Verify the protected test execution endpoint rejects requests without a bearer token.", ["Call this test case without an Authorization header."], "The anonymous request is blocked."),
]


def upgrade() -> None:
    op.create_table(
        "test_cases",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("name", sa.String(length=200), nullable=False),
        sa.Column("objective", sa.Text(), nullable=False),
        sa.Column("steps", sa.JSON(), nullable=False),
        sa.Column("expected_result", sa.Text(), nullable=False),
        sa.Column("active", sa.Boolean(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.bulk_insert(
        sa.table(
            "test_cases",
            sa.column("id", sa.String()),
            sa.column("name", sa.String()),
            sa.column("objective", sa.Text()),
            sa.column("steps", sa.JSON()),
            sa.column("expected_result", sa.Text()),
            sa.column("active", sa.Boolean()),
        ),
        [
            {
                "id": case_id,
                "name": name,
                "objective": objective,
                "steps": steps,
                "expected_result": expected,
                "active": True,
            }
            for case_id, name, objective, steps, expected in _test_cases
        ],
    )

    op.create_table(
        "scans",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("target_id", sa.String(length=36), nullable=False),
        sa.Column("initiated_by", sa.String(length=36), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("duration_ms", sa.Integer(), nullable=False),
        sa.Column("final_url", sa.String(length=2048), nullable=False),
        sa.Column("http_status", sa.Integer(), nullable=True),
        sa.Column("checks", sa.JSON(), nullable=False),
        sa.Column("label", sa.String(length=24), nullable=False),
        sa.ForeignKeyConstraint(["initiated_by"], ["users.id"]),
        sa.ForeignKeyConstraint(["target_id"], ["targets.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_scans_target_id", "scans", ["target_id"], unique=False)

    op.create_table(
        "vulnerabilities",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("target_id", sa.String(length=36), nullable=False),
        sa.Column("scan_id", sa.String(length=36), nullable=False),
        sa.Column("test_case_id", sa.String(length=64), nullable=True),
        sa.Column("name", sa.String(length=240), nullable=False),
        sa.Column("category", sa.String(length=120), nullable=False),
        sa.Column("severity", sa.String(length=24), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("evidence", sa.Text(), nullable=False),
        sa.Column("remediation", sa.Text(), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("detected_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "severity IN ('critical', 'high', 'medium', 'low', 'informational')",
            name="ck_vulnerability_severity",
        ),
        sa.CheckConstraint(
            "status IN ('open', 'fixed', 'false_positive', 'needs_review')",
            name="ck_vulnerability_status",
        ),
        sa.ForeignKeyConstraint(["scan_id"], ["scans.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["target_id"], ["targets.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["test_case_id"], ["test_cases.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_vulnerabilities_target_id", "vulnerabilities", ["target_id"], unique=False)
    op.create_index("ix_vulnerabilities_scan_id", "vulnerabilities", ["scan_id"], unique=False)

    op.create_table(
        "test_results",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("test_case_id", sa.String(length=64), nullable=False),
        sa.Column("target_id", sa.String(length=36), nullable=True),
        sa.Column("vulnerability_id", sa.String(length=36), nullable=True),
        sa.Column("executed_by", sa.String(length=36), nullable=True),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("actual_result", sa.Text(), nullable=False),
        sa.Column("evidence", sa.Text(), nullable=False),
        sa.Column("executed_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["executed_by"], ["users.id"]),
        sa.ForeignKeyConstraint(["target_id"], ["targets.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["test_case_id"], ["test_cases.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["vulnerability_id"], ["vulnerabilities.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_test_results_test_case_id", "test_results", ["test_case_id"], unique=False)
    op.create_index("ix_test_results_target_id", "test_results", ["target_id"], unique=False)

    op.create_table(
        "ai_analyses",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("vulnerability_id", sa.String(length=36), nullable=False),
        sa.Column("provider", sa.String(length=32), nullable=False),
        sa.Column("response", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["vulnerability_id"], ["vulnerabilities.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_ai_analyses_vulnerability_id", "ai_analyses", ["vulnerability_id"], unique=False)

    op.create_table(
        "ml_training_history",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("training_samples", sa.Integer(), nullable=False),
        sa.Column("testing_samples", sa.Integer(), nullable=False),
        sa.Column("accuracy", sa.Float(), nullable=False),
        sa.Column("confusion_matrix", sa.JSON(), nullable=False),
        sa.Column("trained_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )


def downgrade() -> None:
    op.drop_table("ml_training_history")
    op.drop_index("ix_ai_analyses_vulnerability_id", table_name="ai_analyses")
    op.drop_table("ai_analyses")
    op.drop_index("ix_test_results_target_id", table_name="test_results")
    op.drop_index("ix_test_results_test_case_id", table_name="test_results")
    op.drop_table("test_results")
    op.drop_index("ix_vulnerabilities_scan_id", table_name="vulnerabilities")
    op.drop_index("ix_vulnerabilities_target_id", table_name="vulnerabilities")
    op.drop_table("vulnerabilities")
    op.drop_index("ix_scans_target_id", table_name="scans")
    op.drop_table("scans")
    op.drop_table("test_cases")
