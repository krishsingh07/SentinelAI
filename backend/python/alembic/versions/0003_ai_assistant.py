"""Conversations, knowledge base, AI settings, and prediction history.

Revision ID: 0003_ai_assistant
"""

from datetime import datetime, timezone

from alembic import op
import sqlalchemy as sa


revision = "0003_ai_assistant"
down_revision = "0002_assessments"
branch_labels = None
depends_on = None


_knowledge_entries = [
    {
        "id": "kb-https-tls",
        "title": "HTTPS and transport security",
        "topic": "HTTPS and TLS",
        "content": (
            "HTTPS protects data in transit using TLS, but does not prove that an application is safe. "
            "Use a currently supported TLS configuration, valid certificates, and redirect HTTP to HTTPS. "
            "HTTP Strict Transport Security (HSTS) asks browsers to use HTTPS on later visits and is meaningful "
            "only when sent over HTTPS. Check the actual response and deployment behavior before claiming a fix."
        ),
        "source_name": "OWASP Transport Layer Security Cheat Sheet",
        "source_url": "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html",
        "uploaded_filename": None,
        "is_builtin": True,
    },
    {
        "id": "kb-security-headers",
        "title": "Security response headers",
        "topic": "Security headers",
        "content": (
            "Content-Security-Policy can limit the sources a browser may load and can reduce some cross-site scripting "
            "impact; it must fit the application and should be tested before enforcement. X-Content-Type-Options: "
            "nosniff reduces MIME sniffing. X-Frame-Options or CSP frame-ancestors controls framing. Referrer-Policy "
            "limits referrer information, and Permissions-Policy can restrict browser features. A missing header is "
            "a configuration observation, not proof that an exploit occurred."
        ),
        "source_name": "OWASP Secure Headers Project",
        "source_url": "https://owasp.org/www-project-secure-headers/",
        "uploaded_filename": None,
        "is_builtin": True,
    },
    {
        "id": "kb-cookie-security",
        "title": "Cookie security attributes",
        "topic": "Cookie security",
        "content": (
            "Secure restricts a cookie to HTTPS. HttpOnly prevents ordinary page scripts from reading it. SameSite "
            "helps limit some cross-site cookie sending; choose Strict, Lax, or None based on the real sign-in flow, "
            "and SameSite=None requires Secure in modern browsers. These flags reduce specific risks but do not "
            "replace authorization checks or protection against cross-site request forgery."
        ),
        "source_name": "OWASP Session Management Cheat Sheet",
        "source_url": "https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html",
        "uploaded_filename": None,
        "is_builtin": True,
    },
    {
        "id": "kb-access-control",
        "title": "Authentication and access control",
        "topic": "Authentication and authorization",
        "content": (
            "Authentication establishes who is making a request; authorization checks whether that identity may "
            "perform the requested action on that specific resource. Enforce authorization on the server for every "
            "request, apply least privilege, and check object ownership to prevent insecure direct object references. "
            "A UI restriction alone is not an access-control boundary. Verify both permitted and denied cases."
        ),
        "source_name": "OWASP Authorization Cheat Sheet",
        "source_url": "https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html",
        "uploaded_filename": None,
        "is_builtin": True,
    },
    {
        "id": "kb-input-validation",
        "title": "Common web vulnerability remediation",
        "topic": "Web vulnerability remediation",
        "content": (
            "Use context-aware output encoding to prevent cross-site scripting, parameterized queries to prevent SQL "
            "injection, server-side authorization checks to prevent access-control bypass, and safe defaults with "
            "validated inputs. Prefer framework protections and avoid writing custom cryptography. Verify a remediation "
            "with a focused retest and preserve the observed result; do not infer a fix from a code change alone."
        ),
        "source_name": "OWASP Cheat Sheet Series",
        "source_url": "https://cheatsheetseries.owasp.org/",
        "uploaded_filename": None,
        "is_builtin": True,
    },
]
_migration_time = datetime.now(timezone.utc)
for _entry in _knowledge_entries:
    _entry["created_at"] = _migration_time
    _entry["updated_at"] = _migration_time


def upgrade() -> None:
    op.create_table(
        "ai_conversations",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("owner_id", sa.String(length=36), nullable=False),
        sa.Column("title", sa.String(length=160), nullable=False),
        sa.Column("context", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["owner_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_ai_conversations_owner_id", "ai_conversations", ["owner_id"], unique=False)

    op.create_table(
        "ai_messages",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("conversation_id", sa.String(length=36), nullable=False),
        sa.Column("role", sa.String(length=16), nullable=False),
        sa.Column("content", sa.Text(), nullable=False),
        sa.Column("context", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["conversation_id"], ["ai_conversations.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_ai_messages_conversation_id", "ai_messages", ["conversation_id"], unique=False)

    op.create_table(
        "knowledge_entries",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("title", sa.String(length=200), nullable=False),
        sa.Column("topic", sa.String(length=100), nullable=False),
        sa.Column("content", sa.Text(), nullable=False),
        sa.Column("source_name", sa.String(length=200), nullable=True),
        sa.Column("source_url", sa.String(length=2048), nullable=True),
        sa.Column("uploaded_filename", sa.String(length=255), nullable=True),
        sa.Column("is_builtin", sa.Boolean(), nullable=False),
        sa.Column("created_by", sa.String(length=36), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["created_by"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.bulk_insert(sa.table("knowledge_entries", *[
        sa.column(name, column_type)
        for name, column_type in (
            ("id", sa.String()),
            ("title", sa.String()),
            ("topic", sa.String()),
            ("content", sa.Text()),
            ("source_name", sa.String()),
            ("source_url", sa.String()),
            ("uploaded_filename", sa.String()),
            ("is_builtin", sa.Boolean()),
            ("created_at", sa.DateTime(timezone=True)),
            ("updated_at", sa.DateTime(timezone=True)),
        )
    ]), _knowledge_entries)

    op.create_table(
        "ai_configuration",
        sa.Column("id", sa.String(length=32), nullable=False),
        sa.Column("provider", sa.String(length=64), nullable=False),
        sa.Column("model", sa.String(length=160), nullable=False),
        sa.Column("base_url", sa.String(length=500), nullable=False),
        sa.Column("updated_by", sa.String(length=36), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["updated_by"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )

    op.create_table(
        "ml_predictions",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("user_id", sa.String(length=36), nullable=False),
        sa.Column("features", sa.JSON(), nullable=False),
        sa.Column("predicted_risk", sa.String(length=32), nullable=False),
        sa.Column("note", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_ml_predictions_user_id", "ml_predictions", ["user_id"], unique=False)


def downgrade() -> None:
    op.drop_index("ix_ml_predictions_user_id", table_name="ml_predictions")
    op.drop_table("ml_predictions")
    op.drop_table("ai_configuration")
    op.drop_table("knowledge_entries")
    op.drop_index("ix_ai_messages_conversation_id", table_name="ai_messages")
    op.drop_table("ai_messages")
    op.drop_index("ix_ai_conversations_owner_id", table_name="ai_conversations")
    op.drop_table("ai_conversations")
