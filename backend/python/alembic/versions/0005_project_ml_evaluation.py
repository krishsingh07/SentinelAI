"""Persist evaluation details for the project-specific configuration model."""

from alembic import op
import sqlalchemy as sa


revision = "0005_project_ml_evaluation"
down_revision = "0004_demo_data"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("ml_training_history", sa.Column("model_name", sa.String(length=160), nullable=True))
    op.add_column("ml_training_history", sa.Column("algorithm", sa.String(length=80), nullable=True))
    op.add_column("ml_training_history", sa.Column("precision", sa.Float(), nullable=True))
    op.add_column("ml_training_history", sa.Column("recall", sa.Float(), nullable=True))
    op.add_column("ml_training_history", sa.Column("f1_score", sa.Float(), nullable=True))
    op.add_column("ml_training_history", sa.Column("dataset_size", sa.Integer(), nullable=True))
    op.add_column("ml_training_history", sa.Column("dataset_source", sa.String(length=160), nullable=True))
    op.add_column("ml_training_history", sa.Column("feature_importance", sa.JSON(), nullable=True))


def downgrade() -> None:
    op.drop_column("ml_training_history", "feature_importance")
    op.drop_column("ml_training_history", "dataset_source")
    op.drop_column("ml_training_history", "dataset_size")
    op.drop_column("ml_training_history", "f1_score")
    op.drop_column("ml_training_history", "recall")
    op.drop_column("ml_training_history", "precision")
    op.drop_column("ml_training_history", "algorithm")
    op.drop_column("ml_training_history", "model_name")
