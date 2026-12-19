"""signup: invoice and subscription ids as text (Accounting uses UUIDs, rebill numbers)

Revision ID: 0004_billing_ids_text
Revises: 0003_signup_confirmation
Create Date: 2026-12-19
"""
from alembic import op
import sqlalchemy as sa

revision = "0004_billing_ids_text"
down_revision = "0003_signup_confirmation"
branch_labels = None
depends_on = None

COLUMNS = ("rebill_recurring_id", "bexio_invoice_id", "last_invoice_id")


def upgrade() -> None:
    with op.batch_alter_table("signup_orders") as batch:
        for column in COLUMNS:
            batch.alter_column(column, type_=sa.String(64), existing_type=sa.Integer(), existing_nullable=True,
                               postgresql_using=f"{column}::text")


def downgrade() -> None:
    with op.batch_alter_table("signup_orders") as batch:
        for column in COLUMNS:
            batch.alter_column(column, type_=sa.Integer(), existing_type=sa.String(64), existing_nullable=True,
                               postgresql_using=f"{column}::integer")
