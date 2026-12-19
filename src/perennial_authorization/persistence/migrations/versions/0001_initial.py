"""Create the independent durable authorization journal.

Revision ID: 0001
Revises: None
"""

from alembic import op

from perennial_authorization.persistence.migrations.schema_v1 import Base

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None


def upgrade():
    # This frozen migration-local schema is never changed when live models evolve.
    for table in Base.metadata.sorted_tables:
        table.create(op.get_bind())


def downgrade():
    raise RuntimeError("Destructive downgrade is unsupported. Restore a validated backup instead.")
