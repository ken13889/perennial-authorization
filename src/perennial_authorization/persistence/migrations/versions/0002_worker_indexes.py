"""Add worker/frontier lookup indexes without rewriting durable records.

Revision ID: 0002
Revises: 0001
"""

from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None

INDEXES = (
    ("ix_actions_pending", "actions", ["owner_id", "state", "created_at"]),
    ("ix_outbox_ready", "delivery_outbox", ["kind", "state", "available_at"]),
    ("ix_resolution_ready", "resolution_intents", ["state", "available_at"]),
    ("ix_sdk_action", "sdk_links", ["owner_id", "request_id"]),
    ("ix_pins_pending", "evidence_pins", ["state", "updated_at"]),
)


def upgrade():
    for name, table, columns in INDEXES:
        op.create_index(name, table, columns)


def downgrade():
    raise RuntimeError("Ordered forward migrations only; restore a validated backup instead.")
