"""Persist scan-specific operator confirmation; leave existing records unchanged."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

revision = 'bc284e910a72'
down_revision = 'ab19f0c2d671'
branch_labels = None
depends_on = None


def upgrade():
    for column in (
        sa.Column('authorization_policy', sa.String(32), nullable=True),
        sa.Column('target_url', sa.Text(), nullable=True),
        sa.Column('authorization_confirmed_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('authorized_modules', JSONB(), nullable=True),
        sa.Column('authorization_digest', sa.String(64), nullable=True),
    ):
        op.add_column('scans', column)


def downgrade():
    for name in ('authorization_digest', 'authorized_modules', 'authorization_confirmed_at', 'target_url', 'authorization_policy'):
        op.drop_column('scans', name)
