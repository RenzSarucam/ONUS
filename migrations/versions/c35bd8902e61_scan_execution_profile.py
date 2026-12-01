"""Bind execution profile without changing historical jobs or reports."""
from alembic import op
import sqlalchemy as sa

revision = 'c35bd8902e61'
down_revision = 'bc284e910a72'
branch_labels = None
depends_on = None


def upgrade():
    op.add_column('scans', sa.Column('execution_profile', sa.String(16), nullable=True))


def downgrade():
    op.drop_column('scans', 'execution_profile')
