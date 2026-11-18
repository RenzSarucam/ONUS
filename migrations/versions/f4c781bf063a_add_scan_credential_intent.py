"""Record credential intent without storing credentials."""
from alembic import op
import sqlalchemy as sa

revision = "f4c781bf063a"
down_revision = "e3b9d7a2f651"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("scans", sa.Column("credentialed", sa.Boolean(), nullable=True))


def downgrade():
    op.drop_column("scans", "credentialed")
