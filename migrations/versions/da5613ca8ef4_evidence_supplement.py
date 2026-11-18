"""Store one immutable imported evidence supplement per scan."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB, UUID

revision = "da5613ca8ef4"
down_revision = "f4c781bf063a"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table("evidence_supplements",
                    sa.Column("scan_id", UUID(as_uuid=True), sa.ForeignKey("scans.id", ondelete="CASCADE"), primary_key=True),
                    sa.Column("manifest", JSONB, nullable=False),
                    sa.Column("pdf_data", sa.LargeBinary, nullable=False))


def downgrade():
    op.drop_table("evidence_supplements")
