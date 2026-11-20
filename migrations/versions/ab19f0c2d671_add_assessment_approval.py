"""Bind new scans to durable developer approval and original domain proof."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import UUID, JSONB

revision = "ab19f0c2d671"
down_revision = "da5613ca8ef4"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table("applications",
        sa.Column("id", UUID(as_uuid=True), primary_key=True),
        sa.Column("owner_id", UUID(as_uuid=True), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("name", sa.String(160), nullable=False),
        sa.Column("domain", sa.String(255), nullable=False),
        sa.Column("developer_contact", sa.String(255), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False))
    op.create_index("ix_applications_owner_id", "applications", ["owner_id"])
    op.create_table("assessment_approvals",
        sa.Column("id", UUID(as_uuid=True), primary_key=True),
        sa.Column("application_id", UUID(as_uuid=True), sa.ForeignKey("applications.id"), nullable=False),
        sa.Column("owner_id", UUID(as_uuid=True), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("approved_by", sa.String(160), nullable=False),
        sa.Column("evidence_reference", sa.String(512), nullable=False),
        sa.Column("evidence_sha256", sa.String(64), nullable=False),
        sa.Column("operator_attested", sa.Boolean(), nullable=False),
        sa.Column("modules", JSONB, nullable=False),
        sa.Column("starts_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False))
    op.create_index("ix_assessment_approvals_owner_id", "assessment_approvals", ["owner_id"])
    op.create_index("ix_assessment_approvals_application_id", "assessment_approvals", ["application_id"])
    op.add_column("scans", sa.Column("approval_id", UUID(as_uuid=True), nullable=True))
    op.add_column("scans", sa.Column("domain_verification_id", UUID(as_uuid=True), nullable=True))
    op.create_foreign_key("fk_scans_approval", "scans", "assessment_approvals", ["approval_id"], ["id"])
    op.create_foreign_key("fk_scans_domain_verification", "scans", "domain_verifications", ["domain_verification_id"], ["id"])
    op.create_index("ix_scans_approval_id", "scans", ["approval_id"])


def downgrade():
    op.drop_index("ix_scans_approval_id", table_name="scans")
    op.drop_constraint("fk_scans_domain_verification", "scans", type_="foreignkey")
    op.drop_constraint("fk_scans_approval", "scans", type_="foreignkey")
    op.drop_column("scans", "domain_verification_id")
    op.drop_column("scans", "approval_id")
    op.drop_table("assessment_approvals")
    op.drop_table("applications")
