"""Initial users, assets, scans and findings tables."""
from alembic import op
import sqlalchemy as sa
revision = "0001_initial"
down_revision = None
branch_labels = None
depends_on = None
def upgrade():
    op.create_table("users", sa.Column("id", sa.Integer(), primary_key=True), sa.Column("email", sa.String(320), nullable=False), sa.Column("password_hash", sa.String(255), nullable=False), sa.Column("role", sa.String(20), nullable=False), sa.Column("is_active", sa.Boolean(), nullable=False), sa.Column("created_at", sa.DateTime(timezone=True), nullable=False), sa.UniqueConstraint("email"))
    op.create_index("ix_users_email", "users", ["email"])
    op.create_table("assets", sa.Column("id", sa.Integer(), primary_key=True), sa.Column("owner_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False), sa.Column("name", sa.String(120), nullable=False), sa.Column("host", sa.String(253), nullable=False), sa.Column("port", sa.Integer(), nullable=False), sa.Column("scheme", sa.String(10), nullable=False), sa.Column("created_at", sa.DateTime(timezone=True), nullable=False), sa.UniqueConstraint("owner_id", "host", "port", name="uq_asset_owner_host_port"))
    op.create_index("ix_assets_owner_id", "assets", ["owner_id"]); op.create_index("ix_assets_host", "assets", ["host"])
    op.create_table("scans", sa.Column("id", sa.Integer(), primary_key=True), sa.Column("owner_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False), sa.Column("asset_id", sa.Integer(), sa.ForeignKey("assets.id", ondelete="CASCADE"), nullable=False), sa.Column("status", sa.String(20), nullable=False), sa.Column("task_id", sa.String(64)), sa.Column("attempts", sa.Integer(), nullable=False), sa.Column("error", sa.Text()), sa.Column("result", sa.JSON()), sa.Column("created_at", sa.DateTime(timezone=True), nullable=False), sa.Column("started_at", sa.DateTime(timezone=True)), sa.Column("finished_at", sa.DateTime(timezone=True)))
    op.create_index("ix_scans_owner_id", "scans", ["owner_id"]); op.create_index("ix_scans_asset_id", "scans", ["asset_id"]); op.create_index("ix_scans_status", "scans", ["status"])
    op.create_table("findings", sa.Column("id", sa.Integer(), primary_key=True), sa.Column("scan_id", sa.Integer(), sa.ForeignKey("scans.id", ondelete="CASCADE"), nullable=False), sa.Column("finding_key", sa.String(120), nullable=False), sa.Column("title", sa.String(240), nullable=False), sa.Column("severity", sa.String(20), nullable=False), sa.Column("confidence", sa.String(20), nullable=False), sa.Column("evidence", sa.JSON(), nullable=False), sa.Column("description", sa.Text(), nullable=False))
    op.create_index("ix_findings_scan_id", "findings", ["scan_id"]); op.create_index("ix_findings_finding_key", "findings", ["finding_key"])
def downgrade():
    op.drop_table("findings"); op.drop_table("scans"); op.drop_table("assets"); op.drop_table("users")
