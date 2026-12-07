"""Add company logo URL and report branding preference."""
from alembic import op
import sqlalchemy as sa

revision = "0004_company_report_branding"
down_revision = "0003_user_profiles"
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table("users") as batch:
        batch.add_column(sa.Column("company_logo_url", sa.String(2048), nullable=True))
        batch.add_column(sa.Column("include_logo_in_reports", sa.Boolean(), nullable=False, server_default=sa.false()))


def downgrade():
    with op.batch_alter_table("users") as batch:
        batch.drop_column("include_logo_in_reports")
        batch.drop_column("company_logo_url")
