"""Add optional user profile fields."""
from alembic import op
import sqlalchemy as sa

revision = "0003_user_profiles"
down_revision = "0002_groups_oidc"
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table("users") as batch:
        batch.add_column(sa.Column("display_name", sa.String(160), nullable=True))
        batch.add_column(sa.Column("avatar_url", sa.String(2048), nullable=True))
        batch.add_column(sa.Column("company", sa.String(160), nullable=True))
        batch.add_column(sa.Column("job_title", sa.String(160), nullable=True))
        batch.add_column(sa.Column("linkedin_url", sa.String(2048), nullable=True))
        batch.add_column(sa.Column("phone", sa.String(40), nullable=True))
        batch.add_column(sa.Column("location", sa.String(160), nullable=True))
        batch.add_column(sa.Column("bio", sa.Text(), nullable=True))
        batch.add_column(sa.Column("website_url", sa.String(2048), nullable=True))


def downgrade():
    with op.batch_alter_table("users") as batch:
        batch.drop_column("website_url")
        batch.drop_column("bio")
        batch.drop_column("location")
        batch.drop_column("phone")
        batch.drop_column("linkedin_url")
        batch.drop_column("job_title")
        batch.drop_column("company")
        batch.drop_column("avatar_url")
        batch.drop_column("display_name")
