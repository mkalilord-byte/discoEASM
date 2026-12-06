"""Introduce group tenancy, scoped roles and OIDC provider configuration."""
from alembic import op
import sqlalchemy as sa
revision = "0002_groups_oidc"
down_revision = "0001_initial"
branch_labels = None
depends_on = None

def upgrade():
    op.create_table("groups",sa.Column("id",sa.Integer(),primary_key=True),sa.Column("name",sa.String(120),nullable=False,unique=True),sa.Column("created_at",sa.DateTime(timezone=True),nullable=False))
    op.create_index("ix_groups_name","groups",["name"])
    with op.batch_alter_table("users") as batch:
        batch.add_column(sa.Column("group_id",sa.Integer(),nullable=True))
        batch.add_column(sa.Column("oidc_issuer",sa.String(500),nullable=True))
        batch.add_column(sa.Column("oidc_subject",sa.String(255),nullable=True))
        batch.create_foreign_key("fk_users_group_id_groups","groups",["group_id"],["id"],ondelete="SET NULL")
    op.create_index("ix_users_group_id","users",["group_id"])
    with op.batch_alter_table("assets") as batch:
        batch.add_column(sa.Column("group_id",sa.Integer(),nullable=True))
        batch.create_foreign_key("fk_assets_group_id_groups","groups",["group_id"],["id"],ondelete="SET NULL")
    op.create_index("ix_assets_group_id","assets",["group_id"])
    with op.batch_alter_table("scans") as batch:
        batch.add_column(sa.Column("group_id",sa.Integer(),nullable=True))
        batch.create_foreign_key("fk_scans_group_id_groups","groups",["group_id"],["id"],ondelete="SET NULL")
    op.create_index("ix_scans_group_id","scans",["group_id"])
    op.create_table("idp_config",sa.Column("id",sa.Integer(),primary_key=True),sa.Column("enabled",sa.Boolean(),nullable=False,server_default=sa.false()),sa.Column("issuer_url",sa.String(1000),nullable=False,server_default=""),sa.Column("client_id",sa.String(500),nullable=False,server_default=""),sa.Column("client_secret_encrypted",sa.Text(),nullable=False,server_default=""),sa.Column("scopes",sa.String(500),nullable=False,server_default="openid profile email"),sa.Column("auto_provision",sa.Boolean(),nullable=False,server_default=sa.true()),sa.Column("default_role",sa.String(20),nullable=False,server_default="viewer"),sa.Column("default_group_id",sa.Integer(),sa.ForeignKey("groups.id",ondelete="SET NULL"),nullable=True))
    bind=op.get_bind()
    for u in bind.execute(sa.text("SELECT id, role FROM users")).mappings().all():
        gid=bind.execute(sa.text("INSERT INTO groups (name,created_at) VALUES (:n,CURRENT_TIMESTAMP) RETURNING id"),{"n":"legacy-"+str(u["id"])}).scalar_one()
        role="contributor" if u["role"]=="operator" else ("admin" if u["role"]=="admin" else "viewer")
        bind.execute(sa.text("UPDATE users SET group_id=:g,role=:r WHERE id=:u"),{"g":gid,"r":role,"u":u["id"]})
        bind.execute(sa.text("UPDATE assets SET group_id=:g WHERE owner_id=:u"),{"g":gid,"u":u["id"]})
        bind.execute(sa.text("UPDATE scans SET group_id=:g WHERE owner_id=:u"),{"g":gid,"u":u["id"]})

def downgrade():
    op.drop_table("idp_config")
    for table in ("scans","assets"):
        op.drop_index(f"ix_{table}_group_id",table_name=table)
        with op.batch_alter_table(table) as batch:
            batch.drop_constraint(f"fk_{table}_group_id_groups",type_="foreignkey")
            batch.drop_column("group_id")
    op.drop_index("ix_users_group_id",table_name="users")
    with op.batch_alter_table("users") as batch:
        batch.drop_constraint("fk_users_group_id_groups",type_="foreignkey")
        batch.drop_column("group_id")
        batch.drop_column("oidc_subject")
        batch.drop_column("oidc_issuer")
    op.drop_index("ix_groups_name",table_name="groups"); op.drop_table("groups")
