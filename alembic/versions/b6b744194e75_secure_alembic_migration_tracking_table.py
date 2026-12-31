"""Secure Alembic migration tracking table

Revision ID: b6b744194e75
Revises: 67188f8b7a53
Create Date: 2026-12-31 11:09:05.268585

"""
from typing import Sequence, Union

from alembic import op

# revision identifiers, used by Alembic.
revision: str = 'b6b744194e75'
down_revision: Union[str, Sequence[str], None] = '67188f8b7a53'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

SUPABASE_CLIENT_ROLES = ('anon', 'authenticated')


def upgrade() -> None:
    """Enable RLS and revoke client-facing privileges on public.alembic_version.

    Alembic creates ``public.alembic_version`` automatically outside the initial
    migration's table-creation statements, so Supabase's default schema grants
    can expose it to ``anon`` and ``authenticated``.

    All statements here are idempotent in PostgreSQL: running them again when
    RLS is already enabled or privileges were already revoked succeeds safely.
    No permissive RLS policies are created, and the database owner retains full
    ability to manage migrations.
    """
    op.execute('ALTER TABLE public.alembic_version ENABLE ROW LEVEL SECURITY;')
    op.execute('REVOKE ALL PRIVILEGES ON TABLE public.alembic_version FROM PUBLIC;')

    for role_name in SUPABASE_CLIENT_ROLES:
        op.execute(
            f"DO $$ BEGIN "
            f"IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{role_name}') THEN "
            f"REVOKE ALL PRIVILEGES ON TABLE public.alembic_version FROM {role_name}; "
            f"END IF; END $$;"
        )


def downgrade() -> None:
    """Intentionally leave public.alembic_version security hardening in place.

    Restoring PUBLIC, anon, or authenticated privileges (or disabling RLS) on
    the migration tracking table would reintroduce an unnecessary security
    exposure, so downgrading this revision is deliberately a no-op.
    """
    pass
