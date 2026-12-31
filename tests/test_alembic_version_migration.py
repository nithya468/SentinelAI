"""Offline unit tests for the Alembic migration tracking table security revision.

Mocks Alembic's ``op`` proxy so no live PostgreSQL or Supabase connection is made.
"""

import importlib.util
from pathlib import Path
from types import ModuleType
from unittest.mock import MagicMock, patch

MIGRATION_PATH = (
    Path(__file__).resolve().parents[1]
    / "alembic"
    / "versions"
    / "b6b744194e75_secure_alembic_migration_tracking_table.py"
)
CLIENT_ROLES = ("anon", "authenticated")


def _load_migration() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "test_alembic_version_migration_module", MIGRATION_PATH
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_alembic_version_migration_linkage() -> None:
    """New revision chains cleanly onto initial migration 67188f8b7a53."""
    migration = _load_migration()

    assert migration.revision == "b6b744194e75"
    assert migration.down_revision == "67188f8b7a53"


def test_alembic_version_migration_upgrade_security() -> None:
    """upgrade() enables RLS and revokes PUBLIC/anon/authenticated without grants."""
    migration = _load_migration()
    mock_op = MagicMock()

    with patch.object(migration, "op", mock_op):
        migration.upgrade()

    executed_sql = [call.args[0] for call in mock_op.execute.call_args_list]
    assert "ALTER TABLE public.alembic_version ENABLE ROW LEVEL SECURITY;" in executed_sql
    assert (
        "REVOKE ALL PRIVILEGES ON TABLE public.alembic_version FROM PUBLIC;"
        in executed_sql
    )
    for role_name in CLIENT_ROLES:
        assert any(
            f"rolname = '{role_name}'" in sql
            and f"REVOKE ALL PRIVILEGES ON TABLE public.alembic_version FROM {role_name};"
            in sql
            for sql in executed_sql
        )

    for sql in executed_sql:
        upper = sql.upper()
        assert "CREATE POLICY" not in upper
        assert "GRANT " not in upper
        assert "DROP " not in upper

    mock_op.create_table.assert_not_called()
    mock_op.drop_table.assert_not_called()


def test_alembic_version_migration_upgrade_is_idempotent() -> None:
    """Calling upgrade() repeatedly issues the same safe, idempotent SQL statements."""
    migration = _load_migration()
    mock_op = MagicMock()

    with patch.object(migration, "op", mock_op):
        migration.upgrade()
        first_run = [call.args[0] for call in mock_op.execute.call_args_list]
        mock_op.execute.reset_mock()
        migration.upgrade()
        second_run = [call.args[0] for call in mock_op.execute.call_args_list]

    assert first_run == second_run


def test_alembic_version_migration_downgrade_does_not_restore_privileges() -> None:
    """downgrade() is an intentional no-op and documents the security rationale."""
    migration = _load_migration()
    mock_op = MagicMock()

    with patch.object(migration, "op", mock_op):
        migration.downgrade()

    mock_op.execute.assert_not_called()
    assert migration.downgrade.__doc__ is not None
    assert "no-op" in migration.downgrade.__doc__
    assert "security" in migration.downgrade.__doc__.lower()
