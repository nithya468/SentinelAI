"""Offline unit tests for the initial Alembic migration security hardening.

These tests mock Alembic's ``op`` proxy so no live PostgreSQL or Supabase
database connection is ever made.
"""

import importlib.util
from pathlib import Path
from types import ModuleType
from unittest.mock import MagicMock, patch

MIGRATION_PATH = (
    Path(__file__).resolve().parents[1]
    / "alembic"
    / "versions"
    / "67188f8b7a53_create_initial_sentinelai_database_.py"
)

EXPECTED_TABLES = (
    "vulnerabilities",
    "kev_records",
    "epss_history",
    "intelligence_snapshots",
)
EXPECTED_SEQUENCES = (
    "epss_history_id_seq",
    "intelligence_snapshots_id_seq",
)
CLIENT_ROLES = ("anon", "authenticated")


def _load_migration() -> ModuleType:
    spec = importlib.util.spec_from_file_location(
        "test_initial_migration_module", MIGRATION_PATH
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_initial_migration_identifiers() -> None:
    """Revision ID and root down_revision remain unchanged."""
    migration = _load_migration()

    assert migration.revision == "67188f8b7a53"
    assert migration.down_revision is None


def test_initial_migration_upgrade_creates_tables_and_applies_security() -> None:
    """upgrade() creates all four tables, enables RLS, and revokes client privileges."""
    migration = _load_migration()
    call_order: list[tuple[str, str]] = []
    mock_op = MagicMock()
    mock_op.f.side_effect = lambda name: name
    mock_op.create_table.side_effect = lambda table_name, *args, **kwargs: call_order.append(
        ("create_table", table_name)
    )
    mock_op.execute.side_effect = lambda sql: call_order.append(("execute", sql))

    with patch.object(migration, "op", mock_op):
        migration.upgrade()

    created_tables = [arg for kind, arg in call_order if kind == "create_table"]
    assert set(created_tables) == set(EXPECTED_TABLES)
    assert len(created_tables) == 4

    # All security SQL must execute strictly after all four tables are created.
    last_create_index = max(
        idx for idx, (kind, _) in enumerate(call_order) if kind == "create_table"
    )
    first_execute_index = min(
        idx for idx, (kind, _) in enumerate(call_order) if kind == "execute"
    )
    assert first_execute_index > last_create_index

    executed_sql = [sql for kind, sql in call_order if kind == "execute"]

    # No permissive policies or frontend grants should be created.
    for sql in executed_sql:
        upper = sql.upper()
        assert "CREATE POLICY" not in upper
        assert "GRANT " not in upper

    # Every table must enable RLS and revoke privileges from PUBLIC, anon, and authenticated.
    for table_name in EXPECTED_TABLES:
        assert f"ALTER TABLE public.{table_name} ENABLE ROW LEVEL SECURITY;" in executed_sql
        assert f"REVOKE ALL PRIVILEGES ON TABLE public.{table_name} FROM PUBLIC;" in executed_sql
        for role_name in CLIENT_ROLES:
            assert any(
                f"rolname = '{role_name}'" in sql
                and f"REVOKE ALL PRIVILEGES ON TABLE public.{table_name} FROM {role_name};" in sql
                for sql in executed_sql
            )

    # Every auto-increment sequence must revoke privileges from PUBLIC, anon, and authenticated.
    for sequence_name in EXPECTED_SEQUENCES:
        assert (
            f"REVOKE ALL PRIVILEGES ON SEQUENCE public.{sequence_name} FROM PUBLIC;"
            in executed_sql
        )
        for role_name in CLIENT_ROLES:
            assert any(
                f"rolname = '{role_name}'" in sql
                and f"REVOKE ALL PRIVILEGES ON SEQUENCE public.{sequence_name} FROM {role_name};"
                in sql
                for sql in executed_sql
            )


def test_initial_migration_downgrade_order_and_warning() -> None:
    """downgrade() drops child tables before parent and warns about data loss."""
    migration = _load_migration()
    mock_op = MagicMock()
    mock_op.f.side_effect = lambda name: name

    with patch.object(migration, "op", mock_op):
        migration.downgrade()

    dropped_tables = [call.args[0] for call in mock_op.drop_table.call_args_list]
    assert dropped_tables == [
        "kev_records",
        "intelligence_snapshots",
        "epss_history",
        "vulnerabilities",
    ]
    assert migration.downgrade.__doc__ is not None
    assert "permanently deletes" in migration.downgrade.__doc__
