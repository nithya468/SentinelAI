"""Offline unit tests for Alembic configuration and NullPool engine building.

None of these tests connect to a live PostgreSQL or Supabase database.
"""

import importlib.util
from pathlib import Path
import sys
from types import ModuleType
from unittest.mock import MagicMock, patch

import alembic
import pytest
from sqlalchemy import pool

from backend.database import Base
from backend.database import session as db_session_module

PROJECT_ROOT = Path(__file__).resolve().parents[1]
ALEMBIC_ENV_PATH = PROJECT_ROOT / "alembic" / "env.py"


def _load_alembic_env(mock_context: MagicMock) -> ModuleType:
    """Load alembic/env.py with a mocked alembic.context so no DB is touched."""
    spec = importlib.util.spec_from_file_location("test_alembic_env_module", ALEMBIC_ENV_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    mock_context.config.config_file_name = None
    mock_context.is_offline_mode.return_value = True
    with (
        patch.object(alembic, "context", mock_context),
        patch.dict(sys.modules, {"alembic.context": mock_context}),
        patch.object(
            db_session_module,
            "get_database_url",
            return_value="postgresql+psycopg://u:p@localhost/db",
        ),
    ):
        spec.loader.exec_module(module)
    return module


def test_build_engine_forwards_null_pool() -> None:
    """build_engine(poolclass=pool.NullPool) passes NullPool to create_engine."""
    sample_url = "postgresql+psycopg://user:pass@localhost:5432/sentinel"
    fake_engine = MagicMock()

    with patch.object(db_session_module, "create_engine", return_value=fake_engine) as mock_create:
        engine = db_session_module.build_engine(sample_url, poolclass=pool.NullPool)

    assert engine is fake_engine
    mock_create.assert_called_once_with(
        sample_url,
        pool_pre_ping=True,
        connect_args={"connect_timeout": db_session_module.DEFAULT_CONNECT_TIMEOUT_SECONDS},
        poolclass=pool.NullPool,
    )


def test_alembic_env_metadata_and_scope_filters() -> None:
    """alembic/env.py exposes Base.metadata and restricts scope to managed public tables."""
    mock_context = MagicMock()
    env_mod = _load_alembic_env(mock_context)

    assert env_mod.target_metadata is Base.metadata
    assert env_mod.MANAGED_SCHEMA == "public"
    assert env_mod.MANAGED_TABLES == {
        "vulnerabilities",
        "kev_records",
        "epss_history",
        "intelligence_snapshots",
    }

    # include_name allows only public schema and the four managed tables.
    assert env_mod.include_name("public", "schema", {}) is True
    assert env_mod.include_name(None, "schema", {}) is True
    assert env_mod.include_name("auth", "schema", {}) is False
    assert env_mod.include_name("vulnerabilities", "table", {"schema_name": "public"}) is True
    assert env_mod.include_name("vulnerabilities", "table", {"schema_name": None}) is True
    assert env_mod.include_name("vulnerabilities", "table", {"schema_name": "auth"}) is False
    assert env_mod.include_name("unrelated_table", "table", {"schema_name": "public"}) is False
    assert env_mod.include_name("alembic_version", "table", {"schema_name": "public"}) is False

    # include_object accepts managed tables and rejects unrelated tables/objects.
    managed_table = Base.metadata.tables["vulnerabilities"]
    assert env_mod.include_object(managed_table, "vulnerabilities", "table", False, None) is True

    unrelated_table = MagicMock(schema="public")
    assert env_mod.include_object(unrelated_table, "other", "table", True, None) is False

    auth_table = MagicMock(schema="auth")
    assert env_mod.include_object(auth_table, "vulnerabilities", "table", True, None) is False

    extension_obj = MagicMock(spec=[])
    assert env_mod.include_object(extension_obj, "pgcrypto", "extension", True, None) is False


def test_alembic_run_migrations_offline() -> None:
    """run_migrations_offline configures context cleanly using get_database_url."""
    mock_context = MagicMock()
    env_mod = _load_alembic_env(mock_context)
    mock_context.reset_mock()

    sample_url = "postgresql+psycopg://user:p%40ss@localhost:5432/sentinel"
    with patch.object(env_mod, "get_database_url", return_value=sample_url) as mock_get_url:
        env_mod.run_migrations_offline()

    mock_get_url.assert_called_once_with()
    mock_context.configure.assert_called_once()
    kwargs = mock_context.configure.call_args.kwargs
    assert kwargs["url"] == sample_url
    assert kwargs["target_metadata"] is Base.metadata
    assert kwargs["include_schemas"] is False
    assert kwargs["include_name"] is env_mod.include_name
    assert kwargs["include_object"] is env_mod.include_object
    assert kwargs["version_table_schema"] == "public"
    assert kwargs["compare_type"] is True
    assert kwargs["compare_server_default"] is True
    assert kwargs["literal_binds"] is True
    mock_context.begin_transaction.assert_called_once_with()
    mock_context.run_migrations.assert_called_once_with()


def test_alembic_run_migrations_online_uses_nullpool_and_disposes() -> None:
    """run_migrations_online creates one NullPool engine, validates schema, and disposes."""
    mock_context = MagicMock()
    env_mod = _load_alembic_env(mock_context)
    mock_context.reset_mock()

    mock_connection = MagicMock()
    mock_connection.dialect.default_schema_name = "public"
    mock_engine = MagicMock()
    mock_engine.connect.return_value.__enter__.return_value = mock_connection

    with patch.object(env_mod, "build_engine", return_value=mock_engine) as mock_build:
        env_mod.run_migrations_online()

    mock_build.assert_called_once_with(poolclass=pool.NullPool)
    mock_context.configure.assert_called_once()
    kwargs = mock_context.configure.call_args.kwargs
    assert kwargs["connection"] is mock_connection
    assert kwargs["target_metadata"] is Base.metadata
    assert kwargs["include_schemas"] is False
    assert kwargs["include_name"] is env_mod.include_name
    assert kwargs["include_object"] is env_mod.include_object
    assert kwargs["version_table_schema"] == "public"
    assert kwargs["compare_type"] is True
    assert kwargs["compare_server_default"] is True
    mock_context.begin_transaction.assert_called_once_with()
    mock_context.run_migrations.assert_called_once_with()
    mock_engine.dispose.assert_called_once_with()


def test_alembic_run_migrations_online_rejects_non_public_schema() -> None:
    """run_migrations_online fails safely and disposes engine if default schema != public."""
    mock_context = MagicMock()
    env_mod = _load_alembic_env(mock_context)
    mock_context.reset_mock()

    mock_connection = MagicMock()
    mock_connection.dialect.default_schema_name = "auth"
    mock_engine = MagicMock()
    mock_engine.connect.return_value.__enter__.return_value = mock_connection

    with patch.object(env_mod, "build_engine", return_value=mock_engine):
        with pytest.raises(RuntimeError, match="expected default schema 'public'"):
            env_mod.run_migrations_online()

    mock_context.configure.assert_not_called()
    mock_context.run_migrations.assert_not_called()
    mock_engine.dispose.assert_called_once_with()
