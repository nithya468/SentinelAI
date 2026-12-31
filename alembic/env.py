"""Alembic migration environment for SentinelAI.

Design notes:
- Reuses ``get_database_url()`` and ``build_engine()`` from
  ``backend.database.session`` so validation, lazy ``.env`` loading, TLS
  preservation, and credential redaction are defined in one place.
- Never writes ``DATABASE_URL`` into Alembic's ``ConfigParser`` object so
  URL-encoded passwords containing ``%`` characters never trigger interpolation
  errors.
- Limits autogenerate inspection strictly to SentinelAI's ORM tables in the
  PostgreSQL ``public`` schema so Supabase internal schemas, unrelated tables,
  extensions, and system objects are untouched.
"""

from logging.config import fileConfig
from typing import Any

from alembic import context
from sqlalchemy import pool

from backend.database.models import Base
from backend.database.session import build_engine, get_database_url

# Alembic Config object providing access to values in alembic.ini.
config = context.config

# Interpret the config file for Python logging.
if config.config_file_name is not None:
    fileConfig(config.config_file_name)

# SQLAlchemy metadata containing all four SentinelAI ORM models:
# vulnerabilities, kev_records, epss_history, and intelligence_snapshots.
target_metadata = Base.metadata

# Explicit migration scope: only SentinelAI's own tables in the public schema.
MANAGED_SCHEMA = "public"
MANAGED_TABLES = frozenset(target_metadata.tables.keys())


def include_name(
    name: str | None,
    type_: str,
    parent_names: dict[str, str | None],
) -> bool:
    """Avoid reflecting unrelated schemas or tables during autogenerate."""
    if type_ == "schema":
        return name in (None, MANAGED_SCHEMA)
    if type_ == "table":
        schema_name = parent_names.get("schema_name")
        return (
            schema_name in (None, MANAGED_SCHEMA)
            and name in MANAGED_TABLES
        )
    return True


def include_object(
    object_: Any,
    name: str | None,
    type_: str,
    reflected: bool,
    compare_to: Any,
) -> bool:
    """Restrict Alembic autogenerate strictly to SentinelAI's managed tables."""
    if type_ == "table":
        return (
            object_.schema in (None, MANAGED_SCHEMA)
            and name in MANAGED_TABLES
        )

    parent_table = getattr(object_, "table", None)
    if parent_table is not None:
        return (
            parent_table.schema in (None, MANAGED_SCHEMA)
            and parent_table.name in MANAGED_TABLES
        )

    return False


def _common_configure_kwargs() -> dict[str, Any]:
    """Shared Alembic context options for both offline and online modes."""
    return {
        "target_metadata": target_metadata,
        "include_name": include_name,
        "include_object": include_object,
        "include_schemas": False,
        "version_table_schema": MANAGED_SCHEMA,
        "compare_type": True,
        "compare_server_default": True,
    }


def run_migrations_offline() -> None:
    """Run migrations in 'offline' mode (emits SQL without connecting)."""
    url = get_database_url()
    context.configure(
        url=url,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        **_common_configure_kwargs(),
    )

    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    """Run migrations in 'online' mode using a dedicated short-lived engine."""
    connectable = build_engine(poolclass=pool.NullPool)
    try:
        with connectable.connect() as connection:
            default_schema = connection.dialect.default_schema_name
            if default_schema != MANAGED_SCHEMA:
                raise RuntimeError(
                    f"Refusing to run Alembic migrations: expected default schema "
                    f"'{MANAGED_SCHEMA}', got {default_schema!r}."
                )

            context.configure(
                connection=connection,
                **_common_configure_kwargs(),
            )

            with context.begin_transaction():
                context.run_migrations()
    finally:
        connectable.dispose()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
