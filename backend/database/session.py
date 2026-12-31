"""Lazy SQLAlchemy 2.x engine and session management for PostgreSQL.

Design goals:
- No database engine is created and no network connection is opened on import.
- Existing API endpoints and offline tests continue to work without DATABASE_URL.
- Credentials and raw connection URLs are never logged or echoed in errors.
- FastAPI route dependencies receive a session that is always closed in a finally block.
"""

from collections.abc import Generator
import os
from pathlib import Path
import threading

from dotenv import load_dotenv
from sqlalchemy import Engine, create_engine
from sqlalchemy.engine import URL, make_url
from sqlalchemy.exc import ArgumentError
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import Pool

DEFAULT_CONNECT_TIMEOUT_SECONDS = 10
SUPPORTED_DRIVERNAME = "postgresql+psycopg"
PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_ENV_FILE = PROJECT_ROOT / ".env"

# RLock allows get_session_factory() to call get_engine() while already holding the lock.
_lock = threading.RLock()
_engine: Engine | None = None
_session_factory: sessionmaker[Session] | None = None


class DatabaseConfigError(RuntimeError):
    """Raised when database configuration is missing or invalid."""


def _validate_database_url(raw_url: str) -> URL:
    """Parse and validate a PostgreSQL (psycopg 3) connection URL safely."""
    cleaned_url = raw_url.strip()
    if not cleaned_url:
        raise DatabaseConfigError(
            "DATABASE_URL is empty. Provide a valid postgresql+psycopg connection URL before using database features."
        )

    try:
        parsed_url = make_url(cleaned_url)
    except ArgumentError:
        # Suppress the original exception so credentials are never leaked in tracebacks.
        raise DatabaseConfigError(
            "DATABASE_URL is not a valid SQLAlchemy database connection URL."
        ) from None

    if parsed_url.drivername != SUPPORTED_DRIVERNAME:
        raise DatabaseConfigError(
            f"Unsupported database dialect/driver. DATABASE_URL must use '{SUPPORTED_DRIVERNAME}'."
        )

    missing_parts: list[str] = []
    if not parsed_url.host:
        missing_parts.append("hostname")
    if not parsed_url.username:
        missing_parts.append("username")
    if not parsed_url.database:
        missing_parts.append("database name")

    if missing_parts:
        missing_list = ", ".join(missing_parts)
        raise DatabaseConfigError(
            f"DATABASE_URL is missing required connection component(s): {missing_list}."
        )

    return parsed_url


def get_database_url(database_url: str | None = None) -> str:
    """Return and validate the configured database connection URL.

    When ``database_url`` is not explicitly provided and DATABASE_URL is not yet
    present in the process environment, lazily loads variables from the
    project-root ``.env`` file with ``override=False`` so existing environment
    variables are always preserved. Never includes raw URLs or credentials in
    errors.
    """
    if database_url is None:
        raw_url = os.getenv("DATABASE_URL")
        if raw_url is None:
            load_dotenv(dotenv_path=DEFAULT_ENV_FILE, override=False)
            raw_url = os.getenv("DATABASE_URL")
    else:
        raw_url = database_url

    if raw_url is None:
        raise DatabaseConfigError(
            "DATABASE_URL is not configured. Set it in your environment before using database features."
        )

    _validate_database_url(raw_url)
    return raw_url.strip()


def build_engine(
    database_url: str | None = None,
    *,
    connect_timeout: int = DEFAULT_CONNECT_TIMEOUT_SECONDS,
    poolclass: type[Pool] | None = None,
) -> Engine:
    """Construct a new SQLAlchemy Engine without opening a network connection.

    Uses ``pool_pre_ping=True`` so stale pooled connections (common with cloud
    PostgreSQL hosts like Supabase) are checked before use. Applies a
    connection timeout for PostgreSQL connections without altering TLS settings.
    Optional ``poolclass`` allows callers such as Alembic to request a
    short-lived ``NullPool`` engine.
    """
    validated_url = get_database_url(database_url)
    engine_kwargs: dict[str, object] = {
        "pool_pre_ping": True,
        "connect_args": {"connect_timeout": connect_timeout},
    }
    if poolclass is not None:
        engine_kwargs["poolclass"] = poolclass

    try:
        return create_engine(validated_url, **engine_kwargs)
    except DatabaseConfigError:
        raise
    except Exception:
        # Suppress underlying SQLAlchemy/driver exceptions so URLs or secrets cannot leak.
        raise DatabaseConfigError(
            "Failed to initialize SQLAlchemy engine from DATABASE_URL."
        ) from None


def get_engine() -> Engine:
    """Lazily initialize and return the shared SQLAlchemy Engine."""
    global _engine
    if _engine is None:
        with _lock:
            if _engine is None:
                _engine = build_engine()
    return _engine


def get_session_factory() -> sessionmaker[Session]:
    """Lazily initialize and return the shared SQLAlchemy session factory.

    Session settings:
    - ``autoflush=False``: avoids unexpected SQL writes before explicit flush/commit.
    - ``autocommit=False``: keeps all writes inside explicit transactions.
    - ``expire_on_commit=False``: keeps loaded attributes readable after commit
      without triggering extra database round-trips.
    """
    global _session_factory
    if _session_factory is None:
        with _lock:
            if _session_factory is None:
                _session_factory = sessionmaker(
                    bind=get_engine(),
                    autoflush=False,
                    autocommit=False,
                    expire_on_commit=False,
                )
    return _session_factory


def get_db() -> Generator[Session, None, None]:
    """FastAPI dependency that yields a database session and always closes it."""
    session = get_session_factory()()
    try:
        yield session
    finally:
        session.close()


def reset_database_state() -> None:
    """Dispose the shared engine (if created) and clear cached database globals.

    Useful for clean application shutdown and isolated unit tests.
    """
    global _engine, _session_factory
    with _lock:
        engine = _engine
        _engine = None
        _session_factory = None
    if engine is not None:
        engine.dispose()
