"""Database configuration and SQLAlchemy ORM models for SentinelAI.

This package intentionally keeps database setup lazy so importing SentinelAI
or running existing API endpoints and offline tests does not require a live
PostgreSQL connection or a configured DATABASE_URL.
"""

from backend.database.models import (
    Base,
    EPSSHistoryRecord,
    IntelligenceSnapshot,
    KevRecord,
    NAMING_CONVENTION,
    VulnerabilityRecord,
)
from backend.database.session import (
    DEFAULT_CONNECT_TIMEOUT_SECONDS,
    DatabaseConfigError,
    build_engine,
    get_database_url,
    get_db,
    get_engine,
    get_session_factory,
    reset_database_state,
)

__all__ = [
    "Base",
    "DEFAULT_CONNECT_TIMEOUT_SECONDS",
    "DatabaseConfigError",
    "EPSSHistoryRecord",
    "IntelligenceSnapshot",
    "KevRecord",
    "NAMING_CONVENTION",
    "VulnerabilityRecord",
    "build_engine",
    "get_database_url",
    "get_db",
    "get_engine",
    "get_session_factory",
    "reset_database_state",
]
