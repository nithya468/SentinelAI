"""Offline unit tests for SentinelAI database configuration and SQLAlchemy ORM models.

None of these tests connect to a live PostgreSQL or Supabase instance.
"""

from datetime import date, datetime, timezone
import threading
from unittest.mock import MagicMock, patch

import pytest
from sqlalchemy import CheckConstraint, DateTime, UniqueConstraint, inspect
from sqlalchemy.dialects import postgresql
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.schema import CreateTable

from backend.database import (
    Base,
    DEFAULT_CONNECT_TIMEOUT_SECONDS,
    DatabaseConfigError,
    EPSSHistoryRecord,
    IntelligenceSnapshot,
    KevRecord,
    VulnerabilityRecord,
    build_engine,
    get_database_url,
    get_db,
    get_engine,
    get_session_factory,
    reset_database_state,
)
from backend.database import session as db_session_module
from backend.models.kev import CisaKevRecord


@pytest.fixture(autouse=True)
def isolate_database_state_and_env() -> None:
    """Ensure cached engine/session globals are cleared and .env is never read."""
    reset_database_state()
    with patch.object(db_session_module, "load_dotenv", return_value=False):
        yield
    reset_database_state()


def test_get_database_url_missing_raises_safe_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Missing DATABASE_URL raises DatabaseConfigError without reading real .env."""
    monkeypatch.delenv("DATABASE_URL", raising=False)

    with pytest.raises(DatabaseConfigError, match="not configured"):
        get_database_url()


def test_get_database_url_lazy_loads_dotenv_without_override(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """get_database_url lazily loads project-root .env with override=False."""
    sample_url = "postgresql+psycopg://user:pass@localhost:5432/sentinel"
    monkeypatch.delenv("DATABASE_URL", raising=False)

    def fake_load_dotenv(*, dotenv_path: object, override: bool) -> bool:
        assert dotenv_path == db_session_module.DEFAULT_ENV_FILE
        assert override is False
        monkeypatch.setenv("DATABASE_URL", sample_url)
        return True

    with patch.object(db_session_module, "load_dotenv", side_effect=fake_load_dotenv) as mock_load:
        assert get_database_url() == sample_url
        mock_load.assert_called_once()


def test_get_database_url_preserves_existing_env_without_dotenv(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Explicit DATABASE_URL in os.environ is used directly without calling load_dotenv."""
    sample_url = "postgresql+psycopg://user:pass@localhost:5432/sentinel"
    monkeypatch.setenv("DATABASE_URL", sample_url)

    with patch.object(db_session_module, "load_dotenv") as mock_load:
        assert get_database_url() == sample_url
        mock_load.assert_not_called()


def test_get_database_url_blank_raises_safe_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Whitespace-only DATABASE_URL raises DatabaseConfigError."""
    monkeypatch.setenv("DATABASE_URL", "   ")

    with pytest.raises(DatabaseConfigError, match="empty"):
        get_database_url()


def test_get_database_url_malformed_does_not_leak_credentials() -> None:
    """Unparseable URL raises DatabaseConfigError without exposing secret text."""
    fake_secret = "super-secret-password-123"
    malformed_url = f"://user:{fake_secret}@localhost:5432/sentinel"

    with pytest.raises(DatabaseConfigError, match="not a valid") as exc_info:
        get_database_url(malformed_url)

    assert fake_secret not in str(exc_info.value)


@pytest.mark.parametrize(
    "bad_url",
    [
        "postgresql://user:super-secret-password-123@localhost:5432/sentinel",
        "postgres://user:super-secret-password-123@localhost:5432/sentinel",
        "postgresql+psycopg2://user:super-secret-password-123@localhost:5432/sentinel",
        "sqlite:///local.db",
        "mysql+pymysql://user:super-secret-password-123@localhost:3306/sentinel",
    ],
)
def test_get_database_url_rejects_unsupported_dialects(bad_url: str) -> None:
    """Only postgresql+psycopg URLs are accepted; credentials are never echoed."""
    with pytest.raises(DatabaseConfigError, match="Unsupported database dialect/driver") as exc_info:
        get_database_url(bad_url)

    assert "super-secret-password-123" not in str(exc_info.value)


@pytest.mark.parametrize(
    ("bad_url", "expected_missing"),
    [
        ("postgresql+psycopg://user:super-secret-password-123@/sentinel", "hostname"),
        ("postgresql+psycopg://@localhost:5432/sentinel", "username"),
        ("postgresql+psycopg://user:super-secret-password-123@localhost:5432/", "database name"),
        ("postgresql+psycopg://", "hostname, username, database name"),
    ],
)
def test_get_database_url_requires_host_user_and_database(
    bad_url: str, expected_missing: str
) -> None:
    """URLs missing required connection components raise safe DatabaseConfigError."""
    with pytest.raises(DatabaseConfigError, match=expected_missing) as exc_info:
        get_database_url(bad_url)

    assert "super-secret-password-123" not in str(exc_info.value)


def test_get_database_url_reads_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """Valid DATABASE_URL is returned stripped from the environment."""
    sample_url = "postgresql+psycopg://user:pass@localhost:5432/sentinel"
    monkeypatch.setenv("DATABASE_URL", f"  {sample_url}  ")

    assert get_database_url() == sample_url


def test_build_engine_uses_pre_ping_and_postgres_timeout() -> None:
    """build_engine enables pool_pre_ping and sets connect_timeout for PostgreSQL."""
    sample_url = "postgresql+psycopg://user:pass@localhost:5432/sentinel"
    fake_engine = MagicMock()

    with patch.object(db_session_module, "create_engine", return_value=fake_engine) as mock_create:
        engine = build_engine(sample_url)

    assert engine is fake_engine
    mock_create.assert_called_once_with(
        sample_url,
        pool_pre_ping=True,
        connect_args={"connect_timeout": DEFAULT_CONNECT_TIMEOUT_SECONDS},
    )


def test_build_engine_wraps_errors_without_leaking_credentials() -> None:
    """Unexpected create_engine errors are wrapped without exposing URLs or secrets."""
    fake_secret = "super-secret-password-123"
    sample_url = f"postgresql+psycopg://user:{fake_secret}@localhost:5432/sentinel"

    with patch.object(
        db_session_module,
        "create_engine",
        side_effect=RuntimeError(f"boom connecting with {sample_url}"),
    ):
        with pytest.raises(DatabaseConfigError, match="Failed to initialize") as exc_info:
            build_engine(sample_url)

    assert fake_secret not in str(exc_info.value)
    assert sample_url not in str(exc_info.value)


def test_get_engine_is_lazy_and_cached(monkeypatch: pytest.MonkeyPatch) -> None:
    """get_engine builds the engine once on first request and reuses it."""
    monkeypatch.setenv(
        "DATABASE_URL", "postgresql+psycopg://user:pass@localhost:5432/sentinel"
    )
    fake_engine = MagicMock()

    with patch.object(db_session_module, "create_engine", return_value=fake_engine) as mock_create:
        first = get_engine()
        second = get_engine()

    assert first is fake_engine
    assert second is fake_engine
    mock_create.assert_called_once()

    reset_database_state()
    fake_engine.dispose.assert_called_once()


def test_get_session_factory_configuration(monkeypatch: pytest.MonkeyPatch) -> None:
    """get_session_factory initializes cleanly before get_engine without deadlocking."""
    monkeypatch.setenv(
        "DATABASE_URL", "postgresql+psycopg://user:pass@localhost:5432/sentinel"
    )
    fake_engine = MagicMock()
    result: dict[str, object] = {}
    errors: list[BaseException] = []

    def worker() -> None:
        try:
            result["factory"] = get_session_factory()
        except BaseException as exc:  # pragma: no cover - captured for assertion
            errors.append(exc)

    with patch.object(db_session_module, "create_engine", return_value=fake_engine):
        thread = threading.Thread(target=worker, daemon=True)
        thread.start()
        thread.join(timeout=2.0)

    assert not thread.is_alive(), "get_session_factory() deadlocked while initializing engine"
    assert not errors
    factory = result["factory"]
    assert factory.kw["bind"] is fake_engine
    assert factory.kw["autoflush"] is False
    assert factory.kw["autocommit"] is False
    assert factory.kw["expire_on_commit"] is False


def test_concurrent_initialization_creates_single_shared_instances(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Concurrent calls to get_session_factory and get_engine share one engine and factory."""
    monkeypatch.setenv(
        "DATABASE_URL", "postgresql+psycopg://user:pass@localhost:5432/sentinel"
    )
    fake_engine = MagicMock()
    worker_count = 8
    barrier = threading.Barrier(worker_count, timeout=2.0)
    engines: list[object] = []
    factories: list[object] = []
    errors: list[BaseException] = []
    results_lock = threading.Lock()

    def worker(index: int) -> None:
        try:
            barrier.wait()
            if index % 2 == 0:
                factory = get_session_factory()
                engine = get_engine()
            else:
                engine = get_engine()
                factory = get_session_factory()
            with results_lock:
                engines.append(engine)
                factories.append(factory)
        except BaseException as exc:  # pragma: no cover - captured for assertion
            with results_lock:
                errors.append(exc)

    with patch.object(db_session_module, "create_engine", return_value=fake_engine) as mock_create:
        threads = [
            threading.Thread(target=worker, args=(i,), daemon=True)
            for i in range(worker_count)
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=3.0)

    assert all(not thread.is_alive() for thread in threads), "Concurrent initialization hung"
    assert not errors
    mock_create.assert_called_once()
    assert len(engines) == worker_count
    assert len(factories) == worker_count
    assert all(engine is fake_engine for engine in engines)
    assert len({id(factory) for factory in factories}) == 1


def test_get_db_closes_session_on_success() -> None:
    """get_db yields a session and closes it after normal iteration completes."""
    fake_session = MagicMock()
    fake_factory = MagicMock(return_value=fake_session)

    with patch.object(db_session_module, "get_session_factory", return_value=fake_factory):
        gen = get_db()
        yielded = next(gen)
        assert yielded is fake_session
        with pytest.raises(StopIteration):
            next(gen)

    fake_session.close.assert_called_once()


def test_get_db_closes_session_on_exception() -> None:
    """get_db reliably closes the session even when a route raises an exception."""
    fake_session = MagicMock()
    fake_factory = MagicMock(return_value=fake_session)

    with patch.object(db_session_module, "get_session_factory", return_value=fake_factory):
        gen = get_db()
        next(gen)
        with pytest.raises(ValueError, match="boom"):
            gen.throw(ValueError("boom"))

    fake_session.close.assert_called_once()


def test_metadata_contains_all_expected_tables() -> None:
    """All four ORM tables are registered in Base.metadata."""
    assert set(Base.metadata.tables.keys()) == {
        "vulnerabilities",
        "kev_records",
        "epss_history",
        "intelligence_snapshots",
    }


def test_vulnerabilities_table_schema_and_constraints() -> None:
    """Verify vulnerabilities columns, nullability, JSONB, timestamps, and CVSS check."""
    table = VulnerabilityRecord.__table__

    assert [col.name for col in table.primary_key.columns] == ["cve_id"]
    assert table.c.cve_id.nullable is False

    # Placeholder rows must allow all NVD fields and retrieval timestamp to be NULL.
    nullable_nvd_columns = [
        "description",
        "cvss_score",
        "cvss_severity",
        "cvss_version",
        "vuln_status",
        "published",
        "last_modified",
        "configurations",
        "affected_products",
        "references",
        "source",
        "source_identifier",
        "nvd_cisa_kev_metadata",
        "last_nvd_retrieved_at",
    ]
    for col_name in nullable_nvd_columns:
        assert table.c[col_name].nullable is True, f"{col_name} must be nullable"

    # PostgreSQL JSONB with none_as_null=True so Python None maps to SQL NULL.
    for col_name in ("configurations", "affected_products", "references", "nvd_cisa_kev_metadata"):
        assert isinstance(table.c[col_name].type, JSONB)
        assert table.c[col_name].type.none_as_null is True

    # Timezone-aware timestamps.
    for col_name in ("published", "last_modified", "last_nvd_retrieved_at", "created_at", "updated_at"):
        assert isinstance(table.c[col_name].type, DateTime)
        assert table.c[col_name].type.timezone is True

    # Named CVSS range check constraint.
    checks = {
        constraint.name: str(constraint.sqltext)
        for constraint in table.constraints
        if isinstance(constraint, CheckConstraint)
    }
    assert "ck_vulnerabilities_cvss_score_range" in checks
    assert "cvss_score >= 0.0" in checks["ck_vulnerabilities_cvss_score_range"]
    assert "cvss_score <= 10.0" in checks["ck_vulnerabilities_cvss_score_range"]

    # Expected indexes.
    index_names = {idx.name for idx in table.indexes}
    assert {
        "ix_vulnerabilities_vuln_status",
        "ix_vulnerabilities_cvss_severity",
        "ix_vulnerabilities_published",
        "ix_vulnerabilities_last_modified",
    }.issubset(index_names)


def test_kev_records_table_matches_pydantic_model() -> None:
    """Verify kev_records columns match CisaKevRecord plus catalog metadata."""
    table = KevRecord.__table__

    assert [col.name for col in table.primary_key.columns] == ["cve_id"]
    fks = list(table.c.cve_id.foreign_keys)
    assert len(fks) == 1
    assert fks[0].target_fullname == "vulnerabilities.cve_id"
    assert fks[0].ondelete == "CASCADE"

    # Every field from the CisaKevRecord Pydantic model must exist on the ORM table.
    pydantic_fields = set(CisaKevRecord.model_fields.keys())
    table_columns = {col.name for col in table.columns}
    assert pydantic_fields.issubset(table_columns)

    # Catalog metadata and timezone-aware timestamps.
    assert {"catalog_version", "catalog_date_released", "retrieved_at"}.issubset(table_columns)
    assert isinstance(table.c.cwes.type, JSONB)
    assert table.c.cwes.type.none_as_null is True
    assert table.c.cwes.nullable is False
    assert isinstance(table.c.catalog_date_released.type, DateTime)
    assert table.c.catalog_date_released.type.timezone is True
    assert isinstance(table.c.retrieved_at.type, DateTime)
    assert table.c.retrieved_at.type.timezone is True
    assert table.c.retrieved_at.nullable is False


def test_epss_history_table_constraints_and_indexes() -> None:
    """Verify epss_history primary key, FK, unique constraint, and score range checks."""
    table = EPSSHistoryRecord.__table__

    assert [col.name for col in table.primary_key.columns] == ["id"]
    fks = list(table.c.cve_id.foreign_keys)
    assert len(fks) == 1
    assert fks[0].target_fullname == "vulnerabilities.cve_id"
    assert fks[0].ondelete == "CASCADE"

    for col_name in ("cve_id", "epss_score", "percentile", "score_date", "retrieved_at"):
        assert table.c[col_name].nullable is False

    assert isinstance(table.c.retrieved_at.type, DateTime)
    assert table.c.retrieved_at.type.timezone is True

    unique_constraints = {
        c.name: [col.name for col in c.columns]
        for c in table.constraints
        if isinstance(c, UniqueConstraint)
    }
    assert unique_constraints["uq_epss_history_cve_id_score_date"] == [
        "cve_id",
        "score_date",
    ]

    checks = {
        c.name: str(c.sqltext)
        for c in table.constraints
        if isinstance(c, CheckConstraint)
    }
    assert "ck_epss_history_epss_score_range" in checks
    assert "ck_epss_history_percentile_range" in checks


def test_intelligence_snapshots_table_schema_and_constraints() -> None:
    """Verify intelligence_snapshots columns, JSONB payload, and status check constraint."""
    table = IntelligenceSnapshot.__table__

    assert [col.name for col in table.primary_key.columns] == ["id"]
    fks = list(table.c.cve_id.foreign_keys)
    assert len(fks) == 1
    assert fks[0].target_fullname == "vulnerabilities.cve_id"
    assert fks[0].ondelete == "CASCADE"

    assert isinstance(table.c.generated_at.type, DateTime)
    assert table.c.generated_at.type.timezone is True
    assert isinstance(table.c.response_data.type, JSONB)
    assert table.c.response_data.type.none_as_null is True
    assert table.c.response_data.nullable is False
    assert table.c.overall_status.nullable is False

    checks = {
        c.name: str(c.sqltext)
        for c in table.constraints
        if isinstance(c, CheckConstraint)
    }
    assert "ck_intelligence_snapshots_overall_status_valid" in checks
    status_sql = checks["ck_intelligence_snapshots_overall_status_valid"]
    for allowed in ("complete", "partial", "unavailable"):
        assert f"'{allowed}'" in status_sql

    index_names = {idx.name for idx in table.indexes}
    assert "ix_intelligence_snapshots_cve_id_generated_at" in index_names


def test_jsonb_none_as_null_bind_behavior() -> None:
    """Verify JSONB(none_as_null=True) leaves Python None as SQL NULL instead of JSON 'null'."""
    for table, col_name in (
        (VulnerabilityRecord.__table__, "configurations"),
        (VulnerabilityRecord.__table__, "affected_products"),
        (VulnerabilityRecord.__table__, "references"),
        (VulnerabilityRecord.__table__, "nvd_cisa_kev_metadata"),
        (KevRecord.__table__, "cwes"),
        (IntelligenceSnapshot.__table__, "response_data"),
    ):
        col_type = table.c[col_name].type
        assert isinstance(col_type, JSONB)
        assert col_type.none_as_null is True
        assert col_type.should_evaluate_none is False


def test_orm_relationships_cardinality_and_cascade() -> None:
    """Verify one-to-one and one-to-many relationship configurations."""
    vuln_mapper = inspect(VulnerabilityRecord)

    kev_rel = vuln_mapper.relationships["kev_record"]
    assert kev_rel.uselist is False
    assert kev_rel.back_populates == "vulnerability"
    assert "delete-orphan" in kev_rel.cascade

    epss_rel = vuln_mapper.relationships["epss_history"]
    assert epss_rel.uselist is True
    assert epss_rel.back_populates == "vulnerability"
    assert "delete-orphan" in epss_rel.cascade

    snapshot_rel = vuln_mapper.relationships["intelligence_snapshots"]
    assert snapshot_rel.uselist is True
    assert snapshot_rel.back_populates == "vulnerability"
    assert "delete-orphan" in snapshot_rel.cascade


def test_placeholder_vulnerability_and_in_memory_relationships() -> None:
    """Placeholder rows keep missing fields as None and wire relationships cleanly."""
    now = datetime(2026, 1, 15, 12, 0, tzinfo=timezone.utc)
    vuln = VulnerabilityRecord(cve_id="CVE-2026-0001")

    assert vuln.description is None
    assert vuln.cvss_score is None
    assert vuln.source is None
    assert vuln.last_nvd_retrieved_at is None
    assert vuln.kev_record is None

    kev = KevRecord(
        cve_id=vuln.cve_id,
        vulnerability=vuln,
        cwes=["CWE-79"],
        retrieved_at=now,
    )
    epss = EPSSHistoryRecord(
        cve_id=vuln.cve_id,
        vulnerability=vuln,
        epss_score=0.42,
        percentile=0.88,
        score_date=date(2026, 1, 15),
        retrieved_at=now,
    )
    snapshot = IntelligenceSnapshot(
        cve_id=vuln.cve_id,
        vulnerability=vuln,
        generated_at=now,
        overall_status="partial",
        response_data={"cve_id": vuln.cve_id, "status": "partial"},
    )

    assert vuln.kev_record is kev
    assert vuln.epss_history == [epss]
    assert vuln.intelligence_snapshots == [snapshot]


def test_postgresql_ddl_compilation_offline() -> None:
    """All four ORM tables compile cleanly to PostgreSQL DDL without a DB connection."""
    pg_dialect = postgresql.dialect()

    for table in Base.metadata.tables.values():
        ddl = str(CreateTable(table).compile(dialect=pg_dialect))
        assert f"CREATE TABLE {table.name}" in ddl
