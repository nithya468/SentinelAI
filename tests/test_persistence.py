"""Offline unit tests for SentinelAI's PostgreSQL persistence service.

Scope note:
    These tests use mocked SQLAlchemy sessions and compile statements against
    SQLAlchemy's PostgreSQL dialect offline. They verify statement generation,
    source freshness clauses, explicit ``updated_at`` updates, KEV tie-breaking
    and absence logic, session cleanliness checks, timestamp validation,
    transaction rollback, and safe error redaction.

    Actual PostgreSQL behaviors such as concurrent row-level locking
    (``SELECT ... FOR UPDATE`` under ``READ COMMITTED``), ``ON CONFLICT ... WHERE``
    evaluation under race conditions, and database-enforced constraints require
    separate live PostgreSQL integration tests.
"""

from datetime import date, datetime, timezone
from unittest.mock import MagicMock

import pytest
from sqlalchemy.dialects import postgresql
from sqlalchemy.exc import InterfaceError, OperationalError, TimeoutError as SQLAlchemyTimeoutError

from backend.database.models import IntelligenceSnapshot
from backend.models.epss import EPSSLookupResult
from backend.models.intelligence import (
    EPSSSourceResult,
    KevSourceResult,
    NVDSourceResult,
    SourceError,
    VulnerabilityIntelligence,
)
from backend.models.kev import CisaKevLookupResult, CisaKevRecord
from backend.models.vulnerability import (
    AffectedProduct,
    CisaKevMetadata,
    Vulnerability,
)
from backend.services.persistence import (
    DatabaseUnavailableError,
    IntelligencePersistenceService,
    PersistenceError,
    _compare_kev_freshness,
    parse_calendar_date,
    parse_utc_datetime,
    persist_intelligence,
)

PG_DIALECT = postgresql.dialect()


def _compile_sql(stmt: object) -> str:
    return str(stmt.compile(dialect=PG_DIALECT))


def _make_session(
    *,
    absence_payloads: list[dict] | None = None,
    in_transaction: bool = False,
    new: set | None = None,
    dirty: set | None = None,
    deleted: set | None = None,
) -> MagicMock:
    """Create a mocked SQLAlchemy Session capturing executed statements."""
    session = MagicMock()
    session.in_transaction.return_value = in_transaction
    session.new = new if new is not None else set()
    session.dirty = dirty if dirty is not None else set()
    session.deleted = deleted if deleted is not None else set()
    execute_result = MagicMock()
    execute_result.scalars.return_value.all.return_value = (
        absence_payloads if absence_payloads is not None else []
    )
    session.execute.return_value = execute_result
    return session


def _make_nvd_vulnerability(
    cve_id: str = "CVE-2021-44228",
    *,
    last_modified: str | None = "2024-11-21T06:33:05.787",
) -> Vulnerability:
    return Vulnerability(
        cve_id=cve_id,
        description="Apache Log4j2 JNDI remote code execution.",
        published="2021-12-10T10:15:09.143",  # naive NVD timestamp (UTC by convention)
        last_modified=last_modified,
        vuln_status="Analyzed",
        cvss_score=10.0,
        cvss_severity="CRITICAL",
        cvss_version="3.1",
        source="NIST NVD",
        source_identifier="security@apache.org",
        affected_products=[
            AffectedProduct(
                criteria="cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*",
                vulnerable=True,
                version_end_excluding="2.15.0",
            )
        ],
        configurations=[],
        references=["https://logging.apache.org/log4j/2.x/security.html"],
        cisa_kev=CisaKevMetadata(
            exploit_add="2021-12-10",
            action_due="2021-12-24",
            required_action="Apply updates per vendor instructions.",
            vulnerability_name="Apache Log4j2 RCE",
        ),
    )


def _make_kev_lookup(
    *,
    cve_id: str = "CVE-2021-44228",
    is_in_kev: bool = True,
    retrieved_at: str = "2026-12-31T12:00:00+00:00",
    catalog_date_released: str | None = "2026-12-31T08:00:00Z",
) -> CisaKevLookupResult:
    details = (
        CisaKevRecord(
            cve_id=cve_id,
            vendor_project="Apache",
            product="Log4j2",
            vulnerability_name="Apache Log4j2 RCE",
            date_added="2021-12-10",
            short_description="Remote code execution in Log4j2.",
            required_action="Apply updates.",
            due_date="2021-12-24",
            known_ransomware_campaign_use="Known",
            cwes=["CWE-502"],
        )
        if is_in_kev
        else None
    )
    return CisaKevLookupResult(
        cve_id=cve_id,
        is_in_kev=is_in_kev,
        catalog_version="2026.12.31",
        catalog_date_released=catalog_date_released,
        retrieved_at=retrieved_at,
        details=details,
    )


def _make_epss_lookup(
    *,
    cve_id: str = "CVE-2021-44228",
    has_score: bool = True,
    retrieved_at: str = "2026-12-31T12:00:00+00:00",
) -> EPSSLookupResult:
    if has_score:
        return EPSSLookupResult(
            cve_id=cve_id,
            has_score=True,
            epss_score=0.975,
            percentile=0.999,
            score_date="2026-12-31",
            retrieved_at=retrieved_at,
        )
    return EPSSLookupResult(
        cve_id=cve_id,
        has_score=False,
        retrieved_at=retrieved_at,
    )


def _make_complete_intelligence(
    *,
    cve_id: str = "CVE-2021-44228",
    generated_at: str = "2026-12-31T12:00:00+00:00",
    nvd_last_modified: str | None = "2024-11-21T06:33:05.787",
    kev_is_in_kev: bool = True,
    kev_retrieved_at: str = "2026-12-31T12:00:00+00:00",
    kev_catalog_date_released: str | None = "2026-12-31T08:00:00Z",
    epss_has_score: bool = True,
) -> VulnerabilityIntelligence:
    return VulnerabilityIntelligence(
        cve_id=cve_id,
        status="complete",
        generated_at=generated_at,
        nvd=NVDSourceResult(
            status="success",
            data=_make_nvd_vulnerability(cve_id, last_modified=nvd_last_modified),
        ),
        kev=KevSourceResult(
            status="success",
            data=_make_kev_lookup(
                cve_id=cve_id,
                is_in_kev=kev_is_in_kev,
                retrieved_at=kev_retrieved_at,
                catalog_date_released=kev_catalog_date_released,
            ),
        ),
        epss=EPSSSourceResult(
            status="success",
            data=_make_epss_lookup(
                cve_id=cve_id,
                has_score=epss_has_score,
            ),
        ),
    )


def test_parse_utc_datetime_conventions_and_rejections() -> None:
    """Naive timestamps become UTC, offsets convert to UTC, and date-only strings fail."""
    assert parse_utc_datetime("2021-12-10T10:15:09.143") == datetime(
        2021, 12, 10, 10, 15, 9, 143000, tzinfo=timezone.utc
    )
    assert parse_utc_datetime("2026-12-31T05:00:00-07:00") == datetime(
        2026, 12, 31, 12, 0, 0, tzinfo=timezone.utc
    )
    assert parse_utc_datetime("2026-12-31T08:00:00Z") == datetime(
        2026, 12, 31, 8, 0, 0, tzinfo=timezone.utc
    )
    assert parse_utc_datetime(None) is None
    assert parse_utc_datetime("   ") is None

    for bad_value in (
        "2026-12-31",
        date(2026, 12, 31),
        "not-a-timestamp",
        "2026-02-30T12:00:00Z",
        "9999-12-31T23:59:59-12:00",
    ):
        with pytest.raises(ValueError):
            parse_utc_datetime(bad_value)


def test_parse_calendar_date_strict_format() -> None:
    """Calendar dates strictly require YYYY-MM-DD and reject datetimes/invalid values."""
    assert parse_calendar_date("2021-12-10") == date(2021, 12, 10)
    assert parse_calendar_date(date(2021, 12, 10)) == date(2021, 12, 10)
    assert parse_calendar_date(None) is None
    assert parse_calendar_date("  ") is None

    for bad_value in (
        datetime(2021, 12, 10, 0, 0, tzinfo=timezone.utc),
        "2021-1-5",
        "20211210",
        "12/10/2021",
        "2021-02-30",
        "2021-13-01",
    ):
        with pytest.raises(ValueError):
            parse_calendar_date(bad_value)


def test_persist_complete_intelligence_nvd_freshness_and_updated_at() -> None:
    """Complete upsert guards NVD freshness via last_modified and explicitly bumps updated_at."""
    session = _make_session()
    intelligence = _make_complete_intelligence()

    snapshot = persist_intelligence(session, intelligence)

    sql_statements = [_compile_sql(call.args[0]) for call in session.execute.call_args_list]
    assert len(sql_statements) == 5

    vuln_sql = sql_statements[0]
    assert "INSERT INTO vulnerabilities" in vuln_sql
    assert "ON CONFLICT (cve_id) DO UPDATE SET" in vuln_sql
    # Explicitly sets updated_at using PostgreSQL now() only on actual updates.
    assert "updated_at=now()" in vuln_sql.replace(" ", "") or "updated_at = now()" in vuln_sql
    # Source freshness guard checks last_modified before falling back to observation time.
    assert "vulnerabilities.last_nvd_retrieved_at IS NULL" in vuln_sql
    assert "excluded.last_modified > vulnerabilities.last_modified" in vuln_sql
    assert "excluded.last_modified = vulnerabilities.last_modified" in vuln_sql
    assert "excluded.last_nvd_retrieved_at >= vulnerabilities.last_nvd_retrieved_at" in vuln_sql
    assert "vulnerabilities.last_modified IS NULL" in vuln_sql
    assert "excluded.last_modified IS NOT NULL" in vuln_sql

    # Row-level lock on parent CVE row before KEV mutation.
    assert "SELECT vulnerabilities.cve_id" in sql_statements[1]
    assert "FOR UPDATE" in sql_statements[1]

    # KEV upsert checks catalog_date_released first, then retrieved_at.
    kev_sql = sql_statements[3]
    assert "INSERT INTO kev_records" in kev_sql
    assert "excluded.catalog_date_released > kev_records.catalog_date_released" in kev_sql
    assert "excluded.catalog_date_released = kev_records.catalog_date_released" in kev_sql
    assert "excluded.retrieved_at >= kev_records.retrieved_at" in kev_sql

    # EPSS upsert keyed by unique constraint with freshness guard.
    assert "ON CONFLICT ON CONSTRAINT uq_epss_history_cve_id_score_date DO UPDATE SET" in sql_statements[4]
    assert "excluded.retrieved_at >= epss_history.retrieved_at" in sql_statements[4]

    assert isinstance(snapshot, IntelligenceSnapshot)
    assert snapshot.response_data == intelligence.model_dump(mode="json")
    session.add.assert_called_once_with(snapshot)
    session.flush.assert_called_once_with()
    session.commit.assert_called_once_with()
    session.rollback.assert_not_called()
    session.close.assert_not_called()


def test_persist_nvd_missing_last_modified_still_uses_conservative_guard() -> None:
    """Missing incoming last_modified binds NULL so existing last_modified rows are not overwritten."""
    session = _make_session()
    intelligence = _make_complete_intelligence(nvd_last_modified=None)

    persist_intelligence(session, intelligence)

    vuln_stmt = session.execute.call_args_list[0].args[0]
    compiled = vuln_stmt.compile(dialect=PG_DIALECT)
    sql = str(compiled)
    assert compiled.params["last_modified"] is None
    # The WHERE clause requires excluded.last_modified IS NOT NULL when stored row has last_modified.
    assert "vulnerabilities.last_modified IS NOT NULL AND excluded.last_modified IS NOT NULL" in sql


def test_persist_partial_nvd_unavailable_does_not_touch_updated_at() -> None:
    """Placeholder insert uses ON CONFLICT DO NOTHING so existing rows keep updated_at."""
    session = _make_session()
    intelligence = VulnerabilityIntelligence(
        cve_id="CVE-2026-0001",
        status="partial",
        generated_at="2026-12-31T12:00:00+00:00",
        nvd=NVDSourceResult(
            status="timeout",
            error=SourceError(code="timeout", message="NVD timed out."),
        ),
        kev=KevSourceResult(status="success", data=_make_kev_lookup(cve_id="CVE-2026-0001")),
        epss=EPSSSourceResult(status="success", data=_make_epss_lookup(cve_id="CVE-2026-0001")),
    )

    persist_intelligence(session, intelligence)

    placeholder_sql = _compile_sql(session.execute.call_args_list[0].args[0])
    assert "INSERT INTO vulnerabilities (cve_id)" in placeholder_sql
    assert "ON CONFLICT (cve_id) DO NOTHING" in placeholder_sql
    assert "updated_at" not in placeholder_sql


def test_persist_kev_failure_never_deletes_or_updates_kev_records() -> None:
    """Operational KEV failures leave existing kev_records completely untouched."""
    session = _make_session()
    intelligence = VulnerabilityIntelligence(
        cve_id="CVE-2021-44228",
        status="partial",
        generated_at="2026-12-31T12:00:00+00:00",
        nvd=NVDSourceResult(status="success", data=_make_nvd_vulnerability()),
        kev=KevSourceResult(
            status="timeout",
            error=SourceError(code="timeout", message="CISA KEV timed out."),
        ),
        epss=EPSSSourceResult(status="success", data=_make_epss_lookup()),
    )

    persist_intelligence(session, intelligence)

    sql_statements = [_compile_sql(call.args[0]) for call in session.execute.call_args_list]
    assert all("kev_records" not in sql for sql in sql_statements)


def test_persist_kev_confirmed_absence_requires_strictly_newer_observation() -> None:
    """Confirmed absence deletes only strictly newer catalog_date_released or retrieved_at."""
    session = _make_session()
    intelligence = _make_complete_intelligence(
        kev_is_in_kev=False,
        kev_retrieved_at="2026-12-31T12:00:00+00:00",
        kev_catalog_date_released="2026-12-31T08:00:00Z",
    )

    persist_intelligence(session, intelligence)

    delete_sql = _compile_sql(session.execute.call_args_list[2].args[0])
    assert "DELETE FROM kev_records" in delete_sql
    assert "kev_records.retrieved_at <" in delete_sql
    assert "kev_records.catalog_date_released <" in delete_sql
    # Must be strict '<', NOT '<=', so presence wins exact timestamp ties.
    assert "kev_records.retrieved_at <=" not in delete_sql


def test_persist_kev_equal_timestamp_tie_prefers_presence() -> None:
    """On an exact KEV freshness tie, an incoming hit is NOT blocked by an equal absence."""
    equal_absence_snapshot = {
        "kev": {
            "status": "success",
            "data": {
                "is_in_kev": False,
                "catalog_date_released": "2026-12-31T08:00:00Z",
                "retrieved_at": "2026-12-31T12:00:00+00:00",
            },
        }
    }
    session = _make_session(absence_payloads=[equal_absence_snapshot])
    equal_hit = _make_complete_intelligence(
        kev_is_in_kev=True,
        kev_catalog_date_released="2026-12-31T08:00:00Z",
        kev_retrieved_at="2026-12-31T12:00:00+00:00",
    )

    persist_intelligence(session, equal_hit)

    sql_statements = [_compile_sql(call.args[0]) for call in session.execute.call_args_list]
    assert any("INSERT INTO kev_records" in sql for sql in sql_statements)
    session.commit.assert_called_once_with()


def test_persist_stale_kev_hit_blocked_by_newer_catalog_release() -> None:
    """A newer catalog_date_released absence blocks an older catalog hit even with newer retrieved_at."""
    newer_catalog_absence = {
        "kev": {
            "status": "success",
            "data": {
                "is_in_kev": False,
                "catalog_date_released": "2026-12-31T10:00:00Z",
                "retrieved_at": "2026-12-31T11:00:00+00:00",
            },
        }
    }
    session = _make_session(absence_payloads=[newer_catalog_absence])
    older_catalog_hit = _make_complete_intelligence(
        kev_is_in_kev=True,
        kev_catalog_date_released="2026-12-31T08:00:00Z",
        kev_retrieved_at="2026-12-31T15:00:00+00:00",
    )

    persist_intelligence(session, older_catalog_hit)

    sql_statements = [_compile_sql(call.args[0]) for call in session.execute.call_args_list]
    assert all("INSERT INTO kev_records" not in sql for sql in sql_statements)
    session.commit.assert_called_once_with()


def test_persist_missing_epss_score_never_inserts_zero() -> None:
    """When EPSS returns has_score=False, nothing is inserted into epss_history."""
    session = _make_session()
    intelligence = _make_complete_intelligence(epss_has_score=False)

    persist_intelligence(session, intelligence)

    sql_statements = [_compile_sql(call.args[0]) for call in session.execute.call_args_list]
    assert all("INSERT INTO epss_history" not in sql for sql in sql_statements)
    session.commit.assert_called_once_with()


def test_persist_unavailable_intelligence_records_placeholder_and_snapshot() -> None:
    """When all three sources fail, save minimal parent row and unavailable snapshot."""
    session = _make_session()
    intelligence = VulnerabilityIntelligence(
        cve_id="CVE-2026-9999",
        status="unavailable",
        generated_at="2026-12-31T12:00:00+00:00",
        nvd=NVDSourceResult(
            status="upstream_error",
            error=SourceError(code="upstream_error", message="NVD failed."),
        ),
        kev=KevSourceResult(
            status="timeout",
            error=SourceError(code="timeout", message="KEV timed out."),
        ),
        epss=EPSSSourceResult(
            status="rate_limited",
            error=SourceError(code="rate_limited", message="EPSS rate limited."),
        ),
    )

    snapshot = persist_intelligence(session, intelligence)

    sql_statements = [_compile_sql(call.args[0]) for call in session.execute.call_args_list]
    assert len(sql_statements) == 1
    assert "INSERT INTO vulnerabilities (cve_id)" in sql_statements[0]
    assert "ON CONFLICT (cve_id) DO NOTHING" in sql_statements[0]
    assert snapshot.overall_status == "unavailable"
    session.commit.assert_called_once_with()


def test_persist_rejects_session_with_active_transaction() -> None:
    """Active caller transaction is rejected without executing, committing, or rolling back."""
    session = _make_session(in_transaction=True)

    with pytest.raises(PersistenceError, match="active transaction"):
        persist_intelligence(session, _make_complete_intelligence())

    session.execute.assert_not_called()
    session.add.assert_not_called()
    session.commit.assert_not_called()
    session.rollback.assert_not_called()
    session.close.assert_not_called()


@pytest.mark.parametrize(
    ("session_kwargs",),
    [
        ({"new": {object()}},),
        ({"dirty": {object()}},),
        ({"deleted": {object()}},),
    ],
)
def test_persist_rejects_session_with_pending_changes(session_kwargs: dict) -> None:
    """Sessions with unrelated pending changes are rejected untouched."""
    session = _make_session(**session_kwargs)

    with pytest.raises(PersistenceError, match="pending changes"):
        persist_intelligence(session, _make_complete_intelligence())

    session.execute.assert_not_called()
    session.add.assert_not_called()
    session.commit.assert_not_called()
    session.rollback.assert_not_called()
    session.close.assert_not_called()


def test_persist_rolls_back_on_flush_failure() -> None:
    """Flush errors trigger rollback and raise safe PersistenceError."""
    secret = "flush-secret-password"
    session = _make_session()
    session.flush.side_effect = OperationalError(
        "INSERT", {"secret": secret}, Exception(f"db error {secret}")
    )

    with pytest.raises(PersistenceError, match="Failed to persist") as exc_info:
        persist_intelligence(session, _make_complete_intelligence())

    assert secret not in str(exc_info.value)
    session.rollback.assert_called_once_with()
    session.commit.assert_not_called()
    session.close.assert_not_called()


def test_persist_rolls_back_on_commit_failure() -> None:
    """Commit errors trigger rollback and raise safe PersistenceError."""
    secret = "commit-secret-password"
    session = _make_session()
    session.commit.side_effect = OperationalError(
        "COMMIT", {"secret": secret}, Exception(f"commit failed {secret}")
    )

    with pytest.raises(PersistenceError, match="Failed to persist") as exc_info:
        persist_intelligence(session, _make_complete_intelligence())

    assert secret not in str(exc_info.value)
    session.rollback.assert_called_once_with()
    session.close.assert_not_called()


def test_persist_handles_rollback_failure_safely() -> None:
    """Rollback failures after a DB error never leak credentials or mask PersistenceError."""
    secret = "rollback-secret-password"
    session = _make_session()
    session.execute.side_effect = OperationalError(
        "INSERT", {"secret": secret}, Exception(f"execute failed {secret}")
    )
    session.rollback.side_effect = RuntimeError(f"rollback exploded with {secret}")
    service = IntelligencePersistenceService()

    with pytest.raises(PersistenceError, match="Failed to persist") as exc_info:
        service.persist_intelligence(session, _make_complete_intelligence())

    assert secret not in str(exc_info.value)
    session.rollback.assert_called_once_with()
    session.commit.assert_not_called()
    session.close.assert_not_called()


def test_kev_freshness_ordering_is_transitive() -> None:
    """Known catalog_date_released always beats None, preserving strict transitivity."""
    early_cat = datetime(2026, 12, 1, 0, 0, tzinfo=timezone.utc)
    late_cat = datetime(2026, 12, 2, 0, 0, tzinfo=timezone.utc)
    early_ret = datetime(2026, 12, 10, 0, 0, tzinfo=timezone.utc)
    late_ret = datetime(2026, 12, 20, 0, 0, tzinfo=timezone.utc)

    # Known catalog beats missing even with an earlier retrieved_at.
    assert _compare_kev_freshness(early_cat, early_ret, None, late_ret) == 1
    assert _compare_kev_freshness(None, late_ret, early_cat, early_ret) == -1
    # Both missing falls back to retrieved_at.
    assert _compare_kev_freshness(None, late_ret, None, early_ret) == 1
    assert _compare_kev_freshness(None, early_ret, None, late_ret) == -1
    # Transitivity: (None, late_ret) < (early_cat, early_ret) < (late_cat, early_ret).
    assert _compare_kev_freshness(None, late_ret, early_cat, early_ret) < 0
    assert _compare_kev_freshness(early_cat, early_ret, late_cat, early_ret) < 0
    assert _compare_kev_freshness(None, late_ret, late_cat, early_ret) < 0
    # Equal tie returns 0.
    assert _compare_kev_freshness(early_cat, early_ret, early_cat, early_ret) == 0
    assert _compare_kev_freshness(None, early_ret, None, early_ret) == 0


def test_persist_kev_upsert_and_delete_sql_mixed_catalog_dates() -> None:
    """KEV upsert and delete SQL handle known vs. NULL catalog_date_released consistently."""
    # Upsert SQL: known catalog beats NULL; NULL cannot overwrite known.
    session_hit = _make_session()
    persist_intelligence(session_hit, _make_complete_intelligence(kev_is_in_kev=True))
    kev_upsert_sql = _compile_sql(session_hit.execute.call_args_list[3].args[0])
    assert "kev_records.catalog_date_released IS NULL AND excluded.catalog_date_released IS NOT NULL" in kev_upsert_sql
    assert "kev_records.catalog_date_released IS NULL AND excluded.catalog_date_released IS NULL" in kev_upsert_sql

    # Delete SQL with known catalog_date_released: can delete NULL or older catalog rows.
    session_del_known = _make_session()
    persist_intelligence(
        session_del_known,
        _make_complete_intelligence(
            kev_is_in_kev=False,
            kev_catalog_date_released="2026-12-31T08:00:00Z",
        ),
    )
    del_known_sql = _compile_sql(session_del_known.execute.call_args_list[2].args[0])
    assert "kev_records.catalog_date_released IS NULL" in del_known_sql

    # Delete SQL with missing catalog_date_released: can only delete rows that are also NULL.
    session_del_null = _make_session()
    persist_intelligence(
        session_del_null,
        _make_complete_intelligence(
            kev_is_in_kev=False,
            kev_catalog_date_released=None,
        ),
    )
    del_null_sql = _compile_sql(session_del_null.execute.call_args_list[2].args[0])
    assert "kev_records.catalog_date_released IS NULL AND kev_records.retrieved_at <" in del_null_sql


@pytest.mark.parametrize(
    "snapshot_order",
    [
        [
            {"kev": {"status": "success", "data": {"is_in_kev": False, "catalog_date_released": None, "retrieved_at": "2026-12-31T20:00:00+00:00"}}},
            {"kev": {"status": "success", "data": {"is_in_kev": False, "catalog_date_released": "2026-12-31T09:00:00Z", "retrieved_at": "2026-12-31T10:00:00+00:00"}}},
        ],
        [
            {"kev": {"status": "success", "data": {"is_in_kev": False, "catalog_date_released": "2026-12-31T09:00:00Z", "retrieved_at": "2026-12-31T10:00:00+00:00"}}},
            {"kev": {"status": "success", "data": {"is_in_kev": False, "catalog_date_released": None, "retrieved_at": "2026-12-31T20:00:00+00:00"}}},
        ],
    ],
)
def test_persist_kev_multiple_mixed_absence_snapshots_order_independent(
    snapshot_order: list[dict],
) -> None:
    """Multiple absence snapshots with mixed known/NULL catalog dates yield identical blocking."""
    session = _make_session(absence_payloads=snapshot_order)
    older_known_hit = _make_complete_intelligence(
        kev_is_in_kev=True,
        kev_catalog_date_released="2026-12-31T08:00:00Z",
        kev_retrieved_at="2026-12-31T22:00:00+00:00",
    )

    persist_intelligence(session, older_known_hit)

    sql_statements = [_compile_sql(call.args[0]) for call in session.execute.call_args_list]
    assert all("INSERT INTO kev_records" not in sql for sql in sql_statements)
    session.commit.assert_called_once_with()


def test_persist_nvd_timestamps_are_converted_to_utc() -> None:
    """Naive NVD published/last_modified timestamps bind as UTC-aware datetimes."""
    session = _make_session()
    persist_intelligence(session, _make_complete_intelligence())

    vuln_stmt = session.execute.call_args_list[0].args[0]
    compiled = vuln_stmt.compile(dialect=PG_DIALECT)
    assert compiled.params["published"] == datetime(2021, 12, 10, 10, 15, 9, 143000, tzinfo=timezone.utc)
    assert compiled.params["last_modified"] == datetime(2024, 11, 21, 6, 33, 5, 787000, tzinfo=timezone.utc)
    assert compiled.params["last_nvd_retrieved_at"] == datetime(2026, 12, 31, 12, 0, 0, tzinfo=timezone.utc)


def test_persist_rolls_back_and_redacts_execute_error() -> None:
    """SQLAlchemyError during execute rolls back and redacts credentials."""
    secret = "execute-secret-password-999"
    session = _make_session()
    session.execute.side_effect = OperationalError(
        "SELECT 1",
        {"password": secret},
        Exception(f"connection failed for postgresql+psycopg://user:{secret}@host/db"),
    )

    with pytest.raises(PersistenceError, match="Failed to persist") as exc_info:
        persist_intelligence(session, _make_complete_intelligence())

    assert secret not in str(exc_info.value)
    assert "postgresql+psycopg" not in str(exc_info.value)
    session.rollback.assert_called_once_with()
    session.commit.assert_not_called()
    session.close.assert_not_called()


def test_persist_classifies_connectivity_errors_as_database_unavailable() -> None:
    """Pool timeout, InterfaceError, invalidated connection, and 08xxx/57P0x raise DatabaseUnavailableError."""
    class _SqlStateError(Exception):
        def __init__(self, sqlstate: str) -> None:
            super().__init__(f"db error {sqlstate}")
            self.sqlstate = sqlstate

    invalidated_op = OperationalError("SELECT 1", {}, Exception("lost connection"))
    invalidated_op.connection_invalidated = True

    unavailable_errors = [
        SQLAlchemyTimeoutError("QueuePool limit reached"),
        InterfaceError("SELECT 1", {}, Exception("connection closed")),
        invalidated_op,
        OperationalError("SELECT 1", {}, _SqlStateError("08006")),
        OperationalError("SELECT 1", {}, _SqlStateError("57P03")),
    ]
    for err in unavailable_errors:
        session = _make_session()
        session.execute.side_effect = err
        with pytest.raises(DatabaseUnavailableError):
            persist_intelligence(session, _make_complete_intelligence())
        session.rollback.assert_called_once_with()
        session.commit.assert_not_called()

    # Non-connectivity OperationalErrors (e.g. deadlock 40P01 or plain OperationalError)
    # must remain generic PersistenceError, NOT DatabaseUnavailableError.
    for non_conn_err in (
        OperationalError("UPDATE", {}, _SqlStateError("40P01")),
        OperationalError("UPDATE", {}, Exception("some query operational error")),
    ):
        session = _make_session()
        session.execute.side_effect = non_conn_err
        with pytest.raises(PersistenceError) as exc_info:
            persist_intelligence(session, _make_complete_intelligence())
        assert not isinstance(exc_info.value, DatabaseUnavailableError)
        session.rollback.assert_called_once_with()


def test_persist_rolls_back_on_invalid_generated_at() -> None:
    """Invalid generated_at timestamp triggers rollback and raises safe PersistenceError."""
    session = _make_session()
    intelligence = _make_complete_intelligence(generated_at="not-a-date")

    with pytest.raises(PersistenceError, match="Failed to persist"):
        persist_intelligence(session, intelligence)

    session.rollback.assert_called_once_with()
    session.commit.assert_not_called()
    session.close.assert_not_called()
