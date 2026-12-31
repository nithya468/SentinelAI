"""Offline automated tests for POST /intelligence/{cve_id}/refresh.

All external API clients and database sessions are mocked. No live network
requests or Supabase connections are made.
"""

from collections.abc import Generator
from unittest.mock import MagicMock

from fastapi.testclient import TestClient
from pydantic import ValidationError
import pytest

from backend.database.models import IntelligenceSnapshot
from backend.database.session import DatabaseConfigError, get_db
from backend.main import app, get_intelligence_service, get_persistence_service
from backend.models.epss import EPSSLookupResult
from backend.models.intelligence import (
    EPSSSourceResult,
    IntelligenceRefreshResponse,
    KevSourceResult,
    NVDSourceResult,
    SourceError,
    VulnerabilityIntelligence,
)
from backend.models.kev import CisaKevLookupResult, CisaKevRecord
from backend.models.vulnerability import Vulnerability
from backend.services.persistence import DatabaseUnavailableError, PersistenceError

client = TestClient(app)


@pytest.fixture(autouse=True)
def clear_dependency_overrides() -> Generator[None, None, None]:
    """Ensure FastAPI dependency overrides never leak across tests."""
    app.dependency_overrides.clear()
    yield
    app.dependency_overrides.clear()


def _make_intelligence(
    *,
    cve_id: str = "CVE-2021-44228",
    status_value: str = "complete",
) -> VulnerabilityIntelligence:
    if status_value == "complete":
        return VulnerabilityIntelligence(
            cve_id=cve_id,
            status="complete",
            generated_at="2026-12-31T12:00:00+00:00",
            nvd=NVDSourceResult(
                status="success",
                data=Vulnerability(cve_id=cve_id, cvss_score=10.0, cvss_severity="CRITICAL"),
            ),
            kev=KevSourceResult(
                status="success",
                data=CisaKevLookupResult(
                    cve_id=cve_id,
                    is_in_kev=True,
                    retrieved_at="2026-12-31T12:00:00+00:00",
                    details=CisaKevRecord(cve_id=cve_id, product="Log4j2"),
                ),
            ),
            epss=EPSSSourceResult(
                status="success",
                data=EPSSLookupResult(
                    cve_id=cve_id,
                    has_score=True,
                    epss_score=0.975,
                    percentile=0.999,
                    score_date="2026-12-31",
                    retrieved_at="2026-12-31T12:00:00+00:00",
                ),
            ),
        )
    if status_value == "partial":
        return VulnerabilityIntelligence(
            cve_id=cve_id,
            status="partial",
            generated_at="2026-12-31T12:00:00+00:00",
            nvd=NVDSourceResult(
                status="success",
                data=Vulnerability(cve_id=cve_id, cvss_score=10.0),
            ),
            kev=KevSourceResult(
                status="timeout",
                error=SourceError(code="timeout", message="CISA KEV timed out."),
            ),
            epss=EPSSSourceResult(
                status="success",
                data=EPSSLookupResult(
                    cve_id=cve_id,
                    has_score=True,
                    epss_score=0.975,
                    percentile=0.999,
                    score_date="2026-12-31",
                    retrieved_at="2026-12-31T12:00:00+00:00",
                ),
            ),
        )
    return VulnerabilityIntelligence(
        cve_id=cve_id,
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


def _override_deps(
    *,
    intel_service: MagicMock,
    persistence_service: MagicMock,
    fake_session: MagicMock,
    closed_flag: list[bool] | None = None,
) -> None:
    def _fake_get_db() -> Generator[MagicMock, None, None]:
        try:
            yield fake_session
        finally:
            fake_session.close()
            if closed_flag is not None:
                closed_flag.append(True)

    app.dependency_overrides[get_intelligence_service] = lambda: intel_service
    app.dependency_overrides[get_persistence_service] = lambda: persistence_service
    app.dependency_overrides[get_db] = _fake_get_db


def test_refresh_complete_intelligence_persisted_200() -> None:
    """Complete intelligence is normalized, persisted, serialized, and session is closed."""
    intel = _make_intelligence(status_value="complete")
    intel_service = MagicMock()
    intel_service.get_intelligence.return_value = intel

    snapshot = IntelligenceSnapshot(id=42, cve_id=intel.cve_id, overall_status="complete")
    persistence_service = MagicMock()
    persistence_service.persist_intelligence.return_value = snapshot

    fake_session = MagicMock()
    closed: list[bool] = []
    _override_deps(
        intel_service=intel_service,
        persistence_service=persistence_service,
        fake_session=fake_session,
        closed_flag=closed,
    )

    response = client.post("/intelligence/cve-2021-44228/refresh")

    assert response.status_code == 200
    body = response.json()
    assert body["cve_id"] == "CVE-2021-44228"
    assert body["status"] == "complete"
    assert body["persisted"] is True
    assert body["snapshot_id"] == 42
    assert body["intelligence"] == intel.model_dump(mode="json")

    intel_service.get_intelligence.assert_called_once_with("CVE-2021-44228")
    persistence_service.persist_intelligence.assert_called_once_with(fake_session, intel)
    fake_session.execute.assert_not_called()
    assert closed == [True]


def test_refresh_partial_intelligence_persisted_200() -> None:
    """Partial intelligence returns 200 with persisted=True and snapshot_id."""
    intel = _make_intelligence(status_value="partial")
    intel_service = MagicMock()
    intel_service.get_intelligence.return_value = intel

    snapshot = IntelligenceSnapshot(id=7, cve_id=intel.cve_id, overall_status="partial")
    persistence_service = MagicMock()
    persistence_service.persist_intelligence.return_value = snapshot

    fake_session = MagicMock()
    _override_deps(
        intel_service=intel_service,
        persistence_service=persistence_service,
        fake_session=fake_session,
    )

    response = client.post("/intelligence/CVE-2021-44228/refresh")

    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "partial"
    assert body["persisted"] is True
    assert body["snapshot_id"] == 7
    assert body["intelligence"]["kev"]["error"]["code"] == "timeout"


def test_refresh_unavailable_intelligence_persisted_503() -> None:
    """All sources unavailable returns 503 while clearly indicating snapshot was saved."""
    intel = _make_intelligence(status_value="unavailable")
    intel_service = MagicMock()
    intel_service.get_intelligence.return_value = intel

    snapshot = IntelligenceSnapshot(id=99, cve_id=intel.cve_id, overall_status="unavailable")
    persistence_service = MagicMock()
    persistence_service.persist_intelligence.return_value = snapshot

    fake_session = MagicMock()
    _override_deps(
        intel_service=intel_service,
        persistence_service=persistence_service,
        fake_session=fake_session,
    )

    response = client.post("/intelligence/CVE-2021-44228/refresh")

    assert response.status_code == 503
    body = response.json()
    assert body["cve_id"] == "CVE-2021-44228"
    assert body["status"] == "unavailable"
    assert body["persisted"] is True
    assert body["snapshot_id"] == 99
    assert body["intelligence"]["status"] == "unavailable"


def test_refresh_invalid_cve_returns_400_without_external_or_db_calls() -> None:
    """Invalid CVE ID fails fast with 400 before calling intelligence service or get_db."""
    intel_service = MagicMock()
    persistence_service = MagicMock()
    db_called: list[bool] = []

    def _fail_if_called() -> Generator[MagicMock, None, None]:
        db_called.append(True)
        yield MagicMock()

    app.dependency_overrides[get_intelligence_service] = lambda: intel_service
    app.dependency_overrides[get_persistence_service] = lambda: persistence_service
    app.dependency_overrides[get_db] = _fail_if_called

    response = client.post("/intelligence/NOT-A-CVE/refresh")

    assert response.status_code == 400
    assert "Invalid CVE ID format" in response.json()["detail"]
    intel_service.get_intelligence.assert_not_called()
    persistence_service.persist_intelligence.assert_not_called()
    assert db_called == []


def test_refresh_database_config_error_returns_safe_503() -> None:
    """Missing/invalid DATABASE_URL produces safe 503 without exposing secrets."""
    secret = "super-secret-db-password"
    intel_service = MagicMock()
    intel_service.get_intelligence.return_value = _make_intelligence()
    persistence_service = MagicMock()

    def _raising_db() -> Generator[MagicMock, None, None]:
        raise DatabaseConfigError(f"bad url {secret}")
        yield  # pragma: no cover

    app.dependency_overrides[get_intelligence_service] = lambda: intel_service
    app.dependency_overrides[get_persistence_service] = lambda: persistence_service
    app.dependency_overrides[get_db] = _raising_db

    response = client.post("/intelligence/CVE-2021-44228/refresh")

    assert response.status_code == 503
    assert secret not in response.text
    assert response.json() == {"detail": "Database service is not configured or unavailable."}


def test_refresh_database_connectivity_failure_returns_safe_503() -> None:
    """DatabaseUnavailableError returns safe 503, redacts secrets, and closes session."""
    secret = "connectivity-secret"
    intel_service = MagicMock()
    intel_service.get_intelligence.return_value = _make_intelligence()
    persistence_service = MagicMock()
    persistence_service.persist_intelligence.side_effect = DatabaseUnavailableError(
        f"connection refused {secret}"
    )
    fake_session = MagicMock()
    closed: list[bool] = []
    _override_deps(
        intel_service=intel_service,
        persistence_service=persistence_service,
        fake_session=fake_session,
        closed_flag=closed,
    )

    response = client.post("/intelligence/CVE-2021-44228/refresh")

    assert response.status_code == 503
    assert secret not in response.text
    assert response.json() == {"detail": "Database service is temporarily unavailable."}
    assert closed == [True]


def test_refresh_persistence_failure_returns_safe_500() -> None:
    """Generic PersistenceError returns safe 500, redacts secrets, and closes session."""
    secret = "sql-secret-param"
    intel_service = MagicMock()
    intel_service.get_intelligence.return_value = _make_intelligence()
    persistence_service = MagicMock()
    persistence_service.persist_intelligence.side_effect = PersistenceError(
        f"constraint error with {secret}"
    )
    fake_session = MagicMock()
    closed: list[bool] = []
    _override_deps(
        intel_service=intel_service,
        persistence_service=persistence_service,
        fake_session=fake_session,
        closed_flag=closed,
    )

    response = client.post("/intelligence/CVE-2021-44228/refresh")

    assert response.status_code == 500
    assert secret not in response.text
    assert response.json() == {"detail": "Unable to persist vulnerability intelligence data."}
    assert closed == [True]


def test_get_intelligence_remains_read_only_without_database() -> None:
    """Existing GET /intelligence/{cve_id} does not invoke persistence or get_db."""
    intel = _make_intelligence(status_value="complete")
    intel_service = MagicMock()
    intel_service.get_intelligence.return_value = intel
    persistence_service = MagicMock()

    def _fail_if_db_called() -> Generator[MagicMock, None, None]:
        raise AssertionError("get_db must not be called by GET /intelligence/{cve_id}")
        yield  # pragma: no cover

    app.dependency_overrides[get_intelligence_service] = lambda: intel_service
    app.dependency_overrides[get_persistence_service] = lambda: persistence_service
    app.dependency_overrides[get_db] = _fail_if_db_called

    response = client.get("/intelligence/CVE-2021-44228")

    assert response.status_code == 200
    assert response.json() == intel.model_dump(mode="json")
    persistence_service.persist_intelligence.assert_not_called()


def test_intelligence_refresh_response_validation() -> None:
    """IntelligenceRefreshResponse enforces persisted=True, snapshot_id>0, and field consistency."""
    intel = _make_intelligence(status_value="complete")

    valid = IntelligenceRefreshResponse(
        cve_id=intel.cve_id,
        status=intel.status,
        persisted=True,
        snapshot_id=1,
        intelligence=intel,
    )
    assert valid.snapshot_id == 1

    # snapshot_id must be positive.
    for bad_id in (0, -5):
        with pytest.raises(ValidationError):
            IntelligenceRefreshResponse(
                cve_id=intel.cve_id,
                status=intel.status,
                persisted=True,
                snapshot_id=bad_id,
                intelligence=intel,
            )

    # persisted must be True.
    with pytest.raises(ValidationError):
        IntelligenceRefreshResponse(
            cve_id=intel.cve_id,
            status=intel.status,
            persisted=False,  # type: ignore[arg-type]
            snapshot_id=1,
            intelligence=intel,
        )

    # cve_id mismatch rejected.
    with pytest.raises(ValidationError, match="cve_id"):
        IntelligenceRefreshResponse(
            cve_id="CVE-2026-0001",
            status=intel.status,
            persisted=True,
            snapshot_id=1,
            intelligence=intel,
        )

    # status mismatch rejected.
    with pytest.raises(ValidationError, match="status"):
        IntelligenceRefreshResponse(
            cve_id=intel.cve_id,
            status="partial",
            persisted=True,
            snapshot_id=1,
            intelligence=intel,
        )


def test_refresh_openapi_response_schemas() -> None:
    """OpenAPI documents ErrorResponse for 400/500 and oneOf for 503."""
    schema = app.openapi()
    post_op = schema["paths"]["/intelligence/{cve_id}/refresh"]["post"]
    responses = post_op["responses"]

    assert (
        responses["400"]["content"]["application/json"]["schema"]["$ref"]
        == "#/components/schemas/ErrorResponse"
    )
    assert (
        responses["500"]["content"]["application/json"]["schema"]["$ref"]
        == "#/components/schemas/ErrorResponse"
    )
    one_of = responses["503"]["content"]["application/json"]["schema"]["oneOf"]
    refs = {entry["$ref"] for entry in one_of}
    assert refs == {
        "#/components/schemas/IntelligenceRefreshResponse",
        "#/components/schemas/ErrorResponse",
    }


def test_existing_health_endpoint_works_without_database(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Existing endpoints continue working when DATABASE_URL is unset."""
    monkeypatch.delenv("DATABASE_URL", raising=False)

    response = client.get("/health")

    assert response.status_code == 200
    assert response.json() == {"status": "healthy"}
