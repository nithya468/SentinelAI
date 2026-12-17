"""Mocked unit and API tests for SentinelAI Phase 2D combined intelligence."""

from datetime import date
import threading
from typing import Any

from fastapi.testclient import TestClient
from pydantic import ValidationError
import pytest

from backend.main import (
    _cisa_client,
    _epss_client,
    _nvd_client,
    app,
    get_cisa_client,
    get_epss_client,
    get_intelligence_service,
    get_nvd_client,
)
from backend.models.epss import EPSSLookupResult
from backend.models.intelligence import (
    EPSSSourceResult,
    KevSourceResult,
    NVDSourceResult,
    SourceError,
    VulnerabilityIntelligence,
)
from backend.models.kev import CisaKevLookupResult, CisaKevRecord
from backend.models.vulnerability import Vulnerability
from backend.services.cisa import CISARateLimitError, CISATimeoutError, CISAUpstreamError
from backend.services.epss import EPSSRateLimitError, EPSSTimeoutError, EPSSUpstreamError
from backend.services.intelligence import IntelligenceService
from backend.services.nvd import (
    CVENotFoundError,
    InvalidCVEIdError,
    NVDRateLimitError,
    NVDTimeoutError,
    NVDUpstreamError,
)


def make_sample_vulnerability(cve_id: str = "CVE-2021-44228") -> Vulnerability:
    """Build a sample normalized NVD Vulnerability model."""
    return Vulnerability(
        cve_id=cve_id,
        description="Apache Log4j2 JNDI remote code execution.",
        published="2021-12-10T10:15:09.143",
        last_modified="2024-11-21T06:33:05.787",
        vuln_status="Analyzed",
        cvss_score=10.0,
        cvss_severity="CRITICAL",
        cvss_version="3.1",
        source="NIST NVD",
        source_identifier="security@apache.org",
    )


def make_sample_kev(
    cve_id: str = "CVE-2021-44228",
    *,
    is_in_kev: bool = True,
    retrieved_at: str = "2026-12-17T18:50:00+00:00",
) -> CisaKevLookupResult:
    """Build a sample CISA KEV lookup result."""
    details = (
        CisaKevRecord(
            cve_id=cve_id,
            vendor_project="Apache",
            product="Log4j2",
            vulnerability_name="Apache Log4j2 Remote Code Execution Vulnerability",
            date_added="2021-12-10",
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
        source="CISA KEV",
        catalog_version="2026.12.17",
        catalog_date_released="2026-12-17T15:00:00.0000Z",
        retrieved_at=retrieved_at,
        details=details,
    )


def make_sample_epss(
    cve_id: str = "CVE-2021-44228",
    *,
    has_score: bool = True,
    retrieved_at: str = "2026-12-17T18:51:00+00:00",
) -> EPSSLookupResult:
    """Build a sample FIRST EPSS lookup result."""
    if has_score:
        return EPSSLookupResult(
            cve_id=cve_id,
            has_score=True,
            epss_score=0.99999,
            percentile=1.0,
            score_date=date(2026, 12, 17),
            source="FIRST EPSS",
            retrieved_at=retrieved_at,
        )
    return EPSSLookupResult(
        cve_id=cve_id,
        has_score=False,
        epss_score=None,
        percentile=None,
        score_date=None,
        source="FIRST EPSS",
        retrieved_at=retrieved_at,
    )


class StubNVDClient:
    def __init__(self, outcome: Any) -> None:
        self.outcome = outcome
        self.calls: list[str] = []

    def get_cve(self, cve_id: str) -> Vulnerability:
        self.calls.append(cve_id)
        if isinstance(self.outcome, Exception):
            raise self.outcome
        return self.outcome(cve_id) if callable(self.outcome) else self.outcome


class StubKevClient:
    def __init__(self, outcome: Any) -> None:
        self.outcome = outcome
        self.calls: list[str] = []

    def lookup_cve(self, cve_id: str) -> CisaKevLookupResult:
        self.calls.append(cve_id)
        if isinstance(self.outcome, Exception):
            raise self.outcome
        return self.outcome(cve_id) if callable(self.outcome) else self.outcome


class StubEPSSClient:
    def __init__(self, outcome: Any) -> None:
        self.outcome = outcome
        self.calls: list[str] = []

    def lookup_cve(self, cve_id: str) -> EPSSLookupResult:
        self.calls.append(cve_id)
        if isinstance(self.outcome, Exception):
            raise self.outcome
        return self.outcome(cve_id) if callable(self.outcome) else self.outcome


@pytest.fixture()
def make_api_client():
    """Factory fixture wiring stub source clients through FastAPI dependency overrides."""
    created_clients: list[TestClient] = []

    def _factory(
        nvd_outcome: Any = None,
        kev_outcome: Any = None,
        epss_outcome: Any = None,
    ) -> tuple[TestClient, StubNVDClient, StubKevClient, StubEPSSClient]:
        nvd = StubNVDClient(make_sample_vulnerability if nvd_outcome is None else nvd_outcome)
        kev = StubKevClient(make_sample_kev if kev_outcome is None else kev_outcome)
        epss = StubEPSSClient(make_sample_epss if epss_outcome is None else epss_outcome)
        app.dependency_overrides[get_nvd_client] = lambda: nvd
        app.dependency_overrides[get_cisa_client] = lambda: kev
        app.dependency_overrides[get_epss_client] = lambda: epss
        client = TestClient(app)
        client.__enter__()
        created_clients.append(client)
        return client, nvd, kev, epss

    yield _factory

    for client in created_clients:
        client.__exit__(None, None, None)
    app.dependency_overrides.clear()


def test_successful_aggregation_normalization_and_timestamp_preservation() -> None:
    kev_ts = "2026-12-17T12:00:00+00:00"
    epss_ts = "2026-12-17T13:00:00+00:00"

    nvd = StubNVDClient(make_sample_vulnerability)
    kev = StubKevClient(lambda cid: make_sample_kev(cid, retrieved_at=kev_ts))
    epss = StubEPSSClient(lambda cid: make_sample_epss(cid, retrieved_at=epss_ts))
    service = IntelligenceService(nvd_client=nvd, cisa_client=kev, epss_client=epss)  # type: ignore[arg-type]

    result = service.get_intelligence(" cve-2021-44228 ")

    assert result.cve_id == "CVE-2021-44228"
    assert result.status == "complete"
    assert result.generated_at

    assert nvd.calls == ["CVE-2021-44228"]
    assert kev.calls == ["CVE-2021-44228"]
    assert epss.calls == ["CVE-2021-44228"]

    assert result.nvd.status == "success"
    assert result.nvd.error is None
    assert result.nvd.data is not None
    assert result.nvd.data.cvss_score == 10.0
    assert result.nvd.data.published == "2021-12-10T10:15:09.143"

    assert result.kev.status == "success"
    assert result.kev.error is None
    assert result.kev.data is not None
    assert result.kev.data.is_in_kev is True
    assert result.kev.data.retrieved_at == kev_ts
    assert result.kev.data.retrieved_at != result.generated_at

    assert result.epss.status == "success"
    assert result.epss.error is None
    assert result.epss.data is not None
    assert result.epss.data.has_score is True
    assert result.epss.data.score_date == date(2026, 12, 17)
    assert result.epss.data.retrieved_at == epss_ts
    assert result.epss.data.retrieved_at != result.generated_at


def test_invalid_cve_id_raises_without_calling_any_client() -> None:
    nvd = StubNVDClient(make_sample_vulnerability)
    kev = StubKevClient(make_sample_kev)
    epss = StubEPSSClient(make_sample_epss)
    service = IntelligenceService(nvd_client=nvd, cisa_client=kev, epss_client=epss)  # type: ignore[arg-type]

    with pytest.raises(InvalidCVEIdError):
        service.get_intelligence("not-a-cve")

    assert nvd.calls == []
    assert kev.calls == []
    assert epss.calls == []


def test_nvd_not_found_and_legitimate_kev_epss_absences_are_complete() -> None:
    nvd = StubNVDClient(CVENotFoundError("not in NVD"))
    kev = StubKevClient(lambda cid: make_sample_kev(cid, is_in_kev=False))
    epss = StubEPSSClient(lambda cid: make_sample_epss(cid, has_score=False))
    service = IntelligenceService(nvd_client=nvd, cisa_client=kev, epss_client=epss)  # type: ignore[arg-type]

    result = service.get_intelligence("CVE-2099-99999")

    assert result.status == "complete"
    assert result.nvd.status == "not_found"
    assert result.nvd.data is None
    assert result.nvd.error is not None
    assert result.nvd.error.code == "not_found"

    assert result.kev.status == "success"
    assert result.kev.error is None
    assert result.kev.data is not None
    assert result.kev.data.is_in_kev is False

    assert result.epss.status == "success"
    assert result.epss.error is None
    assert result.epss.data is not None
    assert result.epss.data.has_score is False


@pytest.mark.parametrize(
    ("exc", "expected_status"),
    [
        (NVDTimeoutError("internal-host-1:8443 timed out"), "timeout"),
        (NVDRateLimitError("raw rate header"), "rate_limited"),
        (NVDUpstreamError("raw socket token=secret"), "upstream_error"),
    ],
)
def test_individual_nvd_failures_produce_partial_with_safe_errors(
    exc: Exception, expected_status: str
) -> None:
    service = IntelligenceService(
        nvd_client=StubNVDClient(exc),  # type: ignore[arg-type]
        cisa_client=StubKevClient(make_sample_kev),  # type: ignore[arg-type]
        epss_client=StubEPSSClient(make_sample_epss),  # type: ignore[arg-type]
    )

    result = service.get_intelligence("CVE-2021-44228")

    assert result.status == "partial"
    assert result.nvd.status == expected_status
    assert result.nvd.data is None
    assert result.nvd.error is not None
    assert result.nvd.error.code == expected_status
    assert "internal-host-1" not in result.nvd.error.message
    assert "token=secret" not in result.nvd.error.message

    assert result.kev.status == "success"
    assert result.epss.status == "success"


@pytest.mark.parametrize(
    ("kev_exc", "expected_kev_status"),
    [
        (CISATimeoutError("secret-proxy timed out"), "timeout"),
        (CISARateLimitError("rate limit"), "rate_limited"),
        (CISAUpstreamError("raw html 502"), "upstream_error"),
    ],
)
def test_individual_kev_failures_produce_partial(
    kev_exc: Exception, expected_kev_status: str
) -> None:
    service = IntelligenceService(
        nvd_client=StubNVDClient(make_sample_vulnerability),  # type: ignore[arg-type]
        cisa_client=StubKevClient(kev_exc),  # type: ignore[arg-type]
        epss_client=StubEPSSClient(make_sample_epss),  # type: ignore[arg-type]
    )

    result = service.get_intelligence("CVE-2021-44228")

    assert result.status == "partial"
    assert result.kev.status == expected_kev_status
    assert result.kev.data is None
    assert result.kev.error is not None
    assert "secret-proxy" not in result.kev.error.message
    assert "raw html" not in result.kev.error.message
    assert result.nvd.status == "success"
    assert result.epss.status == "success"


@pytest.mark.parametrize(
    ("epss_exc", "expected_epss_status"),
    [
        (EPSSTimeoutError("10.0.0.9 timed out"), "timeout"),
        (EPSSRateLimitError("rate limit"), "rate_limited"),
        (EPSSUpstreamError("raw stack trace"), "upstream_error"),
    ],
)
def test_individual_epss_failures_produce_partial(
    epss_exc: Exception, expected_epss_status: str
) -> None:
    service = IntelligenceService(
        nvd_client=StubNVDClient(make_sample_vulnerability),  # type: ignore[arg-type]
        cisa_client=StubKevClient(make_sample_kev),  # type: ignore[arg-type]
        epss_client=StubEPSSClient(epss_exc),  # type: ignore[arg-type]
    )

    result = service.get_intelligence("CVE-2021-44228")

    assert result.status == "partial"
    assert result.epss.status == expected_epss_status
    assert result.epss.data is None
    assert result.epss.error is not None
    assert "10.0.0.9" not in result.epss.error.message
    assert "raw stack" not in result.epss.error.message
    assert result.nvd.status == "success"
    assert result.kev.status == "success"


def test_two_sources_failing_while_one_succeeds_is_partial() -> None:
    service = IntelligenceService(
        nvd_client=StubNVDClient(NVDTimeoutError("timeout")),  # type: ignore[arg-type]
        cisa_client=StubKevClient(CISAUpstreamError("upstream")),  # type: ignore[arg-type]
        epss_client=StubEPSSClient(make_sample_epss),  # type: ignore[arg-type]
    )

    result = service.get_intelligence("CVE-2021-44228")

    assert result.status == "partial"
    assert result.nvd.status == "timeout"
    assert result.kev.status == "upstream_error"
    assert result.epss.status == "success"
    assert result.epss.data is not None


def test_all_three_sources_failing_is_unavailable() -> None:
    service = IntelligenceService(
        nvd_client=StubNVDClient(NVDTimeoutError("timeout")),  # type: ignore[arg-type]
        cisa_client=StubKevClient(CISARateLimitError("rate")),  # type: ignore[arg-type]
        epss_client=StubEPSSClient(EPSSUpstreamError("upstream")),  # type: ignore[arg-type]
    )

    result = service.get_intelligence("CVE-2021-44228")

    assert result.status == "unavailable"
    assert result.nvd.status == "timeout"
    assert result.kev.status == "rate_limited"
    assert result.epss.status == "upstream_error"
    assert result.nvd.data is None and result.nvd.error is not None
    assert result.kev.data is None and result.kev.error is not None
    assert result.epss.data is None and result.epss.error is not None


def test_unexpected_programming_error_is_not_swallowed() -> None:
    service = IntelligenceService(
        nvd_client=StubNVDClient(RuntimeError("unexpected bug")),  # type: ignore[arg-type]
        cisa_client=StubKevClient(make_sample_kev),  # type: ignore[arg-type]
        epss_client=StubEPSSClient(make_sample_epss),  # type: ignore[arg-type]
    )

    with pytest.raises(RuntimeError, match="unexpected bug"):
        service.get_intelligence("CVE-2021-44228")


def test_concurrent_execution_verified_with_barrier() -> None:
    """Prove all 3 source calls execute concurrently using a 3-party threading.Barrier."""
    barrier = threading.Barrier(3, timeout=2.0)

    def nvd_fn(cve_id: str) -> Vulnerability:
        barrier.wait()
        return make_sample_vulnerability(cve_id)

    def kev_fn(cve_id: str) -> CisaKevLookupResult:
        barrier.wait()
        return make_sample_kev(cve_id)

    def epss_fn(cve_id: str) -> EPSSLookupResult:
        barrier.wait()
        return make_sample_epss(cve_id)

    service = IntelligenceService(
        nvd_client=StubNVDClient(nvd_fn),  # type: ignore[arg-type]
        cisa_client=StubKevClient(kev_fn),  # type: ignore[arg-type]
        epss_client=StubEPSSClient(epss_fn),  # type: ignore[arg-type]
    )

    result = service.get_intelligence("CVE-2021-44228")
    assert result.status == "complete"


def test_source_and_overall_model_consistency_validation() -> None:
    with pytest.raises(ValidationError):
        NVDSourceResult(status="success", data=None, error=None)

    with pytest.raises(ValidationError):
        KevSourceResult(
            status="success",
            data=make_sample_kev(),
            error=SourceError(code="timeout", message="should not exist"),
        )

    with pytest.raises(ValidationError):
        EPSSSourceResult(
            status="timeout",
            data=make_sample_epss(),
            error=SourceError(code="timeout", message="t"),
        )

    with pytest.raises(ValidationError):
        EPSSSourceResult(status="upstream_error", data=None, error=None)

    with pytest.raises(ValidationError):
        VulnerabilityIntelligence(
            cve_id="CVE-2021-44228",
            status="complete",
            generated_at="2026-12-17T18:52:15+00:00",
            nvd=NVDSourceResult(
                status="timeout",
                data=None,
                error=SourceError(code="timeout", message="t"),
            ),
            kev=KevSourceResult(status="success", data=make_sample_kev(), error=None),
            epss=EPSSSourceResult(status="success", data=make_sample_epss(), error=None),
        )


def test_source_error_code_and_status_restrictions() -> None:
    # Unsupported error code rejected by SourceError.
    with pytest.raises(ValidationError):
        SourceError(code="err", message="unsupported")  # type: ignore[arg-type]

    # Mismatched error code vs source status rejected.
    with pytest.raises(ValidationError):
        NVDSourceResult(
            status="timeout",
            data=None,
            error=SourceError(code="rate_limited", message="mismatch"),
        )

    with pytest.raises(ValidationError):
        KevSourceResult(
            status="upstream_error",
            data=None,
            error=SourceError(code="timeout", message="mismatch"),
        )

    # `not_found` is restricted to NVDSourceResult; rejected on KEV and EPSS.
    with pytest.raises(ValidationError):
        KevSourceResult(
            status="not_found",  # type: ignore[arg-type]
            data=None,
            error=SourceError(code="not_found", message="not allowed"),
        )

    with pytest.raises(ValidationError):
        EPSSSourceResult(
            status="not_found",  # type: ignore[arg-type]
            data=None,
            error=SourceError(code="not_found", message="not allowed"),
        )


def test_mismatched_nested_cve_ids_rejected() -> None:
    # Mismatched NVD data cve_id
    with pytest.raises(ValidationError):
        VulnerabilityIntelligence(
            cve_id="CVE-2021-44228",
            status="complete",
            generated_at="2026-12-17T18:52:15+00:00",
            nvd=NVDSourceResult(status="success", data=make_sample_vulnerability("CVE-2020-0001")),
            kev=KevSourceResult(status="success", data=make_sample_kev("CVE-2021-44228")),
            epss=EPSSSourceResult(status="success", data=make_sample_epss("CVE-2021-44228")),
        )

    # Mismatched KEV lookup cve_id
    with pytest.raises(ValidationError):
        VulnerabilityIntelligence(
            cve_id="CVE-2021-44228",
            status="complete",
            generated_at="2026-12-17T18:52:15+00:00",
            nvd=NVDSourceResult(status="success", data=make_sample_vulnerability("CVE-2021-44228")),
            kev=KevSourceResult(status="success", data=make_sample_kev("CVE-2020-0001")),
            epss=EPSSSourceResult(status="success", data=make_sample_epss("CVE-2021-44228")),
        )

    # Mismatched nested KEV details.cve_id even when outer KEV cve_id matches
    mismatched_kev_details = make_sample_kev("CVE-2021-44228")
    assert mismatched_kev_details.details is not None
    mismatched_kev_details.details.cve_id = "CVE-2020-0001"
    with pytest.raises(ValidationError):
        VulnerabilityIntelligence(
            cve_id="CVE-2021-44228",
            status="complete",
            generated_at="2026-12-17T18:52:15+00:00",
            nvd=NVDSourceResult(status="success", data=make_sample_vulnerability("CVE-2021-44228")),
            kev=KevSourceResult(status="success", data=mismatched_kev_details),
            epss=EPSSSourceResult(status="success", data=make_sample_epss("CVE-2021-44228")),
        )

    # Mismatched EPSS data cve_id
    with pytest.raises(ValidationError):
        VulnerabilityIntelligence(
            cve_id="CVE-2021-44228",
            status="complete",
            generated_at="2026-12-17T18:52:15+00:00",
            nvd=NVDSourceResult(status="success", data=make_sample_vulnerability("CVE-2021-44228")),
            kev=KevSourceResult(status="success", data=make_sample_kev("CVE-2021-44228")),
            epss=EPSSSourceResult(status="success", data=make_sample_epss("CVE-2020-0001")),
        )


def test_legitimate_missing_data_preserved_end_to_end(make_api_client) -> None:
    # NVD not_found + KEV absent + EPSS missing -> complete (HTTP 200)
    complete_client, _, _, _ = make_api_client(
        nvd_outcome=CVENotFoundError("not found"),
        kev_outcome=lambda cid: make_sample_kev(cid, is_in_kev=False),
        epss_outcome=lambda cid: make_sample_epss(cid, has_score=False),
    )
    resp = complete_client.get("/intelligence/CVE-2099-99999")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "complete"
    assert body["nvd"]["status"] == "not_found"
    assert body["nvd"]["error"]["code"] == "not_found"
    assert body["kev"]["status"] == "success"
    assert body["kev"]["data"]["is_in_kev"] is False
    assert body["epss"]["status"] == "success"
    assert body["epss"]["data"]["has_score"] is False

    # NVD not_found + KEV absent + EPSS timeout -> partial (HTTP 200)
    partial_client, _, _, _ = make_api_client(
        nvd_outcome=CVENotFoundError("not found"),
        kev_outcome=lambda cid: make_sample_kev(cid, is_in_kev=False),
        epss_outcome=EPSSTimeoutError("timeout"),
    )
    partial_resp = partial_client.get("/intelligence/CVE-2099-99999")
    assert partial_resp.status_code == 200
    partial_body = partial_resp.json()
    assert partial_body["status"] == "partial"
    assert partial_body["nvd"]["status"] == "not_found"
    assert partial_body["kev"]["status"] == "success"
    assert partial_body["epss"]["status"] == "timeout"


def test_endpoint_intelligence_complete_partial_unavailable_and_invalid(
    make_api_client,
) -> None:
    # 1. Complete -> HTTP 200
    client, _, _, _ = make_api_client()
    complete_resp = client.get("/intelligence/cve-2021-44228")
    assert complete_resp.status_code == 200
    complete_body = complete_resp.json()
    assert complete_body["cve_id"] == "CVE-2021-44228"
    assert complete_body["status"] == "complete"
    assert complete_body["nvd"]["status"] == "success"
    assert complete_body["kev"]["status"] == "success"
    assert complete_body["epss"]["status"] == "success"

    # 2. Partial -> HTTP 200
    partial_client, _, _, _ = make_api_client(
        epss_outcome=EPSSUpstreamError("internal-url:9000 token=xyz"),
    )
    partial_resp = partial_client.get("/intelligence/CVE-2021-44228")
    assert partial_resp.status_code == 200
    partial_body = partial_resp.json()
    assert partial_body["status"] == "partial"
    assert partial_body["epss"]["status"] == "upstream_error"
    assert partial_body["epss"]["data"] is None
    assert "internal-url" not in partial_body["epss"]["error"]["message"]
    assert "token=xyz" not in partial_body["epss"]["error"]["message"]

    # 3. Unavailable -> HTTP 503 with structured VulnerabilityIntelligence payload
    unavailable_client, _, _, _ = make_api_client(
        nvd_outcome=NVDTimeoutError("nvd-internal:8443"),
        kev_outcome=CISARateLimitError("kev-rate"),
        epss_outcome=EPSSUpstreamError("epss-secret-token"),
    )
    unavailable_resp = unavailable_client.get("/intelligence/CVE-2021-44228")
    assert unavailable_resp.status_code == 503
    unavail_body = unavailable_resp.json()
    assert unavail_body["status"] == "unavailable"
    assert unavail_body["nvd"]["status"] == "timeout"
    assert unavail_body["kev"]["status"] == "rate_limited"
    assert unavail_body["epss"]["status"] == "upstream_error"
    assert "nvd-internal" not in unavail_body["nvd"]["error"]["message"]
    assert "epss-secret-token" not in unavail_body["epss"]["error"]["message"]

    # 4. Invalid CVE ID -> HTTP 400 without calling any upstream client
    invalid_client, nvd_stub, kev_stub, epss_stub = make_api_client()
    invalid_resp = invalid_client.get("/intelligence/not-a-cve")
    assert invalid_resp.status_code == 400
    assert "Invalid CVE ID format" in invalid_resp.json()["detail"]
    assert nvd_stub.calls == []
    assert kev_stub.calls == []
    assert epss_stub.calls == []


def test_shared_client_instances_reused_and_503_openapi_schema_documented() -> None:
    app.dependency_overrides.clear()
    service_one = get_intelligence_service(
        nvd_client=get_nvd_client(),
        cisa_client=get_cisa_client(),
        epss_client=get_epss_client(),
    )
    service_two = get_intelligence_service(
        nvd_client=get_nvd_client(),
        cisa_client=get_cisa_client(),
        epss_client=get_epss_client(),
    )
    assert service_one is service_two
    assert service_one.nvd_client is _nvd_client
    assert service_one.cisa_client is _cisa_client
    assert service_one.epss_client is _epss_client

    schema = app.openapi()
    intel_op = schema["paths"]["/intelligence/{cve_id}"]["get"]
    assert "503" in intel_op["responses"]
    ref = intel_op["responses"]["503"]["content"]["application/json"]["schema"]["$ref"]
    assert ref.endswith("/VulnerabilityIntelligence")
