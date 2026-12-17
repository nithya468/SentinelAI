"""Mocked unit and API tests for SentinelAI Phase 2B CISA KEV integration."""

import threading
from typing import Any

from fastapi.testclient import TestClient
import pytest
import requests

from backend.main import app, get_cisa_client
from backend.services.cisa import (
    CISA_KEV_FEED_URL,
    CisaKevClient,
    CISARateLimitError,
    CISATimeoutError,
    CISAUpstreamError,
)
from backend.services.nvd import InvalidCVEIdError


class DummyResponse:
    """Minimal mock for `requests.Response` used in offline CISA KEV tests."""

    def __init__(
        self,
        status_code: int = 200,
        json_data: Any = None,
        json_error: Exception | None = None,
        text: str = "",
        headers: dict[str, str] | None = None,
    ) -> None:
        self.status_code = status_code
        self._json_data = json_data
        self._json_error = json_error
        self.text = text
        self.headers = headers or {}

    def json(self) -> Any:
        if self._json_error is not None:
            raise self._json_error
        return self._json_data


def make_cisa_catalog(
    vulnerabilities: list[dict[str, Any]] | None = None,
    count_override: Any = None,
) -> dict[str, Any]:
    """Build a realistic CISA KEV catalog JSON payload for testing."""
    default_entries: list[dict[str, Any]] = [
        {
            "cveID": "CVE-2021-44228",
            "vendorProject": "Apache",
            "product": "Log4j2",
            "vulnerabilityName": "Apache Log4j2 Remote Code Execution Vulnerability",
            "dateAdded": "2021-12-10",
            "shortDescription": "Apache Log4j2 JNDI features do not protect against attacker-controlled LDAP.",
            "requiredAction": "Apply updates per vendor instructions.",
            "dueDate": "2021-12-24",
            "knownRansomwareCampaignUse": "Known",
            "forensicTriage": "Review application logs for JNDI lookup strings.",
            "notes": "https://logging.apache.org/log4j/2.x/security.html",
            "cwes": ["CWE-502", "CWE-400"],
        },
        {
            "cveID": "CVE-2023-0001",
            "vendorProject": "ExampleVendor",
            "product": "ExampleProduct",
            "vulnerabilityName": "Example Vulnerability",
            "dateAdded": "2023-02-01",
            "shortDescription": "Example description.",
            "requiredAction": "Apply vendor patch.",
            "dueDate": "2023-02-22",
            "knownRansomwareCampaignUse": "Unknown",
            "notes": "https://example.com/advisory",
            "cwes": ["CWE-79"],
        },
    ]
    entries = default_entries if vulnerabilities is None else vulnerabilities
    return {
        "title": "CISA Catalog of Known Exploited Vulnerabilities",
        "catalogVersion": "2026.12.17",
        "dateReleased": "2026-12-17T15:00:00.0000Z",
        "count": len(entries) if count_override is None else count_override,
        "vulnerabilities": entries,
    }


@pytest.fixture()
def cisa_client() -> CisaKevClient:
    """Create an isolated CisaKevClient instance for each test."""
    return CisaKevClient(cache_ttl_seconds=3600.0)


@pytest.fixture()
def api_client(cisa_client: CisaKevClient):
    """Provide a FastAPI TestClient wired to an isolated CisaKevClient."""
    app.dependency_overrides[get_cisa_client] = lambda: cisa_client
    with TestClient(app) as client:
        yield client
    app.dependency_overrides.clear()


def test_successful_catalog_retrieval_and_present_cve(
    monkeypatch: pytest.MonkeyPatch, cisa_client: CisaKevClient
) -> None:
    captured: dict[str, Any] = {}

    def fake_get(url: str, timeout: float) -> DummyResponse:
        captured["url"] = url
        captured["timeout"] = timeout
        return DummyResponse(status_code=200, json_data=make_cisa_catalog())

    monkeypatch.setattr("backend.services.cisa.requests.get", fake_get)

    result = cisa_client.lookup_cve("cve-2021-44228")

    assert captured["url"] == CISA_KEV_FEED_URL
    assert captured["timeout"] == cisa_client.timeout

    assert result.cve_id == "CVE-2021-44228"
    assert result.is_in_kev is True
    assert result.source == "CISA KEV"
    assert result.catalog_version == "2026.12.17"
    assert result.catalog_date_released == "2026-12-17T15:00:00.0000Z"
    assert result.retrieved_at

    assert result.details is not None
    assert result.details.cve_id == "CVE-2021-44228"
    assert result.details.vendor_project == "Apache"
    assert result.details.product == "Log4j2"
    assert result.details.vulnerability_name == "Apache Log4j2 Remote Code Execution Vulnerability"
    assert result.details.date_added == "2021-12-10"
    assert result.details.required_action == "Apply updates per vendor instructions."
    assert result.details.due_date == "2021-12-24"
    assert result.details.known_ransomware_campaign_use == "Known"
    assert result.details.forensic_triage == "Review application logs for JNDI lookup strings."
    assert result.details.notes == "https://logging.apache.org/log4j/2.x/security.html"
    assert result.details.cwes == ["CWE-502", "CWE-400"]
    assert result.details.source == "CISA KEV"


def test_absent_cve_returns_false_with_catalog_metadata(
    monkeypatch: pytest.MonkeyPatch, cisa_client: CisaKevClient
) -> None:
    monkeypatch.setattr(
        "backend.services.cisa.requests.get",
        lambda *args, **kwargs: DummyResponse(status_code=200, json_data=make_cisa_catalog()),
    )

    result = cisa_client.lookup_cve("CVE-2099-99999")

    assert result.cve_id == "CVE-2099-99999"
    assert result.is_in_kev is False
    assert result.source == "CISA KEV"
    assert result.catalog_version == "2026.12.17"
    assert result.catalog_date_released == "2026-12-17T15:00:00.0000Z"
    assert result.details is None


@pytest.mark.parametrize("bad_cve_id", ["INVALID", "CVE-21-44228", "CVE-2021-12"])
def test_invalid_cve_id_raises_without_network_call(
    monkeypatch: pytest.MonkeyPatch, cisa_client: CisaKevClient, bad_cve_id: str
) -> None:
    def fail_if_called(*args: Any, **kwargs: Any) -> None:
        raise AssertionError("requests.get must not be called for invalid CVE IDs")

    monkeypatch.setattr("backend.services.cisa.requests.get", fail_if_called)

    with pytest.raises(InvalidCVEIdError):
        cisa_client.lookup_cve(bad_cve_id)


def test_optional_missing_fields_and_unknown_ransomware_preserved(
    monkeypatch: pytest.MonkeyPatch, cisa_client: CisaKevClient
) -> None:
    minimal_catalog = make_cisa_catalog(
        vulnerabilities=[
            {
                "cveID": "CVE-2024-1111",
                "knownRansomwareCampaignUse": "Unknown",
            },
            {
                "cveID": "CVE-2024-2222",
                "notes": "",
                "cwes": None,
            },
        ]
    )
    monkeypatch.setattr(
        "backend.services.cisa.requests.get",
        lambda *args, **kwargs: DummyResponse(status_code=200, json_data=minimal_catalog),
    )

    unknown_ransomware = cisa_client.lookup_cve("CVE-2024-1111")
    assert unknown_ransomware.is_in_kev is True
    assert unknown_ransomware.details is not None
    assert unknown_ransomware.details.known_ransomware_campaign_use == "Unknown"
    assert unknown_ransomware.details.vendor_project is None
    assert unknown_ransomware.details.forensic_triage is None
    assert unknown_ransomware.details.cwes == []

    missing_fields = cisa_client.lookup_cve("CVE-2024-2222")
    assert missing_fields.is_in_kev is True
    assert missing_fields.details is not None
    assert missing_fields.details.known_ransomware_campaign_use is None
    assert missing_fields.details.notes is None
    assert missing_fields.details.cwes == []


def test_cache_reuse_and_ttl_expiration(monkeypatch: pytest.MonkeyPatch) -> None:
    current_time = 200.0
    call_count = 0

    def fake_monotonic() -> float:
        return current_time

    def fake_get(*args: Any, **kwargs: Any) -> DummyResponse:
        nonlocal call_count
        call_count += 1
        return DummyResponse(status_code=200, json_data=make_cisa_catalog())

    monkeypatch.setattr("backend.services.cisa.time.monotonic", fake_monotonic)
    monkeypatch.setattr("backend.services.cisa.requests.get", fake_get)

    client = CisaKevClient(cache_ttl_seconds=60.0)

    first = client.lookup_cve("CVE-2021-44228")
    current_time = 230.0
    second = client.lookup_cve("CVE-2023-0001")
    assert call_count == 1
    assert first.retrieved_at == second.retrieved_at

    # Advance past TTL -> catalog refreshes.
    current_time = 261.0
    client.lookup_cve("CVE-2021-44228")
    assert call_count == 2


def test_concurrent_requests_avoid_redundant_simultaneous_downloads(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    call_count = 0
    entered = threading.Event()
    release = threading.Event()

    def fake_get(*args: Any, **kwargs: Any) -> DummyResponse:
        nonlocal call_count
        call_count += 1
        entered.set()
        release.wait(timeout=2.0)
        return DummyResponse(status_code=200, json_data=make_cisa_catalog())

    monkeypatch.setattr("backend.services.cisa.requests.get", fake_get)
    client = CisaKevClient(cache_ttl_seconds=3600.0)
    results: list[bool] = []

    def worker() -> None:
        res = client.lookup_cve("CVE-2021-44228")
        results.append(res.is_in_kev)

    t1 = threading.Thread(target=worker)
    t2 = threading.Thread(target=worker)
    t1.start()
    entered.wait(timeout=2.0)
    t2.start()
    release.set()
    t1.join(timeout=2.0)
    t2.join(timeout=2.0)

    assert call_count == 1
    assert results == [True, True]


@pytest.mark.parametrize(
    "response",
    [
        DummyResponse(status_code=200, json_error=ValueError("invalid json")),
        DummyResponse(status_code=200, json_data=["not", "a", "dict"]),
        DummyResponse(status_code=200, json_data={"count": 0}),
        DummyResponse(status_code=200, json_data={"count": "2", "vulnerabilities": []}),
        DummyResponse(status_code=200, json_data={"count": True, "vulnerabilities": [{}]}),
        DummyResponse(
            status_code=200,
            json_data=make_cisa_catalog(
                vulnerabilities=[{"cveID": "BAD-CVE"}],
            ),
        ),
        DummyResponse(
            status_code=200,
            json_data=make_cisa_catalog(
                vulnerabilities=[{"cveID": "CVE-2021-44228", "cwes": "CWE-79"}],
            ),
        ),
        DummyResponse(
            status_code=200,
            json_data=make_cisa_catalog(
                vulnerabilities=[{"cveID": "CVE-2021-44228", "notes": 12345}],
            ),
        ),
    ],
)
def test_malformed_json_and_invalid_catalog_structures(
    monkeypatch: pytest.MonkeyPatch, cisa_client: CisaKevClient, response: DummyResponse
) -> None:
    monkeypatch.setattr("backend.services.cisa.requests.get", lambda *args, **kwargs: response)

    with pytest.raises(CISAUpstreamError):
        cisa_client.lookup_cve("CVE-2021-44228")


def test_duplicate_cve_ids_and_inconsistent_counts_rejected(
    monkeypatch: pytest.MonkeyPatch, cisa_client: CisaKevClient
) -> None:
    duplicate_catalog = make_cisa_catalog(
        vulnerabilities=[
            {"cveID": "CVE-2021-44228"},
            {"cveID": "cve-2021-44228"},
        ]
    )
    monkeypatch.setattr(
        "backend.services.cisa.requests.get",
        lambda *args, **kwargs: DummyResponse(status_code=200, json_data=duplicate_catalog),
    )
    with pytest.raises(CISAUpstreamError):
        cisa_client.lookup_cve("CVE-2021-44228")

    mismatched_count_catalog = make_cisa_catalog(count_override=99)
    monkeypatch.setattr(
        "backend.services.cisa.requests.get",
        lambda *args, **kwargs: DummyResponse(status_code=200, json_data=mismatched_count_catalog),
    )
    with pytest.raises(CISAUpstreamError):
        cisa_client.lookup_cve("CVE-2021-44228")


def test_network_failures_and_timeouts(
    monkeypatch: pytest.MonkeyPatch, cisa_client: CisaKevClient
) -> None:
    def raise_timeout(*args: Any, **kwargs: Any) -> None:
        raise requests.exceptions.Timeout("Timed out")

    monkeypatch.setattr("backend.services.cisa.requests.get", raise_timeout)
    with pytest.raises(CISATimeoutError):
        cisa_client.lookup_cve("CVE-2021-44228")

    def raise_conn_error(*args: Any, **kwargs: Any) -> None:
        raise requests.exceptions.ConnectionError("Connection refused")

    monkeypatch.setattr("backend.services.cisa.requests.get", raise_conn_error)
    with pytest.raises(CISAUpstreamError):
        cisa_client.lookup_cve("CVE-2021-44228")


def test_http_errors_and_rate_limits(
    monkeypatch: pytest.MonkeyPatch, cisa_client: CisaKevClient
) -> None:
    monkeypatch.setattr(
        "backend.services.cisa.requests.get",
        lambda *args, **kwargs: DummyResponse(status_code=429, text="Too Many Requests"),
    )
    with pytest.raises(CISARateLimitError):
        cisa_client.lookup_cve("CVE-2021-44228")

    monkeypatch.setattr(
        "backend.services.cisa.requests.get",
        lambda *args, **kwargs: DummyResponse(
            status_code=403,
            headers={"Retry-After": "60"},
        ),
    )
    with pytest.raises(CISARateLimitError):
        cisa_client.lookup_cve("CVE-2021-44228")

    monkeypatch.setattr(
        "backend.services.cisa.requests.get",
        lambda *args, **kwargs: DummyResponse(status_code=403, text="Forbidden"),
    )
    with pytest.raises(CISAUpstreamError) as exc_info:
        cisa_client.lookup_cve("CVE-2021-44228")
    assert not isinstance(exc_info.value, CISARateLimitError)

    monkeypatch.setattr(
        "backend.services.cisa.requests.get",
        lambda *args, **kwargs: DummyResponse(status_code=503, text="Service Unavailable"),
    )
    with pytest.raises(CISAUpstreamError):
        cisa_client.lookup_cve("CVE-2021-44228")


def test_unexpectedly_empty_catalog_rejected(
    monkeypatch: pytest.MonkeyPatch, cisa_client: CisaKevClient, api_client: TestClient
) -> None:
    empty_catalog = make_cisa_catalog(vulnerabilities=[], count_override=0)
    monkeypatch.setattr(
        "backend.services.cisa.requests.get",
        lambda *args, **kwargs: DummyResponse(status_code=200, json_data=empty_catalog),
    )

    with pytest.raises(CISAUpstreamError):
        cisa_client.lookup_cve("CVE-2021-44228")

    endpoint_resp = api_client.get("/kev/CVE-2021-44228")
    assert endpoint_resp.status_code == 502


def test_cached_record_mutation_does_not_corrupt_cache(
    monkeypatch: pytest.MonkeyPatch, cisa_client: CisaKevClient
) -> None:
    monkeypatch.setattr(
        "backend.services.cisa.requests.get",
        lambda *args, **kwargs: DummyResponse(status_code=200, json_data=make_cisa_catalog()),
    )

    first = cisa_client.lookup_cve("CVE-2021-44228")
    assert first.details is not None
    first.details.vendor_project = "TamperedVendor"
    first.details.cwes.append("CWE-999")

    second = cisa_client.lookup_cve("CVE-2021-44228")
    assert second.details is not None
    assert second.details.vendor_project == "Apache"
    assert second.details.cwes == ["CWE-502", "CWE-400"]


def test_expired_cache_followed_by_failed_refresh_raises_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    current_time = 100.0

    def fake_monotonic() -> float:
        return current_time

    monkeypatch.setattr("backend.services.cisa.time.monotonic", fake_monotonic)
    monkeypatch.setattr(
        "backend.services.cisa.requests.get",
        lambda *args, **kwargs: DummyResponse(status_code=200, json_data=make_cisa_catalog()),
    )

    client = CisaKevClient(cache_ttl_seconds=60.0)
    initial = client.lookup_cve("CVE-2021-44228")
    assert initial.is_in_kev is True

    # Expire the cache and simulate an upstream failure on refresh.
    current_time = 161.0
    monkeypatch.setattr(
        "backend.services.cisa.requests.get",
        lambda *args, **kwargs: DummyResponse(status_code=503, text="Service Unavailable"),
    )

    with pytest.raises(CISAUpstreamError):
        client.lookup_cve("CVE-2021-44228")


def test_failed_refresh_does_not_replace_valid_cached_catalog(
    monkeypatch: pytest.MonkeyPatch, cisa_client: CisaKevClient
) -> None:
    monkeypatch.setattr(
        "backend.services.cisa.requests.get",
        lambda *args, **kwargs: DummyResponse(status_code=200, json_data=make_cisa_catalog()),
    )
    initial = cisa_client.lookup_cve("CVE-2021-44228")
    assert initial.is_in_kev is True

    monkeypatch.setattr(
        "backend.services.cisa.requests.get",
        lambda *args, **kwargs: DummyResponse(status_code=200, json_error=ValueError("corrupt")),
    )
    with pytest.raises(CISAUpstreamError):
        cisa_client.get_catalog(force_refresh=True)

    # Valid cached catalog remains intact and serves lookups within TTL without refetching.
    def fail_if_called(*args: Any, **kwargs: Any) -> None:
        raise AssertionError("Valid cached catalog should still be used")

    monkeypatch.setattr("backend.services.cisa.requests.get", fail_if_called)
    still_cached = cisa_client.lookup_cve("CVE-2021-44228")
    assert still_cached.is_in_kev is True
    assert still_cached.retrieved_at == initial.retrieved_at


def test_endpoint_kev_listed_and_unlisted_cves(
    monkeypatch: pytest.MonkeyPatch, api_client: TestClient
) -> None:
    monkeypatch.setattr(
        "backend.services.cisa.requests.get",
        lambda *args, **kwargs: DummyResponse(status_code=200, json_data=make_cisa_catalog()),
    )

    listed_resp = api_client.get("/kev/CVE-2021-44228")
    assert listed_resp.status_code == 200
    listed_body = listed_resp.json()
    assert listed_body["cve_id"] == "CVE-2021-44228"
    assert listed_body["is_in_kev"] is True
    assert listed_body["source"] == "CISA KEV"
    assert listed_body["catalog_version"] == "2026.12.17"
    assert listed_body["details"]["vendor_project"] == "Apache"

    unlisted_resp = api_client.get("/kev/CVE-2099-99999")
    assert unlisted_resp.status_code == 200
    unlisted_body = unlisted_resp.json()
    assert unlisted_body["cve_id"] == "CVE-2099-99999"
    assert unlisted_body["is_in_kev"] is False
    assert unlisted_body["source"] == "CISA KEV"
    assert unlisted_body["details"] is None


def test_endpoint_kev_safe_error_responses(
    monkeypatch: pytest.MonkeyPatch, api_client: TestClient
) -> None:
    invalid_resp = api_client.get("/kev/not-a-cve")
    assert invalid_resp.status_code == 400
    assert "Invalid CVE ID format" in invalid_resp.json()["detail"]

    monkeypatch.setattr(
        "backend.services.cisa.requests.get",
        lambda *args, **kwargs: DummyResponse(status_code=429),
    )
    rate_resp = api_client.get("/kev/CVE-2021-44228")
    assert rate_resp.status_code == 429
    assert "rate limit" in rate_resp.json()["detail"].lower()

    def raise_timeout(*args: Any, **kwargs: Any) -> None:
        raise requests.exceptions.Timeout("internal-proxy 10.0.0.5 timed out")

    monkeypatch.setattr("backend.services.cisa.requests.get", raise_timeout)
    timeout_resp = api_client.get("/kev/CVE-2021-44228")
    assert timeout_resp.status_code == 504
    assert "10.0.0.5" not in timeout_resp.json()["detail"]
    assert "internal-proxy" not in timeout_resp.json()["detail"]

    def raise_conn_error(*args: Any, **kwargs: Any) -> None:
        raise requests.exceptions.ConnectionError("secret-host:8443 token=abc")

    monkeypatch.setattr("backend.services.cisa.requests.get", raise_conn_error)
    upstream_resp = api_client.get("/kev/CVE-2021-44228")
    assert upstream_resp.status_code == 502
    assert "secret-host" not in upstream_resp.json()["detail"]
    assert "token=abc" not in upstream_resp.json()["detail"]

    monkeypatch.setattr(
        "backend.services.cisa.requests.get",
        lambda *args, **kwargs: DummyResponse(status_code=200, json_error=ValueError("bad json")),
    )
    malformed_resp = api_client.get("/kev/CVE-2021-44228")
    assert malformed_resp.status_code == 502
    assert "bad json" not in malformed_resp.json()["detail"]
