"""Mocked unit and API tests for SentinelAI Phase 2C FIRST EPSS integration."""

from datetime import date, datetime
import threading
from typing import Any

from fastapi.testclient import TestClient
from pydantic import ValidationError
import pytest
import requests

from backend.main import app, get_epss_client
from backend.models.epss import EPSSLookupResult, EPSSRecord
from backend.services.epss import (
    EPSS_API_BASE_URL,
    EPSSClient,
    EPSSRateLimitError,
    EPSSTimeoutError,
    EPSSUpstreamError,
)
from backend.services.nvd import InvalidCVEIdError


class DummyResponse:
    """Minimal mock for `requests.Response` used in offline EPSS tests."""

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


def make_epss_payload(
    data: list[dict[str, Any]] | None = None,
    *,
    total: int | None = None,
    status: Any = "OK",
    status_code: Any = 200,
) -> dict[str, Any]:
    """Build a realistic FIRST EPSS API v1 response payload for testing."""
    records = (
        [
            {
                "cve": "CVE-2021-44228",
                "epss": "0.999990000",
                "percentile": "1.000000000",
                "date": "2026-12-17",
            }
        ]
        if data is None
        else data
    )
    return {
        "status": status,
        "status-code": status_code,
        "version": "1.0",
        "access": "public",
        "total": len(records) if total is None else total,
        "offset": 0,
        "limit": 100,
        "data": records,
    }


@pytest.fixture()
def epss_client() -> EPSSClient:
    """Create an isolated EPSSClient with zero pacing delay for fast mocked tests."""
    return EPSSClient(min_request_interval=0.0, max_cache_size=2, cache_ttl_seconds=3600.0)


@pytest.fixture()
def api_client(epss_client: EPSSClient):
    """Provide a FastAPI TestClient wired to an isolated EPSSClient."""
    app.dependency_overrides[get_epss_client] = lambda: epss_client
    with TestClient(app) as client:
        yield client
    app.dependency_overrides.clear()


def test_successful_retrieval_normalization_and_request_params(
    monkeypatch: pytest.MonkeyPatch, epss_client: EPSSClient
) -> None:
    captured: dict[str, Any] = {}

    def fake_get(url: str, params: dict[str, str], timeout: float) -> DummyResponse:
        captured["url"] = url
        captured["params"] = params
        captured["timeout"] = timeout
        return DummyResponse(status_code=200, json_data=make_epss_payload())

    monkeypatch.setattr("backend.services.epss.requests.get", fake_get)

    result = epss_client.lookup_cve("cve-2021-44228")

    assert captured["url"] == EPSS_API_BASE_URL
    assert captured["params"] == {"cve": "CVE-2021-44228"}
    assert captured["timeout"] == epss_client.timeout

    assert result.cve_id == "CVE-2021-44228"
    assert result.has_score is True
    assert isinstance(result.epss_score, float)
    assert isinstance(result.percentile, float)
    assert result.epss_score == pytest.approx(0.99999)
    assert result.percentile == pytest.approx(1.0)
    assert result.score_date == date(2026, 12, 17)
    assert result.source == "FIRST EPSS"
    assert result.retrieved_at


@pytest.mark.parametrize(
    ("epss_val", "percentile_val", "expected_epss", "expected_percentile"),
    [
        ("0", "0", 0.0, 0.0),
        ("0.000000000", "1.000000000", 0.0, 1.0),
        (0, 1, 0.0, 1.0),
        (1.0, 0.0, 1.0, 0.0),
    ],
)
def test_boundary_scores_zero_and_one_accepted(
    monkeypatch: pytest.MonkeyPatch,
    epss_client: EPSSClient,
    epss_val: Any,
    percentile_val: Any,
    expected_epss: float,
    expected_percentile: float,
) -> None:
    payload = make_epss_payload(
        data=[
            {
                "cve": "CVE-2021-44228",
                "epss": epss_val,
                "percentile": percentile_val,
                "date": "2026-12-17",
            }
        ]
    )
    monkeypatch.setattr(
        "backend.services.epss.requests.get",
        lambda *args, **kwargs: DummyResponse(status_code=200, json_data=payload),
    )

    result = epss_client.lookup_cve("CVE-2021-44228")
    assert result.has_score is True
    assert result.epss_score == expected_epss
    assert result.percentile == expected_percentile


def test_missing_epss_record_returns_has_score_false_and_null_fields(
    monkeypatch: pytest.MonkeyPatch, epss_client: EPSSClient
) -> None:
    monkeypatch.setattr(
        "backend.services.epss.requests.get",
        lambda *args, **kwargs: DummyResponse(
            status_code=200,
            json_data=make_epss_payload(data=[], total=0),
        ),
    )

    result = epss_client.lookup_cve("CVE-2099-99999")
    assert result.cve_id == "CVE-2099-99999"
    assert result.has_score is False
    assert result.epss_score is None
    assert result.percentile is None
    assert result.score_date is None
    assert result.source == "FIRST EPSS"
    assert result.retrieved_at


@pytest.mark.parametrize("bad_cve_id", ["INVALID", "CVE-21-44228", "CVE-2021-12"])
def test_invalid_cve_id_raises_without_network_call(
    monkeypatch: pytest.MonkeyPatch, epss_client: EPSSClient, bad_cve_id: str
) -> None:
    def fail_if_called(*args: Any, **kwargs: Any) -> None:
        raise AssertionError("requests.get must not be called for invalid CVE IDs")

    monkeypatch.setattr("backend.services.epss.requests.get", fail_if_called)

    with pytest.raises(InvalidCVEIdError):
        epss_client.lookup_cve(bad_cve_id)


@pytest.mark.parametrize(
    "data_entries",
    [
        [{"epss": "0.5", "percentile": "0.5", "date": "2026-12-17"}],
        [{"cve": "", "epss": "0.5", "percentile": "0.5", "date": "2026-12-17"}],
        [{"cve": "BAD-ID", "epss": "0.5", "percentile": "0.5", "date": "2026-12-17"}],
        [{"cve": "CVE-2020-0001", "epss": "0.5", "percentile": "0.5", "date": "2026-12-17"}],
        [
            {"cve": "CVE-2021-44228", "epss": "0.5", "percentile": "0.5", "date": "2026-12-17"},
            {"cve": "CVE-2021-44228", "epss": "0.6", "percentile": "0.6", "date": "2026-12-17"},
        ],
    ],
)
def test_missing_invalid_mismatched_and_duplicate_upstream_cves_rejected(
    monkeypatch: pytest.MonkeyPatch,
    epss_client: EPSSClient,
    data_entries: list[dict[str, Any]],
) -> None:
    payload = make_epss_payload(data=data_entries)
    monkeypatch.setattr(
        "backend.services.epss.requests.get",
        lambda *args, **kwargs: DummyResponse(status_code=200, json_data=payload),
    )

    with pytest.raises(EPSSUpstreamError):
        epss_client.lookup_cve("CVE-2021-44228")


@pytest.mark.parametrize(
    "bad_value",
    [
        None,
        "",
        "not-a-number",
        True,
        False,
        float("nan"),
        "nan",
        float("inf"),
        float("-inf"),
        "inf",
        -0.01,
        1.01,
        "-0.1",
        "1.5",
    ],
)
def test_malformed_boolean_non_finite_and_out_of_range_scores_rejected(
    monkeypatch: pytest.MonkeyPatch, epss_client: EPSSClient, bad_value: Any
) -> None:
    payload = make_epss_payload(
        data=[
            {
                "cve": "CVE-2021-44228",
                "epss": bad_value,
                "percentile": "0.5",
                "date": "2026-12-17",
            }
        ]
    )
    monkeypatch.setattr(
        "backend.services.epss.requests.get",
        lambda *args, **kwargs: DummyResponse(status_code=200, json_data=payload),
    )

    with pytest.raises(EPSSUpstreamError):
        epss_client.lookup_cve("CVE-2021-44228")

    with pytest.raises(ValidationError):
        EPSSRecord(
            cve_id="CVE-2021-44228",
            epss_score=bad_value,
            percentile=0.5,
            score_date="2026-12-17",
        )


@pytest.mark.parametrize(
    "large_int",
    [10**500, -(10**500)],
)
def test_extremely_large_integer_scores_raise_validation_error(
    monkeypatch: pytest.MonkeyPatch, epss_client: EPSSClient, large_int: int
) -> None:
    payload = make_epss_payload(
        data=[
            {
                "cve": "CVE-2021-44228",
                "epss": large_int,
                "percentile": "0.5",
                "date": "2026-12-17",
            }
        ]
    )
    monkeypatch.setattr(
        "backend.services.epss.requests.get",
        lambda *args, **kwargs: DummyResponse(status_code=200, json_data=payload),
    )

    with pytest.raises(EPSSUpstreamError):
        epss_client.lookup_cve("CVE-2021-44228")

    with pytest.raises(ValidationError):
        EPSSRecord(
            cve_id="CVE-2021-44228",
            epss_score=large_int,
            percentile=0.5,
            score_date="2026-12-17",
        )


@pytest.mark.parametrize(
    "bad_percentile",
    [
        None,
        "",
        "bad-percentile",
        True,
        False,
        float("nan"),
        float("inf"),
        -0.01,
        1.01,
        10**500,
    ],
)
def test_invalid_percentile_values_rejected(
    monkeypatch: pytest.MonkeyPatch, epss_client: EPSSClient, bad_percentile: Any
) -> None:
    payload = make_epss_payload(
        data=[
            {
                "cve": "CVE-2021-44228",
                "epss": "0.5",
                "percentile": bad_percentile,
                "date": "2026-12-17",
            }
        ]
    )
    monkeypatch.setattr(
        "backend.services.epss.requests.get",
        lambda *args, **kwargs: DummyResponse(status_code=200, json_data=payload),
    )

    with pytest.raises(EPSSUpstreamError):
        epss_client.lookup_cve("CVE-2021-44228")

    with pytest.raises(ValidationError):
        EPSSRecord(
            cve_id="CVE-2021-44228",
            epss_score=0.5,
            percentile=bad_percentile,
            score_date="2026-12-17",
        )

    with pytest.raises(ValidationError):
        EPSSLookupResult(
            cve_id="CVE-2021-44228",
            has_score=True,
            epss_score=0.5,
            percentile=bad_percentile,
            score_date="2026-12-17",
            retrieved_at="2026-12-17T18:00:00+00:00",
        )


@pytest.mark.parametrize(
    "bad_date",
    [
        None,
        "",
        "12/17/2026",
        "2026-02-30",
        "2026-13-01",
        "2026-12-17T10:00:00",
        123456,
        datetime(2026, 12, 17, 10, 0, 0),
    ],
)
def test_invalid_or_missing_score_dates_rejected(
    monkeypatch: pytest.MonkeyPatch, epss_client: EPSSClient, bad_date: Any
) -> None:
    if isinstance(bad_date, (str, int)) or bad_date is None:
        payload = make_epss_payload(
            data=[
                {
                    "cve": "CVE-2021-44228",
                    "epss": "0.5",
                    "percentile": "0.5",
                    "date": bad_date,
                }
            ]
        )
        monkeypatch.setattr(
            "backend.services.epss.requests.get",
            lambda *args, **kwargs: DummyResponse(status_code=200, json_data=payload),
        )
        with pytest.raises(EPSSUpstreamError):
            epss_client.lookup_cve("CVE-2021-44228")

    with pytest.raises(ValidationError):
        EPSSRecord(
            cve_id="CVE-2021-44228",
            epss_score=0.5,
            percentile=0.5,
            score_date=bad_date,
        )


def test_lookup_model_prevents_inconsistent_has_score_state() -> None:
    with pytest.raises(ValidationError):
        EPSSLookupResult(
            cve_id="CVE-2021-44228",
            has_score=False,
            epss_score=0.0,
            percentile=None,
            score_date=None,
            retrieved_at="2026-12-17T18:00:00+00:00",
        )

    with pytest.raises(ValidationError):
        EPSSLookupResult(
            cve_id="CVE-2021-44228",
            has_score=True,
            epss_score=None,
            percentile=0.5,
            score_date="2026-12-17",
            retrieved_at="2026-12-17T18:00:00+00:00",
        )


@pytest.mark.parametrize(
    "response",
    [
        DummyResponse(status_code=200, json_error=ValueError("bad json")),
        DummyResponse(status_code=200, json_data=["not", "a", "dict"]),
        DummyResponse(status_code=200, json_data=make_epss_payload(status="ERROR")),
        DummyResponse(status_code=200, json_data=make_epss_payload(status_code=500)),
        DummyResponse(status_code=200, json_data=make_epss_payload(status_code=200.0)),
        DummyResponse(status_code=200, json_data=make_epss_payload(status_code=True)),
        DummyResponse(status_code=200, json_data={"status": "OK", "status-code": 200, "total": 0}),
        DummyResponse(status_code=200, json_data=make_epss_payload(total=5)),
        DummyResponse(status_code=200, json_data=make_epss_payload(total=-1)),
        DummyResponse(status_code=200, json_data=make_epss_payload(total=True)),
    ],
)
def test_malformed_json_structures_and_inconsistent_counts_rejected(
    monkeypatch: pytest.MonkeyPatch, epss_client: EPSSClient, response: DummyResponse
) -> None:
    monkeypatch.setattr("backend.services.epss.requests.get", lambda *args, **kwargs: response)

    with pytest.raises(EPSSUpstreamError):
        epss_client.lookup_cve("CVE-2021-44228")


def test_network_failures_and_timeouts(
    monkeypatch: pytest.MonkeyPatch, epss_client: EPSSClient
) -> None:
    def raise_timeout(*args: Any, **kwargs: Any) -> None:
        raise requests.exceptions.Timeout("Timed out")

    monkeypatch.setattr("backend.services.epss.requests.get", raise_timeout)
    with pytest.raises(EPSSTimeoutError):
        epss_client.lookup_cve("CVE-2021-44228")

    def raise_conn_error(*args: Any, **kwargs: Any) -> None:
        raise requests.exceptions.ConnectionError("Connection refused")

    monkeypatch.setattr("backend.services.epss.requests.get", raise_conn_error)
    with pytest.raises(EPSSUpstreamError):
        epss_client.lookup_cve("CVE-2021-44228")


def test_http_errors_and_rate_limits(
    monkeypatch: pytest.MonkeyPatch, epss_client: EPSSClient
) -> None:
    monkeypatch.setattr(
        "backend.services.epss.requests.get",
        lambda *args, **kwargs: DummyResponse(status_code=429, text="Too Many Requests"),
    )
    with pytest.raises(EPSSRateLimitError):
        epss_client.lookup_cve("CVE-2021-44228")

    monkeypatch.setattr(
        "backend.services.epss.requests.get",
        lambda *args, **kwargs: DummyResponse(status_code=403, headers={"Retry-After": "30"}),
    )
    with pytest.raises(EPSSRateLimitError):
        epss_client.lookup_cve("CVE-2021-44228")

    monkeypatch.setattr(
        "backend.services.epss.requests.get",
        lambda *args, **kwargs: DummyResponse(status_code=403, text="Forbidden"),
    )
    with pytest.raises(EPSSUpstreamError) as exc_info:
        epss_client.lookup_cve("CVE-2021-44228")
    assert not isinstance(exc_info.value, EPSSRateLimitError)

    monkeypatch.setattr(
        "backend.services.epss.requests.get",
        lambda *args, **kwargs: DummyResponse(status_code=503, text="Service Unavailable"),
    )
    with pytest.raises(EPSSUpstreamError):
        epss_client.lookup_cve("CVE-2021-44228")


def test_cache_reuse_size_limit_and_ttl_expiration(monkeypatch: pytest.MonkeyPatch) -> None:
    current_time = 100.0
    call_count = 0

    def fake_monotonic() -> float:
        return current_time

    def fake_get(url: str, params: dict[str, str], timeout: float) -> DummyResponse:
        nonlocal call_count
        call_count += 1
        cve_id = params["cve"]
        return DummyResponse(
            status_code=200,
            json_data=make_epss_payload(
                data=[
                    {
                        "cve": cve_id,
                        "epss": "0.5",
                        "percentile": "0.8",
                        "date": "2026-12-17",
                    }
                ]
            ),
        )

    monkeypatch.setattr("backend.services.epss.time.monotonic", fake_monotonic)
    monkeypatch.setattr("backend.services.epss.requests.get", fake_get)

    client = EPSSClient(max_cache_size=2, cache_ttl_seconds=60.0, min_request_interval=0.0)

    # Cache hit within TTL avoids duplicate HTTP request.
    client.lookup_cve("CVE-2021-44228")
    current_time = 120.0
    client.lookup_cve("CVE-2021-44228")
    assert call_count == 1

    # Exceeding max_cache_size=2 evicts oldest entry.
    client.lookup_cve("CVE-2022-0001")
    client.lookup_cve("CVE-2023-0001")
    client.lookup_cve("CVE-2021-44228")
    assert call_count == 4

    # Advance past TTL -> refreshes entry.
    current_time = 200.0
    client.lookup_cve("CVE-2021-44228")
    assert call_count == 5


def test_concurrent_requests_for_same_uncached_cve_deduplicated(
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
        return DummyResponse(status_code=200, json_data=make_epss_payload())

    monkeypatch.setattr("backend.services.epss.requests.get", fake_get)
    client = EPSSClient(min_request_interval=0.0, max_cache_size=10, cache_ttl_seconds=3600.0)
    results: list[EPSSLookupResult] = []

    def worker() -> None:
        results.append(client.lookup_cve("CVE-2021-44228"))

    t1 = threading.Thread(target=worker)
    t2 = threading.Thread(target=worker)
    t1.start()
    entered.wait(timeout=2.0)
    t2.start()
    release.set()
    t1.join(timeout=2.0)
    t2.join(timeout=2.0)

    assert call_count == 1
    assert len(results) == 2
    assert all(r.has_score and r.epss_score == pytest.approx(0.99999) for r in results)


def test_malformed_responses_are_not_cached(
    monkeypatch: pytest.MonkeyPatch, epss_client: EPSSClient
) -> None:
    responses = iter(
        [
            DummyResponse(status_code=200, json_error=ValueError("bad json")),
            DummyResponse(status_code=200, json_data=make_epss_payload(status_code=200.0)),
            DummyResponse(
                status_code=200,
                json_data=make_epss_payload(
                    data=[
                        {
                            "cve": "CVE-2021-44228",
                            "epss": "bad",
                            "percentile": "0.5",
                            "date": "2026-12-17",
                        }
                    ]
                ),
            ),
            DummyResponse(status_code=200, json_data=make_epss_payload()),
        ]
    )
    call_count = 0

    def fake_get(*args: Any, **kwargs: Any) -> DummyResponse:
        nonlocal call_count
        call_count += 1
        return next(responses)

    monkeypatch.setattr("backend.services.epss.requests.get", fake_get)

    for _ in range(3):
        with pytest.raises(EPSSUpstreamError):
            epss_client.lookup_cve("CVE-2021-44228")

    valid = epss_client.lookup_cve("CVE-2021-44228")
    assert valid.has_score is True
    assert call_count == 4


def test_cached_result_mutation_does_not_corrupt_cache(
    monkeypatch: pytest.MonkeyPatch, epss_client: EPSSClient
) -> None:
    monkeypatch.setattr(
        "backend.services.epss.requests.get",
        lambda *args, **kwargs: DummyResponse(status_code=200, json_data=make_epss_payload()),
    )

    first = epss_client.lookup_cve("CVE-2021-44228")
    first.epss_score = 0.0
    first.has_score = False

    second = epss_client.lookup_cve("CVE-2021-44228")
    assert second.has_score is True
    assert second.epss_score == pytest.approx(0.99999)


def test_failed_responses_not_cached_and_expired_cache_fails_on_refresh_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    current_time = 100.0

    def fake_monotonic() -> float:
        return current_time

    monkeypatch.setattr("backend.services.epss.time.monotonic", fake_monotonic)
    client = EPSSClient(max_cache_size=10, cache_ttl_seconds=60.0, min_request_interval=0.0)

    # First call fails -> must not be cached.
    monkeypatch.setattr(
        "backend.services.epss.requests.get",
        lambda *args, **kwargs: DummyResponse(status_code=503),
    )
    with pytest.raises(EPSSUpstreamError):
        client.lookup_cve("CVE-2021-44228")

    # Second call succeeds -> populates cache.
    monkeypatch.setattr(
        "backend.services.epss.requests.get",
        lambda *args, **kwargs: DummyResponse(status_code=200, json_data=make_epss_payload()),
    )
    valid = client.lookup_cve("CVE-2021-44228")
    assert valid.has_score is True

    # Expire cache and fail upstream -> must raise error instead of serving expired data.
    current_time = 161.0
    monkeypatch.setattr(
        "backend.services.epss.requests.get",
        lambda *args, **kwargs: DummyResponse(status_code=502),
    )
    with pytest.raises(EPSSUpstreamError):
        client.lookup_cve("CVE-2021-44228")


def test_request_pacing_uses_mocked_sleep(monkeypatch: pytest.MonkeyPatch) -> None:
    current_time = 10.0
    sleep_calls: list[float] = []

    def fake_monotonic() -> float:
        return current_time

    def fake_sleep(seconds: float) -> None:
        nonlocal current_time
        sleep_calls.append(seconds)
        current_time += seconds

    def fake_get(url: str, params: dict[str, str], timeout: float) -> DummyResponse:
        return DummyResponse(
            status_code=200,
            json_data=make_epss_payload(
                data=[
                    {
                        "cve": params["cve"],
                        "epss": "0.5",
                        "percentile": "0.7",
                        "date": "2026-12-17",
                    }
                ]
            ),
        )

    monkeypatch.setattr("backend.services.epss.time.monotonic", fake_monotonic)
    monkeypatch.setattr("backend.services.epss.time.sleep", fake_sleep)
    monkeypatch.setattr("backend.services.epss.requests.get", fake_get)

    paced_client = EPSSClient(min_request_interval=1.0)
    paced_client.lookup_cve("CVE-2021-44228")
    current_time += 0.25
    paced_client.lookup_cve("CVE-2022-0001")

    assert len(sleep_calls) == 1
    assert sleep_calls[0] == pytest.approx(0.75)


def test_endpoint_epss_success_and_missing_score(
    monkeypatch: pytest.MonkeyPatch, api_client: TestClient
) -> None:
    monkeypatch.setattr(
        "backend.services.epss.requests.get",
        lambda *args, **kwargs: DummyResponse(status_code=200, json_data=make_epss_payload()),
    )
    scored_resp = api_client.get("/epss/CVE-2021-44228")
    assert scored_resp.status_code == 200
    body = scored_resp.json()
    assert body["cve_id"] == "CVE-2021-44228"
    assert body["has_score"] is True
    assert body["epss_score"] == pytest.approx(0.99999)
    assert body["percentile"] == pytest.approx(1.0)
    assert body["score_date"] == "2026-12-17"
    assert body["source"] == "FIRST EPSS"

    monkeypatch.setattr(
        "backend.services.epss.requests.get",
        lambda *args, **kwargs: DummyResponse(
            status_code=200,
            json_data=make_epss_payload(data=[], total=0),
        ),
    )
    missing_resp = api_client.get("/epss/CVE-2099-99999")
    assert missing_resp.status_code == 200
    missing_body = missing_resp.json()
    assert missing_body["cve_id"] == "CVE-2099-99999"
    assert missing_body["has_score"] is False
    assert missing_body["epss_score"] is None
    assert missing_body["percentile"] is None
    assert missing_body["score_date"] is None


def test_endpoint_epss_safe_error_responses(
    monkeypatch: pytest.MonkeyPatch, api_client: TestClient
) -> None:
    invalid_resp = api_client.get("/epss/not-a-cve")
    assert invalid_resp.status_code == 400
    assert "Invalid CVE ID format" in invalid_resp.json()["detail"]

    monkeypatch.setattr(
        "backend.services.epss.requests.get",
        lambda *args, **kwargs: DummyResponse(status_code=429),
    )
    rate_resp = api_client.get("/epss/CVE-2021-44228")
    assert rate_resp.status_code == 429
    assert "rate limit" in rate_resp.json()["detail"].lower()

    def raise_timeout(*args: Any, **kwargs: Any) -> None:
        raise requests.exceptions.Timeout("internal-proxy 10.0.0.5 timed out")

    monkeypatch.setattr("backend.services.epss.requests.get", raise_timeout)
    timeout_resp = api_client.get("/epss/CVE-2021-44228")
    assert timeout_resp.status_code == 504
    assert "10.0.0.5" not in timeout_resp.json()["detail"]
    assert "internal-proxy" not in timeout_resp.json()["detail"]

    def raise_conn_error(*args: Any, **kwargs: Any) -> None:
        raise requests.exceptions.ConnectionError("secret-host:8443 token=xyz")

    monkeypatch.setattr("backend.services.epss.requests.get", raise_conn_error)
    conn_resp = api_client.get("/epss/CVE-2021-44228")
    assert conn_resp.status_code == 502
    assert "secret-host" not in conn_resp.json()["detail"]
    assert "token=xyz" not in conn_resp.json()["detail"]

    monkeypatch.setattr(
        "backend.services.epss.requests.get",
        lambda *args, **kwargs: DummyResponse(status_code=200, json_error=ValueError("bad json")),
    )
    malformed_resp = api_client.get("/epss/CVE-2021-44228")
    assert malformed_resp.status_code == 502
    assert "bad json" not in malformed_resp.json()["detail"]
