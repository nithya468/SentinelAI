"""Mocked unit and API tests for SentinelAI Phase 2A NVD integration."""

from typing import Any

from fastapi.testclient import TestClient
from pydantic import ValidationError
import pytest
import requests

from backend.main import app, get_nvd_client
from backend.models.vulnerability import Vulnerability
from backend.services.nvd import (
    CVENotFoundError,
    InvalidCVEIdError,
    NVD_API_BASE_URL,
    NVDClient,
    NVDRateLimitError,
    NVDTimeoutError,
    NVDUpstreamError,
)


class DummyResponse:
    """Minimal mock for `requests.Response` used in unit and endpoint tests."""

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


def make_nvd_payload(cve_overrides: dict[str, Any] | None = None) -> dict[str, Any]:
    """Build a realistic NVD API v2.0 response payload for testing."""
    cve_record: dict[str, Any] = {
        "id": "CVE-2021-44228",
        "sourceIdentifier": "security@apache.org",
        "published": "2021-12-10T10:15:09.143",
        "lastModified": "2024-11-21T06:33:05.787",
        "vulnStatus": "Analyzed",
        "cisaExploitAdd": "2021-12-10",
        "cisaActionDue": "2021-12-24",
        "cisaRequiredAction": "Apply updates per vendor instructions.",
        "cisaVulnerabilityName": "Apache Log4j2 Remote Code Execution Vulnerability",
        "descriptions": [
            {"lang": "es", "value": "Descripción en español."},
            {
                "lang": "en",
                "value": "Apache Log4j2 JNDI features do not protect against attacker-controlled LDAP.",
            },
        ],
        "metrics": {
            "cvssMetricV31": [
                {
                    "source": "secondary@example.org",
                    "type": "Secondary",
                    "cvssData": {
                        "version": "3.1",
                        "baseScore": 9.8,
                        "baseSeverity": "CRITICAL",
                    },
                },
                {
                    "source": "nvd@nist.gov",
                    "type": "Primary",
                    "cvssData": {
                        "version": "3.1",
                        "baseScore": 10.0,
                        "baseSeverity": "CRITICAL",
                    },
                },
            ],
            "cvssMetricV2": [
                {
                    "source": "nvd@nist.gov",
                    "type": "Primary",
                    "cvssData": {
                        "version": "2.0",
                        "baseScore": 9.3,
                    },
                    "baseSeverity": "HIGH",
                }
            ],
        },
        "configurations": [
            {
                "operator": "AND",
                "negate": False,
                "nodes": [
                    {
                        "operator": "OR",
                        "negate": False,
                        "cpeMatch": [
                            {
                                "vulnerable": True,
                                "criteria": "cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*",
                                "matchCriteriaId": "11111111-1111-1111-1111-111111111111",
                                "versionStartIncluding": "2.0",
                                "versionEndExcluding": "2.15.0",
                            }
                        ],
                    },
                    {
                        "operator": "OR",
                        "negate": False,
                        "cpeMatch": [
                            {
                                "vulnerable": False,
                                "criteria": "cpe:2.3:o:linux:linux_kernel:-:*:*:*:*:*:*:*",
                            }
                        ],
                    },
                ],
            }
        ],
        "references": [
            {"url": "https://logging.apache.org/log4j/2.x/security.html"},
            {"url": "https://logging.apache.org/log4j/2.x/security.html"},
            {"url": "https://nvd.nist.gov/vuln/detail/CVE-2021-44228"},
        ],
    }
    if cve_overrides:
        cve_record.update(cve_overrides)

    return {
        "resultsPerPage": 1,
        "startIndex": 0,
        "totalResults": 1,
        "vulnerabilities": [{"cve": cve_record}],
    }


@pytest.fixture()
def nvd_client() -> NVDClient:
    """Create an isolated NVDClient with zero pacing delay for fast mocked tests."""
    return NVDClient(api_key="", min_request_interval=0.0, max_cache_size=2)


@pytest.fixture()
def api_client(nvd_client: NVDClient):
    """Provide a FastAPI TestClient wired to an isolated NVDClient."""
    app.dependency_overrides[get_nvd_client] = lambda: nvd_client
    with TestClient(app) as client:
        yield client
    app.dependency_overrides.clear()


def test_successful_normalization_and_request_parameters(
    monkeypatch: pytest.MonkeyPatch, nvd_client: NVDClient
) -> None:
    captured_call: dict[str, Any] = {}

    def fake_get(url: str, params: dict[str, str], headers: Any, timeout: float) -> DummyResponse:
        captured_call["url"] = url
        captured_call["params"] = params
        captured_call["headers"] = headers
        captured_call["timeout"] = timeout
        return DummyResponse(status_code=200, json_data=make_nvd_payload())

    monkeypatch.setattr("backend.services.nvd.requests.get", fake_get)

    vuln = nvd_client.get_cve("cve-2021-44228")

    assert captured_call["url"] == NVD_API_BASE_URL
    assert captured_call["params"] == {"cveIds": "CVE-2021-44228"}
    assert captured_call["headers"] is None
    assert captured_call["timeout"] == nvd_client.timeout

    assert vuln.cve_id == "CVE-2021-44228"
    assert vuln.description == "Apache Log4j2 JNDI features do not protect against attacker-controlled LDAP."
    assert vuln.published == "2021-12-10T10:15:09.143"
    assert vuln.last_modified == "2024-11-21T06:33:05.787"
    assert vuln.vuln_status == "Analyzed"
    assert vuln.cvss_score == 10.0
    assert vuln.cvss_severity == "CRITICAL"
    assert vuln.cvss_version == "3.1"
    assert vuln.source == "NIST NVD"
    assert vuln.source_identifier == "security@apache.org"

    assert len(vuln.affected_products) == 1
    assert vuln.affected_products[0].criteria == "cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*"
    assert vuln.affected_products[0].vulnerable is True
    assert vuln.affected_products[0].version_start_including == "2.0"
    assert vuln.affected_products[0].version_end_excluding == "2.15.0"

    assert len(vuln.configurations) == 1
    assert vuln.configurations[0].operator == "AND"
    assert vuln.configurations[0].negate is False
    assert len(vuln.configurations[0].nodes) == 2
    assert vuln.configurations[0].nodes[1].cpe_matches[0].vulnerable is False

    assert vuln.references == [
        "https://logging.apache.org/log4j/2.x/security.html",
        "https://nvd.nist.gov/vuln/detail/CVE-2021-44228",
    ]
    assert vuln.cisa_kev is not None
    assert vuln.cisa_kev.exploit_add == "2021-12-10"
    assert vuln.cisa_kev.action_due == "2021-12-24"
    assert vuln.cisa_kev.required_action == "Apply updates per vendor instructions."
    assert vuln.cisa_kev.vulnerability_name == "Apache Log4j2 Remote Code Execution Vulnerability"


def test_optional_api_key_sent_as_header(monkeypatch: pytest.MonkeyPatch) -> None:
    captured_headers: dict[str, Any] = {}

    def fake_get(url: str, params: dict[str, str], headers: Any, timeout: float) -> DummyResponse:
        captured_headers["headers"] = headers
        return DummyResponse(status_code=200, json_data=make_nvd_payload())

    monkeypatch.setattr("backend.services.nvd.requests.get", fake_get)

    keyed_client = NVDClient(api_key="test-key-123", min_request_interval=0.0)
    keyed_client.get_cve("CVE-2021-44228")

    assert captured_headers["headers"] == {"apiKey": "test-key-123"}


def test_english_description_selection_ignores_list_position(
    monkeypatch: pytest.MonkeyPatch, nvd_client: NVDClient
) -> None:
    payload = make_nvd_payload(
        {
            "descriptions": [
                {"lang": "fr", "value": "Description française."},
                {"lang": "de", "value": "Deutsche Beschreibung."},
                {"lang": "en", "value": "Selected English description."},
            ]
        }
    )
    monkeypatch.setattr(
        "backend.services.nvd.requests.get",
        lambda *args, **kwargs: DummyResponse(status_code=200, json_data=payload),
    )

    vuln = nvd_client.get_cve("CVE-2021-44228")
    assert vuln.description == "Selected English description."


def test_missing_english_description_returns_none(
    monkeypatch: pytest.MonkeyPatch, nvd_client: NVDClient
) -> None:
    payload = make_nvd_payload(
        {"descriptions": [{"lang": "es", "value": "Solo español."}]}
    )
    monkeypatch.setattr(
        "backend.services.nvd.requests.get",
        lambda *args, **kwargs: DummyResponse(status_code=200, json_data=payload),
    )

    vuln = nvd_client.get_cve("CVE-2021-44228")
    assert vuln.description is None


def test_cvss_priority_prefers_v4_and_v2_fallback(
    monkeypatch: pytest.MonkeyPatch, nvd_client: NVDClient
) -> None:
    v4_payload = make_nvd_payload(
        {
            "metrics": {
                "cvssMetricV40": [
                    {
                        "type": "Primary",
                        "cvssData": {
                            "version": "4.0",
                            "baseScore": 9.3,
                            "baseSeverity": "CRITICAL",
                        },
                    }
                ],
                "cvssMetricV31": [
                    {
                        "type": "Primary",
                        "cvssData": {
                            "version": "3.1",
                            "baseScore": 10.0,
                            "baseSeverity": "CRITICAL",
                        },
                    }
                ],
            }
        }
    )
    monkeypatch.setattr(
        "backend.services.nvd.requests.get",
        lambda *args, **kwargs: DummyResponse(status_code=200, json_data=v4_payload),
    )
    vuln_v4 = nvd_client.get_cve("CVE-2021-44228")
    assert vuln_v4.cvss_version == "4.0"
    assert vuln_v4.cvss_score == 9.3

    v2_payload = make_nvd_payload(
        {
            "id": "CVE-2010-0001",
            "metrics": {
                "cvssMetricV2": [
                    {
                        "type": "Primary",
                        "cvssData": {"version": "2.0", "baseScore": 7.5},
                        "baseSeverity": "HIGH",
                    }
                ]
            },
        }
    )
    monkeypatch.setattr(
        "backend.services.nvd.requests.get",
        lambda *args, **kwargs: DummyResponse(status_code=200, json_data=v2_payload),
    )
    vuln_v2 = nvd_client.get_cve("CVE-2010-0001")
    assert vuln_v2.cvss_version == "2.0"
    assert vuln_v2.cvss_score == 7.5
    assert vuln_v2.cvss_severity == "HIGH"


def test_malformed_primary_cvss_falls_back_within_same_version(
    monkeypatch: pytest.MonkeyPatch, nvd_client: NVDClient
) -> None:
    payload = make_nvd_payload(
        {
            "metrics": {
                "cvssMetricV31": [
                    {
                        "type": "Primary",
                        "cvssData": {
                            "version": "3.1",
                            "baseScore": "not-a-number",
                            "baseSeverity": "HIGH",
                        },
                    },
                    {
                        "type": "Secondary",
                        "cvssData": {
                            "version": "3.1",
                            "baseScore": 8.1,
                            "baseSeverity": "HIGH",
                        },
                    },
                ],
                "cvssMetricV2": [
                    {
                        "type": "Primary",
                        "cvssData": {"version": "2.0", "baseScore": 6.5},
                        "baseSeverity": "MEDIUM",
                    }
                ],
            }
        }
    )
    monkeypatch.setattr(
        "backend.services.nvd.requests.get",
        lambda *args, **kwargs: DummyResponse(status_code=200, json_data=payload),
    )

    vuln = nvd_client.get_cve("CVE-2021-44228")
    assert vuln.cvss_version == "3.1"
    assert vuln.cvss_score == 8.1
    assert vuln.cvss_severity == "HIGH"


@pytest.mark.parametrize("bad_score", [-0.1, 10.1, 99.0])
def test_out_of_range_cvss_scores_are_rejected(
    monkeypatch: pytest.MonkeyPatch, nvd_client: NVDClient, bad_score: float
) -> None:
    payload = make_nvd_payload(
        {
            "metrics": {
                "cvssMetricV31": [
                    {
                        "type": "Primary",
                        "cvssData": {
                            "version": "3.1",
                            "baseScore": bad_score,
                            "baseSeverity": "CRITICAL",
                        },
                    }
                ]
            }
        }
    )
    monkeypatch.setattr(
        "backend.services.nvd.requests.get",
        lambda *args, **kwargs: DummyResponse(status_code=200, json_data=payload),
    )

    vuln = nvd_client.get_cve("CVE-2021-44228")
    assert vuln.cvss_score is None
    assert vuln.cvss_severity is None
    assert vuln.cvss_version is None

    with pytest.raises(ValidationError):
        Vulnerability(cve_id="CVE-2021-44228", cvss_score=bad_score)


@pytest.mark.parametrize(
    "invalid_score",
    [True, False, float("nan"), float("inf"), float("-inf")],
)
def test_boolean_and_non_finite_cvss_scores_are_rejected(
    monkeypatch: pytest.MonkeyPatch, nvd_client: NVDClient, invalid_score: Any
) -> None:
    payload = make_nvd_payload(
        {
            "metrics": {
                "cvssMetricV31": [
                    {
                        "type": "Primary",
                        "cvssData": {
                            "version": "3.1",
                            "baseScore": invalid_score,
                            "baseSeverity": "HIGH",
                        },
                    }
                ]
            }
        }
    )
    monkeypatch.setattr(
        "backend.services.nvd.requests.get",
        lambda *args, **kwargs: DummyResponse(status_code=200, json_data=payload),
    )

    vuln = nvd_client.get_cve("CVE-2021-44228")
    assert vuln.cvss_score is None
    assert vuln.cvss_severity is None
    assert vuln.cvss_version is None


def test_missing_or_empty_metrics_leaves_cvss_fields_null(
    monkeypatch: pytest.MonkeyPatch, nvd_client: NVDClient
) -> None:
    payload = make_nvd_payload(
        {
            "metrics": {},
            "cisaExploitAdd": None,
            "cisaActionDue": None,
            "cisaRequiredAction": None,
            "cisaVulnerabilityName": None,
        }
    )
    monkeypatch.setattr(
        "backend.services.nvd.requests.get",
        lambda *args, **kwargs: DummyResponse(status_code=200, json_data=payload),
    )

    vuln = nvd_client.get_cve("CVE-2021-44228")
    assert vuln.cvss_score is None
    assert vuln.cvss_severity is None
    assert vuln.cvss_version is None
    assert vuln.cisa_kev is None


def test_missing_or_malformed_vulnerable_flag_preserved_as_none_and_non_vulnerable_kept_in_configs(
    monkeypatch: pytest.MonkeyPatch, nvd_client: NVDClient
) -> None:
    payload = make_nvd_payload(
        {
            "configurations": [
                {
                    "operator": "OR",
                    "nodes": [
                        {
                            "operator": "OR",
                            "cpeMatch": [
                                {
                                    "criteria": "cpe:2.3:a:vendor:missing_flag:*:*:*:*:*:*:*:*",
                                },
                                {
                                    "vulnerable": "yes",
                                    "criteria": "cpe:2.3:a:vendor:malformed_flag:*:*:*:*:*:*:*:*",
                                },
                                {
                                    "vulnerable": False,
                                    "criteria": "cpe:2.3:o:vendor:os_context:-:*:*:*:*:*:*:*",
                                },
                                {
                                    "vulnerable": True,
                                    "criteria": "cpe:2.3:a:vendor:confirmed_app:1.0:*:*:*:*:*:*:*",
                                },
                            ],
                        }
                    ],
                }
            ]
        }
    )
    monkeypatch.setattr(
        "backend.services.nvd.requests.get",
        lambda *args, **kwargs: DummyResponse(status_code=200, json_data=payload),
    )

    vuln = nvd_client.get_cve("CVE-2021-44228")

    # Only explicitly vulnerable=True entries belong in affected_products.
    assert len(vuln.affected_products) == 1
    assert vuln.affected_products[0].criteria == "cpe:2.3:a:vendor:confirmed_app:1.0:*:*:*:*:*:*:*"
    assert vuln.affected_products[0].vulnerable is True

    # All entries (including None and False) are preserved in configurations.
    matches = vuln.configurations[0].nodes[0].cpe_matches
    assert len(matches) == 4
    assert matches[0].vulnerable is None
    assert matches[1].vulnerable is None
    assert matches[2].vulnerable is False
    assert matches[3].vulnerable is True


@pytest.mark.parametrize(
    "bad_cve_id",
    [
        "INVALID",
        "CVE-2021-123",
        "CVE-21-44228",
        "CAN-2021-44228",
        "CVE-2021-44228-extra",
    ],
)
def test_invalid_cve_id_raises_error_without_network_call(
    monkeypatch: pytest.MonkeyPatch, nvd_client: NVDClient, bad_cve_id: str
) -> None:
    def fail_if_called(*args: Any, **kwargs: Any) -> None:
        raise AssertionError("requests.get should not be called for invalid CVE IDs")

    monkeypatch.setattr("backend.services.nvd.requests.get", fail_if_called)

    with pytest.raises(InvalidCVEIdError):
        nvd_client.get_cve(bad_cve_id)


@pytest.mark.parametrize(
    "upstream_id",
    [
        None,
        "",
        "INVALID-ID",
        "CVE-2020-0001",
    ],
)
def test_missing_invalid_or_mismatched_upstream_cve_id_raises_upstream_error(
    monkeypatch: pytest.MonkeyPatch, nvd_client: NVDClient, upstream_id: Any
) -> None:
    payload = make_nvd_payload({"id": upstream_id})
    monkeypatch.setattr(
        "backend.services.nvd.requests.get",
        lambda *args, **kwargs: DummyResponse(status_code=200, json_data=payload),
    )

    with pytest.raises(NVDUpstreamError):
        nvd_client.get_cve("CVE-2021-44228")


def test_invalid_configuration_operator_raises_upstream_error(
    monkeypatch: pytest.MonkeyPatch, nvd_client: NVDClient
) -> None:
    payload = make_nvd_payload(
        {
            "configurations": [
                {
                    "operator": "XOR",
                    "nodes": [],
                }
            ]
        }
    )
    monkeypatch.setattr(
        "backend.services.nvd.requests.get",
        lambda *args, **kwargs: DummyResponse(status_code=200, json_data=payload),
    )

    with pytest.raises(NVDUpstreamError):
        nvd_client.get_cve("CVE-2021-44228")


def test_nested_pydantic_validation_error_converted_to_upstream_error(
    monkeypatch: pytest.MonkeyPatch, nvd_client: NVDClient
) -> None:
    payload = make_nvd_payload(
        {
            "configurations": [
                {
                    "operator": "OR",
                    "nodes": [
                        {
                            "operator": "OR",
                            "cpeMatch": [
                                {
                                    "vulnerable": True,
                                    "criteria": "cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*",
                                    "versionStartIncluding": {"invalid": "dict"},
                                }
                            ],
                        }
                    ],
                }
            ]
        }
    )
    monkeypatch.setattr(
        "backend.services.nvd.requests.get",
        lambda *args, **kwargs: DummyResponse(status_code=200, json_data=payload),
    )

    with pytest.raises(NVDUpstreamError):
        nvd_client.get_cve("CVE-2021-44228")


def test_missing_cve_record_raises_not_found(
    monkeypatch: pytest.MonkeyPatch, nvd_client: NVDClient
) -> None:
    monkeypatch.setattr(
        "backend.services.nvd.requests.get",
        lambda *args, **kwargs: DummyResponse(
            status_code=200,
            json_data={"resultsPerPage": 0, "totalResults": 0, "vulnerabilities": []},
        ),
    )

    with pytest.raises(CVENotFoundError):
        nvd_client.get_cve("CVE-2099-99999")


def test_unexpected_http_404_raises_upstream_error(
    monkeypatch: pytest.MonkeyPatch, nvd_client: NVDClient
) -> None:
    monkeypatch.setattr(
        "backend.services.nvd.requests.get",
        lambda *args, **kwargs: DummyResponse(status_code=404, text="<html>Not Found</html>"),
    )

    with pytest.raises(NVDUpstreamError):
        nvd_client.get_cve("CVE-2021-44228")


def test_timeout_raises_nvd_timeout_error(
    monkeypatch: pytest.MonkeyPatch, nvd_client: NVDClient
) -> None:
    def raise_timeout(*args: Any, **kwargs: Any) -> None:
        raise requests.exceptions.Timeout("Read timed out")

    monkeypatch.setattr("backend.services.nvd.requests.get", raise_timeout)

    with pytest.raises(NVDTimeoutError):
        nvd_client.get_cve("CVE-2021-44228")


def test_connection_error_raises_nvd_upstream_error(
    monkeypatch: pytest.MonkeyPatch, nvd_client: NVDClient
) -> None:
    def raise_connection_error(*args: Any, **kwargs: Any) -> None:
        raise requests.exceptions.ConnectionError("DNS resolution failed")

    monkeypatch.setattr("backend.services.nvd.requests.get", raise_connection_error)

    with pytest.raises(NVDUpstreamError):
        nvd_client.get_cve("CVE-2021-44228")


def test_rate_limit_429_and_403_header_detection(
    monkeypatch: pytest.MonkeyPatch, nvd_client: NVDClient
) -> None:
    monkeypatch.setattr(
        "backend.services.nvd.requests.get",
        lambda *args, **kwargs: DummyResponse(status_code=429, text="Too Many Requests"),
    )
    with pytest.raises(NVDRateLimitError):
        nvd_client.get_cve("CVE-2021-44228")

    monkeypatch.setattr(
        "backend.services.nvd.requests.get",
        lambda *args, **kwargs: DummyResponse(
            status_code=403,
            headers={"message": "Request rate limit exceeded"},
            text="",
        ),
    )
    with pytest.raises(NVDRateLimitError):
        nvd_client.get_cve("CVE-2021-44228")

    monkeypatch.setattr(
        "backend.services.nvd.requests.get",
        lambda *args, **kwargs: DummyResponse(
            status_code=403,
            headers={"Retry-After": "30"},
            text="",
        ),
    )
    with pytest.raises(NVDRateLimitError):
        nvd_client.get_cve("CVE-2021-44228")


def test_ordinary_403_raises_upstream_error_not_rate_limit(
    monkeypatch: pytest.MonkeyPatch, nvd_client: NVDClient
) -> None:
    monkeypatch.setattr(
        "backend.services.nvd.requests.get",
        lambda *args, **kwargs: DummyResponse(
            status_code=403,
            headers={"message": "Invalid apiKey"},
            text="Forbidden",
        ),
    )

    with pytest.raises(NVDUpstreamError) as exc_info:
        nvd_client.get_cve("CVE-2021-44228")
    assert not isinstance(exc_info.value, NVDRateLimitError)


@pytest.mark.parametrize(
    "response",
    [
        DummyResponse(status_code=200, json_error=ValueError("bad json")),
        DummyResponse(status_code=200, json_data=["unexpected", "list"]),
        DummyResponse(status_code=200, json_data={"totalResults": 1}),
        DummyResponse(status_code=200, json_data={"vulnerabilities": [{"wrong": {}}]}),
        DummyResponse(status_code=503, text="Service Unavailable"),
    ],
)
def test_malformed_or_upstream_error_responses(
    monkeypatch: pytest.MonkeyPatch, nvd_client: NVDClient, response: DummyResponse
) -> None:
    monkeypatch.setattr("backend.services.nvd.requests.get", lambda *args, **kwargs: response)

    with pytest.raises(NVDUpstreamError):
        nvd_client.get_cve("CVE-2021-44228")


def test_failed_and_malformed_responses_are_not_cached(
    monkeypatch: pytest.MonkeyPatch, nvd_client: NVDClient
) -> None:
    responses = iter(
        [
            DummyResponse(status_code=503, text="Service Unavailable"),
            DummyResponse(status_code=200, json_data=make_nvd_payload({"id": "CVE-2020-0001"})),
            DummyResponse(status_code=200, json_data=make_nvd_payload()),
        ]
    )
    call_count = 0

    def fake_get(*args: Any, **kwargs: Any) -> DummyResponse:
        nonlocal call_count
        call_count += 1
        return next(responses)

    monkeypatch.setattr("backend.services.nvd.requests.get", fake_get)

    with pytest.raises(NVDUpstreamError):
        nvd_client.get_cve("CVE-2021-44228")

    with pytest.raises(NVDUpstreamError):
        nvd_client.get_cve("CVE-2021-44228")

    vuln = nvd_client.get_cve("CVE-2021-44228")
    assert vuln.cve_id == "CVE-2021-44228"
    assert call_count == 3


def test_bounded_cache_avoids_duplicate_requests(
    monkeypatch: pytest.MonkeyPatch, nvd_client: NVDClient
) -> None:
    call_count = 0

    def fake_get(url: str, params: dict[str, str], headers: Any, timeout: float) -> DummyResponse:
        nonlocal call_count
        call_count += 1
        cve_id = params["cveIds"]
        return DummyResponse(status_code=200, json_data=make_nvd_payload({"id": cve_id}))

    monkeypatch.setattr("backend.services.nvd.requests.get", fake_get)

    nvd_client.get_cve("CVE-2021-44228")
    nvd_client.get_cve("CVE-2021-44228")
    assert call_count == 1

    # max_cache_size is 2: inserting 2 more CVEs evicts CVE-2021-44228.
    nvd_client.get_cve("CVE-2022-0001")
    nvd_client.get_cve("CVE-2023-0001")
    nvd_client.get_cve("CVE-2021-44228")
    assert call_count == 4


def test_cache_expiration_refetches_after_ttl(monkeypatch: pytest.MonkeyPatch) -> None:
    current_time = 100.0
    call_count = 0

    def fake_monotonic() -> float:
        return current_time

    def fake_get(*args: Any, **kwargs: Any) -> DummyResponse:
        nonlocal call_count
        call_count += 1
        return DummyResponse(status_code=200, json_data=make_nvd_payload())

    monkeypatch.setattr("backend.services.nvd.time.monotonic", fake_monotonic)
    monkeypatch.setattr("backend.services.nvd.requests.get", fake_get)

    ttl_client = NVDClient(
        api_key="",
        min_request_interval=0.0,
        max_cache_size=10,
        cache_ttl_seconds=60.0,
    )

    ttl_client.get_cve("CVE-2021-44228")
    current_time = 130.0
    ttl_client.get_cve("CVE-2021-44228")
    assert call_count == 1

    current_time = 161.0
    ttl_client.get_cve("CVE-2021-44228")
    assert call_count == 2


def test_request_pacing_uses_sleep_without_real_delay(monkeypatch: pytest.MonkeyPatch) -> None:
    current_time = 50.0
    sleep_calls: list[float] = []

    def fake_monotonic() -> float:
        return current_time

    def fake_sleep(seconds: float) -> None:
        nonlocal current_time
        sleep_calls.append(seconds)
        current_time += seconds

    def fake_get(url: str, params: dict[str, str], headers: Any, timeout: float) -> DummyResponse:
        return DummyResponse(status_code=200, json_data=make_nvd_payload({"id": params["cveIds"]}))

    monkeypatch.setattr("backend.services.nvd.time.monotonic", fake_monotonic)
    monkeypatch.setattr("backend.services.nvd.time.sleep", fake_sleep)
    monkeypatch.setattr("backend.services.nvd.requests.get", fake_get)

    paced_client = NVDClient(api_key="", min_request_interval=6.0)

    paced_client.get_cve("CVE-2021-44228")
    current_time += 1.5
    paced_client.get_cve("CVE-2022-0001")

    assert len(sleep_calls) == 1
    assert sleep_calls[0] == pytest.approx(4.5)


def test_endpoint_get_vulnerability_success(
    monkeypatch: pytest.MonkeyPatch, api_client: TestClient
) -> None:
    monkeypatch.setattr(
        "backend.services.nvd.requests.get",
        lambda *args, **kwargs: DummyResponse(status_code=200, json_data=make_nvd_payload()),
    )

    response = api_client.get("/vulnerabilities/CVE-2021-44228")

    assert response.status_code == 200
    body = response.json()
    assert body["cve_id"] == "CVE-2021-44228"
    assert body["cvss_score"] == 10.0
    assert body["cvss_severity"] == "CRITICAL"
    assert body["cvss_version"] == "3.1"
    assert body["source"] == "NIST NVD"
    assert body["source_identifier"] == "security@apache.org"
    assert body["cisa_kev"]["exploit_add"] == "2021-12-10"


def test_endpoint_error_status_codes_and_safe_messages(
    monkeypatch: pytest.MonkeyPatch, api_client: TestClient
) -> None:
    # 400 Bad Request for invalid CVE ID
    invalid_resp = api_client.get("/vulnerabilities/not-a-cve")
    assert invalid_resp.status_code == 400
    assert "Invalid CVE ID format" in invalid_resp.json()["detail"]

    # 404 Not Found for missing CVE record
    monkeypatch.setattr(
        "backend.services.nvd.requests.get",
        lambda *args, **kwargs: DummyResponse(status_code=200, json_data={"vulnerabilities": []}),
    )
    missing_resp = api_client.get("/vulnerabilities/CVE-2099-99999")
    assert missing_resp.status_code == 404
    assert missing_resp.json()["detail"] == "Vulnerability record was not found in NIST NVD."

    # 429 Too Many Requests for upstream rate limiting
    monkeypatch.setattr(
        "backend.services.nvd.requests.get",
        lambda *args, **kwargs: DummyResponse(status_code=429),
    )
    rate_resp = api_client.get("/vulnerabilities/CVE-2021-44228")
    assert rate_resp.status_code == 429
    assert "rate limit" in rate_resp.json()["detail"].lower()

    # 504 Gateway Timeout for upstream timeout (must not expose internal host/IP)
    def raise_timeout(*args: Any, **kwargs: Any) -> None:
        raise requests.exceptions.Timeout("internal-proxy 10.0.0.5 timed out")

    monkeypatch.setattr("backend.services.nvd.requests.get", raise_timeout)
    timeout_resp = api_client.get("/vulnerabilities/CVE-2021-44228")
    assert timeout_resp.status_code == 504
    assert "10.0.0.5" not in timeout_resp.json()["detail"]
    assert "internal-proxy" not in timeout_resp.json()["detail"]

    # 502 Bad Gateway for connection/malformed error (must not expose internal exception details)
    def raise_connection(*args: Any, **kwargs: Any) -> None:
        raise requests.exceptions.ConnectionError("secret-internal-host:8443 token=xyz")

    monkeypatch.setattr("backend.services.nvd.requests.get", raise_connection)
    conn_resp = api_client.get("/vulnerabilities/CVE-2021-44228")
    assert conn_resp.status_code == 502
    assert "secret-internal-host" not in conn_resp.json()["detail"]
    assert "token=xyz" not in conn_resp.json()["detail"]

    monkeypatch.setattr(
        "backend.services.nvd.requests.get",
        lambda *args, **kwargs: DummyResponse(status_code=200, json_error=ValueError("bad json")),
    )
    malformed_resp = api_client.get("/vulnerabilities/CVE-2021-44228")
    assert malformed_resp.status_code == 502
    assert "bad json" not in malformed_resp.json()["detail"]
