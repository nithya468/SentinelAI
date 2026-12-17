"""Client for querying and normalizing CVE records from the NIST NVD API v2.0."""

from collections import OrderedDict
import math
import os
import re
import threading
import time
from typing import Any

from dotenv import load_dotenv
from pydantic import ValidationError
import requests

from backend.models.vulnerability import (
    AffectedProduct,
    CisaKevMetadata,
    ConfigurationNode,
    Vulnerability,
    VulnerabilityConfiguration,
)

NVD_API_BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CVE_ID_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$")

# Conservative request intervals aligned with NVD public rate limits:
# - Without API key: 5 requests per 30 seconds -> 6.0s spacing
# - With API key: 50 requests per 30 seconds -> 0.6s spacing
DEFAULT_UNAUTHENTICATED_INTERVAL_SECONDS = 6.0
DEFAULT_AUTHENTICATED_INTERVAL_SECONDS = 0.6
DEFAULT_TIMEOUT_SECONDS = 10.0
DEFAULT_CACHE_MAX_SIZE = 128
DEFAULT_CACHE_TTL_SECONDS = 3600.0

# CVSS priority order required for normalization.
CVSS_METRIC_PRIORITY = (
    "cvssMetricV40",
    "cvssMetricV31",
    "cvssMetricV30",
    "cvssMetricV2",
)


class NVDError(Exception):
    """Base exception for NVD client failures."""


class InvalidCVEIdError(NVDError):
    """Raised when a supplied CVE identifier does not match standard format."""


class CVENotFoundError(NVDError):
    """Raised when NVD returns no vulnerability record for a valid CVE ID."""


class NVDRateLimitError(NVDError):
    """Raised when NVD rejects a request due to rate limiting."""


class NVDTimeoutError(NVDError):
    """Raised when an NVD API request times out."""


class NVDUpstreamError(NVDError):
    """Raised when NVD returns an unexpected HTTP status, network error, or malformed data."""


def validate_cve_id(cve_id: str) -> str:
    """Validate and normalize a user-supplied CVE identifier to uppercase."""
    if not isinstance(cve_id, str):
        raise InvalidCVEIdError("CVE ID must be a string.")

    normalized = cve_id.strip().upper()
    if not CVE_ID_PATTERN.fullmatch(normalized):
        raise InvalidCVEIdError(
            f"Invalid CVE ID '{cve_id}'. Expected format: CVE-YYYY-NNNN (e.g., CVE-2021-44228)."
        )
    return normalized


def _validate_upstream_cve_id(raw_id: Any, expected_cve_id: str) -> str:
    """Verify the upstream CVE record has a valid CVE ID matching the requested ID."""
    if not isinstance(raw_id, str) or not raw_id.strip():
        raise NVDUpstreamError("Malformed NVD response: returned CVE record is missing 'id'.")

    normalized_upstream = raw_id.strip().upper()
    if not CVE_ID_PATTERN.fullmatch(normalized_upstream):
        raise NVDUpstreamError(
            f"Malformed NVD response: invalid upstream CVE ID '{raw_id}'."
        )

    if normalized_upstream != expected_cve_id:
        raise NVDUpstreamError(
            f"Mismatched NVD response: expected '{expected_cve_id}', received '{normalized_upstream}'."
        )

    return normalized_upstream


def _select_english_description(descriptions: Any) -> str | None:
    """Select the English description by language tag rather than list position."""
    if not isinstance(descriptions, list):
        return None

    for item in descriptions:
        if not isinstance(item, dict):
            continue
        lang = item.get("lang")
        value = item.get("value")
        if isinstance(lang, str) and lang.strip().lower() == "en" and isinstance(value, str):
            cleaned = value.strip()
            if cleaned:
                return cleaned
    return None


def _extract_valid_cvss(entry: Any) -> tuple[float, str | None, str | None] | None:
    """Extract (score, severity, version) from one CVSS entry if its score is valid."""
    if not isinstance(entry, dict):
        return None

    cvss_data = entry.get("cvssData")
    if not isinstance(cvss_data, dict):
        return None

    raw_score = cvss_data.get("baseScore")
    if isinstance(raw_score, bool) or not isinstance(raw_score, (int, float)):
        return None

    score = float(raw_score)
    if not math.isfinite(score) or score < 0.0 or score > 10.0:
        return None

    # NVD places baseSeverity in cvssData for v3/v4, but at the metric root for v2.
    raw_severity = cvss_data.get("baseSeverity") or entry.get("baseSeverity")
    severity = (
        str(raw_severity).strip()
        if isinstance(raw_severity, str) and raw_severity.strip()
        else None
    )

    raw_version = cvss_data.get("version")
    version = (
        str(raw_version).strip()
        if raw_version is not None and not isinstance(raw_version, bool) and str(raw_version).strip()
        else None
    )

    return score, severity, version


def _select_cvss_metrics(metrics: Any) -> tuple[float | None, str | None, str | None]:
    """Select (score, severity, version) preferring CVSS 4.0 -> 3.1 -> 3.0 -> 2.0.

    Within each version, usable Primary entries are preferred over other usable entries
    before falling back to an older CVSS version.
    """
    if not isinstance(metrics, dict):
        return None, None, None

    for metric_key in CVSS_METRIC_PRIORITY:
        metric_list = metrics.get(metric_key)
        if not isinstance(metric_list, list) or not metric_list:
            continue

        # Pass 1: usable Primary metric in this version.
        for entry in metric_list:
            if isinstance(entry, dict) and str(entry.get("type", "")).strip().lower() == "primary":
                extracted = _extract_valid_cvss(entry)
                if extracted is not None:
                    return extracted

        # Pass 2: fallback to any other usable metric in the same version.
        for entry in metric_list:
            extracted = _extract_valid_cvss(entry)
            if extracted is not None:
                return extracted

    return None, None, None


def _parse_configurations(
    raw_configurations: Any,
) -> tuple[list[VulnerabilityConfiguration], list[AffectedProduct]]:
    """Parse NVD configuration trees while preserving operators, negation, and version bounds."""
    if not isinstance(raw_configurations, list):
        return [], []

    configurations: list[VulnerabilityConfiguration] = []
    affected_products: list[AffectedProduct] = []

    for raw_config in raw_configurations:
        if not isinstance(raw_config, dict):
            continue

        raw_nodes = raw_config.get("nodes")
        parsed_nodes: list[ConfigurationNode] = []

        if isinstance(raw_nodes, list):
            for raw_node in raw_nodes:
                if not isinstance(raw_node, dict):
                    continue

                raw_matches = raw_node.get("cpeMatch")
                parsed_matches: list[AffectedProduct] = []

                if isinstance(raw_matches, list):
                    for raw_match in raw_matches:
                        if not isinstance(raw_match, dict):
                            continue
                        criteria = raw_match.get("criteria")
                        if not isinstance(criteria, str) or not criteria.strip():
                            continue

                        vulnerable_flag = raw_match.get("vulnerable")
                        is_vulnerable = (
                            vulnerable_flag if isinstance(vulnerable_flag, bool) else None
                        )

                        product = AffectedProduct(
                            criteria=criteria.strip(),
                            vulnerable=is_vulnerable,
                            match_criteria_id=raw_match.get("matchCriteriaId"),
                            version_start_including=raw_match.get("versionStartIncluding"),
                            version_start_excluding=raw_match.get("versionStartExcluding"),
                            version_end_including=raw_match.get("versionEndIncluding"),
                            version_end_excluding=raw_match.get("versionEndExcluding"),
                        )
                        parsed_matches.append(product)
                        if product.vulnerable is True:
                            affected_products.append(product)

                parsed_nodes.append(
                    ConfigurationNode(
                        operator=raw_node.get("operator"),
                        negate=raw_node.get("negate")
                        if isinstance(raw_node.get("negate"), bool)
                        else None,
                        cpe_matches=parsed_matches,
                    )
                )

        configurations.append(
            VulnerabilityConfiguration(
                operator=raw_config.get("operator"),
                negate=raw_config.get("negate")
                if isinstance(raw_config.get("negate"), bool)
                else None,
                nodes=parsed_nodes,
            )
        )

    return configurations, affected_products


def _extract_references(raw_references: Any) -> list[str]:
    """Extract unique reference URLs in order."""
    if not isinstance(raw_references, list):
        return []

    urls: list[str] = []
    seen: set[str] = set()
    for entry in raw_references:
        if not isinstance(entry, dict):
            continue
        url = entry.get("url")
        if isinstance(url, str):
            cleaned = url.strip()
            if cleaned and cleaned not in seen:
                seen.add(cleaned)
                urls.append(cleaned)
    return urls


def _extract_cisa_kev(cve: dict[str, Any]) -> CisaKevMetadata | None:
    """Extract NVD-reported CISA KEV fields if any are present."""
    exploit_add = cve.get("cisaExploitAdd")
    action_due = cve.get("cisaActionDue")
    required_action = cve.get("cisaRequiredAction")
    vulnerability_name = cve.get("cisaVulnerabilityName")

    if not any((exploit_add, action_due, required_action, vulnerability_name)):
        return None

    return CisaKevMetadata(
        exploit_add=exploit_add,
        action_due=action_due,
        required_action=required_action,
        vulnerability_name=vulnerability_name,
    )


def normalize_nvd_cve(cve: dict[str, Any], requested_cve_id: str) -> Vulnerability:
    """Convert a raw NVD API v2.0 `cve` object into a typed `Vulnerability` model."""
    cve_id = _validate_upstream_cve_id(cve.get("id"), expected_cve_id=requested_cve_id)
    cvss_score, cvss_severity, cvss_version = _select_cvss_metrics(cve.get("metrics"))

    try:
        configurations, affected_products = _parse_configurations(cve.get("configurations"))
        cisa_kev = _extract_cisa_kev(cve)
        return Vulnerability(
            cve_id=cve_id,
            description=_select_english_description(cve.get("descriptions")),
            published=cve.get("published"),
            last_modified=cve.get("lastModified"),
            vuln_status=cve.get("vulnStatus"),
            cvss_score=cvss_score,
            cvss_severity=cvss_severity,
            cvss_version=cvss_version,
            source="NIST NVD",
            source_identifier=cve.get("sourceIdentifier"),
            affected_products=affected_products,
            configurations=configurations,
            references=_extract_references(cve.get("references")),
            cisa_kev=cisa_kev,
        )
    except ValidationError as exc:
        raise NVDUpstreamError(f"Malformed CVE payload returned by NVD: {exc}") from exc


def is_rate_limit_403(response: Any) -> bool:
    """Detect whether an HTTP 403 response indicates rate limiting via headers or body."""
    raw_headers = getattr(response, "headers", None) or {}
    headers_lower = {str(key).lower(): str(value).lower() for key, value in raw_headers.items()}

    message_header = headers_lower.get("message", "")
    body_text = (getattr(response, "text", "") or "").lower()
    combined = f"{message_header} {body_text}"

    if "rate limit" in combined or "rate-limit" in combined or "too many requests" in combined:
        return True
    if "quota" in combined or "throttl" in combined:
        return True
    if "limit" in combined and "exceeded" in combined:
        return True
    if headers_lower.get("retry-after") or headers_lower.get("x-ratelimit-remaining") == "0":
        return True

    return False


def _is_reliable_404_not_found(response: Any) -> bool:
    """Return True only when an HTTP 404 payload explicitly shows an empty NVD CVE result."""
    try:
        payload = response.json()
    except (AttributeError, ValueError):
        return False

    if not isinstance(payload, dict):
        return False

    vulnerabilities = payload.get("vulnerabilities")
    total_results = payload.get("totalResults")
    return isinstance(vulnerabilities, list) and len(vulnerabilities) == 0 and total_results == 0


class NVDClient:
    """Reusable client for fetching single CVE records from NIST NVD API v2.0."""

    def __init__(
        self,
        api_key: str | None = None,
        base_url: str = NVD_API_BASE_URL,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        max_cache_size: int = DEFAULT_CACHE_MAX_SIZE,
        cache_ttl_seconds: float = DEFAULT_CACHE_TTL_SECONDS,
        min_request_interval: float | None = None,
    ) -> None:
        load_dotenv()

        resolved_key = api_key if api_key is not None else os.getenv("NVD_API_KEY", "")
        self.api_key: str | None = resolved_key.strip() or None
        self.base_url = base_url
        self.timeout = timeout
        self.max_cache_size = max(0, max_cache_size)
        self.cache_ttl_seconds = max(0.0, cache_ttl_seconds)

        if min_request_interval is not None:
            self.min_request_interval = max(0.0, min_request_interval)
        elif self.api_key:
            self.min_request_interval = DEFAULT_AUTHENTICATED_INTERVAL_SECONDS
        else:
            self.min_request_interval = DEFAULT_UNAUTHENTICATED_INTERVAL_SECONDS

        self._cache: OrderedDict[str, tuple[float, Vulnerability]] = OrderedDict()
        self._cache_lock = threading.Lock()
        self._rate_lock = threading.Lock()
        self._last_request_time: float | None = None

    def clear_cache(self) -> None:
        """Clear all cached CVE responses."""
        with self._cache_lock:
            self._cache.clear()

    def _get_cached(self, cve_id: str) -> Vulnerability | None:
        """Return a cached Vulnerability if present and unexpired."""
        if self.max_cache_size == 0:
            return None

        with self._cache_lock:
            entry = self._cache.get(cve_id)
            if entry is None:
                return None

            cached_at, vulnerability = entry
            if self.cache_ttl_seconds > 0 and (time.monotonic() - cached_at) >= self.cache_ttl_seconds:
                del self._cache[cve_id]
                return None

            self._cache.move_to_end(cve_id)
            return vulnerability

    def _store_cached(self, cve_id: str, vulnerability: Vulnerability) -> None:
        """Store a Vulnerability in the bounded LRU cache."""
        if self.max_cache_size == 0:
            return

        with self._cache_lock:
            self._cache[cve_id] = (time.monotonic(), vulnerability)
            self._cache.move_to_end(cve_id)
            while len(self._cache) > self.max_cache_size:
                self._cache.popitem(last=False)

    def _pace_request(self) -> None:
        """Enforce conservative spacing between outbound NVD API calls."""
        if self.min_request_interval <= 0:
            return

        with self._rate_lock:
            now = time.monotonic()
            if self._last_request_time is not None:
                elapsed = now - self._last_request_time
                remaining = self.min_request_interval - elapsed
                if remaining > 0:
                    time.sleep(remaining)
            self._last_request_time = time.monotonic()

    def get_cve(self, cve_id: str) -> Vulnerability:
        """Fetch and normalize a single CVE record from NVD (with bounded caching)."""
        normalized_id = validate_cve_id(cve_id)

        cached = self._get_cached(normalized_id)
        if cached is not None:
            return cached

        headers: dict[str, str] = {}
        if self.api_key:
            headers["apiKey"] = self.api_key

        self._pace_request()

        try:
            response = requests.get(
                self.base_url,
                params={"cveIds": normalized_id},
                headers=headers or None,
                timeout=self.timeout,
            )
        except requests.exceptions.Timeout as exc:
            raise NVDTimeoutError(
                f"Timed out after {self.timeout}s while querying NVD for {normalized_id}."
            ) from exc
        except requests.exceptions.RequestException as exc:
            raise NVDUpstreamError(
                f"Network error while querying NVD for {normalized_id}: {exc}"
            ) from exc

        if response.status_code == 404:
            if _is_reliable_404_not_found(response):
                raise CVENotFoundError(f"CVE '{normalized_id}' was not found in NVD.")
            raise NVDUpstreamError("NVD API returned unexpected HTTP status 404.")

        if response.status_code == 429:
            raise NVDRateLimitError(
                "NVD API rate limit exceeded. Please wait before making another request."
            )

        if response.status_code == 403:
            if is_rate_limit_403(response):
                raise NVDRateLimitError(
                    "NVD API rate limit exceeded. Please wait before making another request."
                )
            raise NVDUpstreamError("NVD API rejected the request (HTTP 403 Forbidden).")

        if response.status_code >= 400:
            raise NVDUpstreamError(
                f"NVD API returned unexpected HTTP status {response.status_code}."
            )

        try:
            payload = response.json()
        except ValueError as exc:
            raise NVDUpstreamError("NVD API returned invalid JSON.") from exc

        if not isinstance(payload, dict):
            raise NVDUpstreamError("Malformed NVD response: expected a JSON object.")

        vulnerabilities = payload.get("vulnerabilities")
        if not isinstance(vulnerabilities, list):
            raise NVDUpstreamError(
                "Malformed NVD response: missing or invalid 'vulnerabilities' list."
            )

        if not vulnerabilities:
            raise CVENotFoundError(f"CVE '{normalized_id}' was not found in NVD.")

        first_item = vulnerabilities[0]
        if not isinstance(first_item, dict) or not isinstance(first_item.get("cve"), dict):
            raise NVDUpstreamError(
                "Malformed NVD response: vulnerability entry is missing 'cve' object."
            )

        vulnerability = normalize_nvd_cve(first_item["cve"], requested_cve_id=normalized_id)
        self._store_cached(normalized_id, vulnerability)
        return vulnerability
