"""Client for querying and normalizing CVE scores from the FIRST EPSS API."""

from collections import OrderedDict
from contextlib import contextmanager
from datetime import datetime, timezone
import threading
import time
from typing import Any, Iterator

from pydantic import ValidationError
import requests

from backend.models.epss import EPSSLookupResult, EPSSRecord
from backend.services.nvd import CVE_ID_PATTERN, is_rate_limit_403, validate_cve_id

EPSS_API_BASE_URL = "https://api.first.org/data/v1/epss"
DEFAULT_TIMEOUT_SECONDS = 10.0
DEFAULT_CACHE_TTL_SECONDS = 3600.0
DEFAULT_CACHE_MAX_SIZE = 128
DEFAULT_MIN_REQUEST_INTERVAL_SECONDS = 1.0


class EPSSError(Exception):
    """Base exception for FIRST EPSS client failures."""


class EPSSRateLimitError(EPSSError):
    """Raised when FIRST EPSS rejects a request due to rate limiting."""


class EPSSTimeoutError(EPSSError):
    """Raised when a FIRST EPSS API request times out."""


class EPSSUpstreamError(EPSSError):
    """Raised when FIRST EPSS returns an HTTP error, network error, or malformed data."""


def _validate_upstream_cve_id(raw_id: Any, expected_cve_id: str) -> str:
    """Verify the upstream EPSS entry contains a valid CVE ID matching the requested ID."""
    if not isinstance(raw_id, str) or not raw_id.strip():
        raise EPSSUpstreamError("Malformed EPSS response: entry is missing 'cve'.")

    normalized_upstream = raw_id.strip().upper()
    if not CVE_ID_PATTERN.fullmatch(normalized_upstream):
        raise EPSSUpstreamError(
            f"Malformed EPSS response: invalid upstream CVE ID '{raw_id}'."
        )

    if normalized_upstream != expected_cve_id:
        raise EPSSUpstreamError(
            f"Mismatched EPSS response: expected '{expected_cve_id}', got '{normalized_upstream}'."
        )

    return normalized_upstream


def parse_epss_response(
    payload: Any,
    requested_cve_id: str,
    retrieved_at: str | None = None,
) -> EPSSLookupResult:
    """Validate and normalize a FIRST EPSS API v1 JSON response."""
    if not isinstance(payload, dict):
        raise EPSSUpstreamError("Malformed EPSS response: expected a JSON object.")

    raw_status = payload.get("status")
    if not isinstance(raw_status, str) or raw_status.strip().upper() != "OK":
        raise EPSSUpstreamError("Malformed EPSS response: 'status' must be 'OK'.")

    raw_status_code = payload.get("status-code")
    if (
        isinstance(raw_status_code, bool)
        or not isinstance(raw_status_code, int)
        or raw_status_code != 200
    ):
        raise EPSSUpstreamError("Malformed EPSS response: 'status-code' must be integer 200.")

    data = payload.get("data")
    if not isinstance(data, list):
        raise EPSSUpstreamError("Malformed EPSS response: missing or invalid 'data' list.")

    raw_total = payload.get("total")
    if isinstance(raw_total, bool) or not isinstance(raw_total, int) or raw_total < 0:
        raise EPSSUpstreamError("Malformed EPSS response: missing or invalid 'total' count.")

    if raw_total != len(data):
        raise EPSSUpstreamError(
            "Malformed EPSS response: 'total' does not match 'data' length."
        )

    timestamp = retrieved_at or datetime.now(timezone.utc).isoformat()

    if len(data) == 0:
        return EPSSLookupResult(
            cve_id=requested_cve_id,
            has_score=False,
            epss_score=None,
            percentile=None,
            score_date=None,
            source="FIRST EPSS",
            retrieved_at=timestamp,
        )

    if len(data) > 1:
        raise EPSSUpstreamError(
            "Malformed EPSS response: expected at most one record for a single CVE query."
        )

    entry = data[0]
    if not isinstance(entry, dict):
        raise EPSSUpstreamError("Malformed EPSS response: data entry must be an object.")

    cve_id = _validate_upstream_cve_id(entry.get("cve"), expected_cve_id=requested_cve_id)

    try:
        record = EPSSRecord(
            cve_id=cve_id,
            epss_score=entry.get("epss"),
            percentile=entry.get("percentile"),
            score_date=entry.get("date"),
            source="FIRST EPSS",
        )
        return EPSSLookupResult(
            cve_id=record.cve_id,
            has_score=True,
            epss_score=record.epss_score,
            percentile=record.percentile,
            score_date=record.score_date,
            source=record.source,
            retrieved_at=timestamp,
        )
    except ValidationError as exc:
        raise EPSSUpstreamError(f"Malformed EPSS score entry for '{cve_id}': {exc}") from exc


class EPSSClient:
    """Reusable client for fetching and caching CVE EPSS scores from FIRST."""

    def __init__(
        self,
        base_url: str = EPSS_API_BASE_URL,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        max_cache_size: int = DEFAULT_CACHE_MAX_SIZE,
        cache_ttl_seconds: float = DEFAULT_CACHE_TTL_SECONDS,
        min_request_interval: float = DEFAULT_MIN_REQUEST_INTERVAL_SECONDS,
    ) -> None:
        self.base_url = base_url
        self.timeout = timeout
        self.max_cache_size = max(0, max_cache_size)
        self.cache_ttl_seconds = max(0.0, cache_ttl_seconds)
        self.min_request_interval = max(0.0, min_request_interval)

        self._cache: OrderedDict[str, tuple[float, EPSSLookupResult]] = OrderedDict()
        self._cache_lock = threading.Lock()
        self._inflight_guard = threading.Lock()
        self._inflight_locks: dict[str, tuple[threading.Lock, int]] = {}
        self._rate_lock = threading.Lock()
        self._last_request_time: float | None = None

    @contextmanager
    def _cve_flight_lock(self, cve_id: str) -> Iterator[None]:
        """Serialize concurrent cache-miss fetches per CVE without holding global locks."""
        with self._inflight_guard:
            lock, waiters = self._inflight_locks.get(cve_id, (threading.Lock(), 0))
            self._inflight_locks[cve_id] = (lock, waiters + 1)
        try:
            with lock:
                yield
        finally:
            with self._inflight_guard:
                current_lock, current_waiters = self._inflight_locks[cve_id]
                if current_waiters <= 1:
                    del self._inflight_locks[cve_id]
                else:
                    self._inflight_locks[cve_id] = (current_lock, current_waiters - 1)

    def clear_cache(self) -> None:
        """Clear all cached EPSS responses."""
        with self._cache_lock:
            self._cache.clear()

    def _get_cached(self, cve_id: str) -> EPSSLookupResult | None:
        """Return a deep copy of a cached EPSSLookupResult if present and unexpired."""
        if self.max_cache_size == 0 or self.cache_ttl_seconds <= 0:
            return None

        with self._cache_lock:
            entry = self._cache.get(cve_id)
            if entry is None:
                return None

            cached_at, result = entry
            if (time.monotonic() - cached_at) >= self.cache_ttl_seconds:
                del self._cache[cve_id]
                return None

            self._cache.move_to_end(cve_id)
            return result.model_copy(deep=True)

    def _store_cached(self, cve_id: str, result: EPSSLookupResult) -> None:
        """Store a deep copy of an EPSSLookupResult in the bounded LRU cache."""
        if self.max_cache_size == 0 or self.cache_ttl_seconds <= 0:
            return

        with self._cache_lock:
            self._cache[cve_id] = (time.monotonic(), result.model_copy(deep=True))
            self._cache.move_to_end(cve_id)
            while len(self._cache) > self.max_cache_size:
                self._cache.popitem(last=False)

    def _pace_request(self) -> None:
        """Enforce conservative spacing between outbound FIRST EPSS requests."""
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

    def lookup_cve(self, cve_id: str) -> EPSSLookupResult:
        """Fetch and normalize the EPSS score for a single CVE ID."""
        normalized_id = validate_cve_id(cve_id)

        cached = self._get_cached(normalized_id)
        if cached is not None:
            return cached

        with self._cve_flight_lock(normalized_id):
            # Recheck cache after acquiring the per-CVE lock to avoid duplicate fetches.
            cached = self._get_cached(normalized_id)
            if cached is not None:
                return cached

            self._pace_request()

            try:
                response = requests.get(
                    self.base_url,
                    params={"cve": normalized_id},
                    timeout=self.timeout,
                )
            except requests.exceptions.Timeout as exc:
                raise EPSSTimeoutError(
                    f"Timed out after {self.timeout}s while querying FIRST EPSS for {normalized_id}."
                ) from exc
            except requests.exceptions.RequestException as exc:
                raise EPSSUpstreamError(
                    f"Network error while querying FIRST EPSS for {normalized_id}: {exc}"
                ) from exc

            if response.status_code == 429:
                raise EPSSRateLimitError(
                    "FIRST EPSS API rate limit exceeded. Please wait before retrying."
                )

            if response.status_code == 403:
                if is_rate_limit_403(response):
                    raise EPSSRateLimitError(
                        "FIRST EPSS API rate limit exceeded. Please wait before retrying."
                    )
                raise EPSSUpstreamError("FIRST EPSS API rejected the request (HTTP 403 Forbidden).")

            if response.status_code >= 400:
                raise EPSSUpstreamError(
                    f"FIRST EPSS API returned unexpected HTTP status {response.status_code}."
                )

            try:
                payload = response.json()
            except ValueError as exc:
                raise EPSSUpstreamError("FIRST EPSS API returned invalid JSON.") from exc

            result = parse_epss_response(payload, requested_cve_id=normalized_id)
            self._store_cached(normalized_id, result)
            return result.model_copy(deep=True)
