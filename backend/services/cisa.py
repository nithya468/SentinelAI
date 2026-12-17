"""Client for retrieving and normalizing the CISA KEV catalog."""

from dataclasses import dataclass
from datetime import datetime, timezone
import threading
import time
from typing import Any

from pydantic import ValidationError
import requests

from backend.models.kev import CisaKevLookupResult, CisaKevRecord
from backend.services.nvd import CVE_ID_PATTERN, is_rate_limit_403, validate_cve_id

CISA_KEV_FEED_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)
DEFAULT_TIMEOUT_SECONDS = 15.0
DEFAULT_CACHE_TTL_SECONDS = 3600.0


class CISAError(Exception):
    """Base exception for CISA KEV client failures."""


class CISARateLimitError(CISAError):
    """Raised when CISA rejects a request due to rate limiting."""


class CISATimeoutError(CISAError):
    """Raised when a CISA KEV catalog request times out."""


class CISAUpstreamError(CISAError):
    """Raised when CISA returns an HTTP error, network error, or malformed catalog."""


@dataclass(frozen=True)
class CisaKevCatalog:
    """Validated in-memory snapshot of the CISA KEV catalog."""

    catalog_version: str | None
    catalog_date_released: str | None
    retrieved_at: str
    records_by_cve: dict[str, CisaKevRecord]
    cached_at_monotonic: float


def _clean_optional_str(value: Any, field_name: str) -> str | None:
    """Normalize an optional string field, rejecting unexpected non-string types."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise CISAUpstreamError(
            f"Malformed CISA KEV catalog: field '{field_name}' must be a string."
        )
    cleaned = value.strip()
    return cleaned or None


def _parse_cwes(raw_cwes: Any) -> list[str]:
    """Validate and normalize the optional CWE list on a KEV entry."""
    if raw_cwes is None:
        return []
    if not isinstance(raw_cwes, list):
        raise CISAUpstreamError("Malformed CISA KEV catalog: 'cwes' must be a list.")

    cwes: list[str] = []
    for item in raw_cwes:
        if not isinstance(item, str):
            raise CISAUpstreamError(
                "Malformed CISA KEV catalog: each CWE entry must be a string."
            )
        cleaned = item.strip()
        if cleaned:
            cwes.append(cleaned)
    return cwes


def _validate_catalog_cve_id(raw_id: Any) -> str:
    """Validate a CVE identifier inside a CISA catalog entry."""
    if not isinstance(raw_id, str) or not raw_id.strip():
        raise CISAUpstreamError("Malformed CISA KEV catalog: entry is missing 'cveID'.")

    normalized = raw_id.strip().upper()
    if not CVE_ID_PATTERN.fullmatch(normalized):
        raise CISAUpstreamError(
            f"Malformed CISA KEV catalog: invalid CVE ID '{raw_id}'."
        )
    return normalized


def parse_cisa_kev_catalog(
    payload: Any,
    retrieved_at: str | None = None,
    cached_at_monotonic: float | None = None,
) -> CisaKevCatalog:
    """Validate and index a raw CISA KEV JSON catalog payload."""
    if not isinstance(payload, dict):
        raise CISAUpstreamError("Malformed CISA KEV catalog: expected a JSON object.")

    vulnerabilities = payload.get("vulnerabilities")
    if not isinstance(vulnerabilities, list):
        raise CISAUpstreamError(
            "Malformed CISA KEV catalog: missing or invalid 'vulnerabilities' list."
        )

    raw_count = payload.get("count")
    if isinstance(raw_count, bool) or not isinstance(raw_count, int) or raw_count <= 0:
        raise CISAUpstreamError(
            "Malformed CISA KEV catalog: 'count' must be a positive integer."
        )
    if not vulnerabilities:
        raise CISAUpstreamError(
            "Malformed CISA KEV catalog: 'vulnerabilities' list cannot be empty."
        )
    if raw_count != len(vulnerabilities):
        raise CISAUpstreamError(
            "Malformed CISA KEV catalog: 'count' does not match 'vulnerabilities' length."
        )

    catalog_version = _clean_optional_str(payload.get("catalogVersion"), "catalogVersion")
    catalog_date_released = _clean_optional_str(payload.get("dateReleased"), "dateReleased")

    records_by_cve: dict[str, CisaKevRecord] = {}
    for entry in vulnerabilities:
        if not isinstance(entry, dict):
            raise CISAUpstreamError(
                "Malformed CISA KEV catalog: each vulnerability entry must be an object."
            )

        cve_id = _validate_catalog_cve_id(entry.get("cveID"))
        if cve_id in records_by_cve:
            raise CISAUpstreamError(
                f"Malformed CISA KEV catalog: duplicate CVE ID '{cve_id}'."
            )

        try:
            record = CisaKevRecord(
                cve_id=cve_id,
                vendor_project=_clean_optional_str(entry.get("vendorProject"), "vendorProject"),
                product=_clean_optional_str(entry.get("product"), "product"),
                vulnerability_name=_clean_optional_str(
                    entry.get("vulnerabilityName"), "vulnerabilityName"
                ),
                date_added=_clean_optional_str(entry.get("dateAdded"), "dateAdded"),
                short_description=_clean_optional_str(
                    entry.get("shortDescription"), "shortDescription"
                ),
                required_action=_clean_optional_str(
                    entry.get("requiredAction"), "requiredAction"
                ),
                due_date=_clean_optional_str(entry.get("dueDate"), "dueDate"),
                known_ransomware_campaign_use=_clean_optional_str(
                    entry.get("knownRansomwareCampaignUse"),
                    "knownRansomwareCampaignUse",
                ),
                forensic_triage=_clean_optional_str(
                    entry.get("forensicTriage"), "forensicTriage"
                ),
                notes=_clean_optional_str(entry.get("notes"), "notes"),
                cwes=_parse_cwes(entry.get("cwes")),
                source="CISA KEV",
            )
        except ValidationError as exc:
            raise CISAUpstreamError(
                f"Malformed CISA KEV catalog entry for '{cve_id}': {exc}"
            ) from exc

        records_by_cve[cve_id] = record

    return CisaKevCatalog(
        catalog_version=catalog_version,
        catalog_date_released=catalog_date_released,
        retrieved_at=retrieved_at or datetime.now(timezone.utc).isoformat(),
        records_by_cve=records_by_cve,
        cached_at_monotonic=(
            cached_at_monotonic if cached_at_monotonic is not None else time.monotonic()
        ),
    )


class CisaKevClient:
    """Reusable client for fetching, caching, and querying the CISA KEV catalog."""

    def __init__(
        self,
        feed_url: str = CISA_KEV_FEED_URL,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        cache_ttl_seconds: float = DEFAULT_CACHE_TTL_SECONDS,
    ) -> None:
        self.feed_url = feed_url
        self.timeout = timeout
        self.cache_ttl_seconds = max(0.0, cache_ttl_seconds)

        self._catalog_lock = threading.Lock()
        self._cached_catalog: CisaKevCatalog | None = None

    def clear_cache(self) -> None:
        """Clear any cached CISA KEV catalog snapshot."""
        with self._catalog_lock:
            self._cached_catalog = None

    def _is_cache_fresh(self, now_monotonic: float) -> bool:
        """Return True when a cached catalog exists and has not exceeded its TTL."""
        if self._cached_catalog is None or self.cache_ttl_seconds <= 0:
            return False
        return (now_monotonic - self._cached_catalog.cached_at_monotonic) < self.cache_ttl_seconds

    def _download_and_validate_catalog(self) -> CisaKevCatalog:
        """Download and validate the full CISA KEV JSON feed."""
        try:
            response = requests.get(self.feed_url, timeout=self.timeout)
        except requests.exceptions.Timeout as exc:
            raise CISATimeoutError(
                f"Timed out after {self.timeout}s while querying the CISA KEV catalog."
            ) from exc
        except requests.exceptions.RequestException as exc:
            raise CISAUpstreamError(
                f"Network error while querying the CISA KEV catalog: {exc}"
            ) from exc

        if response.status_code == 429:
            raise CISARateLimitError(
                "CISA KEV feed rate limit exceeded. Please wait before retrying."
            )

        if response.status_code == 403:
            if is_rate_limit_403(response):
                raise CISARateLimitError(
                    "CISA KEV feed rate limit exceeded. Please wait before retrying."
                )
            raise CISAUpstreamError("CISA KEV feed rejected the request (HTTP 403 Forbidden).")

        if response.status_code >= 400:
            raise CISAUpstreamError(
                f"CISA KEV feed returned unexpected HTTP status {response.status_code}."
            )

        try:
            payload = response.json()
        except ValueError as exc:
            raise CISAUpstreamError("CISA KEV feed returned invalid JSON.") from exc

        retrieved_at = datetime.now(timezone.utc).isoformat()
        cached_at_monotonic = time.monotonic()
        return parse_cisa_kev_catalog(
            payload,
            retrieved_at=retrieved_at,
            cached_at_monotonic=cached_at_monotonic,
        )

    def get_catalog(self, force_refresh: bool = False) -> CisaKevCatalog:
        """Return a fresh cached catalog, or download and cache a validated snapshot.

        Holding `_catalog_lock` across the freshness check and download prevents
        redundant simultaneous catalog downloads across concurrent threads, and a
        failed download never replaces an existing valid cached catalog.
        """
        with self._catalog_lock:
            now = time.monotonic()
            if not force_refresh and self._is_cache_fresh(now):
                assert self._cached_catalog is not None
                return self._cached_catalog

            catalog = self._download_and_validate_catalog()
            if self.cache_ttl_seconds > 0:
                self._cached_catalog = catalog
            return catalog

    def lookup_cve(self, cve_id: str) -> CisaKevLookupResult:
        """Validate a CVE ID and look up its presence in the CISA KEV catalog."""
        normalized_id = validate_cve_id(cve_id)
        catalog = self.get_catalog()
        record = catalog.records_by_cve.get(normalized_id)
        details = record.model_copy(deep=True) if record is not None else None

        return CisaKevLookupResult(
            cve_id=normalized_id,
            is_in_kev=details is not None,
            source="CISA KEV",
            catalog_version=catalog.catalog_version,
            catalog_date_released=catalog.catalog_date_released,
            retrieved_at=catalog.retrieved_at,
            details=details,
        )
