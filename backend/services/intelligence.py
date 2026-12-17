"""Orchestration service combining NIST NVD, CISA KEV, and FIRST EPSS intelligence."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Callable, TypeVar

from backend.models.intelligence import (
    EPSSSourceResult,
    KevSourceResult,
    NVDSourceResult,
    OverallIntelligenceStatus,
    SourceError,
    VALID_SOURCE_STATUSES,
    VulnerabilityIntelligence,
)
from backend.services.cisa import (
    CisaKevClient,
    CISARateLimitError,
    CISATimeoutError,
    CISAUpstreamError,
)
from backend.services.epss import (
    EPSSClient,
    EPSSRateLimitError,
    EPSSTimeoutError,
    EPSSUpstreamError,
)
from backend.services.nvd import (
    CVENotFoundError,
    NVDClient,
    NVDRateLimitError,
    NVDTimeoutError,
    NVDUpstreamError,
    validate_cve_id,
)

DataT = TypeVar("DataT")
ResultT = TypeVar("ResultT", NVDSourceResult, KevSourceResult, EPSSSourceResult)


def _run_source_lookup(
    source_label: str,
    fetch_fn: Callable[[], DataT],
    result_cls: type[ResultT],
    *,
    timeout_exc: type[Exception],
    rate_limit_exc: type[Exception],
    upstream_exc: type[Exception],
    not_found_exc: type[Exception] | None = None,
) -> ResultT:
    """Execute one source lookup and map expected domain exceptions into a typed source result.

    Unexpected programming errors are intentionally not caught here so bugs are not masked.
    """
    expected_exceptions: tuple[type[Exception], ...] = (
        timeout_exc,
        rate_limit_exc,
        upstream_exc,
    )
    if not_found_exc is not None:
        expected_exceptions = (not_found_exc, *expected_exceptions)

    try:
        data = fetch_fn()
        return result_cls(status="success", data=data, error=None)
    except expected_exceptions as exc:
        if not_found_exc is not None and isinstance(exc, not_found_exc):
            return result_cls(
                status="not_found",
                data=None,
                error=SourceError(
                    code="not_found",
                    message=f"Vulnerability record was not found in {source_label}.",
                ),
            )
        if isinstance(exc, timeout_exc):
            return result_cls(
                status="timeout",
                data=None,
                error=SourceError(
                    code="timeout",
                    message=f"Timed out while querying {source_label}.",
                ),
            )
        if isinstance(exc, rate_limit_exc):
            return result_cls(
                status="rate_limited",
                data=None,
                error=SourceError(
                    code="rate_limited",
                    message=f"Upstream {source_label} rate limit exceeded.",
                ),
            )
        return result_cls(
            status="upstream_error",
            data=None,
            error=SourceError(
                code="upstream_error",
                message=f"Unable to retrieve valid data from {source_label}.",
            ),
        )


def _compute_overall_status(
    nvd_result: NVDSourceResult,
    kev_result: KevSourceResult,
    epss_result: EPSSSourceResult,
) -> OverallIntelligenceStatus:
    """Derive overall aggregation status from the three individual source outcomes."""
    statuses = (nvd_result.status, kev_result.status, epss_result.status)
    valid_count = sum(1 for item in statuses if item in VALID_SOURCE_STATUSES)
    if valid_count == len(statuses):
        return "complete"
    if valid_count == 0:
        return "unavailable"
    return "partial"


class IntelligenceService:
    """Orchestrates concurrent CVE enrichment across NVD, CISA KEV, and FIRST EPSS.

    Each call uses a bounded `ThreadPoolExecutor(max_workers=3)` scoped strictly to that
    single aggregation request (per-aggregation concurrency, not a global application-wide
    request limit), while reusing the shared clients' caches and request pacing.
    """

    def __init__(
        self,
        nvd_client: NVDClient,
        cisa_client: CisaKevClient,
        epss_client: EPSSClient,
    ) -> None:
        self.nvd_client = nvd_client
        self.cisa_client = cisa_client
        self.epss_client = epss_client

    def _fetch_nvd(self, cve_id: str) -> NVDSourceResult:
        return _run_source_lookup(
            "NIST NVD",
            lambda: self.nvd_client.get_cve(cve_id),
            NVDSourceResult,
            timeout_exc=NVDTimeoutError,
            rate_limit_exc=NVDRateLimitError,
            upstream_exc=NVDUpstreamError,
            not_found_exc=CVENotFoundError,
        )

    def _fetch_kev(self, cve_id: str) -> KevSourceResult:
        return _run_source_lookup(
            "CISA KEV",
            lambda: self.cisa_client.lookup_cve(cve_id),
            KevSourceResult,
            timeout_exc=CISATimeoutError,
            rate_limit_exc=CISARateLimitError,
            upstream_exc=CISAUpstreamError,
        )

    def _fetch_epss(self, cve_id: str) -> EPSSSourceResult:
        return _run_source_lookup(
            "FIRST EPSS",
            lambda: self.epss_client.lookup_cve(cve_id),
            EPSSSourceResult,
            timeout_exc=EPSSTimeoutError,
            rate_limit_exc=EPSSRateLimitError,
            upstream_exc=EPSSUpstreamError,
        )

    def get_intelligence(self, cve_id: str) -> VulnerabilityIntelligence:
        """Validate a CVE ID and concurrently gather normalized data from NVD, KEV, and EPSS."""
        normalized_id = validate_cve_id(cve_id)

        with ThreadPoolExecutor(max_workers=3) as executor:
            nvd_future = executor.submit(self._fetch_nvd, normalized_id)
            kev_future = executor.submit(self._fetch_kev, normalized_id)
            epss_future = executor.submit(self._fetch_epss, normalized_id)

            nvd_result = nvd_future.result()
            kev_result = kev_future.result()
            epss_result = epss_future.result()

        overall_status = _compute_overall_status(nvd_result, kev_result, epss_result)
        return VulnerabilityIntelligence(
            cve_id=normalized_id,
            status=overall_status,
            generated_at=datetime.now(timezone.utc).isoformat(),
            nvd=nvd_result,
            kev=kev_result,
            epss=epss_result,
        )
