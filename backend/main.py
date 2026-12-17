"""SentinelAI backend application entry point."""

import logging

from fastapi import Depends, FastAPI, HTTPException, status
from fastapi.responses import JSONResponse

from backend.models.epss import EPSSLookupResult
from backend.models.intelligence import VulnerabilityIntelligence
from backend.models.kev import CisaKevLookupResult
from backend.models.vulnerability import Vulnerability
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
from backend.services.intelligence import IntelligenceService
from backend.services.nvd import (
    CVENotFoundError,
    InvalidCVEIdError,
    NVDClient,
    NVDRateLimitError,
    NVDTimeoutError,
    NVDUpstreamError,
)

logger = logging.getLogger(__name__)

app = FastAPI(
    title="SentinelAI",
    description="AI-powered cybersecurity intelligence and automation platform.",
    version="0.1.0",
)

_nvd_client = NVDClient()
_cisa_client = CisaKevClient()
_epss_client = EPSSClient()
_intelligence_service = IntelligenceService(
    nvd_client=_nvd_client,
    cisa_client=_cisa_client,
    epss_client=_epss_client,
)


def get_nvd_client() -> NVDClient:
    """Return the shared NVD API client instance."""
    return _nvd_client


def get_cisa_client() -> CisaKevClient:
    """Return the shared CISA KEV client instance."""
    return _cisa_client


def get_epss_client() -> EPSSClient:
    """Return the shared FIRST EPSS client instance."""
    return _epss_client


def get_intelligence_service(
    nvd_client: NVDClient = Depends(get_nvd_client),
    cisa_client: CisaKevClient = Depends(get_cisa_client),
    epss_client: EPSSClient = Depends(get_epss_client),
) -> IntelligenceService:
    """Return the shared IntelligenceService backed by the shared source clients."""
    if (
        nvd_client is _nvd_client
        and cisa_client is _cisa_client
        and epss_client is _epss_client
    ):
        return _intelligence_service
    return IntelligenceService(
        nvd_client=nvd_client,
        cisa_client=cisa_client,
        epss_client=epss_client,
    )


@app.get("/")
def read_root() -> dict[str, str]:
    """Return a welcome message for the API root endpoint."""
    return {"message": "Welcome to SentinelAI"}


@app.get("/health")
def health_check() -> dict[str, str]:
    """Return the current health status of the backend service."""
    return {"status": "healthy"}


@app.get("/vulnerabilities/{cve_id}", response_model=Vulnerability)
def get_vulnerability(
    cve_id: str,
    nvd_client: NVDClient = Depends(get_nvd_client),
) -> Vulnerability:
    """Fetch and normalize a single CVE record from the NIST NVD API."""
    try:
        return nvd_client.get_cve(cve_id)
    except InvalidCVEIdError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid CVE ID format. Expected CVE-YYYY-NNNN (e.g., CVE-2021-44228).",
        ) from exc
    except CVENotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Vulnerability record was not found in NIST NVD.",
        ) from exc
    except NVDRateLimitError as exc:
        logger.warning("NVD rate limit encountered for CVE lookup (%s).", type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Upstream NIST NVD rate limit exceeded. Please try again later.",
        ) from exc
    except NVDTimeoutError as exc:
        logger.warning("NVD request timed out (%s).", type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail="Timed out while querying the upstream NIST NVD service.",
        ) from exc
    except NVDUpstreamError as exc:
        logger.warning("NVD upstream error occurred (%s).", type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Unable to retrieve valid vulnerability data from the upstream NIST NVD service.",
        ) from exc


@app.get("/kev/{cve_id}", response_model=CisaKevLookupResult)
def get_kev_status(
    cve_id: str,
    cisa_client: CisaKevClient = Depends(get_cisa_client),
) -> CisaKevLookupResult:
    """Check whether a CVE is listed in the CISA Known Exploited Vulnerabilities catalog."""
    try:
        return cisa_client.lookup_cve(cve_id)
    except InvalidCVEIdError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid CVE ID format. Expected CVE-YYYY-NNNN (e.g., CVE-2021-44228).",
        ) from exc
    except CISARateLimitError as exc:
        logger.warning("CISA KEV rate limit encountered (%s).", type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Upstream CISA KEV rate limit exceeded. Please try again later.",
        ) from exc
    except CISATimeoutError as exc:
        logger.warning("CISA KEV request timed out (%s).", type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail="Timed out while querying the upstream CISA KEV catalog.",
        ) from exc
    except CISAUpstreamError as exc:
        logger.warning("CISA KEV upstream error occurred (%s).", type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Unable to retrieve valid catalog data from the upstream CISA KEV feed.",
        ) from exc


@app.get("/epss/{cve_id}", response_model=EPSSLookupResult)
def get_epss_score(
    cve_id: str,
    epss_client: EPSSClient = Depends(get_epss_client),
) -> EPSSLookupResult:
    """Fetch the EPSS exploitation probability score and percentile for a CVE."""
    try:
        return epss_client.lookup_cve(cve_id)
    except InvalidCVEIdError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid CVE ID format. Expected CVE-YYYY-NNNN (e.g., CVE-2021-44228).",
        ) from exc
    except EPSSRateLimitError as exc:
        logger.warning("FIRST EPSS rate limit encountered (%s).", type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Upstream FIRST EPSS rate limit exceeded. Please try again later.",
        ) from exc
    except EPSSTimeoutError as exc:
        logger.warning("FIRST EPSS request timed out (%s).", type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail="Timed out while querying the upstream FIRST EPSS API.",
        ) from exc
    except EPSSUpstreamError as exc:
        logger.warning("FIRST EPSS upstream error occurred (%s).", type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Unable to retrieve valid score data from the upstream FIRST EPSS API.",
        ) from exc


@app.get(
    "/intelligence/{cve_id}",
    response_model=VulnerabilityIntelligence,
    responses={
        503: {
            "model": VulnerabilityIntelligence,
            "description": "All three upstream intelligence sources experienced operational failures.",
        }
    },
)
def get_vulnerability_intelligence(
    cve_id: str,
    intelligence_service: IntelligenceService = Depends(get_intelligence_service),
) -> VulnerabilityIntelligence | JSONResponse:
    """Retrieve combined vulnerability intelligence from NIST NVD, CISA KEV, and FIRST EPSS."""
    try:
        intelligence = intelligence_service.get_intelligence(cve_id)
    except InvalidCVEIdError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid CVE ID format. Expected CVE-YYYY-NNNN (e.g., CVE-2021-44228).",
        ) from exc

    if intelligence.status == "unavailable":
        logger.warning(
            "Combined intelligence unavailable for %s (all upstream sources failed).",
            intelligence.cve_id,
        )
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content=intelligence.model_dump(mode="json"),
        )

    return intelligence
