"""Service clients and external data integrations for SentinelAI."""

from backend.services.cisa import (
    CISAError,
    CisaKevCatalog,
    CisaKevClient,
    CISARateLimitError,
    CISATimeoutError,
    CISAUpstreamError,
)
from backend.services.epss import (
    EPSSClient,
    EPSSError,
    EPSSRateLimitError,
    EPSSTimeoutError,
    EPSSUpstreamError,
)
from backend.services.intelligence import IntelligenceService
from backend.services.nvd import (
    CVENotFoundError,
    InvalidCVEIdError,
    NVDClient,
    NVDError,
    NVDRateLimitError,
    NVDTimeoutError,
    NVDUpstreamError,
    validate_cve_id,
)
from backend.services.persistence import (
    DatabaseUnavailableError,
    IntelligencePersistenceService,
    PersistenceError,
    parse_calendar_date,
    parse_utc_datetime,
    persist_intelligence,
)

__all__ = [
    "CISAError",
    "CisaKevCatalog",
    "CisaKevClient",
    "CISARateLimitError",
    "CISATimeoutError",
    "CISAUpstreamError",
    "CVENotFoundError",
    "DatabaseUnavailableError",
    "EPSSClient",
    "EPSSError",
    "EPSSRateLimitError",
    "EPSSTimeoutError",
    "EPSSUpstreamError",
    "IntelligencePersistenceService",
    "IntelligenceService",
    "InvalidCVEIdError",
    "NVDClient",
    "NVDError",
    "NVDRateLimitError",
    "NVDTimeoutError",
    "NVDUpstreamError",
    "PersistenceError",
    "parse_calendar_date",
    "parse_utc_datetime",
    "persist_intelligence",
    "validate_cve_id",
]
