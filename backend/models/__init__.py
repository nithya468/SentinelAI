"""Pydantic data models for SentinelAI."""

from backend.models.epss import EPSSLookupResult, EPSSRecord
from backend.models.intelligence import (
    EPSSSourceResult,
    KevSourceResult,
    LookupSourceStatus,
    NVDSourceResult,
    OverallIntelligenceStatus,
    SourceError,
    SourceErrorCode,
    SourceStatus,
    VulnerabilityIntelligence,
)
from backend.models.kev import CisaKevLookupResult, CisaKevRecord
from backend.models.vulnerability import (
    AffectedProduct,
    CisaKevMetadata,
    ConfigurationNode,
    Vulnerability,
    VulnerabilityConfiguration,
)

__all__ = [
    "AffectedProduct",
    "CisaKevLookupResult",
    "CisaKevMetadata",
    "CisaKevRecord",
    "ConfigurationNode",
    "EPSSLookupResult",
    "EPSSRecord",
    "EPSSSourceResult",
    "KevSourceResult",
    "LookupSourceStatus",
    "NVDSourceResult",
    "OverallIntelligenceStatus",
    "SourceError",
    "SourceErrorCode",
    "SourceStatus",
    "Vulnerability",
    "VulnerabilityConfiguration",
    "VulnerabilityIntelligence",
]
