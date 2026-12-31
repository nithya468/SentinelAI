"""Typed Pydantic models for combined multi-source vulnerability intelligence."""

from typing import Any, Literal

from pydantic import BaseModel, Field, model_validator

from backend.models.epss import EPSSLookupResult
from backend.models.kev import CisaKevLookupResult
from backend.models.vulnerability import Vulnerability

SourceStatus = Literal[
    "success",
    "not_found",
    "timeout",
    "rate_limited",
    "upstream_error",
]
LookupSourceStatus = Literal[
    "success",
    "timeout",
    "rate_limited",
    "upstream_error",
]
SourceErrorCode = Literal[
    "not_found",
    "timeout",
    "rate_limited",
    "upstream_error",
]
OverallIntelligenceStatus = Literal["complete", "partial", "unavailable"]

VALID_SOURCE_STATUSES: frozenset[str] = frozenset({"success", "not_found"})


class SourceError(BaseModel):
    """Safe, structured error information for an unavailable or missing source."""

    code: SourceErrorCode = Field(
        description="Normalized non-success outcome code (not_found, timeout, rate_limited, or upstream_error).",
    )
    message: str = Field(
        description="Safe public error description without internal upstream or network details.",
    )


class _BaseSourceResult(BaseModel):
    """Shared validation logic enforcing consistency between status, data, and error."""

    source: str
    status: SourceStatus
    data: Any = None
    error: SourceError | None = None

    @model_validator(mode="after")
    def validate_status_consistency(self) -> "_BaseSourceResult":
        if self.status == "success":
            if self.data is None:
                raise ValueError("Source result with status='success' must include data.")
            if self.error is not None:
                raise ValueError("Source result with status='success' must not include an error.")
        else:
            if self.data is not None:
                raise ValueError("Non-success source result must have data=None.")
            if self.error is None:
                raise ValueError("Non-success source result must include an error object.")
            if self.error.code != self.status:
                raise ValueError(
                    f"Source error code '{self.error.code}' must match source status '{self.status}'."
                )
        return self


class NVDSourceResult(_BaseSourceResult):
    """Normalized NIST NVD result wrapper within unified intelligence."""

    source: Literal["NIST NVD"] = Field(
        default="NIST NVD",
        description="Data source name.",
    )
    status: SourceStatus = Field(
        description="NVD retrieval status (success, not_found, timeout, rate_limited, or upstream_error).",
    )
    data: Vulnerability | None = Field(
        default=None,
        description="Normalized NVD vulnerability record when status is 'success'; otherwise null.",
    )


class KevSourceResult(_BaseSourceResult):
    """Normalized CISA KEV result wrapper within unified intelligence."""

    source: Literal["CISA KEV"] = Field(
        default="CISA KEV",
        description="Data source name.",
    )
    status: LookupSourceStatus = Field(
        description="CISA KEV retrieval status (success, timeout, rate_limited, or upstream_error).",
    )
    data: CisaKevLookupResult | None = Field(
        default=None,
        description="CISA KEV lookup result when status is 'success'; otherwise null.",
    )


class EPSSSourceResult(_BaseSourceResult):
    """Normalized FIRST EPSS result wrapper within unified intelligence."""

    source: Literal["FIRST EPSS"] = Field(
        default="FIRST EPSS",
        description="Data source name.",
    )
    status: LookupSourceStatus = Field(
        description="FIRST EPSS retrieval status (success, timeout, rate_limited, or upstream_error).",
    )
    data: EPSSLookupResult | None = Field(
        default=None,
        description="FIRST EPSS lookup result when status is 'success'; otherwise null.",
    )


class VulnerabilityIntelligence(BaseModel):
    """Unified multi-source vulnerability intelligence response."""

    cve_id: str = Field(
        description="Normalized CVE identifier (e.g., CVE-2021-44228).",
    )
    status: OverallIntelligenceStatus = Field(
        description=(
            "Aggregation retrieval status: 'complete' (all three sources returned valid outcomes, "
            "including legitimate NVD not_found outcomes), 'partial' (at least one source returned "
            "a valid outcome, including legitimate NVD not_found outcomes, and at least one source "
            "experienced an operational failure), or 'unavailable' (all three sources experienced "
            "operational failures)."
        ),
    )
    generated_at: str = Field(
        description="ISO-8601 UTC timestamp when this combined response was assembled.",
    )
    nvd: NVDSourceResult = Field(
        description="NIST NVD retrieval outcome and normalized CVE data.",
    )
    kev: KevSourceResult = Field(
        description="CISA KEV retrieval outcome and catalog membership result.",
    )
    epss: EPSSSourceResult = Field(
        description="FIRST EPSS retrieval outcome and exploitation probability result.",
    )

    @model_validator(mode="after")
    def validate_consistency(self) -> "VulnerabilityIntelligence":
        if self.nvd.data is not None and self.nvd.data.cve_id != self.cve_id:
            raise ValueError(
                f"NVD data cve_id '{self.nvd.data.cve_id}' does not match '{self.cve_id}'."
            )

        if self.kev.data is not None:
            if self.kev.data.cve_id != self.cve_id:
                raise ValueError(
                    f"CISA KEV data cve_id '{self.kev.data.cve_id}' does not match '{self.cve_id}'."
                )
            if (
                self.kev.data.details is not None
                and self.kev.data.details.cve_id != self.cve_id
            ):
                raise ValueError(
                    f"CISA KEV details cve_id '{self.kev.data.details.cve_id}' does not match '{self.cve_id}'."
                )

        if self.epss.data is not None and self.epss.data.cve_id != self.cve_id:
            raise ValueError(
                f"FIRST EPSS data cve_id '{self.epss.data.cve_id}' does not match '{self.cve_id}'."
            )

        statuses = (self.nvd.status, self.kev.status, self.epss.status)
        valid_count = sum(1 for item in statuses if item in VALID_SOURCE_STATUSES)
        if valid_count == len(statuses):
            expected: OverallIntelligenceStatus = "complete"
        elif valid_count == 0:
            expected = "unavailable"
        else:
            expected = "partial"

        if self.status != expected:
            raise ValueError(
                f"Overall status '{self.status}' is inconsistent with source statuses {statuses} (expected '{expected}')."
            )
        return self


class ErrorResponse(BaseModel):
    """Safe, structured HTTP error response containing a public detail message."""

    detail: str = Field(
        description="Safe human-readable error message without internal or credential details.",
    )


class IntelligenceRefreshResponse(BaseModel):
    """Typed response returned by ``POST /intelligence/{cve_id}/refresh``."""

    cve_id: str = Field(
        description="Normalized CVE identifier (e.g., CVE-2021-44228).",
    )
    status: OverallIntelligenceStatus = Field(
        description="Overall intelligence retrieval status (complete, partial, or unavailable).",
    )
    persisted: Literal[True] = Field(
        description=(
            "Always true for this response model because it is returned only after "
            "the database transaction has successfully committed. For "
            "status='unavailable', true indicates the unavailable snapshot was saved."
        ),
    )
    snapshot_id: int = Field(
        gt=0,
        description="Positive generated primary key ID of the persisted intelligence_snapshots record.",
    )
    intelligence: VulnerabilityIntelligence = Field(
        description="Complete normalized multi-source VulnerabilityIntelligence payload.",
    )

    @model_validator(mode="after")
    def validate_matches_intelligence(self) -> "IntelligenceRefreshResponse":
        if self.cve_id != self.intelligence.cve_id:
            raise ValueError(
                f"Top-level cve_id '{self.cve_id}' does not match intelligence.cve_id '{self.intelligence.cve_id}'."
            )
        if self.status != self.intelligence.status:
            raise ValueError(
                f"Top-level status '{self.status}' does not match intelligence.status '{self.intelligence.status}'."
            )
        return self
