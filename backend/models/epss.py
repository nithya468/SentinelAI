"""Typed Pydantic models for FIRST Exploit Prediction Scoring System (EPSS) data."""

from datetime import date, datetime
import math
import re
from typing import Any

from pydantic import BaseModel, Field, field_validator, model_validator

ISO_DATE_PATTERN = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def _parse_probability_score(value: Any, *, allow_none: bool) -> float | None:
    """Parse and validate an EPSS probability or percentile in [0.0, 1.0]."""
    if value is None:
        if allow_none:
            return None
        raise ValueError("Score value cannot be null.")

    if isinstance(value, bool):
        raise ValueError("Score value must not be a boolean.")

    if isinstance(value, (int, float)):
        try:
            numeric = float(value)
        except OverflowError as exc:
            raise ValueError("Score value is too large to convert to float.") from exc
    elif isinstance(value, str):
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Score value cannot be empty.")
        try:
            numeric = float(cleaned)
        except ValueError as exc:
            raise ValueError(f"Invalid numerical score '{value}'.") from exc
    else:
        raise ValueError("Score value must be a number or numeric string.")

    if not math.isfinite(numeric):
        raise ValueError("Score value must be finite.")

    if numeric < 0.0 or numeric > 1.0:
        raise ValueError("Score value must be between 0.0 and 1.0 inclusive.")

    return numeric


def _parse_iso_calendar_date(value: Any, *, allow_none: bool) -> date | None:
    """Parse and validate an ISO-8601 calendar date (YYYY-MM-DD)."""
    if value is None:
        if allow_none:
            return None
        raise ValueError("Score date cannot be null.")

    if isinstance(value, datetime):
        raise ValueError("Score date must be a calendar date (YYYY-MM-DD), not a datetime.")

    if isinstance(value, date):
        return value

    if isinstance(value, str):
        cleaned = value.strip()
        if not ISO_DATE_PATTERN.fullmatch(cleaned):
            raise ValueError(f"Invalid ISO calendar date '{value}'. Expected YYYY-MM-DD.")
        try:
            return date.fromisoformat(cleaned)
        except ValueError as exc:
            raise ValueError(f"Invalid calendar date '{value}'.") from exc

    raise ValueError("Score date must be an ISO calendar date string (YYYY-MM-DD).")


class EPSSRecord(BaseModel):
    """Normalized EPSS record returned by the FIRST EPSS API."""

    cve_id: str = Field(
        description="Normalized CVE identifier (e.g., CVE-2021-44228).",
    )
    epss_score: float = Field(
        ge=0.0,
        le=1.0,
        allow_inf_nan=False,
        description="Estimated probability (0.0 to 1.0) of exploitation in the next 30 days.",
    )
    percentile: float = Field(
        ge=0.0,
        le=1.0,
        allow_inf_nan=False,
        description="Relative rank (0.0 to 1.0) compared to all other scored CVEs.",
    )
    score_date: date = Field(
        description="ISO calendar date (YYYY-MM-DD) when the EPSS score was computed.",
    )
    source: str = Field(
        default="FIRST EPSS",
        description="Upstream vulnerability scoring data source.",
    )

    @field_validator("epss_score", "percentile", mode="before")
    @classmethod
    def validate_scores(cls, value: Any) -> float | None:
        return _parse_probability_score(value, allow_none=False)

    @field_validator("score_date", mode="before")
    @classmethod
    def validate_score_date(cls, value: Any) -> date | None:
        return _parse_iso_calendar_date(value, allow_none=False)


class EPSSLookupResult(BaseModel):
    """Normalized lookup response for a single CVE EPSS query."""

    cve_id: str = Field(
        description="Normalized CVE identifier that was queried.",
    )
    has_score: bool = Field(
        description=(
            "True if FIRST EPSS returned a score for this CVE; False if no score is available. "
            "False does not mean zero exploitation probability."
        ),
    )
    epss_score: float | None = Field(
        default=None,
        ge=0.0,
        le=1.0,
        allow_inf_nan=False,
        description="Estimated probability (0.0 to 1.0) of exploitation in the next 30 days, or null if unavailable.",
    )
    percentile: float | None = Field(
        default=None,
        ge=0.0,
        le=1.0,
        allow_inf_nan=False,
        description="Relative EPSS percentile (0.0 to 1.0), or null if unavailable.",
    )
    score_date: date | None = Field(
        default=None,
        description="ISO calendar date (YYYY-MM-DD) of the EPSS score, or null if unavailable.",
    )
    source: str = Field(
        default="FIRST EPSS",
        description="Upstream vulnerability scoring data source.",
    )
    retrieved_at: str = Field(
        description="ISO-8601 UTC timestamp when this record was retrieved from FIRST EPSS.",
    )

    @field_validator("epss_score", "percentile", mode="before")
    @classmethod
    def validate_scores(cls, value: Any) -> float | None:
        return _parse_probability_score(value, allow_none=True)

    @field_validator("score_date", mode="before")
    @classmethod
    def validate_score_date(cls, value: Any) -> date | None:
        return _parse_iso_calendar_date(value, allow_none=True)

    @model_validator(mode="after")
    def validate_score_presence_consistency(self) -> "EPSSLookupResult":
        """Ensure score fields are all populated when has_score=True and all null when has_score=False."""
        fields = (self.epss_score, self.percentile, self.score_date)
        if self.has_score and any(field is None for field in fields):
            raise ValueError("epss_score, percentile, and score_date are required when has_score is True.")
        if not self.has_score and any(field is not None for field in fields):
            raise ValueError("epss_score, percentile, and score_date must be null when has_score is False.")
        return self
