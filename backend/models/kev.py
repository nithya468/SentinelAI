"""Typed Pydantic models for CISA Known Exploited Vulnerabilities (KEV) data."""

from pydantic import BaseModel, Field


class CisaKevRecord(BaseModel):
    """Normalized vulnerability entry from the official CISA KEV catalog."""

    cve_id: str = Field(
        description="Normalized CVE identifier (e.g., CVE-2021-44228).",
    )
    vendor_project: str | None = Field(
        default=None,
        description="Vendor or project associated with the vulnerable product.",
    )
    product: str | None = Field(
        default=None,
        description="Affected product name reported in the CISA KEV catalog.",
    )
    vulnerability_name: str | None = Field(
        default=None,
        description="Short title of the vulnerability in the CISA KEV catalog.",
    )
    date_added: str | None = Field(
        default=None,
        description="Date the vulnerability was added to the CISA KEV catalog.",
    )
    short_description: str | None = Field(
        default=None,
        description="Summary description of the vulnerability from CISA KEV.",
    )
    required_action: str | None = Field(
        default=None,
        description="Remediation action required by CISA for applicable federal agencies.",
    )
    due_date: str | None = Field(
        default=None,
        description=(
            "CISA BOD 22-01 remediation due date for relevant federal agencies; "
            "not automatically a legal deadline for every SentinelAI user."
        ),
    )
    known_ransomware_campaign_use: str | None = Field(
        default=None,
        description=(
            "CISA ransomware association indicator (e.g., 'Known' or 'Unknown'). "
            "'Unknown' or None does not mean no ransomware involvement exists."
        ),
    )
    forensic_triage: str | None = Field(
        default=None,
        description="Optional forensic triage guidance reported in CISA KEV.",
    )
    notes: str | None = Field(
        default=None,
        description="Additional reference notes or URLs provided by CISA KEV.",
    )
    cwes: list[str] = Field(
        default_factory=list,
        description="List of CWE identifiers associated with the KEV entry.",
    )
    source: str = Field(
        default="CISA KEV",
        description="Upstream vulnerability data source.",
    )


class CisaKevLookupResult(BaseModel):
    """Result of looking up a CVE identifier in the CISA KEV catalog."""

    cve_id: str = Field(
        description="Normalized CVE identifier that was queried.",
    )
    is_in_kev: bool = Field(
        description=(
            "True if the CVE is listed in the validated CISA KEV catalog; False if absent. "
            "False does not prove a vulnerability is safe or has never been exploited."
        ),
    )
    source: str = Field(
        default="CISA KEV",
        description="Upstream vulnerability data source.",
    )
    catalog_version: str | None = Field(
        default=None,
        description="Version identifier of the retrieved CISA KEV catalog.",
    )
    catalog_date_released: str | None = Field(
        default=None,
        description="Release timestamp of the retrieved CISA KEV catalog.",
    )
    retrieved_at: str = Field(
        description="ISO-8601 UTC timestamp when the catalog snapshot was retrieved.",
    )
    details: CisaKevRecord | None = Field(
        default=None,
        description="Normalized CISA KEV record when is_in_kev is True; otherwise null.",
    )
