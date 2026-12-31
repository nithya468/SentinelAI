"""SQLAlchemy 2.x PostgreSQL ORM models for SentinelAI.

These ORM models define the relational database schema and are intentionally
kept separate from the Pydantic API models in ``backend.models``.

Key data-integrity principles:
- Missing upstream information is stored as NULL, never disguised as 0.0 or False.
- Placeholder rows are allowed in ``vulnerabilities`` when NVD data is unavailable
  so child rows (KEV, EPSS history, intelligence snapshots) still satisfy foreign keys.
- All timestamps representing points in time are timezone-aware (``TIMESTAMPTZ``).
- Nested structured payloads use PostgreSQL ``JSONB``.
"""

from datetime import date, datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    Date,
    DateTime,
    Float,
    ForeignKey,
    Index,
    MetaData,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

# Consistent constraint and index naming makes future Alembic migrations readable
# and reliable across PostgreSQL upgrades and rollbacks.
NAMING_CONVENTION: dict[str, str] = {
    "ix": "ix_%(column_0_label)s",
    "uq": "uq_%(table_name)s_%(column_0_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}


class Base(DeclarativeBase):
    """Declarative base class shared by all SentinelAI ORM models."""

    metadata = MetaData(naming_convention=NAMING_CONVENTION)


class VulnerabilityRecord(Base):
    """Core vulnerability record keyed by normalized CVE ID.

    Allows placeholder rows where NVD fields and ``last_nvd_retrieved_at`` are
    NULL (for example, when NVD returned ``not_found`` or timed out, while KEV,
    EPSS, or an intelligence snapshot still needs to reference the CVE).
    """

    __tablename__ = "vulnerabilities"
    __table_args__ = (
        CheckConstraint(
            "cvss_score IS NULL OR (cvss_score >= 0.0 AND cvss_score <= 10.0)",
            name="cvss_score_range",
        ),
        Index("ix_vulnerabilities_vuln_status", "vuln_status"),
        Index("ix_vulnerabilities_cvss_severity", "cvss_severity"),
        Index("ix_vulnerabilities_published", "published"),
        Index("ix_vulnerabilities_last_modified", "last_modified"),
    )

    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True, nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)

    # Selected CVSS metrics (NULL means unavailable, never 0.0).
    cvss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    cvss_severity: Mapped[str | None] = mapped_column(String(32), nullable=True)
    cvss_version: Mapped[str | None] = mapped_column(String(16), nullable=True)

    vuln_status: Mapped[str | None] = mapped_column(String(64), nullable=True)
    published: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    last_modified: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    # Nested NVD payloads stored as PostgreSQL JSONB. Using none_as_null=True
    # ensures Python None is stored as SQL NULL rather than JSON literal 'null',
    # distinguishing "NVD data not available" from an explicit empty list [].
    configurations: Mapped[list[dict[str, Any]] | None] = mapped_column(
        JSONB(none_as_null=True), nullable=True
    )
    affected_products: Mapped[list[dict[str, Any]] | None] = mapped_column(
        JSONB(none_as_null=True), nullable=True
    )
    references: Mapped[list[str] | None] = mapped_column(
        JSONB(none_as_null=True), nullable=True
    )

    # Source provenance fields. Nullable so placeholder rows do not falsely
    # claim NVD data was retrieved.
    source: Mapped[str | None] = mapped_column(String(64), nullable=True)
    source_identifier: Mapped[str | None] = mapped_column(String(255), nullable=True)
    nvd_cisa_kev_metadata: Mapped[dict[str, Any] | None] = mapped_column(
        JSONB(none_as_null=True), nullable=True
    )

    # Timestamp of the last successful NVD retrieval; NULL for placeholder rows.
    last_nvd_retrieved_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    # Row lifecycle timestamps:
    # - server_default=func.now() provides a database-side default on INSERT.
    # - onupdate=func.now() is applied by SQLAlchemy during ORM updates only;
    #   it does NOT create a PostgreSQL BEFORE UPDATE trigger.
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )

    # One-to-one with official CISA KEV catalog entry (present only if listed in KEV).
    kev_record: Mapped["KevRecord | None"] = relationship(
        back_populates="vulnerability",
        uselist=False,
        cascade="all, delete-orphan",
    )

    # One-to-many historical FIRST EPSS scores ordered newest first.
    epss_history: Mapped[list["EPSSHistoryRecord"]] = relationship(
        back_populates="vulnerability",
        cascade="all, delete-orphan",
        order_by="EPSSHistoryRecord.score_date.desc()",
    )

    # One-to-many combined intelligence snapshots ordered newest first.
    intelligence_snapshots: Mapped[list["IntelligenceSnapshot"]] = relationship(
        back_populates="vulnerability",
        cascade="all, delete-orphan",
        order_by="IntelligenceSnapshot.generated_at.desc()",
    )

    def __repr__(self) -> str:
        return f"<VulnerabilityRecord(cve_id={self.cve_id!r}, cvss_score={self.cvss_score!r})>"


class KevRecord(Base):
    """Official CISA Known Exploited Vulnerabilities (KEV) catalog entry.

    One-to-one with ``vulnerabilities``. A row exists here only when a CVE is
    confirmed to be present in the CISA KEV catalog. Absence of a row must not
    be interpreted as "safe" or "never exploited", nor as confirmed absence
    unless a successful KEV lookup was recorded (for example in an intelligence
    snapshot).
    """

    __tablename__ = "kev_records"
    __table_args__ = (
        Index("ix_kev_records_date_added", "date_added"),
        Index("ix_kev_records_due_date", "due_date"),
    )

    cve_id: Mapped[str] = mapped_column(
        String(32),
        ForeignKey("vulnerabilities.cve_id", ondelete="CASCADE"),
        primary_key=True,
        nullable=False,
    )

    # Normalized fields matching backend.models.kev.CisaKevRecord.
    vendor_project: Mapped[str | None] = mapped_column(String(255), nullable=True)
    product: Mapped[str | None] = mapped_column(String(255), nullable=True)
    vulnerability_name: Mapped[str | None] = mapped_column(String(512), nullable=True)
    date_added: Mapped[date | None] = mapped_column(Date, nullable=True)
    short_description: Mapped[str | None] = mapped_column(Text, nullable=True)
    required_action: Mapped[str | None] = mapped_column(Text, nullable=True)
    due_date: Mapped[date | None] = mapped_column(Date, nullable=True)
    known_ransomware_campaign_use: Mapped[str | None] = mapped_column(
        String(64), nullable=True
    )
    forensic_triage: Mapped[str | None] = mapped_column(Text, nullable=True)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Using none_as_null=True ensures Python None binds as SQL NULL so the
    # NOT NULL constraint cannot be bypassed by storing JSON literal 'null'.
    cwes: Mapped[list[str]] = mapped_column(
        JSONB(none_as_null=True), nullable=False, default=list
    )
    source: Mapped[str] = mapped_column(String(64), nullable=False, default="CISA KEV")

    # Catalog metadata matching backend.models.kev.CisaKevLookupResult.
    catalog_version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    catalog_date_released: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    retrieved_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )

    vulnerability: Mapped[VulnerabilityRecord] = relationship(
        back_populates="kev_record"
    )

    def __repr__(self) -> str:
        return f"<KevRecord(cve_id={self.cve_id!r}, date_added={self.date_added!r})>"


class EPSSHistoryRecord(Base):
    """Historical FIRST EPSS exploitation probability score for a CVE on a given date.

    One-to-many with ``vulnerabilities``. Only actual published EPSS scores
    should be stored here; missing scores must never be recorded as 0.0.
    """

    __tablename__ = "epss_history"
    __table_args__ = (
        UniqueConstraint(
            "cve_id", "score_date", name="uq_epss_history_cve_id_score_date"
        ),
        CheckConstraint(
            "epss_score >= 0.0 AND epss_score <= 1.0",
            name="epss_score_range",
        ),
        CheckConstraint(
            "percentile >= 0.0 AND percentile <= 1.0",
            name="percentile_range",
        ),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    cve_id: Mapped[str] = mapped_column(
        String(32),
        ForeignKey("vulnerabilities.cve_id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    epss_score: Mapped[float] = mapped_column(Float, nullable=False)
    percentile: Mapped[float] = mapped_column(Float, nullable=False)
    score_date: Mapped[date] = mapped_column(Date, nullable=False, index=True)
    source: Mapped[str] = mapped_column(
        String(64), nullable=False, default="FIRST EPSS"
    )
    retrieved_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )

    vulnerability: Mapped[VulnerabilityRecord] = relationship(
        back_populates="epss_history"
    )

    def __repr__(self) -> str:
        return (
            f"<EPSSHistoryRecord(id={self.id!r}, cve_id={self.cve_id!r}, "
            f"score_date={self.score_date!r}, epss_score={self.epss_score!r})>"
        )


class IntelligenceSnapshot(Base):
    """Point-in-time snapshot of a combined multi-source intelligence response.

    Preserves the full normalized ``VulnerabilityIntelligence`` JSON payload in
    PostgreSQL JSONB, including per-source provenance, ``not_found`` outcomes,
    and partial/upstream failure details.
    """

    __tablename__ = "intelligence_snapshots"
    __table_args__ = (
        CheckConstraint(
            "overall_status IN ('complete', 'partial', 'unavailable')",
            name="overall_status_valid",
        ),
        Index(
            "ix_intelligence_snapshots_cve_id_generated_at",
            "cve_id",
            "generated_at",
        ),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    cve_id: Mapped[str] = mapped_column(
        String(32),
        ForeignKey("vulnerabilities.cve_id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    generated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, index=True
    )
    overall_status: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    # Using none_as_null=True ensures Python None binds as SQL NULL so the
    # NOT NULL constraint cannot be bypassed by storing JSON literal 'null'.
    response_data: Mapped[dict[str, Any]] = mapped_column(
        JSONB(none_as_null=True), nullable=False
    )

    vulnerability: Mapped[VulnerabilityRecord] = relationship(
        back_populates="intelligence_snapshots"
    )

    def __repr__(self) -> str:
        return (
            f"<IntelligenceSnapshot(id={self.id!r}, cve_id={self.cve_id!r}, "
            f"overall_status={self.overall_status!r})>"
        )
