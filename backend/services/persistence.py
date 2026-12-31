"""PostgreSQL persistence service for combined SentinelAI vulnerability intelligence.

Key design principles:
- **Zero schema changes**: uses the existing ``vulnerabilities``, ``kev_records``,
  ``epss_history``, and ``intelligence_snapshots`` tables created by Alembic.
- **Generation time vs. source retrieval time**:
  ``intelligence.generated_at`` records when SentinelAI assembled the combined
  response, NOT necessarily when an upstream API was called (results may come
  from the in-memory cache). In the current schema, ``last_nvd_retrieved_at``
  stores this observation timestamp, while NVD data freshness relies primarily
  on NIST NVD's ``last_modified`` timestamp.
- **Minimal parent rows**: if NVD data is unavailable (``not_found``, timeout,
  rate limit, or upstream error), a minimal placeholder row is ensured in
  ``vulnerabilities`` with NVD fields left ``NULL`` so child records and
  snapshots satisfy foreign keys. A minimal parent row may therefore represent
  a lookup attempt rather than a confirmed existing vulnerability.
- **KEV consistency & tie-breaking**:
  - Operational failures never modify or delete ``kev_records``.
  - Writes for the same CVE are serialized using ``SELECT ... FOR UPDATE`` on
    the parent ``vulnerabilities`` row. This locking strategy assumes
    PostgreSQL ``READ COMMITTED`` isolation and cooperating writers that follow
    the same locking protocol.
  - KEV freshness uses a transitive ordering: known ``catalog_date_released``
    takes precedence over missing ``catalog_date_released``; when both are
    known, ``catalog_date_released`` is compared first; when equal or both
    missing, ``retrieved_at`` is compared.
  - Deterministic tie-breaking rule: on an exact freshness tie, **presence
    (``is_in_kev=True``) takes precedence** (fail-safe). A confirmed absence
    must be *strictly newer* to delete an existing KEV record or block an
    incoming KEV hit.
- **Transaction ownership**:
  ``persist_intelligence()`` requires a dedicated, clean SQLAlchemy ``Session``
  with **no active transaction** and **no unrelated pending changes** (``new``,
  ``dirty``, or ``deleted``). Unsuitable sessions are rejected before any
  database writes without committing or rolling back caller-owned work.
  For valid sessions, ``persist_intelligence()`` owns a single atomic
  transaction: it commits once on success, rolls back all changes on failure
  (handling rollback errors safely), and never closes the caller's session.
- **Safe errors**: database and rollback exceptions are logged by class name
  only and wrapped in ``PersistenceError`` without exposing URLs, passwords,
  credentials, raw SQL parameters, or driver internals.
"""

from datetime import date, datetime, timezone
import logging
import re
from typing import Any

from sqlalchemy import and_, delete, func, or_, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import (
    InterfaceError,
    OperationalError,
    SQLAlchemyError,
    TimeoutError as SQLAlchemyTimeoutError,
)
from sqlalchemy.orm import Session

from backend.database.models import (
    EPSSHistoryRecord,
    IntelligenceSnapshot,
    KevRecord,
    VulnerabilityRecord,
)
from backend.models.intelligence import VulnerabilityIntelligence

logger = logging.getLogger(__name__)

ISO_DATE_PATTERN = re.compile(r"^\d{4}-\d{2}-\d{2}$")


class PersistenceError(RuntimeError):
    """Raised when persisting vulnerability intelligence fails safely."""


class DatabaseUnavailableError(PersistenceError):
    """Raised when PostgreSQL is unreachable or experiences a connectivity failure."""


def parse_utc_datetime(value: str | datetime | None) -> datetime | None:
    """Parse an ISO-8601 datetime string into a timezone-aware UTC ``datetime``.

    Rejects date-only strings and ``date`` objects. Timezone-naive datetimes
    (such as NIST NVD timestamps) are interpreted as UTC per NVD's documented
    convention. Returns ``None`` for ``None`` or blank text.
    """
    if value is None:
        return None

    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, date):
        raise ValueError("Expected a datetime with a time component, not a date.")
    elif isinstance(value, str):
        cleaned = value.strip()
        if not cleaned:
            return None
        if ISO_DATE_PATTERN.fullmatch(cleaned) or (
            "T" not in cleaned and "t" not in cleaned and " " not in cleaned
        ):
            raise ValueError("Expected an ISO-8601 datetime string with a time component.")
        normalized = f"{cleaned[:-1]}+00:00" if cleaned.endswith(("Z", "z")) else cleaned
        try:
            parsed = datetime.fromisoformat(normalized)
        except (ValueError, OverflowError) as exc:
            raise ValueError("Invalid or out-of-range ISO-8601 datetime value.") from exc
    else:
        raise ValueError("Timestamp must be a datetime, ISO-8601 string, or None.")

    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    try:
        return parsed.astimezone(timezone.utc)
    except OverflowError as exc:
        raise ValueError("Datetime value is out of range for UTC conversion.") from exc


def parse_calendar_date(value: str | date | None) -> date | None:
    """Parse a strict ISO calendar date (``YYYY-MM-DD``) into a ``date`` object.

    Returns ``None`` for ``None`` or blank text.
    """
    if value is None:
        return None

    if isinstance(value, datetime):
        raise ValueError("Expected a calendar date (YYYY-MM-DD), not a datetime.")

    if isinstance(value, date):
        return value

    if isinstance(value, str):
        cleaned = value.strip()
        if not cleaned:
            return None
        if not ISO_DATE_PATTERN.fullmatch(cleaned):
            raise ValueError("Calendar date must strictly follow YYYY-MM-DD format.")
        try:
            return date.fromisoformat(cleaned)
        except ValueError as exc:
            raise ValueError("Invalid calendar date value.") from exc

    raise ValueError("Date must be a date, YYYY-MM-DD string, or None.")


def _ensure_clean_session(session: Session) -> None:
    """Reject sessions with an active transaction or unrelated pending changes.

    Does NOT commit or roll back the session so caller-owned work is untouched.
    """
    if session.in_transaction():
        raise PersistenceError(
            "Persistence requires a clean Session without an active transaction."
        )
    if session.new or session.dirty or session.deleted:
        raise PersistenceError(
            "Persistence requires a clean Session without pending changes."
        )


def _compare_kev_freshness(
    incoming_catalog: datetime | None,
    incoming_retrieved: datetime,
    other_catalog: datetime | None,
    other_retrieved: datetime,
) -> int:
    """Compare two KEV observations using a strict, transitive ordering.

    Ordering rules:
        1. Known ``catalog_date_released`` beats missing (``None``).
        2. When both are known, compare ``catalog_date_released``.
        3. When equal or both missing, compare ``retrieved_at``.

    Returns:
        ``1`` if incoming is strictly newer, ``-1`` if strictly older, ``0`` on tie.
    """
    incoming_has_catalog = incoming_catalog is not None
    other_has_catalog = other_catalog is not None
    if incoming_has_catalog != other_has_catalog:
        return 1 if incoming_has_catalog else -1

    if incoming_catalog is not None and other_catalog is not None:
        if incoming_catalog > other_catalog:
            return 1
        if incoming_catalog < other_catalog:
            return -1

    if incoming_retrieved > other_retrieved:
        return 1
    if incoming_retrieved < other_retrieved:
        return -1
    return 0


def _upsert_vulnerability(
    session: Session,
    intelligence: VulnerabilityIntelligence,
    observed_at: datetime,
) -> None:
    """Ensure the parent ``vulnerabilities`` row exists and upsert NVD data safely.

    Note:
        ``observed_at`` is ``intelligence.generated_at`` (response assembly time),
        not necessarily the exact upstream HTTP fetch timestamp if NVD served a
        cached result. Source freshness therefore prioritizes NVD's
        ``last_modified`` timestamp and handles missing ``last_modified``
        values conservatively.
    """
    cve_id = intelligence.cve_id

    if intelligence.nvd.status != "success" or intelligence.nvd.data is None:
        # Ensure a minimal placeholder row exists without inventing NVD metadata
        # and without modifying updated_at when a row already exists.
        placeholder_stmt = (
            pg_insert(VulnerabilityRecord)
            .values(cve_id=cve_id)
            .on_conflict_do_nothing(index_elements=["cve_id"])
        )
        session.execute(placeholder_stmt)
        return

    nvd = intelligence.nvd.data
    values: dict[str, Any] = {
        "cve_id": cve_id,
        "description": nvd.description,
        "cvss_score": nvd.cvss_score,
        "cvss_severity": nvd.cvss_severity,
        "cvss_version": nvd.cvss_version,
        "vuln_status": nvd.vuln_status,
        "published": parse_utc_datetime(nvd.published),
        "last_modified": parse_utc_datetime(nvd.last_modified),
        "configurations": [item.model_dump(mode="json") for item in nvd.configurations],
        "affected_products": [item.model_dump(mode="json") for item in nvd.affected_products],
        "references": list(nvd.references),
        "source": nvd.source,
        "source_identifier": nvd.source_identifier,
        "nvd_cisa_kev_metadata": (
            nvd.cisa_kev.model_dump(mode="json") if nvd.cisa_kev is not None else None
        ),
        "last_nvd_retrieved_at": observed_at,
    }

    insert_stmt = pg_insert(VulnerabilityRecord).values(**values)
    excluded = insert_stmt.excluded
    update_values = {key: excluded[key] for key in values if key != "cve_id"}
    # Explicitly bump updated_at only when PostgreSQL actually applies the update.
    update_values["updated_at"] = func.now()

    freshness_clause = or_(
        # Always upgrade a placeholder row that has no NVD data yet.
        VulnerabilityRecord.last_nvd_retrieved_at.is_(None),
        # Both rows have source last_modified: never overwrite newer source data,
        # and use observation time only to break exact last_modified ties.
        and_(
            VulnerabilityRecord.last_modified.is_not(None),
            excluded.last_modified.is_not(None),
            or_(
                excluded.last_modified > VulnerabilityRecord.last_modified,
                and_(
                    excluded.last_modified == VulnerabilityRecord.last_modified,
                    excluded.last_nvd_retrieved_at >= VulnerabilityRecord.last_nvd_retrieved_at,
                ),
            ),
        ),
        # Stored row has no last_modified: allow real last_modified to populate it,
        # or fall back to observation time when both are missing last_modified.
        and_(
            VulnerabilityRecord.last_modified.is_(None),
            or_(
                excluded.last_modified.is_not(None),
                excluded.last_nvd_retrieved_at >= VulnerabilityRecord.last_nvd_retrieved_at,
            ),
        ),
    )

    upsert_stmt = insert_stmt.on_conflict_do_update(
        index_elements=["cve_id"],
        set_=update_values,
        where=freshness_clause,
    )
    session.execute(upsert_stmt)


def _lock_vulnerability_row(session: Session, cve_id: str) -> None:
    """Acquire a row-level lock on the parent CVE row to serialize KEV updates.

    Assumes PostgreSQL ``READ COMMITTED`` isolation and cooperating writers
    that acquire this same lock before mutating ``kev_records`` for ``cve_id``.
    """
    lock_stmt = (
        select(VulnerabilityRecord.cve_id)
        .where(VulnerabilityRecord.cve_id == cve_id)
        .with_for_update()
    )
    session.execute(lock_stmt)


def _get_latest_kev_absence_freshness(
    session: Session,
    cve_id: str,
) -> tuple[datetime | None, datetime] | None:
    """Return ``(catalog_date_released, retrieved_at)`` of the newest KEV absence."""
    stmt = (
        select(IntelligenceSnapshot.response_data)
        .where(
            IntelligenceSnapshot.cve_id == cve_id,
            IntelligenceSnapshot.response_data["kev"]["status"].astext == "success",
            IntelligenceSnapshot.response_data["kev"]["data"]["is_in_kev"].as_boolean().is_(False),
        )
        .order_by(IntelligenceSnapshot.generated_at.desc())
    )
    rows = session.execute(stmt).scalars().all()

    latest: tuple[datetime | None, datetime] | None = None
    for payload in rows:
        if not isinstance(payload, dict):
            continue
        kev_section = payload.get("kev")
        if not isinstance(kev_section, dict):
            continue
        kev_data = kev_section.get("data")
        if not isinstance(kev_data, dict):
            continue
        retrieved_raw = kev_data.get("retrieved_at")
        if retrieved_raw is None:
            continue
        try:
            retrieved_dt = parse_utc_datetime(retrieved_raw)
            catalog_dt = parse_utc_datetime(kev_data.get("catalog_date_released"))
        except ValueError:
            continue
        if retrieved_dt is None:
            continue
        if latest is None or _compare_kev_freshness(
            catalog_dt, retrieved_dt, latest[0], latest[1]
        ) > 0:
            latest = (catalog_dt, retrieved_dt)

    return latest


def _persist_kev(session: Session, intelligence: VulnerabilityIntelligence) -> None:
    """Persist authoritative CISA KEV outcomes without harming data on failures.

    Tie-breaking rule:
        On an exact freshness tie (comparing ``catalog_date_released`` first,
        then ``retrieved_at``), **presence (``is_in_kev=True``) takes
        precedence**. A confirmed absence must be *strictly newer* to delete an
        existing ``kev_records`` row or block an incoming KEV hit.
    """
    if intelligence.kev.status != "success" or intelligence.kev.data is None:
        # Operational failure (timeout, rate_limited, upstream_error): never mutate kev_records.
        return

    kev_lookup = intelligence.kev.data
    kev_retrieved_at = parse_utc_datetime(kev_lookup.retrieved_at)
    if kev_retrieved_at is None:
        raise ValueError("CISA KEV lookup retrieved_at timestamp is required.")
    kev_catalog_released = parse_utc_datetime(kev_lookup.catalog_date_released)

    # Serialize concurrent KEV hits and authoritative absences for this CVE.
    _lock_vulnerability_row(session, intelligence.cve_id)

    if not kev_lookup.is_in_kev:
        # Confirmed catalog absence: delete only if strictly newer under the
        # transitive ordering (known catalog_date_released beats NULL; then
        # compare catalog_date_released; then retrieved_at).
        if kev_catalog_released is not None:
            strictly_newer_clause = or_(
                KevRecord.catalog_date_released.is_(None),
                kev_catalog_released > KevRecord.catalog_date_released,
                and_(
                    KevRecord.catalog_date_released == kev_catalog_released,
                    KevRecord.retrieved_at < kev_retrieved_at,
                ),
            )
        else:
            strictly_newer_clause = and_(
                KevRecord.catalog_date_released.is_(None),
                KevRecord.retrieved_at < kev_retrieved_at,
            )

        delete_stmt = delete(KevRecord).where(
            KevRecord.cve_id == intelligence.cve_id,
            strictly_newer_clause,
        )
        session.execute(delete_stmt)
        return

    if kev_lookup.details is None:
        raise ValueError("CISA KEV lookup with is_in_kev=True must include details.")

    # Block a stale concurrent KEV hit only when a strictly newer authoritative
    # absence is recorded in intelligence_snapshots (presence wins exact ties).
    latest_absence = _get_latest_kev_absence_freshness(session, intelligence.cve_id)
    if latest_absence is not None and _compare_kev_freshness(
        kev_catalog_released, kev_retrieved_at, latest_absence[0], latest_absence[1]
    ) < 0:
        return

    details = kev_lookup.details
    values: dict[str, Any] = {
        "cve_id": intelligence.cve_id,
        "vendor_project": details.vendor_project,
        "product": details.product,
        "vulnerability_name": details.vulnerability_name,
        "date_added": parse_calendar_date(details.date_added),
        "short_description": details.short_description,
        "required_action": details.required_action,
        "due_date": parse_calendar_date(details.due_date),
        "known_ransomware_campaign_use": details.known_ransomware_campaign_use,
        "forensic_triage": details.forensic_triage,
        "notes": details.notes,
        "cwes": list(details.cwes),
        "source": details.source,
        "catalog_version": kev_lookup.catalog_version,
        "catalog_date_released": kev_catalog_released,
        "retrieved_at": kev_retrieved_at,
    }

    insert_stmt = pg_insert(KevRecord).values(**values)
    excluded = insert_stmt.excluded
    update_values = {key: excluded[key] for key in values if key != "cve_id"}

    kev_freshness_clause = or_(
        and_(
            KevRecord.catalog_date_released.is_(None),
            excluded.catalog_date_released.is_not(None),
        ),
        and_(
            KevRecord.catalog_date_released.is_not(None),
            excluded.catalog_date_released.is_not(None),
            or_(
                excluded.catalog_date_released > KevRecord.catalog_date_released,
                and_(
                    excluded.catalog_date_released == KevRecord.catalog_date_released,
                    excluded.retrieved_at >= KevRecord.retrieved_at,
                ),
            ),
        ),
        and_(
            KevRecord.catalog_date_released.is_(None),
            excluded.catalog_date_released.is_(None),
            excluded.retrieved_at >= KevRecord.retrieved_at,
        ),
    )

    upsert_stmt = insert_stmt.on_conflict_do_update(
        index_elements=["cve_id"],
        set_=update_values,
        where=kev_freshness_clause,
    )
    session.execute(upsert_stmt)


def _persist_epss(session: Session, intelligence: VulnerabilityIntelligence) -> None:
    """Persist available FIRST EPSS scores into ``epss_history`` safely."""
    if intelligence.epss.status != "success" or intelligence.epss.data is None:
        return

    epss_lookup = intelligence.epss.data
    if not epss_lookup.has_score:
        # Missing EPSS score is never stored as 0.0.
        return

    if (
        epss_lookup.epss_score is None
        or epss_lookup.percentile is None
        or epss_lookup.score_date is None
    ):
        raise ValueError(
            "EPSS lookup with has_score=True must include score, percentile, and score_date."
        )

    epss_retrieved_at = parse_utc_datetime(epss_lookup.retrieved_at)
    if epss_retrieved_at is None:
        raise ValueError("FIRST EPSS lookup retrieved_at timestamp is required.")

    values: dict[str, Any] = {
        "cve_id": intelligence.cve_id,
        "epss_score": epss_lookup.epss_score,
        "percentile": epss_lookup.percentile,
        "score_date": epss_lookup.score_date,
        "source": epss_lookup.source,
        "retrieved_at": epss_retrieved_at,
    }

    insert_stmt = pg_insert(EPSSHistoryRecord).values(**values)
    excluded = insert_stmt.excluded
    upsert_stmt = insert_stmt.on_conflict_do_update(
        constraint="uq_epss_history_cve_id_score_date",
        set_={
            "epss_score": excluded.epss_score,
            "percentile": excluded.percentile,
            "source": excluded.source,
            "retrieved_at": excluded.retrieved_at,
        },
        where=excluded.retrieved_at >= EPSSHistoryRecord.retrieved_at,
    )
    session.execute(upsert_stmt)


_UNAVAILABLE_SQLSTATES = frozenset({"57P01", "57P02", "57P03"})


def _is_database_unavailable_error(exc: SQLAlchemyError) -> bool:
    """Return True only for genuine connectivity, invalidation, or pool-timeout errors.

    Does not blindly classify every ``OperationalError`` as unavailable (for
    example, deadlocks, serialization failures, or query-level errors remain
    generic ``PersistenceError`` values).
    """
    if isinstance(exc, (SQLAlchemyTimeoutError, InterfaceError)):
        return True

    if isinstance(exc, OperationalError):
        if getattr(exc, "connection_invalidated", False):
            return True
        sqlstate = getattr(exc.orig, "sqlstate", None)
        if isinstance(sqlstate, str) and (
            sqlstate.startswith("08") or sqlstate in _UNAVAILABLE_SQLSTATES
        ):
            return True

    return False


def _safe_rollback(session: Session, cve_id: str) -> None:
    """Roll back the current transaction without leaking rollback exception details."""
    try:
        session.rollback()
    except Exception as rollback_exc:
        logger.warning(
            "Rollback failed after persistence error for %s (%s).",
            cve_id,
            type(rollback_exc).__name__,
        )


class IntelligencePersistenceService:
    """Persists validated ``VulnerabilityIntelligence`` payloads to PostgreSQL.

    Transaction ownership contract:
        Callers must pass a dedicated, clean ``Session`` with no active
        transaction (``session.in_transaction() is False``) and no pending
        changes (``session.new``, ``session.dirty``, ``session.deleted`` all
        empty). Unsuitable sessions are rejected before any writes without
        committing or rolling back caller-owned work.

        For a clean session, ``persist_intelligence()`` executes all related
        operations inside a single atomic transaction, commits once on success,
        rolls back on error, and does **not** close the caller's ``Session``.
    """

    def persist_intelligence(
        self,
        session: Session,
        intelligence: VulnerabilityIntelligence,
    ) -> IntelligenceSnapshot:
        """Persist a combined intelligence response atomically.

        Raises ``PersistenceError`` with a safe message if the session is not
        clean, timestamp/date validation fails, or any database operation fails.
        """
        _ensure_clean_session(session)

        try:
            generated_at = parse_utc_datetime(intelligence.generated_at)
            if generated_at is None:
                raise ValueError("Intelligence generated_at timestamp is required.")

            _upsert_vulnerability(session, intelligence, generated_at)
            _persist_kev(session, intelligence)
            _persist_epss(session, intelligence)

            snapshot = IntelligenceSnapshot(
                cve_id=intelligence.cve_id,
                generated_at=generated_at,
                overall_status=intelligence.status,
                response_data=intelligence.model_dump(mode="json"),
            )
            session.add(snapshot)
            session.flush()
            session.commit()
            return snapshot
        except (SQLAlchemyError, ValueError) as exc:
            _safe_rollback(session, intelligence.cve_id)
            if isinstance(exc, SQLAlchemyError) and _is_database_unavailable_error(exc):
                logger.warning(
                    "Database unavailable while persisting intelligence snapshot for %s (%s).",
                    intelligence.cve_id,
                    type(exc).__name__,
                )
                raise DatabaseUnavailableError(
                    "Failed to persist vulnerability intelligence data: database is temporarily unavailable."
                ) from None
            logger.warning(
                "Failed to persist intelligence snapshot for %s (%s).",
                intelligence.cve_id,
                type(exc).__name__,
            )
            raise PersistenceError(
                "Failed to persist vulnerability intelligence data."
            ) from None


def persist_intelligence(
    session: Session,
    intelligence: VulnerabilityIntelligence,
) -> IntelligenceSnapshot:
    """Convenience wrapper around ``IntelligencePersistenceService.persist_intelligence``."""
    return IntelligencePersistenceService().persist_intelligence(session, intelligence)
