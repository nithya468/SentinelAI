# SentinelAI

SentinelAI is an AI-powered cybersecurity intelligence and automation platform.

This repository currently implements **Phase 1 (Basic Backend Foundation)**, **Phase 2A (NIST NVD API Integration)**, **Phase 2B (CISA KEV Integration)**, **Phase 2C (FIRST EPSS API Integration)**, and **Phase 2D (Combined Vulnerability Intelligence)**, providing a FastAPI backend that retrieves and combines normalized CVE metadata from NIST NVD, known exploitation status from CISA KEV, and exploitation probability scores from FIRST EPSS.

## Project Structure

```text
.
├── backend/
│   ├── __init__.py              # Marks backend as a Python package
│   ├── main.py                  # FastAPI app instance and HTTP routes
│   ├── models/
│   │   ├── __init__.py          # Exports Pydantic models
│   │   ├── epss.py              # Typed FIRST EPSS record and lookup models
│   │   ├── intelligence.py      # Unified multi-source intelligence response models
│   │   ├── kev.py               # Typed CISA KEV record and lookup models
│   │   └── vulnerability.py     # Typed Vulnerability, CVSS, CPE, and NVD KEV models
│   └── services/
│       ├── __init__.py          # Exports NVD, CISA, EPSS & Intelligence services
│       ├── cisa.py              # Reusable CISA KEV catalog client with TTL caching
│       ├── epss.py              # Reusable FIRST EPSS client with LRU cache & pacing
│       ├── intelligence.py      # Concurrent multi-source orchestration service
│       └── nvd.py               # Reusable NVD API v2.0 client with caching & pacing
├── tests/
│   ├── __init__.py              # Marks tests as a Python package
│   ├── test_main.py             # Phase 1 endpoint tests (/ and /health)
│   ├── test_nvd.py              # Mocked Phase 2A NVD client and endpoint tests
│   ├── test_cisa.py             # Mocked Phase 2B CISA KEV client and endpoint tests
│   ├── test_epss.py             # Mocked Phase 2C FIRST EPSS client and endpoint tests
│   └── test_intelligence.py     # Mocked Phase 2D combined intelligence tests
├── .env.example                 # Environment variable template (optional NVD_API_KEY)
├── .gitignore                   # Excludes .venv, .env, caches, and credentials
├── README.md                    # Project documentation
└── requirements.txt             # Pinned Python dependencies
```

## Prerequisites

- Python 3.14+
- PowerShell (Windows)

## Installation & Configuration

1. Activate the existing virtual environment in PowerShell:

   ```powershell
   .\.venv\Scripts\Activate.ps1
   ```

   If PowerShell blocks script execution (`Activate.ps1 cannot be loaded because running scripts is disabled on this system`), allow scripts for the current terminal session only and re-run activation:

   ```powershell
   Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope Process
   .\.venv\Scripts\Activate.ps1
   ```

   If you are setting up the project from scratch on a new machine, create the virtual environment first:

   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```

2. Install dependencies from `requirements.txt`:

   ```powershell
   pip install -r requirements.txt
   ```

3. *(Optional)* Configure a free NVD API key:

   SentinelAI works out of the box **without** any API key for NVD, CISA KEV, and FIRST EPSS (neither CISA KEV nor FIRST EPSS uses an API key). If you want higher NVD rate limits, request a free API key from NIST NVD, copy `.env.example` to `.env`, and set `NVD_API_KEY`:

   ```powershell
   Copy-Item .env.example .env
   ```

   Then add your key in `.env` (`NVD_API_KEY=your_key_here`). Never commit `.env` to Git.

## Running the Backend

Start the FastAPI development server with Uvicorn (with `.venv` activated):

```powershell
uvicorn backend.main:app --reload
```

Or run it directly without activating `.venv`:

```powershell
.\.venv\Scripts\python.exe -m uvicorn backend.main:app --reload
```

Once running, the API is available at:

- Root endpoint: `http://127.0.0.1:8000/`
- Health check: `http://127.0.0.1:8000/health`
- NVD CVE lookup: `http://127.0.0.1:8000/vulnerabilities/CVE-2021-44228`
- CISA KEV lookup: `http://127.0.0.1:8000/kev/CVE-2021-44228`
- FIRST EPSS lookup: `http://127.0.0.1:8000/epss/CVE-2021-44228`
- Combined intelligence lookup: `http://127.0.0.1:8000/intelligence/CVE-2021-44228`
- Interactive Swagger docs: `http://127.0.0.1:8000/docs`

### Available Endpoints

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/` | Returns `{"message": "Welcome to SentinelAI"}` |
| `GET` | `/health` | Returns `{"status": "healthy"}` |
| `GET` | `/vulnerabilities/{cve_id}` | Fetches and normalizes a single CVE from NIST NVD |
| `GET` | `/kev/{cve_id}` | Checks whether a CVE is listed in the CISA KEV catalog |
| `GET` | `/epss/{cve_id}` | Retrieves the EPSS probability and percentile from FIRST |
| `GET` | `/intelligence/{cve_id}` | Combines NVD, CISA KEV, and FIRST EPSS intelligence concurrently (read-only; no database writes) |
| `POST` | `/intelligence/{cve_id}/refresh` | Retrieves combined intelligence and persists it atomically to PostgreSQL |

> **Note on `POST /intelligence/{cve_id}/refresh`:**
> - **Cache behavior:** This endpoint reuses SentinelAI's existing `IntelligenceService` caches and rate-limiting rules; it does **not** necessarily bypass upstream in-memory caches.
> - **Development-only write endpoint:** Authentication, authorization, and API-level rate limiting are **required** before exposing this write endpoint publicly.
> - **Response model (`IntelligenceRefreshResponse`):** Returns `cve_id`, `status`, `persisted` (`true` only after commit succeeds), `snapshot_id`, and the full `intelligence` payload. When all upstream sources are unavailable but persistence succeeds, it returns HTTP `503` with `persisted: true` and the saved `snapshot_id`.
> - **Database errors:** Returns HTTP `503` when `DATABASE_URL` is missing/invalid or PostgreSQL is unreachable, and HTTP `500` with a safe generic message for other persistence errors (never exposing credentials or SQL parameters).

### Example Request: NVD (`GET /vulnerabilities/{cve_id}`)

In PowerShell:

```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:8000/vulnerabilities/CVE-2021-44228"
```

**Illustrative Example Response (truncated for readability):**

```json
{
  "cve_id": "CVE-2021-44228",
  "description": "Apache Log4j2 2.0-beta9 through 2.15.0 (excluding 2.12.2, 2.12.3, and 2.3.1) JNDI features...",
  "published": "2021-12-10T10:15:09.143",
  "last_modified": "2024-11-21T06:33:05.787",
  "vuln_status": "Analyzed",
  "cvss_score": 10.0,
  "cvss_severity": "CRITICAL",
  "cvss_version": "3.1",
  "source": "NIST NVD",
  "source_identifier": "security@apache.org",
  "affected_products": [
    {
      "criteria": "cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*",
      "vulnerable": true,
      "match_criteria_id": "example-match-criteria-id",
      "version_start_including": "2.0",
      "version_start_excluding": null,
      "version_end_including": null,
      "version_end_excluding": "2.15.0"
    }
  ],
  "configurations": [],
  "references": [
    "https://logging.apache.org/log4j/2.x/security.html"
  ],
  "cisa_kev": {
    "exploit_add": "2021-12-10",
    "action_due": "2021-12-24",
    "required_action": "Apply updates per vendor instructions.",
    "vulnerability_name": "Apache Log4j2 Remote Code Execution Vulnerability"
  }
}
```

### Example Request: CISA KEV (`GET /kev/{cve_id}`)

In PowerShell:

```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:8000/kev/CVE-2021-44228"
```

**Illustrative Example Response (listed CVE):**

```json
{
  "cve_id": "CVE-2021-44228",
  "is_in_kev": true,
  "source": "CISA KEV",
  "catalog_version": "2024.12.17",
  "catalog_date_released": "2024-12-17T15:00:00.0000Z",
  "retrieved_at": "2026-12-17T18:00:00+00:00",
  "details": {
    "cve_id": "CVE-2021-44228",
    "vendor_project": "Apache",
    "product": "Log4j2",
    "vulnerability_name": "Apache Log4j2 Remote Code Execution Vulnerability",
    "date_added": "2021-12-10",
    "short_description": "Apache Log4j2 contains a remote code execution vulnerability...",
    "required_action": "Apply updates per vendor instructions.",
    "due_date": "2021-12-24",
    "known_ransomware_campaign_use": "Known",
    "forensic_triage": null,
    "notes": "https://logging.apache.org/log4j/2.x/security.html",
    "cwes": ["CWE-502"],
    "source": "CISA KEV"
  }
}
```

**Illustrative Example Response (valid CVE absent from KEV, HTTP 200):**

```json
{
  "cve_id": "CVE-2099-99999",
  "is_in_kev": false,
  "source": "CISA KEV",
  "catalog_version": "2024.12.17",
  "catalog_date_released": "2024-12-17T15:00:00.0000Z",
  "retrieved_at": "2026-12-17T18:00:00+00:00",
  "details": null
}
```

> **Note on CISA Remediation Deadlines & KEV Membership:**
> `due_date` values in the CISA KEV catalog come from CISA Binding Operational Directive (BOD) 22-01 and apply to relevant U.S. federal civilian executive branch agencies — they are **not** automatically legal or compliance deadlines for every SentinelAI user. Additionally, `is_in_kev: false` only means the CVE is not currently listed in the CISA KEV catalog; it does not prove that a vulnerability is safe or has never been exploited. Likewise, `"Unknown"` or `null` in `known_ransomware_campaign_use` does not mean ransomware has not been involved.

### Example Request: FIRST EPSS (`GET /epss/{cve_id}`)

In PowerShell:

```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:8000/epss/CVE-2021-44228"
```

**Illustrative Example Response (score available):**

```json
{
  "cve_id": "CVE-2021-44228",
  "has_score": true,
  "epss_score": 0.99999,
  "percentile": 1.0,
  "score_date": "2026-12-17",
  "source": "FIRST EPSS",
  "retrieved_at": "2026-12-17T18:41:18+00:00"
}
```

**Illustrative Example Response (valid CVE with no EPSS score, HTTP 200):**

```json
{
  "cve_id": "CVE-2099-99999",
  "has_score": false,
  "epss_score": null,
  "percentile": null,
  "score_date": null,
  "source": "FIRST EPSS",
  "retrieved_at": "2026-12-17T18:41:18+00:00"
}
```

> **Interpreting EPSS Scores:**
> - **EPSS Probability (`epss_score`) vs. Percentile (`percentile`):** `epss_score` (0.0 to 1.0) is the estimated probability that the CVE will be exploited in the wild within the **next 30 days**. `percentile` (0.0 to 1.0) ranks how high that probability is compared to all other scored CVEs (for example, `0.95` means the CVE scores higher than 95% of scored CVEs).
> - **Not a Guarantee:** EPSS estimates near-term exploitation probability and does **not** guarantee that exploitation will or will not occur.
> - **Missing Data Is Not Zero Risk:** When `has_score` is `false`, `epss_score`, `percentile`, and `score_date` are `null`. Missing EPSS data never implies a `0.0` exploitation probability.

### Example Request: Combined Intelligence (`GET /intelligence/{cve_id}`)

In PowerShell:

```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:8000/intelligence/CVE-2021-44228"
```

**Illustrative Abbreviated Example Response (`status: "complete"`, HTTP 200, with nested fields omitted for readability):**

```json
{
  "cve_id": "CVE-2021-44228",
  "status": "complete",
  "generated_at": "2026-12-17T18:52:15+00:00",
  "nvd": {
    "source": "NIST NVD",
    "status": "success",
    "data": {
      "cve_id": "CVE-2021-44228",
      "cvss_score": 10.0,
      "cvss_severity": "CRITICAL",
      "cvss_version": "3.1",
      "source": "NIST NVD",
      "source_identifier": "security@apache.org"
    },
    "error": null
  },
  "kev": {
    "source": "CISA KEV",
    "status": "success",
    "data": {
      "cve_id": "CVE-2021-44228",
      "is_in_kev": true,
      "source": "CISA KEV",
      "retrieved_at": "2026-12-17T18:52:14+00:00"
    },
    "error": null
  },
  "epss": {
    "source": "FIRST EPSS",
    "status": "success",
    "data": {
      "cve_id": "CVE-2021-44228",
      "has_score": true,
      "epss_score": 0.99999,
      "percentile": 1.0,
      "score_date": "2026-12-17",
      "source": "FIRST EPSS",
      "retrieved_at": "2026-12-17T18:52:14+00:00"
    },
    "error": null
  }
}
```

**Illustrative Abbreviated Example Response (`status: "partial"`, HTTP 200 when one source fails, with nested fields omitted for readability):**

```json
{
  "cve_id": "CVE-2021-44228",
  "status": "partial",
  "generated_at": "2026-12-17T18:52:15+00:00",
  "nvd": {
    "source": "NIST NVD",
    "status": "success",
    "data": { "cve_id": "CVE-2021-44228", "cvss_score": 10.0 },
    "error": null
  },
  "kev": {
    "source": "CISA KEV",
    "status": "success",
    "data": { "cve_id": "CVE-2021-44228", "is_in_kev": true },
    "error": null
  },
  "epss": {
    "source": "FIRST EPSS",
    "status": "timeout",
    "data": null,
    "error": {
      "code": "timeout",
      "message": "Timed out while querying FIRST EPSS."
    }
  }
}
```

#### Combined Intelligence Statuses & Legitimate Missing Data

- **Concurrent Retrieval:** Each `GET /intelligence/{cve_id}` request uses a bounded `ThreadPoolExecutor(max_workers=3)` scoped to that single aggregation call to query NIST NVD, CISA KEV, and FIRST EPSS concurrently while reusing the shared clients' caches and pacing. This `max_workers=3` limit is per aggregation, not a global application-wide request limit.
- **Source Statuses:**
  - `success`: Source returned a valid result (including legitimate absence results such as `is_in_kev=false` in CISA KEV or `has_score=false` in FIRST EPSS).
  - `not_found`: *(NVD only)* Valid CVE ID format, but no matching record exists in NVD.
  - `timeout`, `rate_limited`, `upstream_error`: Operational failure communicating with or validating data from that source (`data` is `null` and a safe `error` object is returned).
- **Overall Statuses:**
  - `complete`: All three sources returned valid outcomes (`success` or NVD `not_found`). Note that `complete` describes source retrieval completeness, not proof that the CVE exists or that all risk information is available.
  - `partial`: At least one source returned a valid outcome (`success` or NVD `not_found`) and at least one source experienced an operational failure (returns HTTP `200` with available data preserved).
  - `unavailable`: All three sources experienced operational failures (returns HTTP `503 Service Unavailable` with the structured `VulnerabilityIntelligence` payload).
- **Unavailable Sources Are Never Negative Risk Findings:** An unavailable CISA KEV or FIRST EPSS source (`timeout`, `rate_limited`, `upstream_error`) never produces `is_in_kev=false` or a `0.0` EPSS score.

### Error Responses

| Status Code | Cause |
| --- | --- |
| `400 Bad Request` | Invalid CVE ID format (expected `CVE-YYYY-NNNN`) |
| `404 Not Found` | *(NVD endpoint only)* Valid CVE ID format, but no matching record exists in NVD |
| `429 Too Many Requests` | *(Single-source endpoints)* Upstream NVD, CISA KEV, or FIRST EPSS rate limit exceeded |
| `502 Bad Gateway` | *(Single-source endpoints)* Network error, unexpected upstream HTTP status, or malformed payload |
| `503 Service Unavailable` | *(Intelligence endpoint only)* All three upstream intelligence sources experienced operational failures |
| `504 Gateway Timeout` | *(Single-source endpoints)* Upstream NVD, CISA KEV, or FIRST EPSS request timed out |

## Caching & Rate-Limit Behavior

- **NVD Bounded LRU Cache & Pacing:** Up to 128 normalized CVE records are cached in memory per process with a 1-hour (`3600s`) TTL. Failed, mismatched, or malformed responses are never cached. Outbound NVD requests are paced by `6.0` seconds when `NVD_API_KEY` is unset (matching NVD's 5 requests / 30 seconds public limit) and `0.6` seconds when `NVD_API_KEY` is set (matching NVD's 50 requests / 30 seconds keyed limit).
- **CISA KEV Catalog TTL Cache:** The full CISA KEV catalog is downloaded, validated (`count` consistency, non-empty catalog, unique CVE IDs, typed entries), indexed by normalized CVE ID for fast lookups, and cached in memory with a 1-hour (`3600s`) TTL. A thread lock prevents redundant simultaneous downloads across concurrent requests, returned records are deep-copied to prevent cache mutation, and failed or malformed refreshes never overwrite a valid cached catalog. Once the cache TTL expires, if a refresh fails, SentinelAI raises an upstream error (`429`/`502`/`504`) rather than silently serving expired cached data or returning a false `is_in_kev=false` result.
- **FIRST EPSS Bounded LRU Cache & Pacing:** Up to 128 EPSS lookup results are cached in memory per process with a 1-hour (`3600s`) TTL. Per-CVE in-flight locking rechecks the cache after acquiring the lock so concurrent cache-miss requests for the same CVE do not trigger redundant simultaneous outbound requests while preserving request pacing. Returned results are deep-copied to prevent cache mutation, failed or malformed responses are never cached, expired entries are never served silently when a refresh fails, and outbound requests use conservative pacing (`1.0s` spacing by default) with no aggressive retries.

## Database & Migration Security (PostgreSQL / Supabase)

SentinelAI accesses PostgreSQL exclusively through its FastAPI backend — direct frontend/client access via Supabase's PostgREST roles is not used.

- **Application tables & sequences (`67188f8b7a53`):** The initial Alembic migration enables Row Level Security (RLS) with no permissive policies on `public.vulnerabilities`, `public.kev_records`, `public.epss_history`, and `public.intelligence_snapshots`, and revokes privileges on those tables and their auto-incrementing sequences (`epss_history_id_seq`, `intelligence_snapshots_id_seq`) from `PUBLIC` and (when present) Supabase's `anon` and `authenticated` roles.
- **Migration tracking table (`b6b744194e75`):** Because Alembic creates `public.alembic_version` automatically outside the migration's table definitions, Supabase's default schema grants can initially expose it to `anon` and `authenticated`. A dedicated follow-up revision (`b6b744194e75`, revising `67188f8b7a53`) idempotently enables RLS on `public.alembic_version` and revokes all privileges from `PUBLIC`, `anon`, and `authenticated` (checking `pg_roles` first so the migration stays compatible with non-Supabase PostgreSQL). The database owner retains full access to manage migrations.
- **Downgrade safety:** Downgrading `b6b744194e75` is intentionally a no-op so it never re-enables insecure client privileges or disables RLS on `public.alembic_version`.

## Running Tests

All automated tests use mocked HTTP responses and do **not** make live external network calls.

Run the complete test suite using the existing virtual environment:

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

## Limitations (Phase 2A–2D)

- **Single-CVE Lookup Only:** Endpoints query one CVE ID at a time (`GET /vulnerabilities/{cve_id}`, `GET /kev/{cve_id}`, `GET /epss/{cve_id}`, and `GET /intelligence/{cve_id}`); bulk fetching and keyword search are not implemented yet.
- **Per-Process In-Memory Caching & Concurrency:** NVD, CISA KEV, and FIRST EPSS caches live in process memory and reset on restart. The `ThreadPoolExecutor(max_workers=3)` in `IntelligenceService` bounds concurrency per aggregation request rather than across the entire application.
- **No Risk Scoring or AI Analysis Yet:** Phase 2D combines normalized facts from all three sources without computing composite risk scores or AI-generated remediation guidance.
- **Scope:** PostgreSQL/Supabase persistence, RAG, embeddings, LLMs, frontend UI, n8n workflows, Docker, and deployment are out of scope for Phase 2A–2D.

## Data Source Attribution

- **NIST NVD:** Vulnerability metadata is retrieved from the **NIST National Vulnerability Database (NVD) API v2.0** (`https://services.nvd.nist.gov/rest/json/cves/2.0`).
  This product uses data from the NVD API but is not endorsed or certified by the NVD.
- **CISA KEV:** Known Exploited Vulnerabilities data is retrieved from the public **CISA Known Exploited Vulnerabilities Catalog** (`https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`).
- **FIRST EPSS:** Exploit Prediction Scoring System data is retrieved from the public **FIRST EPSS API** (`https://api.first.org/data/v1/epss`).
