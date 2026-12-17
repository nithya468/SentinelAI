# SentinelAI

SentinelAI is an AI-powered cybersecurity intelligence and automation platform.

This repository currently implements **Phase 1: Basic Backend Foundation**, providing a minimal FastAPI service and automated endpoint tests.

## Project Structure

```text
.
├── backend/
│   ├── __init__.py      # Marks backend as a Python package
│   └── main.py          # FastAPI app instance and Phase 1 routes
├── tests/
│   ├── __init__.py      # Marks tests as a Python package
│   └── test_main.py     # Pytest suite using FastAPI TestClient
├── .env.example         # Template for future environment variables
├── .gitignore           # Excludes .venv, .env, caches, and credentials
├── README.md            # Project documentation
└── requirements.txt     # Pinned Python dependencies
```

## Prerequisites

- Python 3.14+
- PowerShell (Windows)

## Installation

1. Activate the existing virtual environment in PowerShell:

   ```powershell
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

## Running the Backend

Start the FastAPI development server with Uvicorn (with the virtual environment activated):

```powershell
uvicorn backend.main:app --reload
```

Or run it directly without activating the environment:

```powershell
.\.venv\Scripts\python.exe -m uvicorn backend.main:app --reload
```

Once running, the API is available at:

- Root endpoint: `http://127.0.0.1:8000/`
- Health check: `http://127.0.0.1:8000/health`
- Interactive Swagger docs: `http://127.0.0.1:8000/docs`

### Available Endpoints (Phase 1)

| Method | Path | Response |
| --- | --- | --- |
| `GET` | `/` | `{"message": "Welcome to SentinelAI"}` |
| `GET` | `/health` | `{"status": "healthy"}` |

## Running Tests

Run the automated test suite with Pytest (with the virtual environment activated):

```powershell
pytest
```

Or run it directly using the virtual environment's Python:

```powershell
.\.venv\Scripts\python.exe -m pytest
```
