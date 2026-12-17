"""Automated tests for SentinelAI Phase 1 API endpoints."""

from fastapi.testclient import TestClient

from backend.main import app

client = TestClient(app)


def test_read_root() -> None:
    """Verify GET / returns status 200 and the expected welcome payload."""
    response = client.get("/")

    assert response.status_code == 200
    assert response.json() == {"message": "Welcome to SentinelAI"}


def test_health_check() -> None:
    """Verify GET /health returns status 200 and a healthy status payload."""
    response = client.get("/health")

    assert response.status_code == 200
    assert response.json() == {"status": "healthy"}
