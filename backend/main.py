"""SentinelAI backend application entry point."""

from fastapi import FastAPI

app = FastAPI(
    title="SentinelAI",
    description="AI-powered cybersecurity intelligence and automation platform.",
    version="0.1.0",
)


@app.get("/")
def read_root() -> dict[str, str]:
    """Return a welcome message for the API root endpoint."""
    return {"message": "Welcome to SentinelAI"}


@app.get("/health")
def health_check() -> dict[str, str]:
    """Return the current health status of the backend service."""
    return {"status": "healthy"}
