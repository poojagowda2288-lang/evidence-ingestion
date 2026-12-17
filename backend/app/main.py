"""Main FastAPI entry point for the Corporate Espionage Forensic System."""

from __future__ import annotations

import uvicorn
from fastapi import FastAPI

from app.api.ingest import router as ingest_router

app = FastAPI(
    title="Corporate Espionage Forensic System",
    version="1.0.0",
    description=(
        "Modular Digital Forensic Investigation System — Checkpoint 1: "
        "Evidence Ingestion & Integrity Layer. Provides SHA-256 hashing, "
        "read-only evidence preservation, manifest auditing, and normalized "
        "event extraction for email and authentication logs."
    ),
    docs_url="/docs",
    redoc_url="/redoc",
)

app.include_router(ingest_router)


@app.get("/health", tags=["Health"])
def health_check() -> dict[str, str]:
    """Return service health metadata."""
    return {
        "status": "healthy",
        "service": "Corporate Espionage Forensic System",
        "version": "1.0.0",
    }


if __name__ == "__main__":
    uvicorn.run("app.main:app", host="127.0.0.1", port=8000, reload=True)
