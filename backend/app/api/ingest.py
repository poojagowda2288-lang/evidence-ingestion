"""FastAPI router for the Evidence Ingestion & Integrity Layer."""

from __future__ import annotations

from functools import lru_cache
from typing import List, Optional

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile, status
from pydantic import BaseModel

from app.ingest.manifest import EvidenceManifestEntry, VerificationResponse
from app.ingest.parser import MalformedEvidenceError, UnsupportedFormatError
from app.ingest.schema import Event
from app.ingest.service import (
    EmptyEvidenceError,
    EvidenceTooLargeError,
    IngestionResult,
    IngestionService,
    IntegrityVerificationError,
    create_default_service,
)
from app.ingest.storage import EvidenceNotFoundError, UnsafeFilenameError

router = APIRouter(prefix="/api/ingest", tags=["Evidence Ingestion"])


class EvidenceListResponse(BaseModel):
    """Response wrapper for listing stored evidence metadata."""

    total: int
    evidence: List[EvidenceManifestEntry]


class EventListResponse(BaseModel):
    """Response wrapper for listing normalized forensic events."""

    total: int
    events: List[Event]


@lru_cache(maxsize=1)
def get_ingestion_service() -> IngestionService:
    """Provide the shared IngestionService instance (overridable in tests)."""
    return create_default_service()


@router.post(
    "/upload",
    response_model=IngestionResult,
    status_code=status.HTTP_201_CREATED,
    summary="Upload and ingest digital evidence",
    description=(
        "Accepts .eml, .csv, or .json digital evidence, computes its SHA-256 digest, "
        "stores an unchanged read-only copy, verifies the stored copy, logs metadata "
        "to the JSON manifest, and outputs normalized Event records."
    ),
)
async def upload_evidence(
    file: UploadFile = File(..., description="Evidence file (.eml, .csv, or .json)"),
    service: IngestionService = Depends(get_ingestion_service),
) -> IngestionResult:
    """Ingest an uploaded multipart evidence file."""
    if not file.filename:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded file must include a valid filename.",
        )

    try:
        return service.ingest_upload(filename=file.filename, content=file.file)
    except UnsafeFilenameError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unsafe filename rejected: {exc}",
        ) from exc
    except EmptyEvidenceError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc
    except UnsupportedFormatError as exc:
        raise HTTPException(
            status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            detail=str(exc),
        ) from exc
    except EvidenceTooLargeError as exc:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail=str(exc),
        ) from exc
    except MalformedEvidenceError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Malformed evidence content: {exc}",
        ) from exc
    except IntegrityVerificationError as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=str(exc),
        ) from exc
    finally:
        await file.close()


@router.get(
    "/evidence",
    response_model=EvidenceListResponse,
    status_code=status.HTTP_200_OK,
    summary="List all ingested evidence metadata",
)
def list_all_evidence(
    service: IngestionService = Depends(get_ingestion_service),
) -> EvidenceListResponse:
    """Return metadata for all ingested evidence items from the manifest."""
    items = service.list_evidence()
    return EvidenceListResponse(total=len(items), evidence=items)


@router.get(
    "/evidence/{evidence_id}",
    response_model=EvidenceManifestEntry,
    status_code=status.HTTP_200_OK,
    summary="Get metadata for one evidence item",
)
def get_evidence_by_id(
    evidence_id: str,
    service: IngestionService = Depends(get_ingestion_service),
) -> EvidenceManifestEntry:
    """Return manifest metadata for a single evidence item."""
    try:
        return service.get_evidence(evidence_id)
    except EvidenceNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc


@router.get(
    "/verify/{evidence_id}",
    response_model=VerificationResponse,
    status_code=status.HTTP_200_OK,
    summary="Verify stored evidence SHA-256 integrity",
)
def verify_evidence_integrity(
    evidence_id: str,
    service: IngestionService = Depends(get_ingestion_service),
) -> VerificationResponse:
    """Recalculate SHA-256 of the stored evidence file and compare with manifest."""
    try:
        return service.verify_evidence(evidence_id)
    except EvidenceNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc


@router.get(
    "/events",
    response_model=EventListResponse,
    status_code=status.HTTP_200_OK,
    summary="Retrieve normalized forensic events",
)
def list_normalized_events(
    evidence_id: Optional[str] = Query(
        default=None, description="Optional filter by source evidence_id"
    ),
    source_type: Optional[str] = Query(
        default=None, description="Optional filter by source_type (email, auth_log, etc.)"
    ),
    service: IngestionService = Depends(get_ingestion_service),
) -> EventListResponse:
    """Return normalized Event objects generated from ingested evidence."""
    events = service.list_events(evidence_id=evidence_id, source_type=source_type)
    return EventListResponse(total=len(events), events=events)
