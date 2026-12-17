"""End-to-end Evidence Ingestion & Integrity workflow orchestration."""

from __future__ import annotations

import os
import stat
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import BinaryIO, List, Optional, Union

from pydantic import BaseModel, Field

from app.ingest.hasher import calculate_sha256_bytes, verify_file_hash
from app.ingest.manifest import (
    DEFAULT_EVENTS_PATH,
    DEFAULT_MANIFEST_PATH,
    EvidenceManifest,
    EvidenceManifestEntry,
    EventStore,
    VerificationResponse,
)
from app.ingest.parser import (
    MalformedEvidenceError,
    UnsupportedFormatError,
    is_supported_extension,
    parse_evidence_file,
)
from app.ingest.schema import Event
from app.ingest.storage import (
    DEFAULT_EVIDENCE_DIR,
    EvidenceNotFoundError,
    UnsafeFilenameError,
    store_evidence,
    validate_filename,
)

DEFAULT_MAX_UPLOAD_BYTES = 50 * 1024 * 1024  # 50 MiB safety limit


class IngestionError(Exception):
    """Base error for ingestion workflow failures."""


class EmptyEvidenceError(IngestionError):
    """Raised when an uploaded file has zero bytes."""


class EvidenceTooLargeError(IngestionError):
    """Raised when an uploaded file exceeds the configured size limit."""


class IntegrityVerificationError(IngestionError):
    """Raised when a stored evidence file fails immediate post-write hash verification."""


class IngestionResult(BaseModel):
    """Structured result returned after successful evidence ingestion."""

    status: str = "ingested"
    evidence: EvidenceManifestEntry
    is_duplicate_content: bool = False
    duplicate_of_evidence_ids: List[str] = Field(default_factory=list)
    records_parsed: int = 0
    records_failed: int = 0
    warnings: List[str] = Field(default_factory=list)
    events: List[Event] = Field(default_factory=list)


def _rollback_uncommitted_file(path: Path) -> None:
    """Remove a temporary stored file only when ingestion fails before manifest commit."""
    try:
        if path.exists():
            os.chmod(path, stat.S_IWUSR | stat.S_IRUSR)
            path.unlink()
    except OSError:
        pass


class IngestionService:
    """Coordinates hashing, read-only storage, manifest tracking, and parsing."""

    def __init__(
        self,
        evidence_dir: Path = DEFAULT_EVIDENCE_DIR,
        manifest_path: Path = DEFAULT_MANIFEST_PATH,
        events_path: Path = DEFAULT_EVENTS_PATH,
        max_upload_bytes: int = DEFAULT_MAX_UPLOAD_BYTES,
    ) -> None:
        self.evidence_dir = Path(evidence_dir)
        self.manifest = EvidenceManifest(
            manifest_path=manifest_path,
            evidence_dir=self.evidence_dir,
        )
        self.event_store = EventStore(events_path=events_path)
        self.max_upload_bytes = max_upload_bytes

    def _read_upload_safely(
        self, content: Union[bytes, bytearray, BinaryIO]
    ) -> bytes:
        """Read uploaded bytes safely while enforcing size bounds."""
        if isinstance(content, (bytes, bytearray)):
            raw_bytes = bytes(content)
            if len(raw_bytes) > self.max_upload_bytes:
                raise EvidenceTooLargeError(
                    f"Evidence exceeds maximum allowed size of {self.max_upload_bytes} bytes."
                )
            return raw_bytes

        chunks: List[bytes] = []
        total_read = 0
        chunk_size = 65536
        while True:
            chunk = content.read(chunk_size)
            if not chunk:
                break
            total_read += len(chunk)
            if total_read > self.max_upload_bytes:
                raise EvidenceTooLargeError(
                    f"Evidence exceeds maximum allowed size of {self.max_upload_bytes} bytes."
                )
            chunks.append(chunk)
        return b"".join(chunks)

    def ingest_upload(
        self,
        filename: str,
        content: Union[bytes, bytearray, BinaryIO],
    ) -> IngestionResult:
        """Execute the full 11-step evidence ingestion and integrity workflow."""
        # 1 & 2. Receive upload and validate filename + supported extension
        validated_name = validate_filename(filename)
        if not is_supported_extension(validated_name):
            ext = Path(validated_name).suffix.lower() or "none"
            raise UnsupportedFormatError(
                f"Unsupported file extension '{ext}'. Supported types: .csv, .eml, .json"
            )

        # 3. Read uploaded content safely
        raw_bytes = self._read_upload_safely(content)
        if not raw_bytes:
            raise EmptyEvidenceError("Uploaded evidence file is empty (0 bytes).")

        # 4. Calculate original SHA-256 hash
        original_hash = calculate_sha256_bytes(raw_bytes)
        existing_matches = self.manifest.find_by_hash(original_hash)
        evidence_id = str(uuid.uuid4())

        # 5 & 6. Store unchanged original copy with unique filename & read-only permissions
        stored = store_evidence(
            content=raw_bytes,
            original_filename=validated_name,
            evidence_dir=self.evidence_dir,
            evidence_id=evidence_id,
        )

        # 7. Independently verify stored copy against original SHA-256 hash
        verification = verify_file_hash(stored.stored_path, original_hash)
        if not verification.verified:
            _rollback_uncommitted_file(stored.stored_path)
            raise IntegrityVerificationError(
                "Stored evidence copy failed SHA-256 verification against original upload."
            )

        # 9 & 10. Parse supported evidence and convert records to normalized Event objects
        try:
            parse_result = parse_evidence_file(
                stored.stored_path,
                original_filename=stored.original_filename,
                evidence_id=stored.evidence_id,
            )
        except (UnsupportedFormatError, MalformedEvidenceError):
            _rollback_uncommitted_file(stored.stored_path)
            raise

        # 8. Record verified metadata in the JSON evidence manifest
        upload_ts = datetime.now(timezone.utc).isoformat()
        manifest_entry = EvidenceManifestEntry(
            evidence_id=stored.evidence_id,
            original_filename=stored.original_filename,
            stored_filename=stored.stored_filename,
            sha256_hash=original_hash,
            file_size=stored.file_size,
            upload_timestamp=upload_ts,
            source_type=parse_result.source_type,
            storage_location=stored.relative_location,
            integrity_status="verified",
            event_count=len(parse_result.events),
            last_verified_at=upload_ts,
        )
        self.manifest.add_entry(manifest_entry)

        # Persist parsed events separately from raw evidence
        self.event_store.append_events(parse_result.events)

        # 11. Return structured ingestion result
        return IngestionResult(
            status="ingested",
            evidence=manifest_entry,
            is_duplicate_content=bool(existing_matches),
            duplicate_of_evidence_ids=[m.evidence_id for m in existing_matches],
            records_parsed=parse_result.records_parsed,
            records_failed=parse_result.records_failed,
            warnings=parse_result.warnings,
            events=parse_result.events,
        )

    def list_evidence(self) -> List[EvidenceManifestEntry]:
        """Return metadata for all ingested evidence items."""
        return self.manifest.list_entries()

    def get_evidence(self, evidence_id: str) -> EvidenceManifestEntry:
        """Return metadata for one evidence item or raise EvidenceNotFoundError."""
        entry = self.manifest.get_entry(evidence_id)
        if entry is None:
            raise EvidenceNotFoundError(
                f"Evidence ID '{evidence_id}' was not found."
            )
        return entry

    def verify_evidence(self, evidence_id: str) -> VerificationResponse:
        """Recalculate and verify the SHA-256 hash of a stored evidence file."""
        return self.manifest.verify_evidence(evidence_id)

    def list_events(
        self,
        evidence_id: Optional[str] = None,
        source_type: Optional[str] = None,
    ) -> List[Event]:
        """Return normalized events, optionally filtered by evidence_id or source_type."""
        return self.event_store.list_events(
            evidence_id=evidence_id,
            source_type=source_type,
        )


def create_default_service() -> IngestionService:
    """Factory creating an IngestionService configured with default backend paths."""
    return IngestionService()
