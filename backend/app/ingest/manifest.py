"""JSON evidence manifest manager and separate parsed event store."""

from __future__ import annotations

import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

from pydantic import BaseModel, Field

from app.ingest.hasher import verify_file_hash
from app.ingest.schema import Event
from app.ingest.storage import (
    DEFAULT_EVIDENCE_DIR,
    EvidenceNotFoundError,
    get_evidence_path,
)

DEFAULT_MANIFEST_PATH = Path(__file__).resolve().parents[2] / "evidence_manifest.json"
DEFAULT_EVENTS_PATH = Path(__file__).resolve().parents[2] / "parsed_events.json"


class DuplicateManifestEntryError(ValueError):
    """Raised when attempting to overwrite an existing evidence_id in the manifest."""


class VerificationRecord(BaseModel):
    """Audit record for a single SHA-256 integrity verification check."""

    checked_at: str
    verified: bool
    integrity_status: str
    expected_hash: str
    actual_hash: str
    details: Optional[str] = None


class EvidenceManifestEntry(BaseModel):
    """Metadata record stored in the JSON evidence manifest."""

    evidence_id: str
    original_filename: str
    stored_filename: str
    sha256_hash: str
    file_size: int
    upload_timestamp: str
    source_type: str
    storage_location: str
    integrity_status: str = "verified"
    event_count: int = 0
    last_verified_at: Optional[str] = None
    verification_history: List[VerificationRecord] = Field(default_factory=list)


class VerificationResponse(BaseModel):
    """Public response returned by independent hash verification."""

    evidence_id: str
    original_filename: str
    stored_filename: str
    verified: bool
    integrity_status: str
    expected_hash: str
    actual_hash: str
    checked_at: str
    details: Optional[str] = None


def _atomic_write_json(path: Path, payload: object) -> None:
    """Atomically write JSON to disk using a temporary file and os.replace."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_suffix(path.suffix + ".tmp")
    serialized = json.dumps(payload, indent=2, ensure_ascii=False)
    with tmp_path.open("w", encoding="utf-8") as handle:
        handle.write(serialized)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp_path, path)


class EvidenceManifest:
    """Thread-safe JSON manifest tracking ingested evidence and integrity checks."""

    def __init__(
        self,
        manifest_path: Path = DEFAULT_MANIFEST_PATH,
        evidence_dir: Path = DEFAULT_EVIDENCE_DIR,
    ) -> None:
        self.manifest_path = Path(manifest_path)
        self.evidence_dir = Path(evidence_dir)
        self._lock = threading.Lock()
        self._ensure_initialized()

    def _ensure_initialized(self) -> None:
        if not self.manifest_path.exists():
            _atomic_write_json(self.manifest_path, {"evidence": []})

    def _load_entries(self) -> List[EvidenceManifestEntry]:
        if not self.manifest_path.exists():
            return []
        raw = self.manifest_path.read_text(encoding="utf-8")
        if not raw.strip():
            return []
        data = json.loads(raw)
        items = data.get("evidence", []) if isinstance(data, dict) else []
        return [EvidenceManifestEntry.model_validate(item) for item in items]

    def _save_entries(self, entries: List[EvidenceManifestEntry]) -> None:
        payload = {"evidence": [entry.model_dump() for entry in entries]}
        _atomic_write_json(self.manifest_path, payload)

    def add_entry(self, entry: EvidenceManifestEntry) -> EvidenceManifestEntry:
        """Append a new manifest entry without ever replacing existing entries."""
        with self._lock:
            entries = self._load_entries()
            if any(existing.evidence_id == entry.evidence_id for existing in entries):
                raise DuplicateManifestEntryError(
                    f"Manifest entry already exists for evidence_id '{entry.evidence_id}'."
                )
            entries.append(entry)
            self._save_entries(entries)
            return entry

    def list_entries(self) -> List[EvidenceManifestEntry]:
        """Return all evidence metadata records from the manifest."""
        with self._lock:
            return self._load_entries()

    def get_entry(self, evidence_id: str) -> Optional[EvidenceManifestEntry]:
        """Retrieve metadata for a single evidence item by evidence_id."""
        with self._lock:
            for entry in self._load_entries():
                if entry.evidence_id == evidence_id:
                    return entry
            return None

    def find_by_hash(self, sha256_hash: str) -> List[EvidenceManifestEntry]:
        """Find existing manifest entries matching a SHA-256 digest."""
        normalized = sha256_hash.strip().lower()
        with self._lock:
            return [
                entry
                for entry in self._load_entries()
                if entry.sha256_hash.lower() == normalized
            ]

    def verify_evidence(self, evidence_id: str) -> VerificationResponse:
        """Recalculate stored file SHA-256 hash, compare, and log failures if any."""
        with self._lock:
            entries = self._load_entries()
            target_idx = next(
                (i for i, e in enumerate(entries) if e.evidence_id == evidence_id),
                None,
            )
            if target_idx is None:
                raise EvidenceNotFoundError(
                    f"Evidence ID '{evidence_id}' not found in manifest."
                )

            entry = entries[target_idx]
            checked_at = datetime.now(timezone.utc).isoformat()

            try:
                stored_path = get_evidence_path(
                    entry.stored_filename, evidence_dir=self.evidence_dir
                )
                result = verify_file_hash(stored_path, entry.sha256_hash)
                if result.verified:
                    status = "verified"
                    details = "SHA-256 digest matches original ingestion record."
                else:
                    status = "mismatch"
                    details = (
                        "Integrity verification failed: stored file hash does not match "
                        "recorded SHA-256 digest."
                    )
                actual_hash = result.actual_hash
                verified = result.verified
            except FileNotFoundError:
                status = "missing_file"
                actual_hash = ""
                verified = False
                details = "Stored evidence file is missing from evidence storage."

            record = VerificationRecord(
                checked_at=checked_at,
                verified=verified,
                integrity_status=status,
                expected_hash=entry.sha256_hash,
                actual_hash=actual_hash,
                details=details,
            )
            entry.integrity_status = status
            entry.last_verified_at = checked_at
            entry.verification_history.append(record)
            entries[target_idx] = entry
            self._save_entries(entries)

            return VerificationResponse(
                evidence_id=entry.evidence_id,
                original_filename=entry.original_filename,
                stored_filename=entry.stored_filename,
                verified=verified,
                integrity_status=status,
                expected_hash=entry.sha256_hash,
                actual_hash=actual_hash,
                checked_at=checked_at,
                details=details,
            )


class EventStore:
    """Thread-safe JSON store keeping parsed Event objects separate from raw evidence."""

    def __init__(self, events_path: Path = DEFAULT_EVENTS_PATH) -> None:
        self.events_path = Path(events_path)
        self._lock = threading.Lock()
        self._ensure_initialized()

    def _ensure_initialized(self) -> None:
        if not self.events_path.exists():
            _atomic_write_json(self.events_path, {"events": []})

    def _load_events(self) -> List[Event]:
        if not self.events_path.exists():
            return []
        raw = self.events_path.read_text(encoding="utf-8")
        if not raw.strip():
            return []
        data = json.loads(raw)
        items = data.get("events", []) if isinstance(data, dict) else []
        return [Event.model_validate(item) for item in items]

    def append_events(self, new_events: List[Event]) -> int:
        """Persist newly normalized events separately from raw evidence."""
        if not new_events:
            return 0
        with self._lock:
            existing = self._load_events()
            existing.extend(new_events)
            _atomic_write_json(
                self.events_path,
                {"events": [event.model_dump() for event in existing]},
            )
            return len(new_events)

    def list_events(
        self,
        evidence_id: Optional[str] = None,
        source_type: Optional[str] = None,
    ) -> List[Event]:
        """Return normalized events, optionally filtered by evidence_id or source_type."""
        with self._lock:
            events = self._load_events()
        if evidence_id:
            events = [e for e in events if e.evidence_id == evidence_id]
        if source_type:
            events = [e for e in events if e.source_type == source_type]
        return events
