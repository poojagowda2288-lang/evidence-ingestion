"""Read-only evidence storage manager with path traversal protection.

Important Forensic Note:
    Applying filesystem read-only permissions (chmod 0o444) helps prevent
    accidental modification or overwriting by ordinary processes, but filesystem
    permissions alone are NOT equivalent to true forensic immutability.
    Privileged OS users (e.g. root/Administrators), file owners running chmod,
    or direct disk manipulation can still alter or delete files. Production
    forensic archives require WORM storage, append-only object locks,
    cryptographic signing/anchoring, or hardware write-blockers.
"""

from __future__ import annotations

import os
import re
import stat
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import BinaryIO, Optional, Union

from app.ingest.hasher import CHUNK_SIZE

DEFAULT_EVIDENCE_DIR = Path(__file__).resolve().parents[2] / "evidence"

_WINDOWS_RESERVED_NAMES = {
    "CON",
    "PRN",
    "AUX",
    "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}
_SAFE_CHAR_RE = re.compile(r"[^A-Za-z0-9_-]+")
_MULTI_UNDERSCORE_RE = re.compile(r"_+")


class UnsafeFilenameError(ValueError):
    """Raised when an uploaded or requested filename fails security validation."""


class EvidenceNotFoundError(FileNotFoundError):
    """Raised when requested stored evidence does not exist."""


class EvidenceCollisionError(FileExistsError):
    """Raised if a generated storage path unexpectedly already exists."""


@dataclass(frozen=True)
class StoredEvidence:
    """Metadata describing a stored raw evidence copy."""

    evidence_id: str
    original_filename: str
    stored_filename: str
    stored_path: Path
    relative_location: str
    file_size: int


def validate_filename(filename: str) -> str:
    """Validate an uploaded filename and reject path traversal or unsafe patterns."""
    if not isinstance(filename, str):
        raise UnsafeFilenameError("Filename must be a string.")

    cleaned = filename.strip()
    if not cleaned:
        raise UnsafeFilenameError("Filename cannot be empty.")

    if "\x00" in cleaned:
        raise UnsafeFilenameError("Filename contains null byte.")

    if "/" in cleaned or "\\" in cleaned:
        raise UnsafeFilenameError("Filename must not contain directory separators.")

    if ".." in cleaned:
        raise UnsafeFilenameError("Filename must not contain path traversal sequences ('..').")

    if ":" in cleaned:
        raise UnsafeFilenameError("Filename must not contain drive or stream colons.")

    if cleaned.startswith("."):
        raise UnsafeFilenameError("Hidden or dot-prefixed filenames are not allowed.")

    if any(ord(ch) < 32 for ch in cleaned):
        raise UnsafeFilenameError("Filename contains invalid control characters.")

    stem = Path(cleaned).stem.upper()
    if stem in _WINDOWS_RESERVED_NAMES or cleaned.upper() in _WINDOWS_RESERVED_NAMES:
        raise UnsafeFilenameError("Filename uses a reserved operating system device name.")

    return cleaned


def _sanitize_for_storage(validated_filename: str) -> tuple[str, str]:
    """Produce a safe filesystem stem and lowercase extension from a validated filename."""
    path_obj = Path(validated_filename)
    raw_stem = path_obj.stem
    raw_ext = path_obj.suffix.lower()

    safe_stem = _SAFE_CHAR_RE.sub("_", raw_stem)
    safe_stem = _MULTI_UNDERSCORE_RE.sub("_", safe_stem).strip("_")
    if not safe_stem:
        safe_stem = "evidence"
    safe_stem = safe_stem[:64]

    safe_ext = re.sub(r"[^a-z0-9.]", "", raw_ext)
    return safe_stem, safe_ext


def _set_read_only(path: Path) -> None:
    """Apply read-only filesystem permissions (0o444) after evidence is written.

    Reminder: Read-only permissions reduce accidental writes, but are NOT true
    forensic WORM immutability.
    """
    os.chmod(path, stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)


def _resolve_within_dir(base_dir: Path, filename: str) -> Path:
    """Resolve a filename inside base_dir and strictly verify path confinement."""
    resolved_base = base_dir.resolve()
    resolved_target = (resolved_base / filename).resolve()
    if not resolved_target.is_relative_to(resolved_base):
        raise UnsafeFilenameError("Resolved path escapes evidence storage directory.")
    if resolved_target == resolved_base:
        raise UnsafeFilenameError("Resolved path cannot point to the storage directory itself.")
    return resolved_target


def store_evidence(
    content: Union[bytes, bytearray, BinaryIO],
    original_filename: str,
    evidence_dir: Path = DEFAULT_EVIDENCE_DIR,
    evidence_id: Optional[str] = None,
) -> StoredEvidence:
    """Store an unchanged copy of uploaded evidence with a unique, read-only file.

    Duplicate uploads of the same filename or identical content are preserved as
    distinct files with unique filenames and evidence IDs so existing evidence is
    never overwritten or silently replaced.
    """
    validated_name = validate_filename(original_filename)
    assigned_id = evidence_id or str(uuid.uuid4())
    safe_stem, safe_ext = _sanitize_for_storage(validated_name)

    evidence_dir = Path(evidence_dir)
    evidence_dir.mkdir(parents=True, exist_ok=True)

    timestamp_tag = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    unique_suffix = assigned_id.replace("-", "")[:8]
    stored_filename = f"{timestamp_tag}_{unique_suffix}_{safe_stem}{safe_ext}"

    target_path = _resolve_within_dir(evidence_dir, stored_filename)
    if target_path.exists():
        raise EvidenceCollisionError(f"Target evidence file already exists: {stored_filename}")

    total_bytes = 0
    # Open with 'xb' (exclusive creation) so OS prevents overwriting existing files.
    with target_path.open("xb") as out_file:
        if isinstance(content, (bytes, bytearray)):
            raw_bytes = bytes(content)
            out_file.write(raw_bytes)
            total_bytes = len(raw_bytes)
        else:
            while True:
                chunk = content.read(CHUNK_SIZE)
                if not chunk:
                    break
                out_file.write(chunk)
                total_bytes += len(chunk)

    _set_read_only(target_path)

    return StoredEvidence(
        evidence_id=assigned_id,
        original_filename=validated_name,
        stored_filename=stored_filename,
        stored_path=target_path,
        relative_location=f"evidence/{stored_filename}",
        file_size=total_bytes,
    )


def get_evidence_path(
    stored_filename: str,
    evidence_dir: Path = DEFAULT_EVIDENCE_DIR,
) -> Path:
    """Safely locate a stored evidence file inside evidence_dir."""
    validated_name = validate_filename(stored_filename)
    resolved_path = _resolve_within_dir(Path(evidence_dir), validated_name)

    if not resolved_path.exists() or not resolved_path.is_file():
        raise EvidenceNotFoundError(f"Stored evidence file not found: {validated_name}")

    return resolved_path


def read_evidence_bytes(
    stored_filename: str,
    evidence_dir: Path = DEFAULT_EVIDENCE_DIR,
) -> bytes:
    """Read raw bytes from a stored evidence file in read-only binary mode."""
    path = get_evidence_path(stored_filename, evidence_dir=evidence_dir)
    with path.open("rb") as handle:
        return handle.read()
