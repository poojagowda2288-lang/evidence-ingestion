"""SHA-256 hashing and integrity verification utilities for digital evidence."""

from __future__ import annotations

import hashlib
import hmac
import re
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Union

CHUNK_SIZE = 65536  # 64 KiB chunks to support large evidence files safely
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True)
class HashVerificationResult:
    """Structured result returned by SHA-256 integrity verification."""

    verified: bool
    expected_hash: str
    actual_hash: str
    file_exists: bool = True


def is_valid_sha256(digest: str) -> bool:
    """Return True if digest is a valid 64-character hexadecimal SHA-256 string."""
    if not isinstance(digest, str):
        return False
    return bool(_SHA256_HEX_RE.match(digest.strip().lower()))


def calculate_sha256_bytes(data: bytes) -> str:
    """Compute a 64-character lowercase SHA-256 hex digest from in-memory bytes."""
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("data must be bytes or bytearray")
    return hashlib.sha256(data).hexdigest()


def calculate_sha256_stream(stream: BinaryIO, chunk_size: int = CHUNK_SIZE) -> str:
    """Compute SHA-256 hex digest by reading a binary stream in fixed chunks."""
    if chunk_size <= 0:
        raise ValueError("chunk_size must be a positive integer")

    hasher = hashlib.sha256()
    while True:
        chunk = stream.read(chunk_size)
        if not chunk:
            break
        hasher.update(chunk)
    return hasher.hexdigest()


def calculate_sha256_file(
    file_path: Union[str, Path], chunk_size: int = CHUNK_SIZE
) -> str:
    """Compute SHA-256 hex digest for a file without loading it fully into memory.

    Opens the target file strictly in read-only binary mode ('rb') so original
    evidence bytes are never modified.
    """
    path = Path(file_path)
    if not path.exists():
        raise FileNotFoundError(f"Evidence file not found: {path.name}")
    if not path.is_file():
        raise ValueError(f"Path is not a regular file: {path.name}")

    with path.open("rb") as handle:
        return calculate_sha256_stream(handle, chunk_size=chunk_size)


def verify_file_hash(
    file_path: Union[str, Path],
    expected_hash: str,
    chunk_size: int = CHUNK_SIZE,
) -> HashVerificationResult:
    """Recalculate a file's SHA-256 hash and compare it with expected_hash."""
    normalized_expected = expected_hash.strip().lower() if isinstance(expected_hash, str) else ""
    if not is_valid_sha256(normalized_expected):
        raise ValueError("expected_hash must be a valid 64-character hexadecimal SHA-256 digest")

    path = Path(file_path)
    if not path.exists() or not path.is_file():
        return HashVerificationResult(
            verified=False,
            expected_hash=normalized_expected,
            actual_hash="",
            file_exists=False,
        )

    actual_hash = calculate_sha256_file(path, chunk_size=chunk_size)
    matched = hmac.compare_digest(actual_hash, normalized_expected)
    return HashVerificationResult(
        verified=matched,
        expected_hash=normalized_expected,
        actual_hash=actual_hash,
        file_exists=True,
    )
