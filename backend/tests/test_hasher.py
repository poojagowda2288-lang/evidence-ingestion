"""Pytest unit tests for SHA-256 hashing and verification (hasher.py)."""

import hashlib
import io
import sys
from pathlib import Path

import pytest

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.ingest.hasher import (
    calculate_sha256_bytes,
    calculate_sha256_file,
    calculate_sha256_stream,
    is_valid_sha256,
    verify_file_hash,
)


def test_sha256_bytes_and_file_correctness(tmp_path: Path) -> None:
    sample_data = b"Corporate Espionage Evidence Payload\n" * 5000  # > 150 KB (multi-chunk)
    expected = hashlib.sha256(sample_data).hexdigest()

    assert calculate_sha256_bytes(sample_data) == expected
    assert len(expected) == 64
    assert is_valid_sha256(expected)

    evidence_file = tmp_path / "sample.bin"
    evidence_file.write_bytes(sample_data)

    # Read in small chunks (e.g. 1024 bytes) to confirm chunked hashing matches
    assert calculate_sha256_file(evidence_file, chunk_size=1024) == expected
    assert calculate_sha256_stream(io.BytesIO(sample_data), chunk_size=512) == expected
    # Confirm original file bytes remain untouched
    assert evidence_file.read_bytes() == sample_data


def test_verify_file_hash_success_and_mismatch(tmp_path: Path) -> None:
    content = b"user=alice,action=login,status=success\n"
    expected_digest = hashlib.sha256(content).hexdigest()
    file_path = tmp_path / "auth.csv"
    file_path.write_bytes(content)

    ok_result = verify_file_hash(file_path, expected_digest.upper())
    assert ok_result.verified is True
    assert ok_result.file_exists is True
    assert ok_result.actual_hash == expected_digest

    # Simulate tampering
    file_path.write_bytes(b"user=alice,action=login,status=TAMPERED\n")
    tampered_result = verify_file_hash(file_path, expected_digest)
    assert tampered_result.verified is False
    assert tampered_result.file_exists is True
    assert tampered_result.actual_hash != expected_digest


def test_verify_missing_file_and_invalid_hash(tmp_path: Path) -> None:
    missing = tmp_path / "does_not_exist.eml"
    valid_digest = "a" * 64

    missing_res = verify_file_hash(missing, valid_digest)
    assert missing_res.verified is False
    assert missing_res.file_exists is False

    with pytest.raises(ValueError):
        verify_file_hash(missing, "not-a-sha256")
