"""Pytest unit tests for read-only evidence storage and security checks (storage.py)."""

import os
import stat
import sys
from pathlib import Path

import pytest

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.ingest.storage import (
    EvidenceNotFoundError,
    UnsafeFilenameError,
    get_evidence_path,
    read_evidence_bytes,
    store_evidence,
    validate_filename,
)


def test_store_evidence_preserves_bytes_and_sets_readonly(tmp_path: Path) -> None:
    raw_bytes = b"From: insider@corp.local\r\nSubject: Blueprint\r\n\r\nSecret data\r\n"
    stored = store_evidence(
        content=raw_bytes,
        original_filename="insider email.eml",
        evidence_dir=tmp_path,
    )

    assert stored.original_filename == "insider email.eml"
    assert stored.stored_filename.endswith("_insider_email.eml")
    assert stored.file_size == len(raw_bytes)
    assert stored.stored_path.parent == tmp_path.resolve()
    assert stored.stored_path.read_bytes() == raw_bytes

    # Verify read-only permissions (no write bits set)
    mode = stat.S_IMODE(stored.stored_path.stat().st_mode)
    assert (mode & stat.S_IWUSR) == 0
    assert (mode & stat.S_IWGRP) == 0
    assert (mode & stat.S_IWOTH) == 0

    # Safe retrieval works
    retrieved_path = get_evidence_path(stored.stored_filename, evidence_dir=tmp_path)
    assert retrieved_path == stored.stored_path
    assert read_evidence_bytes(stored.stored_filename, evidence_dir=tmp_path) == raw_bytes


def test_duplicate_uploads_never_overwrite(tmp_path: Path) -> None:
    payload_one = b"timestamp,username,status\n2026-12-17T08:00:00Z,alice,success\n"
    payload_two = b"timestamp,username,status\n2026-12-17T08:00:00Z,alice,success\n"

    first = store_evidence(payload_one, "auth_logs.csv", evidence_dir=tmp_path)
    second = store_evidence(payload_two, "auth_logs.csv", evidence_dir=tmp_path)

    assert first.evidence_id != second.evidence_id
    assert first.stored_filename != second.stored_filename
    assert first.stored_path.exists()
    assert second.stored_path.exists()
    assert first.stored_path.read_bytes() == payload_one
    assert second.stored_path.read_bytes() == payload_two


@pytest.mark.parametrize(
    "bad_name",
    [
        "",
        "   ",
        "../secret.csv",
        "..\\secret.csv",
        "folder/auth.csv",
        "folder\\auth.csv",
        ".hidden.json",
        "bad\x00name.eml",
        "C:auth.csv",
        "CON.csv",
    ],
)
def test_reject_unsafe_filenames_and_path_traversal(tmp_path: Path, bad_name: str) -> None:
    with pytest.raises(UnsafeFilenameError):
        validate_filename(bad_name)

    with pytest.raises(UnsafeFilenameError):
        store_evidence(b"data", bad_name, evidence_dir=tmp_path)


def test_get_evidence_path_blocks_traversal_and_missing(tmp_path: Path) -> None:
    with pytest.raises(UnsafeFilenameError):
        get_evidence_path("../outside.csv", evidence_dir=tmp_path)

    with pytest.raises(EvidenceNotFoundError):
        get_evidence_path("nonexistent.csv", evidence_dir=tmp_path)
