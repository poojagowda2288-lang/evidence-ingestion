"""Pytest integration tests for manifest, IngestionService, and FastAPI endpoints."""

import hashlib
import os
import stat
import sys
from pathlib import Path

from fastapi.testclient import TestClient

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.api.ingest import get_ingestion_service
from app.ingest.manifest import DuplicateManifestEntryError, EvidenceManifestEntry
from app.ingest.service import IngestionService
from app.main import app


def _create_isolated_client(tmp_path: Path) -> tuple[TestClient, IngestionService]:
    """Create a FastAPI TestClient wired to an isolated temporary evidence directory."""
    evidence_dir = tmp_path / "evidence"
    manifest_path = tmp_path / "evidence_manifest.json"
    events_path = tmp_path / "parsed_events.json"

    service = IngestionService(
        evidence_dir=evidence_dir,
        manifest_path=manifest_path,
        events_path=events_path,
    )
    app.dependency_overrides[get_ingestion_service] = lambda: service
    return TestClient(app), service


def test_health_endpoint(tmp_path: Path) -> None:
    client, _ = _create_isolated_client(tmp_path)
    try:
        res = client.get("/health")
        assert res.status_code == 200
        body = res.json()
        assert body["status"] == "healthy"
        assert body["service"] == "Corporate Espionage Forensic System"
    finally:
        app.dependency_overrides.clear()


def test_upload_list_verify_and_events_workflow(tmp_path: Path) -> None:
    client, service = _create_isolated_client(tmp_path)
    try:
        csv_bytes = (
            b"timestamp,username,ip_address,action,status,source\n"
            b"2026-12-17T01:00:00Z,insider,198.51.100.77,login,failed,ssh-bastion\n"
            b"2026-12-17T01:01:00Z,insider,198.51.100.77,login,success,ssh-bastion\n"
        )
        expected_hash = hashlib.sha256(csv_bytes).hexdigest()

        # 1. Upload CSV evidence
        upload_res = client.post(
            "/api/ingest/upload",
            files={"file": ("ssh_auth.csv", csv_bytes, "text/csv")},
        )
        assert upload_res.status_code == 201
        upload_data = upload_res.json()
        assert upload_data["status"] == "ingested"
        assert upload_data["records_parsed"] == 2
        assert upload_data["evidence"]["sha256_hash"] == expected_hash
        assert upload_data["evidence"]["integrity_status"] == "verified"

        evidence_id = upload_data["evidence"]["evidence_id"]

        # Confirm manifest file was created cleanly outside evidence/
        assert service.manifest.manifest_path.exists()

        # 2. List all evidence
        list_res = client.get("/api/ingest/evidence")
        assert list_res.status_code == 200
        assert list_res.json()["total"] == 1

        # 3. Get single evidence metadata
        one_res = client.get(f"/api/ingest/evidence/{evidence_id}")
        assert one_res.status_code == 200
        assert one_res.json()["original_filename"] == "ssh_auth.csv"

        # 4. Verify integrity (clean)
        verify_res = client.get(f"/api/ingest/verify/{evidence_id}")
        assert verify_res.status_code == 200
        assert verify_res.json()["verified"] is True
        assert verify_res.json()["integrity_status"] == "verified"

        # 5. Retrieve normalized events
        events_res = client.get("/api/ingest/events", params={"evidence_id": evidence_id})
        assert events_res.status_code == 200
        events_body = events_res.json()
        assert events_body["total"] == 2
        assert events_body["events"][0]["action"] == "login_failed"
        assert events_body["events"][1]["action"] == "login_success"

        # 6. Duplicate upload preserves both copies safely
        dup_res = client.post(
            "/api/ingest/upload",
            files={"file": ("ssh_auth.csv", csv_bytes, "text/csv")},
        )
        assert dup_res.status_code == 201
        dup_data = dup_res.json()
        assert dup_data["is_duplicate_content"] is True
        assert evidence_id in dup_data["duplicate_of_evidence_ids"]
        assert dup_data["evidence"]["evidence_id"] != evidence_id
    finally:
        app.dependency_overrides.clear()


def test_integrity_mismatch_detection_after_tampering(tmp_path: Path) -> None:
    client, service = _create_isolated_client(tmp_path)
    try:
        eml_bytes = (
            b"From: suspect@corp.local\r\n"
            b"To: rival@outside.com\r\n"
            b"Subject: Merger Docs\r\n"
            b"Date: Thu, 17 Dec 2026 10:00:00 +0000\r\n\r\n"
            b"Confidential attachment inside.\r\n"
        )
        upload_res = client.post(
            "/api/ingest/upload",
            files={"file": ("leak.eml", eml_bytes, "message/rfc822")},
        )
        assert upload_res.status_code == 201
        evidence_id = upload_res.json()["evidence"]["evidence_id"]
        stored_filename = upload_res.json()["evidence"]["stored_filename"]
        stored_file = service.evidence_dir / stored_filename

        # Simulate privileged/external tampering on disk
        os.chmod(stored_file, stat.S_IWUSR | stat.S_IRUSR)
        stored_file.write_bytes(b"TAMPERED BY ATTACKER")

        verify_res = client.get(f"/api/ingest/verify/{evidence_id}")
        assert verify_res.status_code == 200
        verify_body = verify_res.json()
        assert verify_body["verified"] is False
        assert verify_body["integrity_status"] == "mismatch"
        assert verify_body["actual_hash"] != verify_body["expected_hash"]

        # Confirm failure is recorded in the manifest history
        entry = service.get_evidence(evidence_id)
        assert entry.integrity_status == "mismatch"
        assert len(entry.verification_history) == 1
        assert entry.verification_history[0].integrity_status == "mismatch"
    finally:
        app.dependency_overrides.clear()


def test_api_error_handling_and_manifest_no_overwrite(tmp_path: Path) -> None:
    client, service = _create_isolated_client(tmp_path)
    try:
        # Unsupported file extension
        bad_ext = client.post(
            "/api/ingest/upload",
            files={"file": ("script.py", b"print('hack')", "text/plain")},
        )
        assert bad_ext.status_code == 415

        # Path traversal filename
        traversal = client.post(
            "/api/ingest/upload",
            files={"file": ("../../etc/passwd.csv", b"a,b\n1,2\n", "text/csv")},
        )
        assert traversal.status_code == 400

        # Empty file
        empty = client.post(
            "/api/ingest/upload",
            files={"file": ("empty.json", b"", "application/json")},
        )
        assert empty.status_code == 400

        # Missing evidence ID returns 404
        assert client.get("/api/ingest/evidence/missing-id").status_code == 404
        assert client.get("/api/ingest/verify/missing-id").status_code == 404

        # Manifest refuses silently replacing an existing evidence_id
        sample_entry = EvidenceManifestEntry(
            evidence_id="fixed-id-001",
            original_filename="test.csv",
            stored_filename="20261217T000000Z_fixedid0_test.csv",
            sha256_hash="b" * 64,
            file_size=10,
            upload_timestamp="2026-12-17T00:00:00+00:00",
            source_type="auth_log",
            storage_location="evidence/20261217T000000Z_fixedid0_test.csv",
        )
        service.manifest.add_entry(sample_entry)
        try:
            service.manifest.add_entry(sample_entry)
            raise AssertionError("Expected DuplicateManifestEntryError")
        except DuplicateManifestEntryError:
            pass
    finally:
        app.dependency_overrides.clear()
