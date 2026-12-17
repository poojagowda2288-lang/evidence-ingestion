"""Pytest unit tests for schema validation and email/auth/general parsers."""

import sys
from pathlib import Path

import pytest
from pydantic import ValidationError

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.ingest.parser import (
    MalformedEvidenceError,
    UnsupportedFormatError,
    parse_evidence_file,
)
from app.ingest.schema import Event


def test_event_schema_validation_and_normalization() -> None:
    event = Event(
        timestamp="Thu, 17 Dec 2026 09:30:00 -0500",
        actor_user="jdoe",
        actor_ip="192.168.1.45",
        source_type="auth_log",
        action="login_success",
        payload={"service": "vpn"},
    )
    assert event.event_id  # Auto-generated UUID
    assert event.timestamp == "2026-12-17T14:30:00+00:00"
    assert event.risk_flags == []

    # Optional fields allowed missing
    minimal = Event(source_type="email", action="email_received")
    assert minimal.actor_user is None
    assert minimal.timestamp is None
    assert minimal.event_id

    # Invalid timestamp rejected
    with pytest.raises(ValidationError):
        Event(
            timestamp="not-a-valid-date",
            source_type="auth_log",
            action="login_failed",
        )


def test_eml_email_parsing_with_attachment_metadata(tmp_path: Path) -> None:
    eml_content = (
        b"From: \"Alex Mercer\" <alex.mercer@acme-corp.internal>\r\n"
        b"To: competitor@external-domain.org\r\n"
        b"Cc: backup@external-domain.org\r\n"
        b"Subject: Q4 Chip Schematics\r\n"
        b"Date: Thu, 17 Dec 2026 08:15:00 +0000\r\n"
        b"Message-ID: <msg-9001@acme-corp.internal>\r\n"
        b"MIME-Version: 1.0\r\n"
        b"Content-Type: multipart/mixed; boundary=\"BOUNDARY123\"\r\n"
        b"\r\n"
        b"--BOUNDARY123\r\n"
        b"Content-Type: text/plain; charset=\"utf-8\"\r\n"
        b"\r\n"
        b"Attached are the confidential CAD files before my exit interview.\r\n"
        b"--BOUNDARY123\r\n"
        b"Content-Type: application/octet-stream\r\n"
        b"Content-Disposition: attachment; filename=\"schematics.zip\"\r\n"
        b"\r\n"
        b"PK\x03\x04fake-zip-bytes\r\n"
        b"--BOUNDARY123--\r\n"
    )
    eml_path = tmp_path / "suspicious.eml"
    eml_path.write_bytes(eml_content)

    result = parse_evidence_file(eml_path, evidence_id="ev-eml-1")
    assert result.source_type == "email"
    assert result.records_parsed == 1
    assert result.records_failed == 0

    event = result.events[0]
    assert event.actor_user == "alex.mercer@acme-corp.internal"
    assert event.target_resource == "competitor@external-domain.org"
    assert event.timestamp == "2026-12-17T08:15:00+00:00"
    assert event.payload["subject"] == "Q4 Chip Schematics"
    assert "confidential CAD files" in event.payload["email_body"]
    assert event.payload["attachment_count"] == 1
    assert event.payload["attachments"][0]["filename"] == "schematics.zip"
    assert len(event.payload["attachments"][0]["sha256"]) == 64


def test_auth_csv_parsing_and_malformed_row_resilience(tmp_path: Path) -> None:
    csv_text = (
        "timestamp,username,ip_address,action,status,source\n"
        "2026-12-17T02:10:00Z,amercer,203.0.113.50,login,failed,vpn-gateway\n"
        "2026-12-17T02:11:05Z,amercer,203.0.113.50,login,success,vpn-gateway\n"
        "BAD_TIMESTAMP,baduser,10.0.0.1,login,failed,vpn-gateway\n"
    )
    csv_path = tmp_path / "vpn_auth.csv"
    csv_path.write_text(csv_text, encoding="utf-8")

    result = parse_evidence_file(csv_path, evidence_id="ev-csv-1")
    assert result.source_type == "auth_log"
    assert result.records_parsed == 2
    assert result.records_failed == 1
    assert len(result.warnings) == 1

    assert result.events[0].action == "login_failed"
    assert result.events[0].actor_user == "amercer"
    assert result.events[0].actor_ip == "203.0.113.50"
    assert result.events[1].action == "login_success"


def test_auth_json_and_generic_json_parsing(tmp_path: Path) -> None:
    auth_json = (
        '{"records": ['
        '{"timestamp": "2026-12-17 03:00:00", "username": "rpatel", '
        '"ip_address": "10.20.30.40", "status": "denied", "source": "git-server"},'
        '{"timestamp": "2026-12-17 03:02:00", "username": "rpatel", '
        '"ip_address": "10.20.30.40", "status": "success", "source": "git-server"}'
        "]}"
    )
    json_path = tmp_path / "git_auth.json"
    json_path.write_text(auth_json, encoding="utf-8")

    auth_res = parse_evidence_file(json_path, evidence_id="ev-json-1")
    assert auth_res.source_type == "auth_log"
    assert auth_res.records_parsed == 2
    assert auth_res.events[0].action == "login_failed"
    assert auth_res.events[1].action == "login_success"
    assert auth_res.events[0].timestamp == "2026-12-17T03:00:00+00:00"

    # Generic JSON event dataset
    generic_path = tmp_path / "usb_alerts.json"
    generic_path.write_text(
        '[{"timestamp": "2026-12-17T04:00:00Z", "user": "amercer", "action": "usb_mount", "resource": "Kingston_64GB"}]',
        encoding="utf-8",
    )
    gen_res = parse_evidence_file(generic_path)
    assert gen_res.source_type == "generic_json"
    assert gen_res.events[0].action == "usb_mount"
    assert gen_res.events[0].target_resource == "Kingston_64GB"


def test_unsupported_and_corrupt_files_rejected(tmp_path: Path) -> None:
    exe_file = tmp_path / "malware.exe"
    exe_file.write_bytes(b"MZ...")
    with pytest.raises(UnsupportedFormatError):
        parse_evidence_file(exe_file)

    bad_json = tmp_path / "corrupt.json"
    bad_json.write_text("{not valid json", encoding="utf-8")
    with pytest.raises(MalformedEvidenceError):
        parse_evidence_file(bad_json)
