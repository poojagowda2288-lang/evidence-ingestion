"""Central evidence parser routing supported files to specialized parsers."""

from __future__ import annotations

import csv
import io
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

from app.ingest.auth_parser import (
    AuthParseError,
    looks_like_auth_record,
    parse_auth_csv_text,
    parse_auth_json_text,
)
from app.ingest.email_parser import EmailParseError, parse_eml_file
from app.ingest.schema import Event

SUPPORTED_EXTENSIONS = {".eml", ".csv", ".json"}


class UnsupportedFormatError(ValueError):
    """Raised when an uploaded evidence file format is not supported."""


class MalformedEvidenceError(ValueError):
    """Raised when an evidence file cannot be parsed into any valid structure."""


@dataclass
class ParseResult:
    """Unified output from the central evidence parser."""

    source_type: str
    detected_format: str
    events: List[Event] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    records_parsed: int = 0
    records_failed: int = 0


def is_supported_extension(filename: str) -> bool:
    """Return True if filename has a supported evidence extension."""
    return Path(filename).suffix.lower() in SUPPORTED_EXTENSIONS


def _parse_generic_records(
    records: List[Any],
    source_type: str,
    evidence_id: Optional[str] = None,
) -> tuple[List[Event], List[str], int]:
    """Convert generic CSV/JSON dictionaries into normalized Event objects."""
    events: List[Event] = []
    warnings: List[str] = []
    failed = 0

    for idx, record in enumerate(records, start=1):
        if not isinstance(record, dict) or not record:
            failed += 1
            warnings.append(f"Skipped malformed generic record #{idx}: expected non-empty object.")
            continue

        try:
            event = Event(
                event_id=record.get("event_id"),
                timestamp=record.get("timestamp") or record.get("time") or record.get("date"),
                actor_user=record.get("actor_user") or record.get("user") or record.get("username"),
                actor_ip=record.get("actor_ip") or record.get("ip") or record.get("ip_address"),
                source_type=record.get("source_type") or source_type,
                target_resource=record.get("target_resource") or record.get("resource") or record.get("target"),
                action=record.get("action") or record.get("event_type") or "record_observed",
                payload=record.get("payload") if isinstance(record.get("payload"), dict) else record,
                risk_flags=record.get("risk_flags") or [],
                evidence_id=evidence_id,
            )
            events.append(event)
        except Exception as exc:
            failed += 1
            warnings.append(f"Skipped malformed generic record #{idx}: {exc}")

    return events, warnings, failed


def _parse_csv_file(path: Path, evidence_id: Optional[str] = None) -> ParseResult:
    """Detect whether CSV is an authentication log or generic event table and parse it."""
    raw_text = path.read_text(encoding="utf-8", errors="replace")
    if not raw_text.strip():
        raise MalformedEvidenceError("CSV file is empty.")

    reader = csv.DictReader(io.StringIO(raw_text))
    if not reader.fieldnames:
        raise MalformedEvidenceError("CSV file does not contain a header row.")

    rows = list(reader)
    if not rows:
        raise MalformedEvidenceError("CSV file contains headers but no data rows.")

    if any(looks_like_auth_record(row) for row in rows[:5]):
        try:
            auth_res = parse_auth_csv_text(raw_text, evidence_id=evidence_id)
            return ParseResult(
                source_type="auth_log",
                detected_format="auth_csv",
                events=auth_res.events,
                warnings=auth_res.warnings,
                records_parsed=auth_res.records_parsed,
                records_failed=auth_res.records_failed,
            )
        except AuthParseError as exc:
            raise MalformedEvidenceError(str(exc)) from exc

    events, warnings, failed = _parse_generic_records(
        rows, source_type="generic_csv", evidence_id=evidence_id
    )
    if not events and failed > 0:
        raise MalformedEvidenceError("All CSV records were malformed and could not be normalized.")

    return ParseResult(
        source_type="generic_csv",
        detected_format="generic_csv",
        events=events,
        warnings=warnings,
        records_parsed=len(events),
        records_failed=failed,
    )


def _extract_json_records(raw_text: str) -> List[Any]:
    """Load JSON array, container object, single object, or NDJSON safely."""
    try:
        parsed = json.loads(raw_text)
        if isinstance(parsed, list):
            return parsed
        if isinstance(parsed, dict):
            for key in ("records", "logs", "events", "data", "items"):
                if isinstance(parsed.get(key), list):
                    return parsed[key]
            return [parsed]
        raise MalformedEvidenceError("JSON evidence must be an object or list of objects.")
    except json.JSONDecodeError as exc:
        lines = [line.strip() for line in raw_text.splitlines() if line.strip()]
        if len(lines) > 1:
            items: List[Any] = []
            for idx, line in enumerate(lines, start=1):
                try:
                    items.append(json.loads(line))
                except json.JSONDecodeError as line_exc:
                    raise MalformedEvidenceError(
                        f"Invalid JSON syntax on line {idx}: {line_exc}"
                    ) from line_exc
            return items
        raise MalformedEvidenceError(f"Invalid JSON syntax: {exc}") from exc


def _parse_json_file(path: Path, evidence_id: Optional[str] = None) -> ParseResult:
    """Detect whether JSON is an authentication log or generic event dataset and parse it."""
    raw_text = path.read_text(encoding="utf-8", errors="replace")
    if not raw_text.strip():
        raise MalformedEvidenceError("JSON file is empty.")

    records = _extract_json_records(raw_text)
    if not records:
        raise MalformedEvidenceError("JSON file contains zero records.")

    dict_samples = [r for r in records[:5] if isinstance(r, dict)]
    if any(looks_like_auth_record(r) for r in dict_samples):
        try:
            auth_res = parse_auth_json_text(raw_text, evidence_id=evidence_id)
            return ParseResult(
                source_type="auth_log",
                detected_format="auth_json",
                events=auth_res.events,
                warnings=auth_res.warnings,
                records_parsed=auth_res.records_parsed,
                records_failed=auth_res.records_failed,
            )
        except AuthParseError as exc:
            raise MalformedEvidenceError(str(exc)) from exc

    events, warnings, failed = _parse_generic_records(
        records, source_type="generic_json", evidence_id=evidence_id
    )
    if not events and failed > 0:
        raise MalformedEvidenceError("All JSON records were malformed and could not be normalized.")

    return ParseResult(
        source_type="generic_json",
        detected_format="generic_json",
        events=events,
        warnings=warnings,
        records_parsed=len(events),
        records_failed=failed,
    )


def parse_evidence_file(
    file_path: Union[str, Path],
    original_filename: Optional[str] = None,
    evidence_id: Optional[str] = None,
) -> ParseResult:
    """Detect evidence file type and route to the appropriate safe parser.

    Uploaded files are only read as inert data and are never executed.
    """
    path = Path(file_path)
    if not path.exists() or not path.is_file():
        raise FileNotFoundError(f"Evidence file not found: {path.name}")

    ext_source = original_filename if original_filename else path.name
    ext = Path(ext_source).suffix.lower()

    if ext not in SUPPORTED_EXTENSIONS:
        raise UnsupportedFormatError(
            f"Unsupported evidence format '{ext or 'unknown'}'. "
            f"Supported formats: {', '.join(sorted(SUPPORTED_EXTENSIONS))}"
        )

    if ext == ".eml":
        try:
            email_res = parse_eml_file(path, evidence_id=evidence_id)
            return ParseResult(
                source_type="email",
                detected_format="eml",
                events=email_res.events,
                warnings=email_res.warnings,
                records_parsed=email_res.records_parsed,
                records_failed=email_res.records_failed,
            )
        except EmailParseError as exc:
            raise MalformedEvidenceError(str(exc)) from exc

    if ext == ".csv":
        return _parse_csv_file(path, evidence_id=evidence_id)

    if ext == ".json":
        return _parse_json_file(path, evidence_id=evidence_id)

    raise UnsupportedFormatError(f"Unsupported evidence format: {ext}")
