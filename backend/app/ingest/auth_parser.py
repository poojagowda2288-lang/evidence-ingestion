"""CSV and JSON authentication log parser producing normalized Event records."""

from __future__ import annotations

import csv
import io
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Union

from app.ingest.schema import Event

_USERNAME_KEYS = ("username", "user", "actor_user", "account", "user_id", "email")
_IP_KEYS = ("ip_address", "ip", "actor_ip", "source_ip", "client_ip", "remote_addr")
_TIMESTAMP_KEYS = ("timestamp", "time", "created_at", "event_time", "datetime", "date")
_ACTION_KEYS = ("action", "event_type", "activity", "login_action", "method")
_STATUS_KEYS = ("status", "login_status", "outcome", "result", "success")
_SOURCE_KEYS = ("source", "source_system", "host", "service", "application", "app")

_SUCCESS_VALUES = {
    "success",
    "succeeded",
    "ok",
    "allow",
    "allowed",
    "true",
    "1",
    "pass",
    "passed",
    "authenticated",
}
_FAILURE_VALUES = {
    "fail",
    "failed",
    "failure",
    "deny",
    "denied",
    "false",
    "0",
    "error",
    "invalid",
    "locked",
    "blocked",
    "rejected",
}


class AuthParseError(ValueError):
    """Raised when an authentication log file is structurally invalid."""


@dataclass
class AuthParseResult:
    """Result returned by authentication log parsing."""

    events: List[Event] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    records_parsed: int = 0
    records_failed: int = 0


def _pick_field(record: Dict[str, Any], candidates: Sequence[str]) -> Any:
    """Case-insensitively find the first matching non-empty field from candidates."""
    lower_map = {str(k).strip().lower(): v for k, v in record.items() if k is not None}
    for key in candidates:
        if key in lower_map:
            value = lower_map[key]
            if value is not None and (not isinstance(value, str) or value.strip() != ""):
                return value
    return None


def _normalize_auth_action(raw_action: Any, raw_status: Any) -> str:
    """Normalize authentication action and status into clear event action names."""
    if raw_status is not None:
        status_norm = str(raw_status).strip().lower()
        if status_norm in _SUCCESS_VALUES:
            return "login_success"
        if status_norm in _FAILURE_VALUES:
            return "login_failed"

    if raw_action is not None:
        action_norm = str(raw_action).strip().lower().replace(" ", "_")
        if action_norm in _SUCCESS_VALUES or "success" in action_norm:
            return "login_success"
        if action_norm in _FAILURE_VALUES or "fail" in action_norm or "denied" in action_norm:
            return "login_failed"
        if action_norm:
            return action_norm

    return "authentication_event"


_AUTH_ACTION_KEYWORDS = (
    "login",
    "logout",
    "logon",
    "logoff",
    "signin",
    "sign_in",
    "auth",
    "ssh",
    "rdp",
    "vpn",
    "mfa",
    "sso",
    "kerberos",
    "password",
    "session",
)


def looks_like_auth_record(record: Dict[str, Any]) -> bool:
    """Heuristic helper to check whether a parsed dictionary resembles an auth log."""
    if not isinstance(record, dict):
        return False
    lower_map = {str(k).strip().lower(): v for k, v in record.items() if k is not None}
    lower_keys = set(lower_map.keys())
    has_user_or_ip = bool(lower_keys & (set(_USERNAME_KEYS) | set(_IP_KEYS)))
    if not has_user_or_ip:
        return False

    if lower_keys & (set(_STATUS_KEYS) | {"login_action", "auth_method"}):
        return True

    for action_key in _ACTION_KEYS:
        if action_key in lower_map and lower_map[action_key] is not None:
            action_val = str(lower_map[action_key]).strip().lower()
            if any(kw in action_val for kw in _AUTH_ACTION_KEYWORDS):
                return True

    return False


def _record_to_auth_event(
    record: Dict[str, Any],
    row_index: int,
    evidence_id: Optional[str] = None,
) -> Event:
    """Convert one raw auth dictionary record into a validated Event."""
    if not isinstance(record, dict):
        raise ValueError(f"Record #{row_index} is not a JSON object/mapping.")

    username = _pick_field(record, _USERNAME_KEYS)
    ip_address = _pick_field(record, _IP_KEYS)
    raw_timestamp = _pick_field(record, _TIMESTAMP_KEYS)
    raw_action = _pick_field(record, _ACTION_KEYS)
    raw_status = _pick_field(record, _STATUS_KEYS)
    source_info = _pick_field(record, _SOURCE_KEYS)

    if username is None and ip_address is None and raw_status is None and raw_action is None:
        raise ValueError(
            f"Record #{row_index} lacks recognizable authentication fields "
            "(username, ip_address, action, or status)."
        )

    normalized_action = _normalize_auth_action(raw_action, raw_status)
    status_str = str(raw_status).strip().lower() if raw_status is not None else None

    payload: Dict[str, Any] = {
        "username": str(username).strip() if username is not None else None,
        "ip_address": str(ip_address).strip() if ip_address is not None else None,
        "login_action": str(raw_action).strip() if raw_action is not None else None,
        "login_status": status_str,
        "source": str(source_info).strip() if source_info is not None else None,
        "raw_record": record,
    }

    return Event(
        timestamp=raw_timestamp,
        actor_user=payload["username"],
        actor_ip=payload["ip_address"],
        source_type="auth_log",
        target_resource=payload["source"],
        action=normalized_action,
        payload=payload,
        risk_flags=[],
        evidence_id=evidence_id,
    )


def _parse_records(
    records: Iterable[Dict[str, Any]],
    evidence_id: Optional[str] = None,
) -> AuthParseResult:
    """Parse an iterable of raw records, isolating per-record errors cleanly."""
    events: List[Event] = []
    warnings: List[str] = []
    records_failed = 0

    for idx, record in enumerate(records, start=1):
        try:
            event = _record_to_auth_event(record, row_index=idx, evidence_id=evidence_id)
            events.append(event)
        except Exception as exc:
            records_failed += 1
            warnings.append(f"Skipped malformed auth record #{idx}: {exc}")

    return AuthParseResult(
        events=events,
        warnings=warnings,
        records_parsed=len(events),
        records_failed=records_failed,
    )


def parse_auth_csv_text(
    csv_text: str,
    evidence_id: Optional[str] = None,
) -> AuthParseResult:
    """Parse CSV authentication logs into normalized Event objects."""
    if not csv_text or not csv_text.strip():
        raise AuthParseError("CSV authentication log is empty.")

    reader = csv.DictReader(io.StringIO(csv_text))
    if not reader.fieldnames:
        raise AuthParseError("CSV authentication log has no header row.")

    rows = list(reader)
    if not rows:
        raise AuthParseError("CSV authentication log contains headers but no data rows.")

    result = _parse_records(rows, evidence_id=evidence_id)
    if result.records_parsed == 0 and result.records_failed > 0:
        raise AuthParseError(
            f"All {result.records_failed} CSV authentication records were malformed."
        )
    return result


def parse_auth_json_text(
    json_text: str,
    evidence_id: Optional[str] = None,
) -> AuthParseResult:
    """Parse JSON or NDJSON authentication logs into normalized Event objects."""
    if not json_text or not json_text.strip():
        raise AuthParseError("JSON authentication log is empty.")

    records: List[Any]
    try:
        parsed = json.loads(json_text)
        if isinstance(parsed, list):
            records = parsed
        elif isinstance(parsed, dict):
            extracted = None
            for container_key in ("records", "logs", "events", "data", "items"):
                if isinstance(parsed.get(container_key), list):
                    extracted = parsed[container_key]
                    break
            records = extracted if extracted is not None else [parsed]
        else:
            raise AuthParseError("JSON authentication log must be an object or array of objects.")
    except json.JSONDecodeError as exc:
        # Attempt newline-delimited JSON (NDJSON) fallback
        lines = [line.strip() for line in json_text.splitlines() if line.strip()]
        if len(lines) > 1:
            records = []
            for idx, line in enumerate(lines, start=1):
                try:
                    records.append(json.loads(line))
                except json.JSONDecodeError as line_exc:
                    raise AuthParseError(
                        f"Invalid JSON syntax in authentication log (line {idx}): {line_exc}"
                    ) from line_exc
        else:
            raise AuthParseError(f"Invalid JSON syntax in authentication log: {exc}") from exc

    if not records:
        raise AuthParseError("JSON authentication log contains zero records.")

    result = _parse_records(records, evidence_id=evidence_id)
    if result.records_parsed == 0 and result.records_failed > 0:
        raise AuthParseError(
            f"All {result.records_failed} JSON authentication records were malformed."
        )
    return result


def parse_auth_file(
    file_path: Union[str, Path],
    evidence_id: Optional[str] = None,
) -> AuthParseResult:
    """Parse a CSV or JSON authentication log file from disk."""
    path = Path(file_path)
    if not path.exists() or not path.is_file():
        raise FileNotFoundError(f"Authentication log file not found: {path.name}")

    ext = path.suffix.lower()
    raw_text = path.read_text(encoding="utf-8", errors="replace")

    if ext == ".csv":
        return parse_auth_csv_text(raw_text, evidence_id=evidence_id)
    if ext == ".json":
        return parse_auth_json_text(raw_text, evidence_id=evidence_id)

    raise AuthParseError(f"Unsupported authentication log extension: {ext}")
