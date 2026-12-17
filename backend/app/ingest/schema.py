"""Unified normalized Event schema for the Corporate Espionage Forensic System."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator

_COMMON_DATE_FORMATS = (
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%d %H:%M:%S.%f",
    "%Y/%m/%d %H:%M:%S",
    "%Y-%m-%d %H:%M",
    "%d-%m-%Y %H:%M:%S",
    "%m/%d/%Y %H:%M:%S",
    "%Y-%m-%d",
)


def normalize_timestamp(value: Any) -> Optional[str]:
    """Normalize timestamps from ISO, RFC 2822, Unix epoch, or common formats to ISO 8601 UTC."""
    if value is None:
        return None

    if isinstance(value, datetime):
        dt = value
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        else:
            dt = dt.astimezone(timezone.utc)
        return dt.isoformat()

    if isinstance(value, (int, float)):
        dt = datetime.fromtimestamp(value, tz=timezone.utc)
        return dt.isoformat()

    if isinstance(value, str):
        raw = value.strip()
        if not raw:
            return None

        # Handle numeric timestamp strings (e.g. "1700000000")
        if raw.isdigit():
            dt = datetime.fromtimestamp(int(raw), tz=timezone.utc)
            return dt.isoformat()

        # Handle ISO 8601 strings (including trailing 'Z')
        iso_candidate = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
        try:
            dt = datetime.fromisoformat(iso_candidate)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            else:
                dt = dt.astimezone(timezone.utc)
            return dt.isoformat()
        except ValueError:
            pass

        # Handle RFC 2822 email Date headers (e.g. "Thu, 17 Dec 2026 09:20:37 -0800")
        try:
            dt = parsedate_to_datetime(raw)
            if dt is not None:
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                else:
                    dt = dt.astimezone(timezone.utc)
                return dt.isoformat()
        except (TypeError, ValueError):
            pass

        # Handle common log timestamp formats
        for fmt in _COMMON_DATE_FORMATS:
            try:
                dt = datetime.strptime(raw, fmt).replace(tzinfo=timezone.utc)
                return dt.isoformat()
            except ValueError:
                continue

        raise ValueError(f"Unrecognized timestamp format: {raw!r}")

    raise ValueError(f"Unsupported timestamp type: {type(value).__name__}")


class Event(BaseModel):
    """Normalized forensic event consumed by downstream detection and correlation modules.

    Extra fields are permitted (ConfigDict extra='allow') so future detection,
    scoring, ML/DL anomaly, and timeline modules can attach derived fields
    without breaking validation.
    """

    model_config = ConfigDict(extra="allow", str_strip_whitespace=True)

    event_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: Optional[str] = None
    actor_user: Optional[str] = None
    actor_ip: Optional[str] = None
    source_type: str
    target_resource: Optional[str] = None
    action: str
    payload: Dict[str, Any] = Field(default_factory=dict)
    risk_flags: List[str] = Field(default_factory=list)
    evidence_id: Optional[str] = None

    @field_validator("event_id", mode="before")
    @classmethod
    def ensure_event_id(cls, value: Any) -> str:
        """Generate a UUID4 event_id automatically when missing or blank."""
        if value is None or (isinstance(value, str) and not value.strip()):
            return str(uuid.uuid4())
        return str(value).strip()

    @field_validator("timestamp", mode="before")
    @classmethod
    def validate_and_normalize_timestamp(cls, value: Any) -> Optional[str]:
        """Convert valid timestamp inputs into normalized ISO 8601 UTC strings."""
        return normalize_timestamp(value)

    @field_validator("source_type", "action", mode="before")
    @classmethod
    def validate_required_non_empty(cls, value: Any) -> str:
        """Ensure required categorical fields are non-empty strings."""
        if not isinstance(value, str) or not value.strip():
            raise ValueError("Field must be a non-empty string.")
        return value.strip()

    @field_validator("actor_user", "actor_ip", "target_resource", mode="before")
    @classmethod
    def empty_string_to_none(cls, value: Any) -> Optional[str]:
        """Convert empty optional string values to None."""
        if value is None:
            return None
        if isinstance(value, str):
            stripped = value.strip()
            return stripped if stripped else None
        return str(value)

    @field_validator("risk_flags", mode="before")
    @classmethod
    def ensure_risk_flags_list(cls, value: Any) -> List[str]:
        """Ensure risk_flags is always a list of strings."""
        if value is None:
            return []
        if isinstance(value, str):
            return [value.strip()] if value.strip() else []
        if isinstance(value, list):
            return [str(item).strip() for item in value if str(item).strip()]
        raise ValueError("risk_flags must be a list of strings.")
