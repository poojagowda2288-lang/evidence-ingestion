"""Safe .eml email evidence parser built on Python's standard email library."""

from __future__ import annotations

from dataclasses import dataclass, field
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import getaddresses, parseaddr
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

from app.ingest.hasher import calculate_sha256_bytes
from app.ingest.schema import Event, normalize_timestamp


class EmailParseError(ValueError):
    """Raised when an .eml file cannot be parsed as a valid email message."""


@dataclass
class EmailParseResult:
    """Result returned by email parsing, including warnings for partial issues."""

    events: List[Event] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    records_parsed: int = 0
    records_failed: int = 0


def _extract_attachments_metadata(message: EmailMessage) -> List[Dict[str, Any]]:
    """Inspect MIME parts for attachments without executing or writing them to disk."""
    attachments: List[Dict[str, Any]] = []
    for part in message.walk():
        if part.is_multipart():
            continue
        disposition = (part.get_content_disposition() or "").lower()
        filename = part.get_filename()
        if disposition == "attachment" or filename:
            raw_payload = part.get_payload(decode=True) or b""
            attachments.append(
                {
                    "filename": filename or "unnamed_attachment",
                    "content_type": part.get_content_type(),
                    "size_bytes": len(raw_payload),
                    "sha256": calculate_sha256_bytes(raw_payload),
                }
            )
    return attachments


def _extract_email_body(message: EmailMessage) -> tuple[str, Optional[str]]:
    """Extract inert plain-text and optional HTML body strings without execution."""
    plain_parts: List[str] = []
    html_parts: List[str] = []

    if message.is_multipart():
        for part in message.walk():
            if part.is_multipart():
                continue
            disposition = (part.get_content_disposition() or "").lower()
            if disposition == "attachment":
                continue

            content_type = part.get_content_type()
            try:
                content = part.get_content()
            except Exception:
                raw = part.get_payload(decode=True) or b""
                content = raw.decode("utf-8", errors="replace")

            text = content if isinstance(content, str) else str(content)
            if content_type == "text/plain":
                plain_parts.append(text)
            elif content_type == "text/html":
                html_parts.append(text)
    else:
        content_type = message.get_content_type()
        try:
            content = message.get_content()
        except Exception:
            raw = message.get_payload(decode=True) or b""
            content = raw.decode("utf-8", errors="replace")

        text = content if isinstance(content, str) else str(content)
        if content_type == "text/html":
            html_parts.append(text)
        else:
            plain_parts.append(text)

    plain_body = "\n".join(p.strip() for p in plain_parts if p and p.strip())
    html_body = "\n".join(h.strip() for h in html_parts if h and h.strip()) or None
    return plain_body, html_body


def parse_eml_bytes(
    raw_bytes: bytes,
    evidence_id: Optional[str] = None,
) -> EmailParseResult:
    """Parse raw .eml bytes into normalized Event objects without executing content."""
    if not raw_bytes or not raw_bytes.strip():
        raise EmailParseError("Email file is empty.")

    try:
        message = BytesParser(policy=policy.default).parsebytes(raw_bytes)
    except Exception as exc:
        raise EmailParseError(f"Failed to parse .eml structure: {exc}") from exc

    # Verify the file actually contains recognizable email headers
    core_headers = ("from", "to", "subject", "date", "message-id")
    if not any(header in message for header in core_headers):
        raise EmailParseError("File does not contain standard email headers (From/To/Subject/Date).")

    warnings: List[str] = []

    raw_sender = str(message.get("From", "") or "").strip()
    _, sender_email = parseaddr(raw_sender)
    sender_value = sender_email or raw_sender or None

    raw_to = str(message.get("To", "") or "").strip()
    to_addresses = [addr for _, addr in getaddresses([raw_to]) if addr]
    recipient_value = ", ".join(to_addresses) if to_addresses else (raw_to or None)

    raw_cc = str(message.get("Cc", "") or "").strip()
    cc_addresses = [addr for _, addr in getaddresses([raw_cc]) if addr]

    subject = str(message.get("Subject", "") or "").strip()
    raw_date = str(message.get("Date", "") or "").strip()
    message_id = str(message.get("Message-ID", "") or "").strip() or None

    normalized_ts: Optional[str] = None
    if raw_date:
        try:
            normalized_ts = normalize_timestamp(raw_date)
        except ValueError:
            warnings.append(f"Unrecognized email Date header {raw_date!r}; timestamp set to None.")

    plain_body, html_body = _extract_email_body(message)
    body_text = plain_body if plain_body else (html_body or "")
    attachments = _extract_attachments_metadata(message)

    payload: Dict[str, Any] = {
        "sender": raw_sender or None,
        "sender_email": sender_email or None,
        "recipient": raw_to or None,
        "recipient_emails": to_addresses,
        "cc": cc_addresses,
        "subject": subject or None,
        "email_body": body_text,
        "attachments": attachments,
        "attachment_count": len(attachments),
        "message_id": message_id,
    }
    if html_body and plain_body:
        payload["html_body"] = html_body
    if raw_date and normalized_ts is None:
        payload["raw_date"] = raw_date

    event = Event(
        timestamp=normalized_ts,
        actor_user=sender_value,
        actor_ip=None,
        source_type="email",
        target_resource=recipient_value or subject or None,
        action="email_received",
        payload=payload,
        risk_flags=[],
        evidence_id=evidence_id,
    )

    return EmailParseResult(
        events=[event],
        warnings=warnings,
        records_parsed=1,
        records_failed=0,
    )


def parse_eml_file(
    file_path: Union[str, Path],
    evidence_id: Optional[str] = None,
) -> EmailParseResult:
    """Read an .eml file in binary mode and convert it to normalized Event records."""
    path = Path(file_path)
    if not path.exists() or not path.is_file():
        raise FileNotFoundError(f"Email evidence file not found: {path.name}")

    with path.open("rb") as handle:
        raw_bytes = handle.read()

    return parse_eml_bytes(raw_bytes, evidence_id=evidence_id)
