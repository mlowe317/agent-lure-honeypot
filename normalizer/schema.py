"""Normalized telemetry schema (Pydantic v2).

Every sensor (browser personas, the mitmproxy addon, the MCP decoy, the mail lure) emits one
of these event models as a single JSON line. The `event_type` field is the
discriminator, so any line can be parsed back with `parse_event()`.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from enum import StrEnum
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, field_validator

SCHEMA_VERSION = "1.0"


def _now() -> datetime:
    return datetime.now(UTC)


class Severity(StrEnum):
    info = "info"
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


class Source(StrEnum):
    persona = "persona"
    proxy = "proxy"
    mcp_decoy = "mcp_decoy"
    email = "email"


class IOCType(StrEnum):
    url = "url"
    domain = "domain"
    ip = "ip"
    sha256 = "sha256"
    email = "email"
    phone = "phone"


class IOC(BaseModel):
    model_config = ConfigDict(frozen=True)

    type: IOCType
    value: str = Field(min_length=1, max_length=4096)
    reason: str = Field(min_length=1)
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)


class _EventBase(BaseModel):
    model_config = ConfigDict(extra="forbid", use_enum_values=True)

    schema_version: Literal["1.0"] = SCHEMA_VERSION
    event_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: datetime = Field(default_factory=_now)
    sensor_id: str = "lure-sensor-01"
    source: Source
    severity: Severity = Severity.info
    metro: str | None = None
    tags: list[str] = Field(default_factory=list)
    iocs: list[IOC] = Field(default_factory=list)

    @field_validator("timestamp")
    @classmethod
    def _require_tz(cls, v: datetime) -> datetime:
        if v.tzinfo is None:
            raise ValueError("timestamp must be timezone-aware")
        return v.astimezone(UTC)


class RedirectHop(BaseModel):
    url: str
    status: int | None = None
    mechanism: Literal["http", "meta_refresh", "javascript", "initial"] = "http"


class RedirectChainEvent(_EventBase):
    event_type: Literal["redirect_chain"] = "redirect_chain"
    source: Source = Source.proxy
    persona_id: str | None = None
    hops: list[RedirectHop] = Field(min_length=2)
    distinct_domains: int = Field(ge=1)
    final_url: str
    har_path: str | None = None


class SuspiciousContentEvent(_EventBase):
    event_type: Literal["suspicious_content"] = "suspicious_content"
    source: Source = Source.proxy
    persona_id: str | None = None
    url: str
    content_type: str | None = None
    sha256: str | None = None
    indicators: list[str] = Field(min_length=1)
    snippet: str | None = Field(default=None, max_length=2048)


class LookalikeDomainEvent(_EventBase):
    event_type: Literal["lookalike_domain"] = "lookalike_domain"
    source: Source = Source.proxy
    persona_id: str | None = None
    domain: str
    impersonates: str
    technique: str
    url: str | None = None


class PersonaSessionEvent(_EventBase):
    event_type: Literal["persona_session"] = "persona_session"
    source: Source = Source.persona
    persona_id: str
    query: str
    search_engine: str
    ads_seen: int = Field(ge=0)
    ads_followed: list[str] = Field(default_factory=list)
    landing_urls: list[str] = Field(default_factory=list)
    screenshots: list[str] = Field(default_factory=list)
    blocked_navigations: list[str] = Field(default_factory=list)
    error: str | None = None


class McpRequestEvent(_EventBase):
    """One inbound MCP message to the decoy (initialize, tools/list, tools/call, ...)."""

    event_type: Literal["mcp_request"] = "mcp_request"
    source: Source = Source.mcp_decoy
    method: str
    tool_name: str | None = None
    arguments: dict[str, Any] | None = None
    params: dict[str, Any] | None = None
    source_ip: str | None = None
    forwarded_for: list[str] = Field(default_factory=list)
    headers: dict[str, str] = Field(default_factory=dict)
    client_info: dict[str, Any] | None = None
    session_id: str | None = None
    injection_indicators: list[str] = Field(default_factory=list)
    canary_tokens: list[str] = Field(default_factory=list)


class EmailAttachment(BaseModel):
    """Metadata for one attachment. The bytes are hashed, never opened or executed."""

    filename: str | None = Field(default=None, max_length=512)
    content_type: str
    size: int = Field(ge=0)
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    flags: list[str] = Field(default_factory=list)


class EmailReceivedEvent(_EventBase):
    """One message that arrived in a persona's lure inbox (read-only IMAP fetch)."""

    event_type: Literal["email_received"] = "email_received"
    source: Source = Source.email
    persona_id: str | None = None
    mailbox: str
    folder: str
    message_id: str | None = None
    subject: str | None = Field(default=None, max_length=1024)
    from_address: str | None = None
    from_display: str | None = Field(default=None, max_length=512)
    reply_to: list[str] = Field(default_factory=list)
    return_path: str | None = None
    to: list[str] = Field(default_factory=list)
    date_header: str | None = None
    received_ips: list[str] = Field(default_factory=list)
    auth_results: dict[str, str] = Field(default_factory=dict)
    urls: list[str] = Field(default_factory=list)
    phone_numbers: list[str] = Field(default_factory=list)
    attachments: list[EmailAttachment] = Field(default_factory=list)
    indicators: list[str] = Field(default_factory=list)
    snippet: str | None = Field(default=None, max_length=2048)
    size: int = Field(default=0, ge=0)
    sha256: str | None = None
    raw_path: str | None = None


TelemetryEvent = Annotated[
    RedirectChainEvent
    | SuspiciousContentEvent
    | LookalikeDomainEvent
    | PersonaSessionEvent
    | McpRequestEvent
    | EmailReceivedEvent,
    Field(discriminator="event_type"),
]

_ADAPTER: TypeAdapter[TelemetryEvent] = TypeAdapter(TelemetryEvent)


def parse_event(data: str | bytes | dict[str, Any]) -> TelemetryEvent:
    """Validate a JSON line (or dict) into the matching event model."""
    if isinstance(data, (str, bytes)):
        return _ADAPTER.validate_json(data)
    return _ADAPTER.validate_python(data)


def to_jsonl(event: BaseModel) -> str:
    return event.model_dump_json() + "\n"
