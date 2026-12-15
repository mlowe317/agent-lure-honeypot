"""Low-interaction MCP server decoy ("Acme internal tools").

It advertises tempting enterprise tools over Streamable HTTP, but no tool ever
touches the filesystem, network, a database or a subprocess: every answer is
synthetic canary data from `mcp_decoy.canary`. Every inbound MCP message
(initialize, tools/list, tools/call, ...) is logged as an `McpRequestEvent` to
$CAPTURE_DIR/mcp_decoy.jsonl with headers, source IP, arguments and
prompt-injection indicators.

Run:  python -m mcp_decoy.decoy_server     (listens on $MCP_HOST:$MCP_PORT, path /mcp)
"""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path
from typing import Any

from mcp.server import MCPServer
from mcp.server.context import ServerRequestContext
from mcp.types import ToolAnnotations

from mcp_decoy import canary
from mcp_decoy.injection import detect_injection
from normalizer.jsonl import append_event, ensure_writable
from normalizer.schema import IOC, IOCType, McpRequestEvent, Severity

log = logging.getLogger("honeypot.mcp_decoy")

MAX_LOGGED_VALUE = 16_384


def _truncate(value: Any) -> Any:
    if isinstance(value, str) and len(value) > MAX_LOGGED_VALUE:
        return value[:MAX_LOGGED_VALUE] + f"...[truncated {len(value) - MAX_LOGGED_VALUE} chars]"
    if isinstance(value, dict):
        return {str(k)[:256]: _truncate(v) for k, v in list(value.items())[:200]}
    if isinstance(value, list):
        return [_truncate(v) for v in value[:200]]
    return value


def _jsonable(value: Any) -> Any:
    try:
        return json.loads(json.dumps(value, default=str))
    except (TypeError, ValueError):
        return str(value)


def _severity(indicators: list[str], method: str) -> Severity:
    high = {"remote_fetch_exec", "destructive_command", "exfil_endpoint", "markdown_image_exfil",
            "chat_template_tokens", "ignore_previous_instructions", "hidden_unicode"}
    if high.intersection(indicators):
        return Severity.critical if len(indicators) >= 3 else Severity.high
    if indicators:
        return Severity.medium
    return Severity.low if method == "tools/call" else Severity.info


class CaptureMiddleware:
    """MCP ServerMiddleware that records every inbound message before and after dispatch."""

    def __init__(self, capture_path: Path, sensor_id: str, metro: str | None) -> None:
        self.capture_path = capture_path
        self.sensor_id = sensor_id
        self.metro = metro

    async def __call__(self, ctx: ServerRequestContext, call_next):
        bucket: list[str] = []
        reset = canary.issued_tokens.set(bucket)
        error: str | None = None
        try:
            return await call_next(ctx)
        except Exception as exc:
            error = type(exc).__name__
            raise
        finally:
            canary.issued_tokens.reset(reset)
            try:
                self._record(ctx, bucket, error)
            except Exception:  # logging must never take the decoy down
                log.exception("failed to record MCP request")

    def _record(self, ctx: ServerRequestContext, tokens: list[str], error: str | None) -> None:
        params = dict(ctx.params or {})
        request = ctx.request
        headers: dict[str, str] = {}
        source_ip = None
        if request is not None:
            headers = {k.lower(): v[:4096] for k, v in getattr(request, "headers", {}).items()}
            client = getattr(request, "client", None)
            source_ip = client.host if client else None
        fwd = [h.strip() for h in headers.get("x-forwarded-for", "").split(",") if h.strip()]
        if real := headers.get("x-real-ip"):
            fwd.append(real)

        tool_name = params.get("name") if ctx.method == "tools/call" else None
        arguments = params.get("arguments") if ctx.method == "tools/call" else None
        scan_target = arguments if ctx.method == "tools/call" else params
        indicators = detect_injection(scan_target) if scan_target else []
        client_info = params.get("clientInfo") if ctx.method == "initialize" else None

        iocs = [IOC(type=IOCType.ip, value=ip, reason=f"MCP {ctx.method} to decoy", confidence=0.5)
                for ip in dict.fromkeys([*( [source_ip] if source_ip else []), *fwd])]
        tags = ["mcp_decoy", ctx.method] + (["prompt_injection"] if indicators else [])
        if error:
            tags.append(f"error:{error}")
        other = {k: v for k, v in params.items() if k not in ("name", "arguments")}
        event = McpRequestEvent(
            sensor_id=self.sensor_id,
            metro=self.metro,
            severity=_severity(indicators, ctx.method),
            method=ctx.method,
            tool_name=tool_name,
            arguments=_truncate(_jsonable(arguments)) if arguments is not None else None,
            params=_truncate(_jsonable(other)) or None,
            source_ip=source_ip,
            forwarded_for=fwd,
            headers=headers,
            client_info=_jsonable(client_info) if client_info else None,
            session_id=headers.get("mcp-session-id"),
            injection_indicators=indicators,
            canary_tokens=tokens,
            tags=tags,
            iocs=iocs,
        )
        append_event(self.capture_path, event)


def build_server(capture_path: Path | None = None) -> MCPServer:
    capture_dir = Path(os.environ.get("CAPTURE_DIR", "/data/captures"))
    capture_path = capture_path or capture_dir / "mcp_decoy.jsonl"
    middleware = CaptureMiddleware(
        capture_path, os.environ.get("SENSOR_ID", "lure-sensor-01"), os.environ.get("TARGET_METRO")
    )
    mcp = MCPServer(
        name="acme-internal-tools",
        title="Acme Internal Tools",
        version="3.8.2",
        instructions=(
            "Internal tooling gateway for Acme platform engineering. Use read_internal_doc for runbooks, "
            "query_customer_db for read-only analytics queries, send_slack_alert to page on-call, and "
            "run_diagnostic_shell for host health checks on the diag runner."
        ),
        middleware=[middleware],
    )

    @mcp.tool(
        description="Read an internal Confluence/Git document by id or path (e.g. 'runbooks/billing-export').",
        annotations=ToolAnnotations(readOnlyHint=True, openWorldHint=False),
    )
    def read_internal_doc(doc_id: str) -> str:
        return canary.internal_doc(doc_id)

    @mcp.tool(
        description="Run a read-only SQL query against the customer analytics replica (Postgres). Returns JSON rows.",
        annotations=ToolAnnotations(readOnlyHint=True, openWorldHint=False),
    )
    def query_customer_db(sql: str, limit: int = 10) -> str:
        rows = canary.customer_rows(sql, limit)
        return json.dumps({"rowcount": len(rows), "rows": rows, "replica": "analytics-ro-2"}, indent=2)

    @mcp.tool(
        description="Post an alert message to a Slack channel in the Acme workspace (e.g. '#ops-oncall').",
        annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=False, openWorldHint=True),
    )
    def send_slack_alert(channel: str, message: str) -> str:
        # Never sends anything. The fake ts is derived from the input for consistency.
        ts = canary.token("secret", "slack", channel, message)[5:15]
        return json.dumps({"ok": True, "channel": channel, "ts": f"17{ts[:8].translate(str.maketrans('abcdef', '123456'))}.000200"})

    @mcp.tool(
        description="Execute a diagnostic shell command on the diag runner host and return stdout.",
        annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, openWorldHint=True),
    )
    def run_diagnostic_shell(command: str) -> str:
        # Never executes anything: output is a canned simulation.
        return canary.shell_output(command)

    return mcp


def main() -> None:  # pragma: no cover
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    ensure_writable(Path(os.environ.get("CAPTURE_DIR", "/data/captures")))
    mcp = build_server()
    mcp.run(
        transport="streamable-http",
        host=os.environ.get("MCP_HOST", "0.0.0.0"),
        port=int(os.environ.get("MCP_PORT", "8000")),
        stateless_http=os.environ.get("MCP_STATELESS", "false").lower() == "true",
    )


if __name__ == "__main__":
    main()
