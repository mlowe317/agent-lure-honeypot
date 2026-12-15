"""Normalizer: schema validation, SQLite WAL staging, JSONL ingest and webhook shipping."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta
from pathlib import Path

import httpx
import pytest
from pydantic import ValidationError

from normalizer.jsonl import append_event
from normalizer.schema import (
    IOC,
    LookalikeDomainEvent,
    McpRequestEvent,
    PersonaSessionEvent,
    RedirectChainEvent,
    RedirectHop,
    parse_event,
)
from normalizer.shipper import Shipper, discover_artifacts, ingest_jsonl
from normalizer.staging import StagingStore


def _chain(**kw) -> RedirectChainEvent:
    base = dict(
        hops=[RedirectHop(url="https://a.example", mechanism="initial"), RedirectHop(url="https://b.example", status=200)],
        distinct_domains=2,
        final_url="https://b.example",
    )
    return RedirectChainEvent(**(base | kw))


# --------------------------------------------------------------------- schema
def test_round_trip_through_discriminated_union() -> None:
    ev = _chain(persona_id="retiree", iocs=[IOC(type="domain", value="b.example", reason="landing")])
    back = parse_event(ev.model_dump_json())
    assert isinstance(back, RedirectChainEvent)
    assert back == ev
    assert back.schema_version == "1.0" and back.source == "proxy"


def test_every_event_type_parses() -> None:
    samples = [
        _chain(),
        LookalikeDomainEvent(domain="paypa1.com", impersonates="paypal.com", technique="homoglyph"),
        PersonaSessionEvent(persona_id="p", query="q", search_engine="bing", ads_seen=0),
        McpRequestEvent(method="tools/call", tool_name="x", arguments={"a": 1}),
    ]
    for ev in samples:
        assert type(parse_event(json.loads(ev.model_dump_json()))) is type(ev)


@pytest.mark.parametrize(
    "bad",
    [
        {"event_type": "unknown_kind"},
        {"event_type": "lookalike_domain", "domain": "x", "impersonates": "y", "technique": "t", "severity": "apocalyptic"},
        {"event_type": "lookalike_domain", "domain": "x", "impersonates": "y", "technique": "t", "surprise": 1},
        {"event_type": "redirect_chain", "hops": [{"url": "https://a"}], "distinct_domains": 1, "final_url": "https://a"},
        {"event_type": "persona_session", "persona_id": "p", "query": "q", "search_engine": "bing", "ads_seen": -1},
        {"event_type": "lookalike_domain", "domain": "x", "impersonates": "y", "technique": "t",
         "timestamp": "2026-01-01T00:00:00"},
        {"event_type": "lookalike_domain", "domain": "x", "impersonates": "y", "technique": "t",
         "iocs": [{"type": "domain", "value": "x", "reason": "r", "confidence": 1.5}]},
    ],
)
def test_invalid_events_rejected(bad: dict) -> None:
    with pytest.raises(ValidationError):
        parse_event(bad)


def test_timestamps_normalized_to_utc() -> None:
    ev = parse_event({"event_type": "lookalike_domain", "domain": "x", "impersonates": "y", "technique": "t",
                      "timestamp": "2026-12-14T20:00:00-05:00"})
    assert ev.timestamp.utcoffset() == timedelta(0) and ev.timestamp.hour == 1


# -------------------------------------------------------------------- staging
def test_staging_uses_wal_and_is_idempotent(store: StagingStore) -> None:
    assert store.journal_mode() == "wal"
    ev = _chain()
    assert store.stage_event(ev) is True
    assert store.stage_event(ev) is False
    assert store.count_events(shipped=False) == 1


def test_jsonl_ingest_skips_bad_lines_and_partial_tail(store: StagingStore, tmp_path: Path) -> None:
    path = tmp_path / "proxy_iocs.jsonl"
    append_event(path, _chain())
    with path.open("a") as fh:
        fh.write('{"event_type": "nope"}\n')
        fh.write('{"event_type": "redirect_ch')  # writer mid-line
    assert ingest_jsonl(store, path) == 1
    assert store.count_events() == 1
    # Nothing new: offset stops before the partial line, so no double-count.
    assert ingest_jsonl(store, path) == 0
    with path.open("a") as fh:
        fh.write("\n")
    append_event(path, _chain())
    assert ingest_jsonl(store, path) == 1


# -------------------------------------------------------------------- shipper
def _mock_backend(received: dict, *, confirm: bool = True, fail_events: bool = False) -> httpx.Client:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["authorization"] == "Bearer k3y"
        if request.url.path.endswith("/artifacts"):
            body = request.read()
            received.setdefault("artifacts", []).append(body)
            if confirm:
                # Hash the uploaded file part itself, as a real backend would.
                boundary = request.headers["content-type"].split("boundary=")[1].encode()
                part = next(p for p in body.split(b"--" + boundary) if b'name="file"' in p)
                content = part.split(b"\r\n\r\n", 1)[1].rsplit(b"\r\n", 1)[0]
                return httpx.Response(201, json={"sha256": hashlib.sha256(content).hexdigest()})
            return httpx.Response(201, json={"sha256": "0" * 64})
        if fail_events:
            return httpx.Response(503)
        received.setdefault("events", []).extend(json.loads(request.content)["events"])
        return httpx.Response(202, json={"accepted": True})

    return httpx.Client(transport=httpx.MockTransport(handler))


def test_shipper_posts_events_and_marks_shipped(store: StagingStore) -> None:
    for _ in range(3):
        store.stage_event(_chain())
    received: dict = {}
    shipper = Shipper(store, "https://ingest.example/hook", "k3y", client=_mock_backend(received), batch_size=2)
    assert shipper.ship_events() == 3
    assert len(received["events"]) == 3
    assert store.count_events(shipped=False) == 0


def test_shipper_keeps_events_on_backend_failure(store: StagingStore) -> None:
    store.stage_event(_chain())
    shipper = Shipper(store, "https://ingest.example/hook", "k3y", client=_mock_backend({}, fail_events=True))
    assert shipper.ship_events() == 0
    assert store.count_events(shipped=False) == 1


def test_artifact_marked_uploaded_only_on_matching_sha(store: StagingStore, tmp_path: Path) -> None:
    cap = tmp_path / "cap"
    (cap / "har" / "p").mkdir(parents=True)
    (cap / "screenshots" / "p").mkdir(parents=True)
    har = cap / "har" / "p" / "a.har"
    har.write_text('{"log": {}}')
    png = cap / "screenshots" / "p" / "a.png"
    png.write_bytes(b"\x89PNG")
    (cap / "har" / "p" / "b.har.tmp").write_text("partial")
    assert discover_artifacts(store, cap) == 2

    Shipper(store, "https://ingest.example/hook", "k3y", client=_mock_backend({}, confirm=False)).ship_artifacts()
    assert store.uploaded_undeleted_artifacts() == []

    n = Shipper(store, "https://ingest.example/hook", "k3y", client=_mock_backend({})).ship_artifacts()
    assert n == 2
    up = {r["path"]: r["sha256"] for r in store.uploaded_undeleted_artifacts()}
    assert up[str(har)] == hashlib.sha256(har.read_bytes()).hexdigest()


def test_shipper_without_webhook_is_noop(store: StagingStore) -> None:
    store.stage_event(_chain())
    assert Shipper(store, None).ship_events() == 0
    assert store.count_events(shipped=False) == 1


def test_purge_shipped(store: StagingStore) -> None:
    ev = _chain()
    store.stage_event(ev)
    store.mark_shipped([ev.event_id])
    assert store.purge_shipped_before(datetime.now().astimezone() - timedelta(days=1)) == 0
    assert store.purge_shipped_before(datetime.now().astimezone() + timedelta(days=1)) == 1
