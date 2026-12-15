from __future__ import annotations

import json
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from dashboard.app import create_app
from dashboard.persona_store import PersonaStore
from normalizer.jsonl import append_event
from normalizer.schema import (
    IOC,
    LookalikeDomainEvent,
    McpRequestEvent,
    PersonaSessionEvent,
    Severity,
)
from personas.profiles import DEFAULT_PROFILES, load_personas

WRITE = {"X-Dashboard": "1"}


@pytest.fixture
def personas_file(tmp_path: Path) -> Path:
    p = tmp_path / "config" / "profiles.json"
    PersonaStore(p).ensure_seeded()
    return p


@pytest.fixture
def client(capture_dir: Path, personas_file: Path) -> TestClient:
    shot = capture_dir / "screenshots" / "retiree_medicare" / "20261215T010203000000Z-serp.png"
    shot.parent.mkdir(parents=True)
    shot.write_bytes(b"\x89PNG\r\n\x1a\nfake")
    har = capture_dir / "har" / "retiree_medicare" / "20261215T010203Z.har"
    har.parent.mkdir(parents=True)
    har.write_text(json.dumps({"log": {"entries": [{
        "startedDateTime": "2026-12-15T01:02:03Z",
        "request": {"method": "GET", "url": "https://evil.example/<script>"},
        "response": {"status": 302, "redirectURL": "https://next.example/", "content": {"mimeType": "text/html", "size": 10}},
    }]}}))
    append_event(capture_dir / "personas.jsonl", PersonaSessionEvent(
        persona_id="retiree_medicare", query="medicare plans", search_engine="bing", ads_seen=2,
        screenshots=[f"/data/captures/{shot.relative_to(capture_dir).as_posix()}"]))
    append_event(capture_dir / "proxy_iocs.jsonl", LookalikeDomainEvent(
        persona_id="retiree_medicare", domain="paypa1.example", impersonates="paypal.com", technique="homoglyph",
        severity=Severity.high, iocs=[IOC(type="domain", value="paypa1.example", reason="lookalike", confidence=0.9)]))
    append_event(capture_dir / "mcp_decoy.jsonl", McpRequestEvent(
        method="tools/call", tool_name="query_db", source_ip="172.17.0.1", severity=Severity.medium,
        iocs=[IOC(type="domain", value="paypa1.example", reason="seen in args", confidence=0.4)]))
    # A rotated archive and a half-written trailing line must both be handled.
    (capture_dir / "personas.jsonl.20261201T000000Z").write_text(
        PersonaSessionEvent(persona_id="college_deal_hunter", query="free vlc", search_engine="google", ads_seen=0)
        .model_dump_json() + "\n")
    with (capture_dir / "proxy_iocs.jsonl").open("a") as fh:
        fh.write('{"event_id": "partial"')
    return TestClient(create_app(capture_dir, personas_file), base_url="http://127.0.0.1:8088")


def test_summary_counts_all_files(client: TestClient) -> None:
    s = client.get("/api/summary").json()
    assert s["total_events"] == 4
    assert s["by_type"] == {"persona_session": 2, "lookalike_domain": 1, "mcp_request": 1}
    assert s["decoy_hits"] == 1 and s["high_or_worse"] == 1
    assert s["screenshot_count"] == 1 and s["har_count"] == 1 and s["ioc_count"] == 1


def test_event_filters(client: TestClient) -> None:
    assert client.get("/api/events", params={"type": "mcp_request"}).json()["total"] == 1
    assert client.get("/api/events", params={"severity": "medium"}).json()["total"] == 2
    assert client.get("/api/events", params={"persona": "college_deal_hunter"}).json()["total"] == 1
    r = client.get("/api/events", params={"q": "medicare plans"}).json()
    assert r["total"] == 1
    assert r["events"][0]["screenshot_files"] == ["screenshots/retiree_medicare/20261215T010203000000Z-serp.png"]


def test_iocs_aggregate(client: TestClient) -> None:
    [ioc] = client.get("/api/iocs").json()["iocs"]
    assert ioc["value"] == "paypa1.example" and ioc["count"] == 2 and ioc["confidence"] == 0.9
    assert set(ioc["event_types"]) == {"lookalike_domain", "mcp_request"}


def test_files_and_har(client: TestClient) -> None:
    shots = client.get("/api/screenshots").json()["screenshots"]
    r = client.get(f"/files/{shots[0]['path']}")
    assert r.status_code == 200 and r.headers["content-type"] == "image/png"
    har = client.get("/api/har").json()["files"][0]["path"]
    detail = client.get(f"/api/har/{har}").json()
    assert detail["entries"][0]["url"] == "https://evil.example/<script>"
    raw = client.get(f"/files/{har}")
    assert raw.headers["content-type"] == "application/octet-stream"
    assert raw.headers["content-disposition"].startswith("attachment")


@pytest.mark.parametrize("path", ["/files/../config/profiles.json", "/files/personas.jsonl", "/files/%2e%2e/x.png",
                                  "/files//etc/passwd.png", "/api/har/..%2F..%2Fetc%2Fpasswd.har"])
def test_path_traversal_refused(client: TestClient, path: str) -> None:
    assert client.get(path).status_code == 404


def test_security_headers_and_host_check(client: TestClient) -> None:
    r = client.get("/")
    assert r.status_code == 200 and "script-src 'self'" in r.headers["content-security-policy"]
    assert client.get("/api/summary", headers={"Host": "attacker.example"}).status_code == 403


def test_writes_need_header_and_same_origin(client: TestClient) -> None:
    body = load_personas(DEFAULT_PROFILES)[0].model_dump() | {"id": "new_one"}
    assert client.post("/api/personas", json=body).status_code == 403
    r = client.post("/api/personas", json=body, headers=WRITE | {"Origin": "https://evil.example"})
    assert r.status_code == 403
    assert client.post("/api/personas", json=body, headers=WRITE | {"Origin": "http://127.0.0.1:8088"}).status_code == 201


def test_persona_crud_round_trip(client: TestClient, personas_file: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    base = client.get("/api/personas").json()["personas"]
    new = base[0] | {"id": "night_shift_nurse", "display_name": "Nurse", "queries": ["scrubs sale {metro}"]}
    assert client.post("/api/personas", json=new, headers=WRITE).status_code == 201
    assert client.post("/api/personas", json=new, headers=WRITE).status_code == 409
    bad = new | {"id": "Bad Id!", "search_engines": []}
    r = client.post("/api/personas", json=bad, headers=WRITE)
    assert r.status_code == 422 and r.json()["details"]

    renamed = new | {"id": "night_nurse", "queries": ["urgent care {metro}", "scrubs sale"]}
    assert client.put("/api/personas/night_shift_nurse", json=renamed, headers=WRITE).status_code == 200
    assert client.put("/api/personas/missing", json=renamed, headers=WRITE).status_code == 404

    # The runner reads the same file through PERSONAS_FILE.
    monkeypatch.setenv("PERSONAS_FILE", str(personas_file))
    ids = [p.id for p in load_personas()]
    assert "night_nurse" in ids and "night_shift_nurse" not in ids
    assert len(ids) == len(base) + 1

    assert client.delete("/api/personas/night_nurse", headers=WRITE).status_code == 204
    assert client.delete("/api/personas/night_nurse", headers=WRITE).status_code == 404
    assert [p.id for p in load_personas()] == [p["id"] for p in base]


def test_runner_falls_back_to_bundled_profiles(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("PERSONAS_FILE", str(tmp_path / "missing.json"))
    assert [p.id for p in load_personas()] == [p.id for p in load_personas(DEFAULT_PROFILES)]


def test_email_events_and_raw_download(client: TestClient, capture_dir: Path, personas_file: Path) -> None:
    from email.message import EmailMessage

    from mail_lure.parser import parse_message

    m = EmailMessage()
    m["From"] = "Medicare Benefits <help@medicare-benefits.example>"
    m["To"] = "dorothy@lures.example"
    m["Subject"] = "<b>Your new Medicare card</b>"
    m.set_content("Your Medicare card benefit is ready. Call 317-555-0100.")
    raw_file = capture_dir / "email" / "retiree_medicare" / "20261215T120000Z-abc.eml.gz"
    raw_file.parent.mkdir(parents=True)
    raw_file.write_bytes(b"\x1f\x8bfake")
    ev = parse_message(m.as_bytes(), mailbox="lures", folder="INBOX", persona_id="retiree_medicare",
                       raw_path=f"/data/captures/{raw_file.relative_to(capture_dir).as_posix()}")
    append_event(capture_dir / "email.jsonl", ev)

    assert client.get("/api/summary").json()["emails"] == 1
    (row,) = client.get("/api/events", params={"type": "email_received"}).json()["events"]
    assert row["subject"] == "<b>Your new Medicare card</b>"  # stored as text, rendered with textContent
    assert row["raw_file"] == raw_file.relative_to(capture_dir).as_posix()
    r = client.get(f"/files/{row['raw_file']}")
    assert r.status_code == 200 and r.headers["content-type"] == "application/octet-stream"
    assert r.headers["content-disposition"].startswith("attachment")
    phones = {i["value"] for i in client.get("/api/iocs", params={"type": "phone"}).json()["iocs"]}
    assert phones == {"+13175550100"}

    # .gz is only served from the email folder.
    stray = capture_dir / "har" / "retiree_medicare" / "x.gz"
    stray.write_bytes(b"x")
    assert client.get("/files/har/retiree_medicare/x.gz").status_code == 404


def test_persona_lure_email_field(client: TestClient) -> None:
    p = client.get("/api/personas").json()["personas"][0]
    assert client.put(f"/api/personas/{p['id']}", json=p | {"email": "dorothy@lures.example"}, headers=WRITE).status_code == 200
    saved = next(x for x in client.get("/api/personas").json()["personas"] if x["id"] == p["id"])
    assert saved["email"] == "dorothy@lures.example"
    assert client.put(f"/api/personas/{p['id']}", json=p | {"email": "not an email"}, headers=WRITE).status_code == 422
