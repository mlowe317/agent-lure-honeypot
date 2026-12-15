"""IOC extraction: pure heuristics plus the mitmproxy addon driven with synthetic flows."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from mitmproxy.test import tflow, tutils

from normalizer.schema import parse_event
from proxy import launch
from proxy.ioc import (
    RedirectTracker,
    detect_lookalike,
    detect_obfuscated_js,
    extract_client_redirects,
    is_suspicious_chain,
    registrable_domain,
)
from proxy.mitm_addon import PERSONA_HEADER, HoneypotAddon
from tests.conftest import read_jsonl


# ------------------------------------------------------------------ heuristics
@pytest.mark.parametrize(
    ("host", "brand", "technique"),
    [
        ("paypa1.com", "paypal.com", "homoglyph"),
        ("xn--pypal-4ve.com", "paypal.com", "punycode_homoglyph"),
        ("gooogle.com", "google.com", "typosquat"),
        ("secure-paypal-login.com", "paypal.com", "combosquat"),
        ("microsoft-support-alert.net", "microsoft.com", "combosquat"),
        ("login.microsoft.com.verify-session.ru", "microsoft.com", "brand_in_subdomain"),
    ],
)
def test_lookalike_detected(host: str, brand: str, technique: str) -> None:
    hit = detect_lookalike(host)
    assert hit is not None
    assert (hit.impersonates, hit.technique) == (brand, technique)


@pytest.mark.parametrize(
    "host", ["www.google.com", "paypal.com", "amazon.co.uk", "googleapis.com", "purchase.com", "bbc.co.uk", "example.org"]
)
def test_legitimate_domains_not_flagged(host: str) -> None:
    assert detect_lookalike(host) is None


def test_registrable_domain_handles_multi_part_suffix() -> None:
    assert registrable_domain("https://a.b.example.co.uk/x?y=1") == "example.co.uk"


@pytest.mark.parametrize(
    ("src", "indicator"),
    [
        ('eval(atob("ZG9jdW1lbnQud3JpdGUoJ2hpJyk="))', "eval_atob"),
        ("eval(function(p,a,c,k,e,d){return p}('0',1,1,''.split('|'),0,{}))", "dean_edwards_packer"),
        ("var _0x3f2a=['push','shift'];", "obfuscator_io_array"),
        ("document.write(unescape('%3Cscript%3E'))", "document_write_unescape"),
        ("x=String.fromCharCode(" + ",".join(["104"] * 30) + ")", "fromcharcode_blob"),
        ('s="' + "\\x41" * 50 + '"', "hex_escape_blob"),
    ],
)
def test_obfuscated_js_detected(src: str, indicator: str) -> None:
    assert indicator in detect_obfuscated_js(src)


def test_plain_js_not_flagged() -> None:
    assert detect_obfuscated_js("function add(a, b) { return a + b; }\nconsole.log(add(1, 2));") == []


def test_client_redirects_extracted() -> None:
    html = (
        '<meta http-equiv="refresh" content="0; url=/next">'
        "<script>window.location.href = 'https://evil.example/land';</script>"
    )
    got = extract_client_redirects("https://hop.example/a", html)
    assert ("https://hop.example/next", "meta_refresh") in got
    assert ("https://evil.example/land", "javascript") in got


def test_redirect_tracker_builds_chain() -> None:
    t = RedirectTracker()
    t.on_redirect("p", "https://a.example/1", 302, "https://b.example/2")
    t.on_redirect("p", "https://b.example/2", 301, "https://c.example/3")
    t.on_redirect("p", "https://c.example/3", 302, "https://d.example/4")
    chain = t.on_final("p", "https://d.example/4", 200)
    assert chain is not None
    assert [h[0] for h in chain.hops] == [
        "https://a.example/1", "https://b.example/2", "https://c.example/3", "https://d.example/4"
    ]
    assert [h[1] for h in chain.hops] == [302, 301, 302, 200]
    assert is_suspicious_chain(chain)
    # Chains are per persona: another persona's final URL does not consume it.
    assert t.on_final("other", "https://d.example/4", 200) is None


# ----------------------------------------------------------------------- addon
def _flow(url: str, status: int = 200, headers: dict | None = None, body: bytes = b"", persona: str = "retiree"):
    f = tflow.tflow(req=tutils.treq(), resp=tutils.tresp(status_code=status, content=body))
    f.request.url = url
    f.request.headers[PERSONA_HEADER] = persona
    f.response.headers.clear()
    for k, v in (headers or {}).items():
        f.response.headers[k] = v
    return f


def _drive(addon: HoneypotAddon, flow) -> None:
    addon.request(flow)
    addon.response(flow)


@pytest.fixture
def addon(capture_dir: Path) -> HoneypotAddon:
    a = HoneypotAddon()
    a.capture_dir = capture_dir
    return a


def test_persona_header_stripped_before_upstream(addon: HoneypotAddon) -> None:
    f = _flow("https://www.bing.com/search?q=x", headers={"content-type": "text/html"}, body=b"<p>ok</p>")
    addon.request(f)
    assert PERSONA_HEADER not in f.request.headers
    assert f.metadata["persona"] == "retiree"


def test_multi_hop_ad_redirect_flagged_and_har_written(addon: HoneypotAddon, capture_dir: Path) -> None:
    _drive(addon, _flow("https://www.bing.com/aclick?ld=abc", 302, {"location": "https://track.adnet.example/c?id=9"}))
    _drive(addon, _flow("https://track.adnet.example/c?id=9", 302, {"location": "https://cloak.tds.example/r"}))
    _drive(
        addon,
        _flow(
            "https://cloak.tds.example/r", 200, {"content-type": "text/html"},
            b'<html><meta http-equiv="refresh" content="0;url=https://micros0ft-support-alert.com/scan"></html>',
        ),
    )
    _drive(
        addon,
        _flow(
            "https://micros0ft-support-alert.com/scan", 200, {"content-type": "text/html"},
            b"<html><script>eval(atob('YWxlcnQoMSk='))</script>Call 1-800-000-0000</html>",
        ),
    )
    addon.done()

    events = read_jsonl(capture_dir / "proxy_iocs.jsonl")
    for e in events:
        parse_event(e)  # every line must satisfy the normalized schema
    by_type: dict[str, list[dict]] = {}
    for e in events:
        by_type.setdefault(e["event_type"], []).append(e)

    (chain,) = by_type["redirect_chain"]
    assert [h["url"] for h in chain["hops"]] == [
        "https://www.bing.com/aclick?ld=abc",
        "https://track.adnet.example/c?id=9",
        "https://cloak.tds.example/r",
        "https://micros0ft-support-alert.com/scan",
    ]
    assert [h["mechanism"] for h in chain["hops"]] == ["initial", "http", "http", "meta_refresh"]
    assert chain["distinct_domains"] == 4
    assert chain["severity"] == "high"
    assert chain["persona_id"] == "retiree"
    assert {"type": "url", "value": "https://micros0ft-support-alert.com/scan"}.items() <= chain["iocs"][-1].items()

    (look,) = by_type["lookalike_domain"]
    assert look["domain"] == "micros0ft-support-alert.com"
    assert look["impersonates"] == "microsoft.com"

    (js,) = by_type["suspicious_content"]
    assert "eval_atob" in js["indicators"]
    assert any(i["type"] == "sha256" and i["value"] == js["sha256"] for i in js["iocs"])

    hars = list((capture_dir / "har" / "retiree").glob("*.har"))
    assert len(hars) == 1
    har = json.loads(hars[0].read_text())
    assert len(har["log"]["entries"]) == 4
    assert chain["har_path"] == str(hars[0])
    assert not list(capture_dir.rglob("*.tmp"))


def test_short_same_site_redirect_not_flagged(addon: HoneypotAddon, capture_dir: Path) -> None:
    _drive(addon, _flow("http://example.org/", 301, {"location": "https://example.org/"}))
    _drive(addon, _flow("https://example.org/", 200, {"content-type": "text/html"}, b"<p>hi</p>"))
    assert not (capture_dir / "proxy_iocs.jsonl").exists()


def test_executable_download_hashed(addon: HoneypotAddon, capture_dir: Path) -> None:
    payload = b"MZ\x90\x00fake-installer"
    _drive(addon, _flow("https://vlc-free-download.example/setup.exe", 200,
                        {"content-type": "application/octet-stream"}, payload))
    (ev,) = read_jsonl(capture_dir / "proxy_iocs.jsonl")
    assert ev["indicators"] == ["executable_download"]
    import hashlib

    assert ev["sha256"] == hashlib.sha256(payload).hexdigest()


def test_har_flushes_every_n_flows(addon: HoneypotAddon, capture_dir: Path) -> None:
    addon.flush_every = 2
    for i in range(5):
        _drive(addon, _flow(f"https://example.org/{i}", 200, {"content-type": "text/plain"}, b"x"))
    assert len(list((capture_dir / "har" / "retiree").glob("*.har"))) == 2
    addon.done()
    assert len(list((capture_dir / "har" / "retiree").glob("*.har"))) == 3


def test_launch_args_with_upstream_proxy() -> None:
    args = launch.build_args({"PROXY_URL": "http://us%40res:p%3Ass@gate.resi.example:7777", "CAPTURE_DIR": "/data/captures"})
    assert args[args.index("--mode") + 1] == "upstream:http://gate.resi.example:7777"
    assert "upstream_auth=us@res:p:ss" in args
    assert "capture_dir=/data/captures" in args
    assert "--mode" not in launch.build_args({})
