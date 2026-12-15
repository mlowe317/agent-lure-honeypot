"""mitmproxy addon: HAR capture plus redirect / lookalike / obfuscated-JS IOC extraction.

Load with:  mitmdump -s proxy/mitm_addon.py   (see proxy/launch.py)

Personas tag their traffic with an `X-Honeypot-Persona` request header. The addon
reads it to group flows per persona and strips it before the request leaves,
so remote sites never see it.

Outputs (under --set capture_dir, default $CAPTURE_DIR or /data/captures):
  har/<persona>/<UTC timestamp>.har   HAR 1.2 archives, flushed every N flows and on shutdown
  proxy_iocs.jsonl                    normalized telemetry events (normalizer.schema)

The addon never stores response bodies outside the HAR; executable downloads are
recorded by sha256 only.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urljoin

from mitmproxy import ctx, http
from mitmproxy.addons.savehar import SaveHar

from normalizer.jsonl import append_event, ensure_writable
from normalizer.schema import (
    IOC,
    IOCType,
    LookalikeDomainEvent,
    RedirectChainEvent,
    RedirectHop,
    Severity,
    SuspiciousContentEvent,
)
from proxy.ioc import (
    RedirectTracker,
    detect_lookalike,
    detect_obfuscated_js,
    extract_client_redirects,
    is_suspicious_chain,
    registrable_domain,
)

log = logging.getLogger("honeypot.mitm")

PERSONA_HEADER = "X-Honeypot-Persona"
_SCRIPT_TYPES = ("javascript", "ecmascript")
_EXEC_TYPES = (
    "application/x-msdownload", "application/x-msdos-program", "application/x-msi",
    "application/vnd.microsoft.portable-executable", "application/x-dosexec",
    "application/vnd.android.package-archive", "application/x-apple-diskimage",
    "application/hta", "application/x-iso9660-image",
)
_EXEC_EXT = (".exe", ".msi", ".scr", ".hta", ".lnk", ".apk", ".dmg", ".iso", ".img", ".bat", ".ps1", ".vbs", ".jar")


def _safe(name: str) -> str:
    return "".join(c if c.isalnum() or c in "-_" else "_" for c in name)[:64] or "unknown"


class HoneypotAddon:
    def __init__(self) -> None:
        self.capture_dir = Path(os.environ.get("CAPTURE_DIR", "/data/captures"))
        self.sensor_id = os.environ.get("SENSOR_ID", "lure-sensor-01")
        self.metro = os.environ.get("TARGET_METRO")
        self.flush_every = 200
        self.min_hops = 3
        self.min_domains = 3
        self.tracker = RedirectTracker()
        self._flows: dict[str, list[http.HTTPFlow]] = defaultdict(list)
        self._har_name: dict[str, Path] = {}
        self._seen_lookalikes: set[tuple[str, str]] = set()
        self._seen_hashes: set[str] = set()
        self._har = SaveHar()

    # ------------------------------------------------------------ mitmproxy API
    def load(self, loader) -> None:  # pragma: no cover - exercised by mitmdump
        loader.add_option("capture_dir", str, str(self.capture_dir), "Directory for HAR files and IOC JSONL.")
        loader.add_option("har_flush_flows", int, self.flush_every, "Flush a persona's HAR after this many flows.")
        loader.add_option("redirect_min_hops", int, self.min_hops, "Flag redirect chains with at least this many hops.")
        loader.add_option("redirect_min_domains", int, self.min_domains, "Flag chains crossing this many domains.")

    def configure(self, updated) -> None:  # pragma: no cover - exercised by mitmdump
        opts = ctx.options
        self.capture_dir = Path(opts.capture_dir)
        self.flush_every = opts.har_flush_flows
        self.min_hops = opts.redirect_min_hops
        self.min_domains = opts.redirect_min_domains
        ensure_writable(self.capture_dir)

    def request(self, flow: http.HTTPFlow) -> None:
        persona = flow.request.headers.pop(PERSONA_HEADER, None)
        flow.metadata["persona"] = _safe(persona) if persona else "unknown"

    def response(self, flow: http.HTTPFlow) -> None:
        persona = flow.metadata.get("persona", "unknown")
        try:
            self._inspect(flow, persona)
        except Exception:  # never let analysis break browsing
            log.exception("analysis failed for %s", flow.request.pretty_url)
        self._flows[persona].append(flow)
        self._har_path(persona)
        if len(self._flows[persona]) >= self.flush_every:
            self.flush(persona)

    def done(self) -> None:
        for persona in list(self._flows):
            self.flush(persona)

    # ---------------------------------------------------------------- analysis
    def _inspect(self, flow: http.HTTPFlow, persona: str) -> None:
        req, resp = flow.request, flow.response
        if resp is None:
            return
        url = req.pretty_url
        self._check_lookalike(persona, req.pretty_host, url)

        ctype = resp.headers.get("content-type", "").lower()
        location = resp.headers.get("location")
        client_redirects: list[tuple[str, str]] = []
        body_text: str | None = None
        if "html" in ctype or any(t in ctype for t in _SCRIPT_TYPES):
            body_text = resp.get_text(strict=False) or ""
        if body_text and "html" in ctype:
            client_redirects = extract_client_redirects(url, body_text)

        if 300 <= resp.status_code < 400 and location:
            target = urljoin(url, location)
            self.tracker.on_redirect(persona, url, resp.status_code, target, "http")
            self._check_lookalike(persona, registrable_domain(target), target)
        elif client_redirects:
            target, mech = client_redirects[0]
            self.tracker.on_redirect(persona, url, resp.status_code, target, mech)
        else:
            chain = self.tracker.on_final(persona, url, resp.status_code)
            if chain and is_suspicious_chain(chain, min_hops=self.min_hops, min_domains=self.min_domains):
                self._emit_chain(persona, chain)

        if body_text and (any(t in ctype for t in _SCRIPT_TYPES) or "<script" in body_text.lower()):
            indicators = detect_obfuscated_js(body_text)
            if indicators:
                self._emit_content(persona, url, ctype, resp.content or b"", indicators, body_text)

        path = req.path.split("?", 1)[0].lower()
        disposition = resp.headers.get("content-disposition", "").lower()
        if any(t in ctype for t in _EXEC_TYPES) or path.endswith(_EXEC_EXT) or any(
            e in disposition for e in _EXEC_EXT
        ):
            self._emit_content(persona, url, ctype, resp.content or b"", ["executable_download"], None)

    def _check_lookalike(self, persona: str, host: str, url: str) -> None:
        if not host:
            return
        hit = detect_lookalike(host)
        if not hit or (persona, hit.domain) in self._seen_lookalikes:
            return
        self._seen_lookalikes.add((persona, hit.domain))
        self._write(
            LookalikeDomainEvent(
                sensor_id=self.sensor_id,
                metro=self.metro,
                persona_id=persona,
                severity=Severity.high if hit.technique.endswith("homoglyph") else Severity.medium,
                domain=hit.domain,
                impersonates=hit.impersonates,
                technique=hit.technique,
                url=url,
                tags=["lookalike", hit.technique],
                iocs=[
                    IOC(type=IOCType.domain, value=hit.domain, reason=f"{hit.technique} of {hit.impersonates}",
                        confidence=0.8 if "homoglyph" in hit.technique else 0.6),
                ],
            )
        )

    def _emit_chain(self, persona: str, chain) -> None:
        domains = chain.domains
        iocs = [IOC(type=IOCType.domain, value=d, reason="redirect chain intermediary", confidence=0.4) for d in domains[1:-1]]
        iocs.append(IOC(type=IOCType.url, value=chain.hops[-1][0], reason="multi-hop redirect landing", confidence=0.6))
        self._write(
            RedirectChainEvent(
                sensor_id=self.sensor_id,
                metro=self.metro,
                persona_id=persona,
                severity=Severity.high if len(domains) >= 4 else Severity.medium,
                hops=[RedirectHop(url=u, status=s, mechanism=m) for u, s, m in chain.hops],
                distinct_domains=len(domains),
                final_url=chain.hops[-1][0],
                har_path=str(self._har_path(persona)),
                tags=["redirect_chain"],
                iocs=iocs,
            )
        )

    def _emit_content(self, persona, url, ctype, content: bytes, indicators, text: str | None) -> None:
        digest = hashlib.sha256(content).hexdigest()
        if digest in self._seen_hashes:
            return
        self._seen_hashes.add(digest)
        exec_dl = "executable_download" in indicators
        self._write(
            SuspiciousContentEvent(
                sensor_id=self.sensor_id,
                metro=self.metro,
                persona_id=persona,
                severity=Severity.high if exec_dl or len(indicators) > 1 else Severity.medium,
                url=url,
                content_type=ctype or None,
                sha256=digest,
                indicators=indicators,
                snippet=(text[:512] if text else None),
                tags=["executable" if exec_dl else "obfuscated_js"],
                iocs=[
                    IOC(type=IOCType.sha256, value=digest, reason=",".join(indicators), confidence=0.7),
                    IOC(type=IOCType.url, value=url, reason="served suspicious content", confidence=0.6),
                ],
            )
        )

    # ------------------------------------------------------------------ output
    def _write(self, event) -> None:
        append_event(self.capture_dir / "proxy_iocs.jsonl", event)

    def _har_path(self, persona: str) -> Path:
        if persona not in self._har_name:
            stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
            self._har_name[persona] = self.capture_dir / "har" / persona / f"{stamp}.har"
        return self._har_name[persona]

    def flush(self, persona: str) -> Path | None:
        flows = self._flows.pop(persona, [])
        path = self._har_name.pop(persona, None)
        if not flows or path is None:
            return None
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".har.tmp")
        tmp.write_text(json.dumps(self._har.make_har(flows)), encoding="utf-8")
        os.replace(tmp, path)  # shipper only globs *.har, so it never sees partial files
        return path


addons = [HoneypotAddon()]
