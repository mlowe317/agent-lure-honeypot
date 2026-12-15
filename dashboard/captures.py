"""Read-only views over the capture directory (JSONL events, screenshots, HAR files).

Everything here treats capture content as hostile: it is parsed as data and
returned as JSON, never rendered as markup by the server.
"""

from __future__ import annotations

import json
import threading
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Any

EVENT_GLOBS = ("*.jsonl", "*.jsonl.*")
SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass
class _CachedFile:
    size: int
    mtime_ns: int
    events: list[dict[str, Any]] = field(default_factory=list)


def _read_events(path: Path) -> list[dict[str, Any]]:
    events = []
    with path.open("rb") as fh:
        data = fh.read()
    data = data[: data.rfind(b"\n") + 1]  # skip a half-written trailing line
    for raw in data.splitlines():
        if not raw.strip():
            continue
        try:
            ev = json.loads(raw)
        except ValueError:
            continue
        if isinstance(ev, dict) and ev.get("event_id") and ev.get("event_type"):
            ev["_file"] = path.name
            events.append(ev)
    return events


class CaptureReader:
    """Loads events from every current and rotated JSONL file, re-reading only files that changed."""

    def __init__(self, capture_dir: Path) -> None:
        self.capture_dir = Path(capture_dir)
        self._cache: dict[Path, _CachedFile] = {}
        self._lock = threading.Lock()

    # ----------------------------------------------------------------- events
    def events(self) -> list[dict[str, Any]]:
        files = sorted({p for g in EVENT_GLOBS for p in self.capture_dir.glob(g) if p.is_file()})
        with self._lock:
            for stale in set(self._cache) - set(files):
                del self._cache[stale]
            for p in files:
                try:
                    st = p.stat()
                except FileNotFoundError:
                    continue
                cached = self._cache.get(p)
                if cached is None or cached.size != st.st_size or cached.mtime_ns != st.st_mtime_ns:
                    self._cache[p] = _CachedFile(st.st_size, st.st_mtime_ns, _read_events(p))
            seen: dict[str, dict[str, Any]] = {}
            for cached in self._cache.values():
                for ev in cached.events:
                    seen.setdefault(ev["event_id"], ev)
        return sorted(seen.values(), key=lambda e: str(e.get("timestamp", "")), reverse=True)

    def filter_events(
        self,
        *,
        event_type: str | None = None,
        source: str | None = None,
        min_severity: str | None = None,
        persona: str | None = None,
        q: str | None = None,
        since: str | None = None,
    ) -> list[dict[str, Any]]:
        out = []
        floor = SEVERITY_RANK.get(min_severity or "", 0)
        needle = (q or "").strip().lower()
        for ev in self.events():
            if event_type and ev.get("event_type") != event_type:
                continue
            if source and ev.get("source") != source:
                continue
            if SEVERITY_RANK.get(ev.get("severity", "info"), 0) < floor:
                continue
            if persona and ev.get("persona_id") != persona:
                continue
            if since and str(ev.get("timestamp", "")) < since:
                continue
            if needle and needle not in json.dumps(ev, ensure_ascii=False).lower():
                continue
            out.append(ev)
        return out

    def summary(self) -> dict[str, Any]:
        events = self.events()
        by_type: dict[str, int] = {}
        by_severity: dict[str, int] = {}
        by_persona: dict[str, int] = {}
        for ev in events:
            by_type[ev["event_type"]] = by_type.get(ev["event_type"], 0) + 1
            sev = ev.get("severity", "info")
            by_severity[sev] = by_severity.get(sev, 0) + 1
            if pid := ev.get("persona_id"):
                by_persona[pid] = by_persona.get(pid, 0) + 1
        return {
            "total_events": len(events),
            "latest": events[0].get("timestamp") if events else None,
            "by_type": by_type,
            "by_severity": by_severity,
            "by_persona": by_persona,
            "ioc_count": len(self.iocs()),
            "screenshot_count": len(self.screenshots()),
            "har_count": len(self.har_files()),
            "decoy_hits": by_type.get("mcp_request", 0),
            "emails": by_type.get("email_received", 0),
            "high_or_worse": sum(1 for e in events if SEVERITY_RANK.get(e.get("severity", "info"), 0) >= 3),
            "recent_alerts": [e for e in events if SEVERITY_RANK.get(e.get("severity", "info"), 0) >= 2][:10],
        }

    def iocs(self) -> list[dict[str, Any]]:
        agg: dict[tuple[str, str], dict[str, Any]] = {}
        for ev in self.events():
            for ioc in ev.get("iocs") or []:
                if not isinstance(ioc, dict) or not ioc.get("value"):
                    continue
                key = (str(ioc.get("type", "")), str(ioc["value"]))
                row = agg.get(key)
                ts = str(ev.get("timestamp", ""))
                if row is None:
                    row = agg[key] = {
                        "type": key[0], "value": key[1], "count": 0, "confidence": 0.0,
                        "first_seen": ts, "last_seen": ts, "reasons": [], "event_types": [],
                        "personas": [], "event_ids": [],
                    }
                row["count"] += 1
                row["confidence"] = max(row["confidence"], float(ioc.get("confidence") or 0))
                row["first_seen"] = min(row["first_seen"], ts)
                row["last_seen"] = max(row["last_seen"], ts)
                for k, v in (("reasons", ioc.get("reason")), ("event_types", ev.get("event_type")),
                             ("personas", ev.get("persona_id"))):
                    if v and v not in row[k]:
                        row[k].append(v)
                if len(row["event_ids"]) < 50:
                    row["event_ids"].append(ev["event_id"])
        return sorted(agg.values(), key=lambda r: r["last_seen"], reverse=True)

    # -------------------------------------------------------------- artifacts
    def _artifacts(self, sub: str, suffix: str) -> list[dict[str, Any]]:
        root = self.capture_dir / sub
        if not root.is_dir():
            return []
        out = []
        for p in root.glob(f"*/*{suffix}"):
            if not p.is_file():
                continue
            st = p.stat()
            out.append({
                "path": p.relative_to(self.capture_dir).as_posix(),
                "persona": p.parent.name,
                "name": p.name,
                "size": st.st_size,
                "modified": datetime.fromtimestamp(st.st_mtime, UTC).isoformat(),
            })
        return sorted(out, key=lambda r: r["modified"], reverse=True)

    def screenshots(self) -> list[dict[str, Any]]:
        shots = self._artifacts("screenshots", ".png")
        for s in shots:
            s["kind"] = "serp" if s["name"].endswith("-serp.png") else (
                "landing" if s["name"].endswith("-landing.png") else "other")
        return shots

    def har_files(self) -> list[dict[str, Any]]:
        return self._artifacts("har", ".har")

    def resolve(self, rel: str, allowed_suffixes: tuple[str, ...]) -> Path | None:
        """Map a capture-relative path to a file, refusing anything outside capture_dir."""
        parts = PurePosixPath(rel).parts
        if not parts or any(p in ("..", "") or p.startswith(".") for p in parts) or PurePosixPath(rel).is_absolute():
            return None
        path = (self.capture_dir / Path(*parts)).resolve()
        root = self.capture_dir.resolve()
        if root not in path.parents or path.suffix.lower() not in allowed_suffixes or not path.is_file():
            return None
        return path

    def to_relative(self, container_path: str) -> str | None:
        """Event payloads store absolute container paths; turn them into capture-relative ones."""
        p = PurePosixPath(container_path)
        for anchor in ("screenshots", "har", "email"):
            if anchor in p.parts:
                return PurePosixPath(*p.parts[p.parts.index(anchor):]).as_posix()
        return None

    def har_summary(self, path: Path, limit: int = 2000) -> dict[str, Any]:
        data = json.loads(path.read_text(encoding="utf-8"))
        entries = (data.get("log") or {}).get("entries") or []
        rows = []
        for e in entries[:limit]:
            req, resp = e.get("request") or {}, e.get("response") or {}
            content = resp.get("content") or {}
            rows.append({
                "started": e.get("startedDateTime"),
                "method": req.get("method"),
                "url": req.get("url"),
                "status": resp.get("status"),
                "mime": content.get("mimeType"),
                "size": content.get("size"),
                "redirect": resp.get("redirectURL") or None,
                "server_ip": e.get("serverIPAddress"),
            })
        return {"total_entries": len(entries), "truncated": len(entries) > limit, "entries": rows}
