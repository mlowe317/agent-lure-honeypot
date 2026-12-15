"""Ingest JSONL captures into the staging DB and forward them to INGEST_WEBHOOK_URL.

Run once:     python -m normalizer.shipper --once
Run forever:  python -m normalizer.shipper --interval 60

Event batches are POSTed as JSON to `<webhook>`; artifacts (.har, .png) are
POSTed as multipart to `<webhook>/artifacts`. An artifact counts as uploaded
only when the backend answers 2xx *and* echoes back the same sha256 (either in
a JSON body `{"sha256": ...}` or an `X-Content-SHA256` header). Only then may
`scripts/prune_cache.py` delete the local file.
"""

from __future__ import annotations

import argparse
import logging
import time
from pathlib import Path

import httpx
from pydantic import ValidationError

from normalizer.config import Settings, get_settings
from normalizer.schema import parse_event
from normalizer.staging import StagingStore

log = logging.getLogger("normalizer.shipper")

ARTIFACT_GLOBS = {
    "har": "har/**/*.har",
    "screenshot": "screenshots/**/*.png",
    "email": "email/**/*.eml.gz",
}


def ingest_jsonl(store: StagingStore, path: Path, *, start: int | None = None) -> int:
    """Read complete lines from `path` past the stored offset; stage the valid ones.

    Returns the number of newly staged events. Invalid lines are logged and skipped.
    """
    if not path.exists():
        return 0
    size = path.stat().st_size
    offset = store.get_offset(path) if start is None else start
    if size < offset:  # file was rotated or truncated
        offset = 0
    staged = 0
    with path.open("rb") as fh:
        fh.seek(offset)
        data = fh.read()
    consumed = data.rfind(b"\n") + 1  # never consume a half-written trailing line
    for raw in data[:consumed].splitlines():
        if not raw.strip():
            continue
        try:
            event = parse_event(raw)
        except ValidationError as exc:
            log.warning("skipping invalid event in %s: %s", path, exc.errors()[:1])
            continue
        staged += store.stage_event(event)
    if start is None:
        store.set_offset(path, offset + consumed)
    return staged


def discover_artifacts(store: StagingStore, capture_dir: Path) -> int:
    found = 0
    for kind, pattern in ARTIFACT_GLOBS.items():
        for p in capture_dir.glob(pattern):
            if p.is_file() and not store.is_artifact_registered(p):
                store.register_artifact(p, kind)
                found += 1
    return found


class Shipper:
    def __init__(
        self,
        store: StagingStore,
        webhook_url: str | None,
        api_key: str | None = None,
        *,
        client: httpx.Client | None = None,
        batch_size: int = 200,
    ) -> None:
        self.store = store
        self.webhook_url = webhook_url.rstrip("/") if webhook_url else None
        headers = {"User-Agent": "agent-lure-honeypot-shipper/0.1"}
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
            headers["X-API-Key"] = api_key
        self.client = client or httpx.Client(timeout=30.0)
        self.client.headers.update(headers)
        self.batch_size = batch_size

    def ship_events(self) -> int:
        if not self.webhook_url:
            return 0
        shipped = 0
        while batch := self.store.pending_events(self.batch_size):
            ids = [e["event_id"] for e in batch]
            try:
                r = self.client.post(self.webhook_url, json={"events": batch})
                r.raise_for_status()
            except httpx.HTTPError as exc:
                log.warning("event batch failed (%d events): %s", len(batch), exc)
                self.store.record_attempt(ids)
                break
            self.store.mark_shipped(ids)
            shipped += len(ids)
        return shipped

    def ship_artifacts(self) -> int:
        if not self.webhook_url:
            return 0
        uploaded = 0
        for row in self.store.pending_artifacts():
            path = Path(row["path"])
            if not path.exists():
                self.store.mark_artifact_deleted(path)
                continue
            try:
                with path.open("rb") as fh:
                    r = self.client.post(
                        f"{self.webhook_url}/artifacts",
                        data={"kind": row["kind"], "sha256": row["sha256"], "event_id": row["event_id"] or ""},
                        files={"file": (path.name, fh, "application/octet-stream")},
                    )
                r.raise_for_status()
            except httpx.HTTPError as exc:
                log.warning("artifact upload failed for %s: %s", path, exc)
                continue
            if self._confirmed_sha(r) == row["sha256"]:
                self.store.mark_artifact_uploaded(path, row["sha256"])
                uploaded += 1
            else:
                log.warning("backend did not confirm sha256 for %s; keeping local copy", path)
        return uploaded

    @staticmethod
    def _confirmed_sha(r: httpx.Response) -> str | None:
        if sha := r.headers.get("X-Content-SHA256"):
            return sha.lower()
        try:
            body = r.json()
        except ValueError:
            return None
        if not isinstance(body, dict) or not body.get("sha256"):
            return None
        return str(body["sha256"]).lower()


def run_cycle(settings: Settings, store: StagingStore, shipper: Shipper) -> dict[str, int]:
    staged = sum(ingest_jsonl(store, p) for p in sorted(settings.capture_dir.glob("*.jsonl")))
    artifacts = discover_artifacts(store, settings.capture_dir)
    return {
        "staged": staged,
        "artifacts_found": artifacts,
        "events_shipped": shipper.ship_events(),
        "artifacts_uploaded": shipper.ship_artifacts(),
    }


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--once", action="store_true")
    ap.add_argument("--interval", type=float, default=60.0)
    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")

    s = get_settings()
    s.capture_dir.mkdir(parents=True, exist_ok=True)
    store = StagingStore(s.staging_db)
    key = s.ingest_api_key.get_secret_value() if s.ingest_api_key else None
    shipper = Shipper(store, str(s.ingest_webhook_url) if s.ingest_webhook_url else None, key)
    if not shipper.webhook_url:
        log.info("INGEST_WEBHOOK_URL not set: staging locally only")
    while True:
        log.info("cycle: %s", run_cycle(s, store, shipper))
        if args.once:
            return
        time.sleep(args.interval)


if __name__ == "__main__":
    main()
