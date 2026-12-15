"""Nightly maintenance: clear Chromium caches, delete uploaded artifacts, prune logs.

1. Chromium disk caches under each persona profile are removed. Cookies, Local
   Storage, IndexedDB, Session Storage and Preferences are left alone so the
   personas keep their browsing history and look like returning visitors.
2. `.har` / screenshot files are deleted only when the staging DB records that
   INGEST_WEBHOOK_URL confirmed them (same sha256 as the file on disk now).
3. JSONL capture files that are fully ingested and over --rotate-mb are rotated,
   rotated archives older than RETENTION_DAYS are removed, and shipped event rows
   older than RETENTION_DAYS are purged from the staging DB.

Run once:     python -m scripts.prune_cache
Run nightly:  python -m scripts.prune_cache --daemon --at 03:30
"""

from __future__ import annotations

import argparse
import logging
import os
import shutil
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path

from normalizer.config import get_settings
from normalizer.shipper import ingest_jsonl
from normalizer.staging import StagingStore, retention_cutoff, sha256_file

log = logging.getLogger("honeypot.prune")

# Paths relative to a Chromium user-data dir. Matched at the top level and in each profile dir.
CACHE_DIRS = (
    "Cache", "Code Cache", "GPUCache", "DawnCache", "DawnGraphiteCache", "DawnWebGPUCache",
    "GraphiteDawnCache", "GrShaderCache", "ShaderCache", "component_crx_cache", "Crashpad",
    "Service Worker/CacheStorage", "Service Worker/ScriptCache", "blob_storage",
)
PRESERVE = ("Cookies", "Local Storage", "IndexedDB", "Session Storage", "Preferences", "History")
PROFILE_DIR_NAMES = ("Default",)


@dataclass
class PruneReport:
    cache_dirs_removed: list[str] = field(default_factory=list)
    cache_bytes_freed: int = 0
    artifacts_deleted: list[str] = field(default_factory=list)
    artifacts_kept_changed: list[str] = field(default_factory=list)
    jsonl_rotated: list[str] = field(default_factory=list)
    archives_removed: list[str] = field(default_factory=list)
    events_purged: int = 0


def _dir_size(path: Path) -> int:
    return sum(f.stat().st_size for f in path.rglob("*") if f.is_file() and not f.is_symlink())


def _profile_roots(user_data_dir: Path) -> list[Path]:
    roots = [user_data_dir]
    roots += [p for p in user_data_dir.iterdir() if p.is_dir() and (p.name in PROFILE_DIR_NAMES or p.name.startswith("Profile "))]
    return roots


def clear_browser_caches(profiles_dir: Path, report: PruneReport) -> None:
    if not profiles_dir.exists():
        return
    for user_data_dir in sorted(p for p in profiles_dir.iterdir() if p.is_dir()):
        for root in _profile_roots(user_data_dir):
            for rel in CACHE_DIRS:
                target = root / rel
                if target.is_dir() and not target.is_symlink():
                    size = _dir_size(target)
                    shutil.rmtree(target, ignore_errors=True)
                    report.cache_dirs_removed.append(str(target))
                    report.cache_bytes_freed += size


def delete_uploaded_artifacts(store: StagingStore, report: PruneReport) -> None:
    for row in store.uploaded_undeleted_artifacts():
        path = Path(row["path"])
        if not path.exists():
            store.mark_artifact_deleted(path)
            continue
        if sha256_file(path) != row["sha256"]:
            # File changed after upload was confirmed: keep it; shipper will re-register it.
            report.artifacts_kept_changed.append(str(path))
            continue
        path.unlink()
        store.mark_artifact_deleted(path)
        report.artifacts_deleted.append(str(path))


def rotate_jsonl(store: StagingStore, capture_dir: Path, rotate_bytes: int, report: PruneReport) -> None:
    for path in sorted(capture_dir.glob("*.jsonl")):
        size = path.stat().st_size
        offset = store.get_offset(path)
        if size < rotate_bytes or offset < size:
            continue  # small, or not yet fully ingested
        archive = path.with_name(f"{path.name}.{datetime.now(UTC):%Y%m%dT%H%M%SZ}")
        os.replace(path, archive)  # writers re-create the file on next append
        # Catch any line appended between the size check and the rename.
        ingest_jsonl(store, archive, start=offset)
        store.set_offset(path, 0)
        report.jsonl_rotated.append(str(archive))


def remove_old_archives(capture_dir: Path, days: int, report: PruneReport) -> None:
    cutoff = time.time() - days * 86400
    for archive in capture_dir.glob("*.jsonl.*"):
        if archive.is_file() and archive.stat().st_mtime < cutoff:
            archive.unlink()
            report.archives_removed.append(str(archive))


def prune(*, profiles_dir: Path, capture_dir: Path, store: StagingStore, retention_days: int,
          rotate_bytes: int = 50 * 1024 * 1024) -> PruneReport:
    report = PruneReport()
    clear_browser_caches(profiles_dir, report)
    delete_uploaded_artifacts(store, report)
    if capture_dir.exists():
        rotate_jsonl(store, capture_dir, rotate_bytes, report)
        remove_old_archives(capture_dir, retention_days, report)
    report.events_purged = store.purge_shipped_before(retention_cutoff(retention_days))
    return report


def _seconds_until(hhmm: str) -> float:
    hh, mm = (int(x) for x in hhmm.split(":"))
    now = datetime.now()
    nxt = now.replace(hour=hh, minute=mm, second=0, microsecond=0)
    if nxt <= now:
        nxt += timedelta(days=1)
    return (nxt - now).total_seconds()


def main(argv: list[str] | None = None) -> None:  # pragma: no cover
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--daemon", action="store_true", help="run every night at --at (container local time)")
    ap.add_argument("--at", default="03:30")
    ap.add_argument("--rotate-mb", type=int, default=50)
    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    s = get_settings()
    store = StagingStore(s.staging_db)
    while True:
        if args.daemon:
            wait = _seconds_until(args.at)
            log.info("next prune in %.0f s", wait)
            time.sleep(wait)
        r = prune(profiles_dir=s.profiles_dir, capture_dir=s.capture_dir, store=store,
                  retention_days=s.retention_days, rotate_bytes=args.rotate_mb * 1024 * 1024)
        log.info(
            "pruned: %d cache dirs (%.1f MB), %d artifacts deleted, %d kept (changed), %d jsonl rotated, "
            "%d archives removed, %d events purged",
            len(r.cache_dirs_removed), r.cache_bytes_freed / 1e6, len(r.artifacts_deleted),
            len(r.artifacts_kept_changed), len(r.jsonl_rotated), len(r.archives_removed), r.events_purged,
        )
        if not args.daemon:
            return


if __name__ == "__main__":
    main()
