"""Nightly cleaner: caches go, persona state stays, only confirmed uploads are deleted."""

from __future__ import annotations

import os
import time
from pathlib import Path

from normalizer.jsonl import append_event
from normalizer.schema import LookalikeDomainEvent
from normalizer.shipper import ingest_jsonl
from normalizer.staging import StagingStore
from scripts.prune_cache import prune


def _profile(root: Path) -> Path:
    d = root / "retiree" / "Default"
    for sub in ("Cache/Cache_Data", "Code Cache/js", "GPUCache", "Service Worker/CacheStorage/abc", "Local Storage/leveldb", "IndexedDB/x"):
        (d / sub).mkdir(parents=True)
    (d / "Cache/Cache_Data/f_000001").write_bytes(b"x" * 1000)
    (d / "Cookies").write_bytes(b"sqlite-cookies")
    (d / "Local Storage/leveldb/000003.log").write_bytes(b"ls")
    (d / "Preferences").write_text("{}")
    (root / "retiree" / "ShaderCache").mkdir()
    return d


def test_prune_clears_cache_but_keeps_cookies_and_storage(tmp_path: Path, store: StagingStore) -> None:
    profiles = tmp_path / "profiles"
    d = _profile(profiles)
    report = prune(profiles_dir=profiles, capture_dir=tmp_path / "cap", store=store, retention_days=14)
    for gone in ("Cache", "Code Cache", "GPUCache", "Service Worker/CacheStorage"):
        assert not (d / gone).exists()
    assert not (profiles / "retiree" / "ShaderCache").exists()
    assert (d / "Cookies").read_bytes() == b"sqlite-cookies"
    assert (d / "Local Storage/leveldb/000003.log").exists()
    assert (d / "IndexedDB/x").is_dir() and (d / "Preferences").exists()
    assert report.cache_bytes_freed >= 1000


def test_only_confirmed_uploads_deleted(tmp_path: Path, store: StagingStore) -> None:
    cap = tmp_path / "cap"
    (cap / "har").mkdir(parents=True)
    uploaded, pending, changed = (cap / "har" / n for n in ("up.har", "pending.har", "changed.har"))
    for p in (uploaded, pending, changed):
        p.write_text(f"har {p.name}")
        store.register_artifact(p, "har")
    for p in (uploaded, changed):
        store.mark_artifact_uploaded(p, store.register_artifact(p, "har"))
    changed.write_text("modified after upload")

    report = prune(profiles_dir=tmp_path / "none", capture_dir=cap, store=store, retention_days=14)
    assert not uploaded.exists()
    assert pending.exists()
    assert changed.exists()
    assert report.artifacts_deleted == [str(uploaded)]
    assert report.artifacts_kept_changed == [str(changed)]


def test_jsonl_rotation_and_archive_retention(tmp_path: Path, store: StagingStore) -> None:
    cap = tmp_path / "cap"
    cap.mkdir()
    log = cap / "mcp_decoy.jsonl"
    for _ in range(3):
        append_event(log, LookalikeDomainEvent(domain="x.example", impersonates="y", technique="t"))
    ingest_jsonl(store, log)

    old = cap / "proxy_iocs.jsonl.20250101T000000Z"
    old.write_text("{}\n")
    past = time.time() - 30 * 86400
    os.utime(old, (past, past))

    report = prune(profiles_dir=tmp_path / "none", capture_dir=cap, store=store, retention_days=14, rotate_bytes=1)
    assert not log.exists() and len(report.jsonl_rotated) == 1
    assert store.get_offset(log) == 0
    assert not old.exists()
    # Writers recreate the live file and ingestion starts again from zero.
    append_event(log, LookalikeDomainEvent(domain="z.example", impersonates="y", technique="t"))
    assert ingest_jsonl(store, log) == 1
    assert store.count_events() == 4


def test_unfinished_jsonl_not_rotated(tmp_path: Path, store: StagingStore) -> None:
    cap = tmp_path / "cap"
    cap.mkdir()
    log = cap / "personas.jsonl"
    append_event(log, LookalikeDomainEvent(domain="x.example", impersonates="y", technique="t"))
    prune(profiles_dir=tmp_path / "none", capture_dir=cap, store=store, retention_days=14, rotate_bytes=1)
    assert log.exists()  # shipper has not ingested it yet
