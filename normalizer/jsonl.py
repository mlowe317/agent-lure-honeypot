"""Append-only JSONL writer shared by every sensor.

Each write opens, appends one line and closes. Lines stay below PIPE_BUF-ish
sizes in practice and are written with a single `write()` call under a process
lock, so a rotation (`os.replace`) by the pruner never splits a line.
"""

from __future__ import annotations

import os
import threading
from pathlib import Path

from pydantic import BaseModel

from normalizer.schema import to_jsonl

_LOCK = threading.Lock()


def append_event(path: Path, event: BaseModel) -> None:
    line = to_jsonl(event).encode("utf-8")
    path.parent.mkdir(parents=True, exist_ok=True)
    with _LOCK:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o640)
        try:
            os.write(fd, line)
        finally:
            os.close(fd)


def ensure_writable(directory: Path) -> None:
    """Fail fast at startup if captures cannot be written (e.g. bind-mount UID mismatch)."""
    directory.mkdir(parents=True, exist_ok=True)
    probe = directory / f".write-probe-{os.getpid()}"
    try:
        probe.write_bytes(b"")
        probe.unlink()
    except OSError as exc:
        raise SystemExit(
            f"capture directory {directory} is not writable by uid {os.getuid()}: {exc}. "
            "Set HONEYPOT_UID/HONEYPOT_GID in .env to the owner of CAPTURE_HOST_DIR."
        ) from exc
