from __future__ import annotations

import json
from pathlib import Path

import pytest

from normalizer.staging import StagingStore


@pytest.fixture
def capture_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    d = tmp_path / "captures"
    d.mkdir()
    monkeypatch.setenv("CAPTURE_DIR", str(d))
    monkeypatch.setenv("TARGET_METRO", "Indianapolis, IN")
    return d


@pytest.fixture
def store(tmp_path: Path) -> StagingStore:
    s = StagingStore(tmp_path / "staging" / "telemetry.db")
    yield s
    s.close()


def read_jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"
