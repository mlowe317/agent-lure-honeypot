"""Read and write the editable persona profiles file (PERSONAS_FILE)."""

from __future__ import annotations

import json
import os
import shutil
import threading
from pathlib import Path
from typing import Any

from personas.profiles import DEFAULT_PROFILES, Persona


class PersonaStore:
    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self._lock = threading.Lock()

    def ensure_seeded(self) -> None:
        """Copy the bundled profiles.json to PERSONAS_FILE the first time."""
        if not self.path.exists():
            self.path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(DEFAULT_PROFILES, self.path)

    def _read(self) -> dict[str, Any]:
        source = self.path if self.path.exists() else DEFAULT_PROFILES
        return json.loads(source.read_text(encoding="utf-8"))

    def list(self) -> list[dict[str, Any]]:
        return [Persona.model_validate(p).model_dump() for p in self._read()["personas"]]

    def _write(self, personas: list[dict[str, Any]]) -> None:
        data = self._read()
        data["personas"] = personas
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_name(f".{self.path.name}.tmp")
        tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        os.replace(tmp, self.path)  # the runner never sees a half-written file

    def upsert(self, persona: Persona, *, replace_id: str | None = None) -> None:
        """Create a persona, or replace `replace_id` (which may differ if the id was renamed)."""
        with self._lock:
            personas = self.list()
            ids = [p["id"] for p in personas]
            if replace_id is None:
                if persona.id in ids:
                    raise KeyError(f"persona {persona.id!r} already exists")
                personas.append(persona.model_dump())
            else:
                if replace_id not in ids:
                    raise LookupError(f"persona {replace_id!r} not found")
                if persona.id != replace_id and persona.id in ids:
                    raise KeyError(f"persona {persona.id!r} already exists")
                personas[ids.index(replace_id)] = persona.model_dump()
            self._write(personas)

    def delete(self, persona_id: str) -> None:
        with self._lock:
            personas = self.list()
            remaining = [p for p in personas if p["id"] != persona_id]
            if len(remaining) == len(personas):
                raise LookupError(f"persona {persona_id!r} not found")
            if not remaining:
                raise ValueError("at least one persona is required")
            self._write(remaining)
