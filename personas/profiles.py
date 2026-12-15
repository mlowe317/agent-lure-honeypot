"""Persona profiles: realistic, passive browsing identities for the lure runner."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field

SearchEngine = Literal["bing", "duckduckgo", "google"]

# Indianapolis city centre; used when TARGET_METRO is the default.
METRO_GEO: dict[str, dict[str, float]] = {
    "Indianapolis, IN": {"latitude": 39.7684, "longitude": -86.1581, "accuracy": 2500.0},
}

DEFAULT_PROFILES = Path(__file__).with_name("profiles.json")


class Viewport(BaseModel):
    width: int = Field(ge=320, le=3840)
    height: int = Field(ge=320, le=2160)


class Persona(BaseModel):
    id: str = Field(pattern=r"^[a-z0-9_-]{2,48}$")
    display_name: str
    user_agent: str
    viewport: Viewport
    locale: str = "en-US"
    timezone_id: str = "America/Indiana/Indianapolis"
    search_engines: list[SearchEngine] = Field(min_length=1)
    queries: list[str] = Field(min_length=1)

    def render_queries(self, metro: str) -> list[str]:
        city = metro.split(",")[0].strip()
        return [q.replace("{metro}", city) for q in self.queries]


def load_personas(path: Path = DEFAULT_PROFILES) -> list[Persona]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    personas = [Persona.model_validate(p) for p in data["personas"]]
    ids = [p.id for p in personas]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate persona ids")
    return personas


def geolocation_for(metro: str) -> dict[str, float] | None:
    return METRO_GEO.get(metro)
