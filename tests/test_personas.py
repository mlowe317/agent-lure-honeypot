"""Persona profiles and the passive-browsing guard (no Chromium launched)."""

from __future__ import annotations

import pytest

from personas.browser_runner import SEARCH_URLS, navigation_block_reason, search_url
from personas.profiles import geolocation_for, load_personas


def test_profiles_load_and_render_metro() -> None:
    personas = load_personas()
    assert len(personas) >= 3
    for p in personas:
        assert set(p.search_engines) <= set(SEARCH_URLS)
        assert all("{metro}" not in q for q in p.render_queries("Indianapolis, IN"))
    assert any("Indianapolis" in q for p in personas for q in p.render_queries("Indianapolis, IN"))
    assert geolocation_for("Indianapolis, IN")["latitude"] == pytest.approx(39.77, abs=0.01)


@pytest.mark.parametrize(
    "url",
    ["https://www.facebook.com/", "https://m.facebook.com/login", "https://accounts.google.com/signin",
     "https://www.linkedin.com/feed", "https://x.com/home", "https://shop.example/account/login",
     "https://shop.example/signin?next=/"],
)
def test_social_and_login_navigation_blocked(url: str) -> None:
    assert navigation_block_reason(url) is not None


def test_form_submission_blocked_but_subresources_allowed() -> None:
    assert navigation_block_reason("https://shop.example/checkout", "POST", True) == "non_get_navigation:POST"
    assert navigation_block_reason("https://ads.example/pixel", "POST", False) is None
    assert navigation_block_reason("https://www.bing.com/aclick?ld=1") is None
    assert navigation_block_reason("file:///etc/passwd") == "scheme:file"


def test_search_url_encodes_query() -> None:
    assert search_url("bing", "free vlc & obs") == "https://www.bing.com/search?q=free+vlc+%26+obs&setlang=en-us"
