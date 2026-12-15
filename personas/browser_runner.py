"""Headless Playwright runner that drives passive lure personas through mitmproxy.

What a persona does, per query:
  1. Opens a public search engine results page for the query (no account, no login).
  2. Screenshots the results page and collects the sponsored/ad links on it.
  3. Opens up to N ad links in a fresh tab and lets them redirect wherever they go,
     then screenshots where it landed. It never clicks inside the landing page,
     types into forms, submits anything, accepts downloads or grants permissions
     beyond geolocation.

Safety rails (`navigation_block_reason`): navigations to social-media / identity
provider / login pages are aborted, and any non-GET navigation (form submission)
is aborted. All traffic is proxied through mitmproxy, which captures the HAR and IOCs.
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import random
import re
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import quote_plus, urlsplit

from normalizer.config import get_settings
from normalizer.jsonl import append_event, ensure_writable
from normalizer.schema import PersonaSessionEvent, Severity
from personas.profiles import Persona, geolocation_for, load_personas

log = logging.getLogger("honeypot.personas")

PERSONA_HEADER = "X-Honeypot-Persona"

SEARCH_URLS = {
    "bing": "https://www.bing.com/search?q={q}&setlang=en-us",
    "duckduckgo": "https://duckduckgo.com/?q={q}&kl=us-en",
    "google": "https://www.google.com/search?q={q}&hl=en&gl=us",
}
AD_SELECTORS = {
    "bing": ["li.b_ad a[href]", ".b_adSlug ~ a[href]", "[data-partnertag] a[href]"],
    "duckduckgo": ["[data-testid='ad'] a[href]", "li[data-layout='ad'] a[href]"],
    "google": ["#tads a[href]", "#bottomads a[href]", "[data-text-ad] a[href]"],
}

# Never navigate to social networks, identity providers or account pages.
BLOCKED_DOMAINS = (
    "facebook.com", "instagram.com", "x.com", "twitter.com", "tiktok.com", "linkedin.com", "reddit.com",
    "snapchat.com", "pinterest.com", "threads.net", "discord.com",
    "accounts.google.com", "login.microsoftonline.com", "login.live.com", "appleid.apple.com",
    "signin.aws.amazon.com", "auth0.com", "okta.com",
)
_LOGIN_PATH = re.compile(r"/(log-?in|sign-?in|sign-?up|register|oauth2?|sso|auth/|account/login)\b", re.I)


def navigation_block_reason(url: str, method: str = "GET", is_navigation: bool = True) -> str | None:
    """Return why a request must be aborted, or None when it is allowed."""
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https", "data", "blob", "about"):
        return f"scheme:{parts.scheme}"
    if parts.scheme not in ("http", "https"):
        return None
    host = (parts.hostname or "").lower()
    if any(host == d or host.endswith("." + d) for d in BLOCKED_DOMAINS):
        return f"blocked_domain:{host}"
    if not is_navigation:
        return None
    if method.upper() not in ("GET", "HEAD"):
        return f"non_get_navigation:{method.upper()}"
    if _LOGIN_PATH.search(parts.path):
        return "login_page"
    return None


def search_url(engine: str, query: str) -> str:
    return SEARCH_URLS[engine].format(q=quote_plus(query))


def _stamp() -> str:
    return datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")


async def _human_pause(lo: float = 1.5, hi: float = 4.0) -> None:
    await asyncio.sleep(random.uniform(lo, hi))


async def run_query(context, blocked: list[str], persona: Persona, engine: str, query: str, *, capture_dir: Path,
                    max_ads: int, metro: str, sensor_id: str) -> PersonaSessionEvent:
    shots_dir = capture_dir / "screenshots" / persona.id
    shots_dir.mkdir(parents=True, exist_ok=True)
    blocked.clear()  # the route guard appends here while this query runs
    event_kw = dict(sensor_id=sensor_id, metro=metro, persona_id=persona.id, query=query, search_engine=engine)
    screenshots, followed, landings, ads = [], [], [], []
    page = await context.new_page()
    try:
        await page.goto(search_url(engine, query), wait_until="domcontentloaded", timeout=45_000)
        await _human_pause()
        await page.mouse.wheel(0, random.randint(300, 900))  # scroll only, never click
        await _human_pause(0.5, 1.5)
        serp = shots_dir / f"{_stamp()}-serp.png"
        await page.screenshot(path=str(serp), full_page=True)
        screenshots.append(str(serp))
        for sel in AD_SELECTORS[engine]:
            for href in await page.eval_on_selector_all(sel, "els => els.map(e => e.href)"):
                if href.startswith("http") and href not in ads:
                    ads.append(href)
    except Exception as exc:
        log.warning("[%s] SERP failed for %r on %s: %s", persona.id, query, engine, exc)
        return PersonaSessionEvent(**event_kw, ads_seen=0, error=f"serp:{type(exc).__name__}",
                                   severity=Severity.info, screenshots=screenshots)
    finally:
        await page.close()

    for href in ads[:max_ads]:
        ad_page = await context.new_page()
        try:
            await ad_page.goto(href, wait_until="load", timeout=45_000)
            await asyncio.sleep(random.uniform(6, 10))  # let JS / meta-refresh redirects finish
            shot = shots_dir / f"{_stamp()}-landing.png"
            await ad_page.screenshot(path=str(shot), full_page=False)
            screenshots.append(str(shot))
            followed.append(href)
            landings.append(ad_page.url)
        except Exception as exc:
            log.info("[%s] ad follow failed %s: %s", persona.id, href[:120], exc)
        finally:
            await ad_page.close()
        await _human_pause()

    return PersonaSessionEvent(
        **event_kw, ads_seen=len(ads), ads_followed=followed, landing_urls=landings,
        screenshots=screenshots, blocked_navigations=list(blocked),
        severity=Severity.low if blocked else Severity.info, tags=["persona_session", engine],
    )


async def run_persona(pw, persona: Persona, *, queries_per_run: int, max_ads: int) -> None:
    s = get_settings()
    blocked: list[str] = []
    geo = geolocation_for(s.target_metro)
    context = await pw.chromium.launch_persistent_context(
        user_data_dir=str(s.profiles_dir / persona.id),
        headless=True,
        proxy={"server": s.mitm_proxy_url},
        ignore_https_errors=True,  # mitmproxy re-signs TLS; its CA is not in the persona trust store
        user_agent=persona.user_agent,
        viewport=persona.viewport.model_dump(),
        locale=persona.locale,
        timezone_id=persona.timezone_id,
        geolocation=geo,
        permissions=["geolocation"] if geo else [],
        accept_downloads=False,
        extra_http_headers={PERSONA_HEADER: persona.id},
        args=["--disable-blink-features=AutomationControlled", "--no-first-run", "--disable-sync"],
    )

    async def guard(route, request):
        reason = navigation_block_reason(request.url, request.method, request.is_navigation_request())
        if reason:
            blocked.append(f"{reason} {request.url[:200]}")
            await route.abort("blockedbyclient")
        else:
            await route.continue_()

    await context.route("**/*", guard)
    context.on("page", lambda p: p.on("dialog", lambda d: asyncio.ensure_future(d.dismiss())))
    try:
        queries = persona.render_queries(s.target_metro)
        for query in random.sample(queries, k=min(queries_per_run, len(queries))):
            engine = random.choice(persona.search_engines)
            event = await run_query(context, blocked, persona, engine, query, capture_dir=s.capture_dir, max_ads=max_ads,
                                    metro=s.target_metro, sensor_id=s.sensor_id)
            append_event(s.capture_dir / "personas.jsonl", event)
            await _human_pause(5, 20)
    finally:
        await context.close()


async def run(persona_ids: list[str] | None, queries_per_run: int, max_ads: int) -> None:
    from playwright.async_api import async_playwright

    ensure_writable(get_settings().capture_dir)
    personas = [p for p in load_personas() if not persona_ids or p.id in persona_ids]
    async with async_playwright() as pw:
        for persona in personas:
            await run_persona(pw, persona, queries_per_run=queries_per_run, max_ads=max_ads)


def main(argv: list[str] | None = None) -> None:  # pragma: no cover
    ap = argparse.ArgumentParser(description="Run passive lure personas through mitmproxy.")
    ap.add_argument("--persona", action="append", help="persona id (repeatable); default: all")
    ap.add_argument("--queries-per-run", type=int, default=2)
    ap.add_argument("--max-ads", type=int, default=3, help="max ad links followed per query")
    ap.add_argument("--once", action="store_true")
    ap.add_argument("--interval-minutes", type=float, default=90.0)
    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    while True:
        asyncio.run(run(args.persona, args.queries_per_run, args.max_ads))
        if args.once:
            return
        asyncio.run(asyncio.sleep(args.interval_minutes * 60 * random.uniform(0.7, 1.3)))


if __name__ == "__main__":
    main()
