"""Starlette app for the local dashboard.

Run:  python -m dashboard.app        (listens on DASHBOARD_HOST:DASHBOARD_PORT, default 0.0.0.0:8088
                                      inside the container; compose publishes it on 127.0.0.1 only)

Captured data comes from malicious pages, so the UI renders it as text only and
the server sends a strict Content-Security-Policy. Write endpoints only accept
JSON with an `X-Dashboard` header from a localhost Host/Origin, which blocks
cross-site form posts and DNS-rebinding from pages open in the same browser.
"""

from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Any

from pydantic import ValidationError
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import FileResponse, JSONResponse, Response
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles

from dashboard.captures import CaptureReader
from dashboard.persona_store import PersonaStore
from personas.profiles import Persona

log = logging.getLogger("dashboard")

STATIC_DIR = Path(__file__).with_name("static")
ALLOWED_HOSTS = {"localhost", "127.0.0.1", "[::1]"}
CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)


def _host_only(value: str) -> str:
    value = value.strip().lower()
    if value.startswith("["):
        return value.split("]")[0] + "]"
    return value.split(":")[0]


class SecurityMiddleware(BaseHTTPMiddleware):
    def __init__(self, app, extra_hosts: set[str]) -> None:
        super().__init__(app)
        self.hosts = ALLOWED_HOSTS | extra_hosts

    async def dispatch(self, request: Request, call_next):
        host = _host_only(request.headers.get("host", ""))
        if host not in self.hosts:
            return JSONResponse({"error": "host not allowed"}, status_code=403)
        if request.method not in ("GET", "HEAD"):
            origin = request.headers.get("origin")
            if origin and _host_only(origin.split("://", 1)[-1]) not in self.hosts:
                return JSONResponse({"error": "cross-origin write refused"}, status_code=403)
            if request.headers.get("x-dashboard") != "1":
                return JSONResponse({"error": "missing X-Dashboard header"}, status_code=403)
        response: Response = await call_next(request)
        response.headers["Content-Security-Policy"] = CSP
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        return response


def _int(v: str | None, default: int, lo: int, hi: int) -> int:
    try:
        return max(lo, min(hi, int(v))) if v is not None else default
    except ValueError:
        return default


def create_app(capture_dir: Path, personas_file: Path, *, extra_hosts: set[str] | None = None) -> Starlette:
    reader = CaptureReader(capture_dir)
    store = PersonaStore(personas_file)

    async def index(request: Request) -> Response:
        return FileResponse(STATIC_DIR / "index.html")

    async def summary(request: Request) -> Response:
        return JSONResponse(reader.summary())

    async def events(request: Request) -> Response:
        qp = request.query_params
        rows = reader.filter_events(
            event_type=qp.get("type") or None, source=qp.get("source") or None,
            min_severity=qp.get("severity") or None, persona=qp.get("persona") or None,
            q=qp.get("q") or None, since=qp.get("since") or None,
        )
        limit, offset = _int(qp.get("limit"), 100, 1, 1000), _int(qp.get("offset"), 0, 0, 10**9)
        page = rows[offset: offset + limit]
        for ev in page:
            if shots := ev.get("screenshots"):
                ev["screenshot_files"] = [r for s in shots if (r := reader.to_relative(s))]
            if har := ev.get("har_path"):
                ev["har_file"] = reader.to_relative(har)
            if raw := ev.get("raw_path"):
                ev["raw_file"] = reader.to_relative(raw)
        return JSONResponse({"total": len(rows), "offset": offset, "limit": limit, "events": page})

    async def iocs(request: Request) -> Response:
        rows = reader.iocs()
        if t := request.query_params.get("type"):
            rows = [r for r in rows if r["type"] == t]
        if q := request.query_params.get("q", "").strip().lower():
            rows = [r for r in rows if q in r["value"].lower() or any(q in x.lower() for x in r["reasons"])]
        return JSONResponse({"total": len(rows), "iocs": rows})

    async def screenshots(request: Request) -> Response:
        rows = reader.screenshots()
        if p := request.query_params.get("persona"):
            rows = [r for r in rows if r["persona"] == p]
        if k := request.query_params.get("kind"):
            rows = [r for r in rows if r["kind"] == k]
        return JSONResponse({"total": len(rows), "screenshots": rows[:500]})

    async def har_list(request: Request) -> Response:
        rows = reader.har_files()
        if p := request.query_params.get("persona"):
            rows = [r for r in rows if r["persona"] == p]
        return JSONResponse({"total": len(rows), "files": rows})

    async def har_detail(request: Request) -> Response:
        path = reader.resolve(request.path_params["rel"], (".har",))
        if path is None:
            return JSONResponse({"error": "not found"}, status_code=404)
        try:
            return JSONResponse(reader.har_summary(path))
        except ValueError:
            return JSONResponse({"error": "not a valid HAR file"}, status_code=422)

    async def capture_file(request: Request) -> Response:
        rel = request.path_params["rel"]
        path = reader.resolve(rel, (".png", ".har", ".gz"))
        if path is None or (path.suffix == ".gz" and not rel.startswith("email/")):
            return JSONResponse({"error": "not found"}, status_code=404)
        if path.suffix == ".png":
            return FileResponse(path, media_type="image/png")
        # HAR files and raw emails hold hostile content: always download, never render.
        return FileResponse(path, media_type="application/octet-stream", filename=path.name,
                            content_disposition_type="attachment")

    async def personas_list(request: Request) -> Response:
        return JSONResponse({"file": str(store.path), "personas": store.list()})

    async def _persona_body(request: Request) -> Persona | Response:
        if "application/json" not in request.headers.get("content-type", ""):
            return JSONResponse({"error": "expected application/json"}, status_code=415)
        try:
            body: Any = await request.json()
            return Persona.model_validate(body)
        except ValueError as exc:
            errors = exc.errors(include_url=False, include_context=False) if isinstance(exc, ValidationError) else str(exc)
            return JSONResponse({"error": "invalid persona", "details": errors}, status_code=422)

    async def persona_create(request: Request) -> Response:
        persona = await _persona_body(request)
        if isinstance(persona, Response):
            return persona
        try:
            store.upsert(persona)
        except KeyError as exc:
            return JSONResponse({"error": exc.args[0]}, status_code=409)
        return JSONResponse(persona.model_dump(), status_code=201)

    async def persona_update(request: Request) -> Response:
        persona = await _persona_body(request)
        if isinstance(persona, Response):
            return persona
        try:
            store.upsert(persona, replace_id=request.path_params["pid"])
        except KeyError as exc:
            return JSONResponse({"error": exc.args[0]}, status_code=409)
        except LookupError as exc:
            return JSONResponse({"error": exc.args[0]}, status_code=404)
        return JSONResponse(persona.model_dump())

    async def persona_delete(request: Request) -> Response:
        try:
            store.delete(request.path_params["pid"])
        except LookupError as exc:
            return JSONResponse({"error": exc.args[0]}, status_code=404)
        except ValueError as exc:
            return JSONResponse({"error": str(exc)}, status_code=409)
        return Response(status_code=204)

    async def health(request: Request) -> Response:
        return JSONResponse({"ok": True})

    routes = [
        Route("/", index),
        Route("/healthz", health),
        Route("/api/summary", summary),
        Route("/api/events", events),
        Route("/api/iocs", iocs),
        Route("/api/screenshots", screenshots),
        Route("/api/har", har_list),
        Route("/api/har/{rel:path}", har_detail),
        Route("/files/{rel:path}", capture_file),
        Route("/api/personas", personas_list, methods=["GET"]),
        Route("/api/personas", persona_create, methods=["POST"]),
        Route("/api/personas/{pid}", persona_update, methods=["PUT"]),
        Route("/api/personas/{pid}", persona_delete, methods=["DELETE"]),
        Mount("/static", StaticFiles(directory=STATIC_DIR), name="static"),
    ]
    app = Starlette(routes=routes, middleware=[Middleware(SecurityMiddleware, extra_hosts=extra_hosts or set())])
    app.state.persona_store = store
    return app


def main() -> None:  # pragma: no cover
    import uvicorn

    from normalizer.config import get_settings

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    s = get_settings()
    personas_file = Path(os.environ.get("PERSONAS_FILE") or "/data/config/profiles.json")
    store = PersonaStore(personas_file)
    try:
        store.ensure_seeded()
    except OSError as exc:
        log.warning("could not seed %s (%s); persona edits will fail until it is writable", personas_file, exc)
    extra = {h.strip().lower() for h in os.environ.get("DASHBOARD_ALLOWED_HOSTS", "").split(",") if h.strip()}
    app = create_app(s.capture_dir, personas_file, extra_hosts=extra)
    uvicorn.run(app, host=os.environ.get("DASHBOARD_HOST", "0.0.0.0"),
                port=int(os.environ.get("DASHBOARD_PORT", "8088")), log_level="info", proxy_headers=False)


if __name__ == "__main__":  # pragma: no cover
    main()
