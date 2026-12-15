# agent-lure-honeypot

Active AI & local lure honeypot telemetry engine. It runs passive synthetic web
personas and a low-interaction MCP server decoy, and turns what they attract
(malicious ad redirects, lookalike domains, obfuscated JS, prompt-injection and
unauthorized MCP tool calls) into normalized telemetry: `.har` files,
screenshots and JSONL events, optionally forwarded to `INGEST_WEBHOOK_URL`.

Built for Windows 11 + WSL2 + Docker Desktop. Python 3.12+, managed with `uv`.

## Layout

| Path | What it does |
| --- | --- |
| `personas/` | `browser_runner.py` drives headless Chromium personas (`profiles.json`) through mitmproxy. Search results pages and ad links only. |
| `proxy/` | `mitm_addon.py` writes per-persona HAR files and IOC events; `ioc.py` holds the heuristics; `launch.py` starts `mitmdump`, chaining to `PROXY_URL` if set. |
| `mcp_decoy/` | `decoy_server.py` is an `mcp` SDK v2 `MCPServer` with four fake enterprise tools over Streamable HTTP. It never takes a real action. |
| `normalizer/` | Pydantic v2 event schema, SQLite WAL staging DB, JSONL ingest and webhook shipper. |
| `dashboard/` | Local web UI (Starlette, no build step): events with filters, MCP decoy hits, IOCs, screenshots, HAR viewer, and a persona editor. |
| `scripts/` | `prune_cache.py` is the nightly Chromium cache, artifact and log cleaner. |
| `tests/` | pytest suite. |

## Safety model

* **Personas are passive.** They open public search result pages (Bing, DuckDuckGo, Google) and open ad links in a new tab, letting them redirect. They never click inside pages, type, submit forms, log in or accept downloads. A route guard aborts navigations to social networks, identity providers, login and sign-up paths, and any non-GET navigation. `browse_net` is an `internal` Docker network, so the browser can only get out through mitmproxy.
* **The MCP decoy is inert.** Tools return deterministic synthetic data with embedded canary tokens (`CANARY_DOMAIN`). There is no subprocess, socket, file or database access in any tool path, and the tests patch those calls to fail if one is ever made. The container runs with `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges` and a non-root user. By default its port is bound to `127.0.0.1`.
* Executable downloads seen by the proxy are recorded by sha256 only.

## Quick start (WSL2)

```bash
# Clone inside the WSL filesystem (e.g. ~/src), not under /mnt/c
cp .env.example .env          # set PROXY_URL / INGEST_WEBHOOK_URL / INGEST_API_KEY as needed
uv sync                       # local dev env
uv run pytest                 # run the test suite
docker compose up -d --build  # mitmproxy, personas, mcp_decoy, shipper, pruner
```

Captures land in `CAPTURE_HOST_DIR` (default `./data/captures`):

```
data/captures/
  har/<persona>/<timestamp>.har
  screenshots/<persona>/*.png
  proxy_iocs.jsonl        redirect_chain, lookalike_domain, suspicious_content events
  personas.jsonl          persona_session events
  mcp_decoy.jsonl         mcp_request events (headers, source IP, args, injection indicators, canary tokens)
```

Set `HONEYPOT_UID` / `HONEYPOT_GID` to the owner of that folder (`id -u`, `id -g` in WSL). Every sensor checks at startup that it can write there and exits with a clear message if it cannot.

## Dashboard

`docker compose up -d dashboard` and open <http://127.0.0.1:8088> (change the port with `DASHBOARD_PORT` in `.env`).

* **Overview, Events, Decoy hits, IOCs**: read straight from the JSONL files in the captures folder, including rotated archives. Filter by type, severity, persona or free text; click a row for the full event, its screenshots and raw JSON. IOCs are de-duplicated across events and can be exported to CSV.
* **Screenshots and HAR**: browse per persona. HAR files are summarised as a request table (method, status, URL, redirect target); the raw `.har` only ever downloads.
* **Personas**: add, edit, duplicate or delete personas. They are saved to `profiles.json` in `CONFIG_HOST_DIR` (default `./data/config`, created from the bundled defaults on first start). The personas service mounts that folder read-only and re-reads it every run, so changes need no image rebuild.

Captured content is hostile, so the dashboard is built to look at it safely: the port is published on `127.0.0.1` only, captures are mounted read-only, everything is rendered as text under a strict Content-Security-Policy (captured URLs are never clickable), and write requests must come from a localhost origin with an `X-Dashboard` header. It sits on its own Docker network with no route to the sensors.

## Telemetry backend contract

* `POST $INGEST_WEBHOOK_URL` with JSON `{"events": [...]}`, where each event follows `normalizer/schema.py` (`event_type` is the discriminator, `schema_version` is `"1.0"`). Any 2xx response marks the batch shipped.
* `POST $INGEST_WEBHOOK_URL/artifacts` as multipart (`file`, `kind`, `sha256`, `event_id`). The backend must reply 2xx with `{"sha256": "<hex>"}` or an `X-Content-SHA256` header that matches the file. Only then does the nightly pruner delete the local copy.
* Auth: `Authorization: Bearer $INGEST_API_KEY` and `X-API-Key: $INGEST_API_KEY`.

## Notes

* **Source IPs on Docker Desktop.** Published ports are NATed, so `source_ip` shows the Docker gateway. Put the decoy behind a reverse proxy that sets `X-Forwarded-For` (logged as `forwarded_for`), or use host networking, to see real client addresses.
* **TLS interception.** Personas use `ignore_https_errors` instead of trusting the mitmproxy CA. The CA is kept in the `mitm_conf` volume if you want to install it into the persona profiles instead.
* **SQLite WAL.** The staging DB lives on a named volume (`staging`). Do not move it to a `/mnt/c` bind mount, because WAL needs shared memory that 9p/NTFS mounts don't provide.
* Run a single persona once: `docker compose run --rm personas python -m personas.browser_runner --persona retiree_medicare --once`.
