# syntax=docker/dockerfile:1.7
# Two targets:
#   app       - mitmproxy, MCP decoy, shipper, pruner (slim, no browser)
#   personas  - app + Playwright Chromium for the lure personas

ARG PYTHON_VERSION=3.12
FROM python:${PYTHON_VERSION}-slim-bookworm AS app

RUN pip install --no-cache-dir "uv>=0.11,<0.12"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PROJECT_ENVIRONMENT=/opt/venv \
    PATH=/opt/venv/bin:$PATH

ARG APP_UID=1000
ARG APP_GID=1000
RUN groupadd -g ${APP_GID} honeypot && useradd -u ${APP_UID} -g ${APP_GID} -m -d /home/honeypot -s /usr/sbin/nologin honeypot

WORKDIR /app
COPY pyproject.toml uv.lock .python-version ./
RUN --mount=type=cache,target=/root/.cache/uv uv sync --frozen --no-dev --no-install-project
COPY personas ./personas
COPY proxy ./proxy
COPY mcp_decoy ./mcp_decoy
COPY normalizer ./normalizer
COPY scripts ./scripts
COPY dashboard ./dashboard
COPY mail_lure ./mail_lure
RUN --mount=type=cache,target=/root/.cache/uv uv sync --frozen --no-dev

# Pre-create data dirs so named volumes inherit the non-root owner.
RUN mkdir -p /data/captures /data/profiles /data/staging /data/mitm /data/config /data/mail_state \
    && chown -R honeypot:honeypot /data
USER honeypot

FROM app AS personas
USER root
ENV PLAYWRIGHT_BROWSERS_PATH=/ms-playwright
# Playwright's bundled node driver needs libatomic1 before it can run at all.
RUN apt-get update && apt-get install -y --no-install-recommends libatomic1 \
    && playwright install --with-deps chromium && chmod -R a+rX /ms-playwright \
    && rm -rf /var/lib/apt/lists/*
USER honeypot
