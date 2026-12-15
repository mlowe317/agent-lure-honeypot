"""Start mitmdump with the honeypot addon, chaining to PROXY_URL when it is set.

PROXY_URL forms accepted: http://user:pass@host:port  or  http://host:port
"""

from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path
from urllib.parse import unquote, urlsplit

ADDON = Path(__file__).with_name("mitm_addon.py")


def build_args(env: dict[str, str]) -> list[str]:
    args = [
        "mitmdump",
        "--listen-host", env.get("MITM_LISTEN_HOST", "0.0.0.0"),
        "--listen-port", env.get("MITM_LISTEN_PORT", "8080"),
        "-s", str(ADDON),
        "--set", f"capture_dir={env.get('CAPTURE_DIR', '/data/captures')}",
        "--set", f"confdir={env.get('MITM_CONFDIR', '/data/mitm')}",
        "--set", "stream_large_bodies=10m",
        "--set", "connection_strategy=lazy",
        "--set", "termlog_verbosity=warn",
    ]
    proxy_url = env.get("PROXY_URL", "").strip()
    if proxy_url:
        u = urlsplit(proxy_url)
        if u.scheme not in ("http", "https") or not u.hostname:
            raise SystemExit(f"PROXY_URL must be http(s)://[user:pass@]host:port, got scheme {u.scheme!r}")
        port = u.port or (443 if u.scheme == "https" else 80)
        args += ["--mode", f"upstream:{u.scheme}://{u.hostname}:{port}"]
        if u.username:
            args += ["--set", f"upstream_auth={unquote(u.username)}:{unquote(u.password or '')}"]
    return args


def main() -> None:  # pragma: no cover
    args = build_args(dict(os.environ))
    exe = shutil.which(args[0]) or args[0]
    sys.stdout.write("starting mitmdump%s\n" % (" (upstream proxy)" if "--mode" in args else ""))
    sys.stdout.flush()
    os.execvp(exe, args)


if __name__ == "__main__":
    main()
