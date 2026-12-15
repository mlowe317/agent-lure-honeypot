"""Lure mailbox settings, read from the environment (`.env`).

Credentials live only in `.env`, never in profiles.json or the captures folder:

    MAILBOXES=lures                      # comma-separated mailbox names
    MAILBOX_LURES_HOST=imap.example.com
    MAILBOX_LURES_USER=catchall@example.com
    MAILBOX_LURES_PASSWORD=app-password
    MAILBOX_LURES_PORT=993               # optional, IMAPS only
    MAILBOX_LURES_FOLDERS=INBOX,@junk    # optional; @junk = the server's spam folder
    MAILBOX_LURES_PERSONA=               # optional; empty = route by recipient address

A mailbox with no PERSONA routes each message to the persona whose `email`
(in profiles.json) matches a recipient, so one catch-all inbox can serve every persona.
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field

from pydantic import SecretStr

NAME_RE = re.compile(r"^[A-Za-z0-9_]{1,40}$")


@dataclass(frozen=True)
class MailboxConfig:
    name: str
    host: str
    user: str
    password: SecretStr = field(repr=False)
    port: int = 993
    folders: tuple[str, ...] = ("INBOX", "@junk")
    persona: str | None = None


def _truthy(v: str | None) -> bool:
    return (v or "").strip().lower() in ("1", "true", "yes", "on")


def load_mailboxes(env: Mapping[str, str] | None = None) -> list[MailboxConfig]:
    env = os.environ if env is None else env
    names = [n.strip() for n in (env.get("MAILBOXES") or "").split(",") if n.strip()]
    out: list[MailboxConfig] = []
    for name in names:
        if not NAME_RE.match(name):
            raise ValueError(f"mailbox name {name!r} must be letters, digits or _")
        key = f"MAILBOX_{name.upper()}_"
        get = lambda k, d="": (env.get(key + k) or d).strip()  # noqa: E731
        host, user, password = get("HOST"), get("USER"), env.get(key + "PASSWORD") or ""
        missing = [k for k, v in (("HOST", host), ("USER", user), ("PASSWORD", password)) if not v]
        if missing:
            raise ValueError(f"mailbox {name}: set {', '.join(key + m for m in missing)} in .env")
        folders = tuple(f.strip() for f in get("FOLDERS", "INBOX,@junk").split(",") if f.strip())
        out.append(MailboxConfig(
            name=name.lower(), host=host, user=user, password=SecretStr(password),
            port=int(get("PORT", "993")), folders=folders or ("INBOX",), persona=get("PERSONA") or None,
        ))
    return out


@dataclass(frozen=True)
class PollerSettings:
    poll_minutes: float = 10.0
    save_raw: bool = False
    max_message_bytes: int = 25 * 1024 * 1024

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> PollerSettings:
        env = os.environ if env is None else env
        return cls(
            poll_minutes=float(env.get("MAIL_POLL_MINUTES") or 10),
            save_raw=_truthy(env.get("MAIL_SAVE_RAW")),
            max_message_bytes=int(env.get("MAIL_MAX_MESSAGE_MB") or 25) * 1024 * 1024,
        )
