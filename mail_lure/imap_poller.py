"""Poll each persona's lure inbox over IMAPS, read-only, and log what arrives.

Run:  python -m mail_lure.imap_poller [--once]

Safety:
* Folders are opened with EXAMINE (read-only) and bodies fetched with BODY.PEEK,
  so nothing is marked read, moved, flagged or deleted. `ReadOnlyIMAP` refuses
  every other command, so a future change can't quietly add one.
* No link is followed, no image is loaded, no attachment is opened, and there is
  no SMTP code: the lure never replies, bounces or unsubscribes.
* Raw messages are only kept when MAIL_SAVE_RAW=true, gzipped, so nothing on
  disk can be double-clicked open by a mail client.
"""

from __future__ import annotations

import argparse
import gzip
import imaplib
import json
import logging
import os
import re
import signal
import ssl
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol

from mail_lure.config import MailboxConfig, PollerSettings, load_mailboxes
from mail_lure.parser import parse_message, recipient_persona
from normalizer.config import get_settings
from normalizer.jsonl import append_event, ensure_writable

log = logging.getLogger("mail_lure")

EMAIL_JSONL = "email.jsonl"
JUNK_NAMES = ("junk", "spam", "bulk mail", "junk e-mail", "junk email", "[gmail]/spam")
_LIST_RE = re.compile(r'\((?P<flags>[^)]*)\) (?P<delim>"[^"]*"|NIL) (?P<name>.+)')
_UIDVALIDITY_RE = re.compile(rb"UIDVALIDITY (\d+)")
_SIZE_RE = re.compile(rb"RFC822\.SIZE (\d+)")


class IMAPLike(Protocol):
    def login(self, user: str, password: str) -> Any: ...
    def list(self, directory: str = ..., pattern: str = ...) -> Any: ...
    def select(self, mailbox: str = ..., readonly: bool = ...) -> Any: ...
    def uid(self, command: str, *args: Any) -> Any: ...
    def response(self, code: str) -> Any: ...
    def logout(self) -> Any: ...


class UnsafeIMAPCommand(RuntimeError):
    pass


class ReadOnlyIMAP:
    """Allow-list wrapper: LOGIN, LIST, EXAMINE, UID SEARCH, UID FETCH (PEEK only), LOGOUT."""

    def __init__(self, conn: IMAPLike) -> None:
        self._c = conn

    def login(self, user: str, password: str) -> None:
        self._c.login(user, password)

    def list_folders(self) -> list[tuple[list[str], str]]:
        typ, data = self._c.list()
        out = []
        for raw in data or []:
            line = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else str(raw)
            m = _LIST_RE.match(line)
            if not m:
                continue
            name = m.group("name").strip()
            if name.startswith('"') and name.endswith('"'):
                name = name[1:-1].replace('\\"', '"')
            out.append((m.group("flags").split(), name))
        return out

    def examine(self, folder: str) -> int | None:
        quoted = '"' + folder.replace("\\", "\\\\").replace('"', '\\"') + '"'
        typ, _ = self._c.select(quoted, readonly=True)
        if typ != "OK":
            return None
        _, vals = self._c.response("UIDVALIDITY")
        for v in vals or []:
            if v is not None:
                try:
                    return int(v)
                except (TypeError, ValueError):
                    if m := _UIDVALIDITY_RE.search(v if isinstance(v, bytes) else str(v).encode()):
                        return int(m.group(1))
        return 0

    def search_uids_after(self, last_uid: int) -> list[int]:
        typ, data = self._c.uid("SEARCH", None, f"UID {last_uid + 1}:*")
        if typ != "OK" or not data or not data[0]:
            return []
        # "n:*" always matches the highest UID, even if it's below n.
        return sorted(u for u in (int(x) for x in data[0].split()) if u > last_uid)

    def fetch(self, uid: int, item: str) -> bytes | None:
        if item not in ("(RFC822.SIZE)", "(BODY.PEEK[])", "(BODY.PEEK[HEADER])"):
            raise UnsafeIMAPCommand(f"refusing FETCH {item}")
        typ, data = self._c.uid("FETCH", str(uid), item)
        if typ != "OK" or not data:
            return None
        for part in data:
            if isinstance(part, tuple) and len(part) == 2:
                return part[1] if item != "(RFC822.SIZE)" else part[0] + b" " + part[1]
            if isinstance(part, bytes) and item == "(RFC822.SIZE)":
                return part
        return None

    def size(self, uid: int) -> int | None:
        meta = self.fetch(uid, "(RFC822.SIZE)")
        m = _SIZE_RE.search(meta or b"")
        return int(m.group(1)) if m else None

    def logout(self) -> None:
        try:
            self._c.logout()
        except Exception:  # pragma: no cover - best effort
            pass

    def __getattr__(self, name: str) -> Any:  # store, copy, move, expunge, append, ...
        raise UnsafeIMAPCommand(f"IMAP command {name!r} is not allowed for lure inboxes")


def connect(cfg: MailboxConfig) -> ReadOnlyIMAP:
    ctx = ssl.create_default_context()
    conn = imaplib.IMAP4_SSL(cfg.host, cfg.port, ssl_context=ctx, timeout=60)
    imap = ReadOnlyIMAP(conn)
    imap.login(cfg.user, cfg.password.get_secret_value())
    return imap


def resolve_folders(imap: ReadOnlyIMAP, wanted: tuple[str, ...]) -> list[str]:
    folders: list[str] = []
    listing: list[tuple[list[str], str]] | None = None
    for w in wanted:
        if w.lower() != "@junk":
            folders.append(w)
            continue
        listing = listing if listing is not None else imap.list_folders()
        junk = [n for flags, n in listing if "\\junk" in (f.lower() for f in flags)]
        junk = junk or [n for _, n in listing if n.lower() in JUNK_NAMES or n.lower().endswith(("/spam", "/junk", ".spam", ".junk"))]
        folders.extend(junk[:1])
    return list(dict.fromkeys(folders))


# ------------------------------------------------------------------- state
class PollState:
    """Last UID seen per (mailbox, folder), reset when the server's UIDVALIDITY changes."""

    def __init__(self, path: Path) -> None:
        self.path = path
        try:
            self.data: dict[str, dict[str, dict[str, int]]] = json.loads(path.read_text(encoding="utf-8"))
        except (FileNotFoundError, ValueError):
            self.data = {}

    def last_uid(self, mailbox: str, folder: str, uidvalidity: int) -> int:
        entry = self.data.get(mailbox, {}).get(folder)
        if not entry or entry.get("uidvalidity") != uidvalidity:
            return 0
        return int(entry.get("last_uid", 0))

    def advance(self, mailbox: str, folder: str, uidvalidity: int, uid: int) -> None:
        self.data.setdefault(mailbox, {})[folder] = {"uidvalidity": uidvalidity, "last_uid": uid}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.data, indent=1), encoding="utf-8")
        os.replace(tmp, self.path)


# ------------------------------------------------------------------ polling
def _persona_emails() -> dict[str, str]:
    from personas.profiles import load_personas

    try:
        return {p.id: p.email for p in load_personas() if p.email}
    except (OSError, ValueError) as exc:
        log.warning("could not load persona emails (%s); messages will be logged unrouted", exc)
        return {}


def _save_raw(capture_dir: Path, persona: str | None, raw: bytes, sha: str) -> str:
    ts = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    path = capture_dir / "email" / (persona or "_unrouted") / f"{ts}-{sha[:12]}.eml.gz"
    path.parent.mkdir(parents=True, exist_ok=True)
    with gzip.open(path, "wb") as fh:
        fh.write(raw)
    return str(path)


def poll_mailbox(
    imap: ReadOnlyIMAP,
    cfg: MailboxConfig,
    state: PollState,
    *,
    capture_dir: Path,
    settings: PollerSettings,
    persona_emails: dict[str, str],
    sensor_id: str,
    metro: str | None,
) -> int:
    logged = 0
    out = capture_dir / EMAIL_JSONL
    for folder in resolve_folders(imap, cfg.folders):
        uidvalidity = imap.examine(folder)
        if uidvalidity is None:
            log.warning("%s: cannot open folder %r", cfg.name, folder)
            continue
        for uid in imap.search_uids_after(state.last_uid(cfg.name, folder, uidvalidity)):
            size = imap.size(uid)
            oversize = size is not None and size > settings.max_message_bytes
            raw = imap.fetch(uid, "(BODY.PEEK[HEADER])" if oversize else "(BODY.PEEK[])")
            if raw is None:
                log.warning("%s/%s: UID %d vanished before fetch", cfg.name, folder, uid)
                state.advance(cfg.name, folder, uidvalidity, uid)
                continue
            event = parse_message(raw, mailbox=cfg.name, folder=folder, persona_id=None, sensor_id=sensor_id, metro=metro)
            persona = cfg.persona or recipient_persona(event.to, persona_emails)
            updates: dict[str, Any] = {"persona_id": persona}
            if persona is None:
                updates["tags"] = [*event.tags, "unrouted"]
            if oversize:
                updates["indicators"] = [*event.indicators, f"oversize_headers_only:{size}"]
                updates["size"] = size
            if settings.save_raw and event.sha256:
                updates["raw_path"] = _save_raw(capture_dir, persona, raw, event.sha256)
            event = event.model_copy(update=updates)
            append_event(out, event)
            state.advance(cfg.name, folder, uidvalidity, uid)
            logged += 1
            log.info("%s/%s uid=%d persona=%s severity=%s subject=%r", cfg.name, folder, uid, persona,
                     event.severity, (event.subject or "")[:80])
    return logged


def run_once(mailboxes: list[MailboxConfig], state: PollState, settings: PollerSettings, *,
             connector=connect) -> int:
    s = get_settings()
    emails = _persona_emails()
    total = 0
    for cfg in mailboxes:
        try:
            imap = connector(cfg)
        except (OSError, imaplib.IMAP4.error) as exc:
            log.warning("%s: could not log in to %s:%d (%s)", cfg.name, cfg.host, cfg.port, exc)
            continue
        try:
            total += poll_mailbox(imap, cfg, state, capture_dir=s.capture_dir, settings=settings,
                                  persona_emails=emails, sensor_id=s.sensor_id, metro=s.target_metro)
        except (OSError, imaplib.IMAP4.error) as exc:
            log.warning("%s: poll failed (%s); will retry next cycle", cfg.name, exc)
        finally:
            imap.logout()
    return total


def main() -> None:  # pragma: no cover - process entry point
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--once", action="store_true", help="poll every mailbox once and exit")
    args = ap.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")

    s = get_settings()
    ensure_writable(s.capture_dir)
    settings = PollerSettings.from_env()
    mailboxes = load_mailboxes()
    state = PollState(Path(os.environ.get("MAIL_STATE_DIR", "/data/mail_state")) / "state.json")
    if not mailboxes:
        log.warning("no MAILBOXES configured in .env; mail lure is idle")

    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    while not stop.is_set():
        if mailboxes:
            n = run_once(mailboxes, state, settings)
            log.info("poll complete: %d new message(s)", n)
        if args.once:
            break
        stop.wait(settings.poll_minutes * 60)


if __name__ == "__main__":  # pragma: no cover
    main()
