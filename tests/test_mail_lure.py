from __future__ import annotations

import gzip
import hashlib
import json
from email.message import EmailMessage
from pathlib import Path

import pytest
from pydantic import SecretStr

from mail_lure.config import MailboxConfig, PollerSettings, load_mailboxes
from mail_lure.imap_poller import (
    PollState,
    ReadOnlyIMAP,
    UnsafeIMAPCommand,
    poll_mailbox,
    resolve_folders,
)
from mail_lure.parser import attachment_flags, parse_message, recipient_persona
from normalizer.schema import EmailReceivedEvent, parse_event

EXE = b"MZ\x90\x00fake-executable-bytes"


def phish_bytes() -> bytes:
    m = EmailMessage()
    m["From"] = '"PayPal Security" <alerts@paypa1-secure.com>'
    m["Reply-To"] = "refunds.desk@gmail.com"
    m["To"] = "dorothy.h+medicare@lures.example"
    m["Subject"] = "Your account has been suspended - final notice"
    m["Message-ID"] = "<abc123@paypa1-secure.com>"
    m["Received"] = "from mx.bad (unknown [185.220.101.7]) by mx.lures.example; Mon, 15 Dec 2026 10:00:00 -0500"
    m["Received"] = "from internal (localhost [127.0.0.1])"
    m["Authentication-Results"] = "mx.lures.example; spf=fail smtp.mailfrom=paypa1-secure.com; dkim=none; dmarc=fail"
    m.set_content(
        "Your account has been suspended. Verify your account within 24 hours.\n"
        "An invoice for $499.99 was charged. Call (317) 555-0142 to cancel or dispute.\n"
        "Visit https://paypa1-secure.com/login?id=9 or http://185.220.101.7/x\n"
    )
    m.add_alternative(
        '<html><body><p>Your account has been suspended.</p>'
        '<a href="https://evil-redirect.example/r?u=1">https://www.paypal.com/signin</a>'
        '<img src="https://tracker.example/pixel.gif"><form action="https://collect.example/post"></form>'
        "</body></html>",
        subtype="html",
    )
    m.add_attachment(EXE, maintype="application", subtype="octet-stream", filename="invoice.pdf.exe")
    return m.as_bytes()


def newsletter_bytes(to: str = "sam@lures.example") -> bytes:
    m = EmailMessage()
    m["From"] = "Indy Library <news@indylibrary.example>"
    m["To"] = to
    m["Subject"] = "December events at your branch"
    m.set_content("Story time is on Saturday. Details at https://indylibrary.example/events\n")
    return m.as_bytes()


def test_phish_is_parsed_without_acting_on_it() -> None:
    raw = phish_bytes()
    ev = parse_message(raw, mailbox="lures", folder="INBOX", persona_id="retiree_medicare")
    assert ev.from_address == "alerts@paypa1-secure.com"
    assert ev.from_display == "PayPal Security"
    assert ev.reply_to == ["refunds.desk@gmail.com"]
    assert ev.received_ips == ["185.220.101.7"]  # loopback dropped
    assert ev.auth_results == {"spf": "fail", "dkim": "none", "dmarc": "fail"}
    assert "https://paypa1-secure.com/login?id=9" in ev.urls
    assert "https://tracker.example/pixel.gif" in ev.urls  # recorded, never fetched
    assert ev.phone_numbers == ["+13175550142"]
    assert ev.sha256 == hashlib.sha256(raw).hexdigest()

    ind = set(ev.indicators)
    assert any(i.startswith("sender_lookalike:paypal.com") for i in ind)
    assert "display_name_spoof:paypal.com" in ind
    assert "reply_to_mismatch" in ind
    assert "anchor_text_mismatch:www.paypal.com->evil-redirect.example" in ind
    assert {"ip_literal_url", "html_form", "callback_phone", "spf_fail", "dmarc_fail"} <= ind
    assert {"attachment_executable", "attachment_double_extension", "lure:account_threat", "lure:urgent_deadline"} <= ind
    assert ev.severity == "critical"

    (att,) = ev.attachments
    assert att.filename == "invoice.pdf.exe"
    assert att.sha256 == hashlib.sha256(EXE).hexdigest()
    assert att.size == len(EXE)
    ioc_types = {(i.type, i.value) for i in ev.iocs}
    assert ("sha256", att.sha256) in ioc_types
    assert ("phone", "+13175550142") in ioc_types
    assert ("email", "refunds.desk@gmail.com") in ioc_types
    assert ("ip", "185.220.101.7") in ioc_types

    # Round-trips through the shared schema like every other sensor's events.
    again = parse_event(ev.model_dump_json())
    assert isinstance(again, EmailReceivedEvent) and again.event_id == ev.event_id


def test_benign_newsletter_stays_low() -> None:
    ev = parse_message(newsletter_bytes(), mailbox="lures", folder="INBOX", persona_id=None)
    assert ev.severity in ("info", "low")
    assert ev.urls == ["https://indylibrary.example/events"]
    assert not ev.attachments


def test_malformed_message_does_not_crash() -> None:
    raw = (b"From: =?utf-8?B?!!!notbase64?= <<<broken\r\nTo: ,,,@\r\nSubject: =?bogus?Q?x?=\r\n"
           b"Content-Type: multipart/mixed; boundary=\"zz\"\r\n\r\n--zz\r\nContent-Type: text/html\r\n\r\n"
           b"<a href='http://[bad'>x</a><a href=javascript:alert(1)>y</a>\r\n--zz--\r\n")
    ev = parse_message(raw, mailbox="m", folder="INBOX", persona_id=None)
    assert all(u.startswith(("http://", "https://")) for u in ev.urls)


@pytest.mark.parametrize(("name", "ctype", "expected"), [
    ("report.pdf", "application/pdf", {"pdf"}),
    ("statement.pdf.html", "text/html", {"html_smuggling_candidate", "double_extension"}),
    ("payload.iso", "application/octet-stream", {"disk_image"}),
    ("budget.xlsm", "application/vnd.ms-excel", {"office_macro_capable"}),
    ("photo‮gpj.exe", "application/octet-stream", {"executable", "rtl_override"}),
])
def test_attachment_flags(name: str, ctype: str, expected: set[str]) -> None:
    assert expected <= set(attachment_flags(name, ctype))


def test_recipient_routing_ignores_plus_tags_and_case() -> None:
    emails = {"retiree_medicare": "Dorothy.H@lures.example", "college_deal_hunter": "sam@lures.example"}
    assert recipient_persona(["dorothy.h+medicare@LURES.example"], emails) == "retiree_medicare"
    assert recipient_persona(["nobody@lures.example", "sam@lures.example"], emails) == "college_deal_hunter"
    assert recipient_persona(["stranger@elsewhere.example"], emails) is None


# ----------------------------------------------------------------- config
def test_load_mailboxes_from_env() -> None:
    env = {"MAILBOXES": "lures, retiree", "MAILBOX_LURES_HOST": "imap.example.com", "MAILBOX_LURES_USER": "c@x.example",
           "MAILBOX_LURES_PASSWORD": "s3cret", "MAILBOX_RETIREE_HOST": "imap.gmx.com", "MAILBOX_RETIREE_USER": "d@gmx.com",
           "MAILBOX_RETIREE_PASSWORD": "pw", "MAILBOX_RETIREE_PERSONA": "retiree_medicare", "MAILBOX_RETIREE_FOLDERS": "INBOX"}
    a, b = load_mailboxes(env)
    assert (a.name, a.port, a.folders, a.persona) == ("lures", 993, ("INBOX", "@junk"), None)
    assert (b.persona, b.folders) == ("retiree_medicare", ("INBOX",))
    assert "s3cret" not in repr(a)


def test_load_mailboxes_reports_missing_secrets() -> None:
    with pytest.raises(ValueError, match="MAILBOX_LURES_PASSWORD"):
        load_mailboxes({"MAILBOXES": "lures", "MAILBOX_LURES_HOST": "h", "MAILBOX_LURES_USER": "u"})
    assert load_mailboxes({}) == []


# -------------------------------------------------------------- fake IMAP
class FakeIMAP:
    """In-memory IMAP server that records every call and fails on anything that writes."""

    def __init__(self, folders: dict[str, dict[int, bytes]], uidvalidity: int = 7) -> None:
        self.folders = folders
        self.uidvalidity = uidvalidity
        self.calls: list[tuple] = []
        self.selected: str | None = None

    def login(self, user, password):
        self.calls.append(("login", user))
        return "OK", [b"logged in"]

    def list(self, directory='""', pattern="*"):
        self.calls.append(("list",))
        return "OK", [b'(\\HasNoChildren) "/" "INBOX"', b'(\\HasNoChildren \\Junk) "/" "Spam"', b'(\\Sent) "/" "Sent"']

    def select(self, mailbox="INBOX", readonly=False):
        self.calls.append(("select", mailbox, readonly))
        assert readonly is True, "lure folders must be opened read-only (EXAMINE)"
        name = mailbox.strip('"')
        if name not in self.folders:
            return "NO", [b"no such folder"]
        self.selected = name
        return "OK", [str(len(self.folders[name])).encode()]

    def response(self, code):
        return code, [str(self.uidvalidity).encode()]

    def uid(self, command, *args):
        self.calls.append(("uid", command, *args))
        msgs = self.folders[self.selected]
        if command == "SEARCH":
            lo = int(args[1].split()[1].split(":")[0])
            hits = [u for u in msgs if u >= lo] or [max(msgs)] if msgs else []
            return "OK", [" ".join(map(str, hits)).encode()]
        if command == "FETCH":
            uid, item = int(args[0]), args[1]
            assert "PEEK" in item or item == "(RFC822.SIZE)", f"non-peek fetch {item}"
            raw = msgs.get(uid)
            if raw is None:
                return "OK", [None]
            if item == "(RFC822.SIZE)":
                return "OK", [f"1 (UID {uid} RFC822.SIZE {len(raw)})".encode()]
            body = raw.split(b"\n\n", 1)[0] + b"\n\n" if "HEADER" in item else raw
            return "OK", [(f"1 (UID {uid} BODY[] {{{len(body)}}}".encode(), body), b")"]
        raise AssertionError(f"unexpected UID {command}")

    def store(self, *a):  # pragma: no cover - must never be reachable
        raise AssertionError("STORE called")

    def logout(self):
        self.calls.append(("logout",))


def _poll(imap: FakeIMAP, capture_dir: Path, state: PollState, cfg: MailboxConfig, **kw) -> int:
    settings = kw.pop("settings", PollerSettings())
    return poll_mailbox(ReadOnlyIMAP(imap), cfg, state, capture_dir=capture_dir, settings=settings,
                        persona_emails={"retiree_medicare": "dorothy.h@lures.example",
                                        "college_deal_hunter": "sam@lures.example"},
                        sensor_id="test", metro="Indianapolis, IN", **kw)


@pytest.fixture
def cfg() -> MailboxConfig:
    return MailboxConfig(name="lures", host="imap.example", user="u", password=SecretStr("p"))


def test_poll_logs_routes_and_never_writes(capture_dir: Path, tmp_path: Path, cfg: MailboxConfig) -> None:
    imap = FakeIMAP({"INBOX": {1: newsletter_bytes(), 2: newsletter_bytes("stranger@lures.example")},
                     "Spam": {5: phish_bytes()}})
    state = PollState(tmp_path / "state" / "state.json")
    assert _poll(imap, capture_dir, state, cfg) == 3

    lines = [json.loads(x) for x in (capture_dir / "email.jsonl").read_text().splitlines()]
    assert [(e["folder"], e["persona_id"]) for e in lines] == [
        ("INBOX", "college_deal_hunter"), ("INBOX", None), ("Spam", "retiree_medicare")]
    assert "unrouted" in lines[1]["tags"]
    assert lines[2]["severity"] == "critical" and lines[2]["sensor_id"] == "test"
    assert all(parse_event(json.dumps(e)) for e in lines)

    # Only read-only commands were sent.
    assert {c[0] for c in imap.calls} <= {"list", "select", "uid"}
    assert all(c[2] is True for c in imap.calls if c[0] == "select")
    assert {c[1] for c in imap.calls if c[0] == "uid"} <= {"SEARCH", "FETCH"}

    # Nothing new on the next poll, even after a restart (state is on disk).
    assert _poll(imap, capture_dir, PollState(tmp_path / "state" / "state.json"), cfg) == 0
    imap.folders["INBOX"][3] = newsletter_bytes()
    assert _poll(imap, capture_dir, state, cfg) == 1
    # A new UIDVALIDITY means the server renumbered: everything is read again.
    imap.uidvalidity = 8
    assert _poll(imap, capture_dir, state, cfg) == 4


def test_pinned_persona_oversize_and_raw_copy(capture_dir: Path, tmp_path: Path) -> None:
    cfg = MailboxConfig(name="retiree", host="h", user="u", password=SecretStr("p"), folders=("INBOX",),
                        persona="retiree_medicare")
    raw = phish_bytes()
    imap = FakeIMAP({"INBOX": {1: raw}})
    settings = PollerSettings(save_raw=True, max_message_bytes=100)
    assert _poll(imap, capture_dir, PollState(tmp_path / "s.json"), cfg, settings=settings) == 1
    (ev,) = [json.loads(x) for x in (capture_dir / "email.jsonl").read_text().splitlines()]
    assert ev["persona_id"] == "retiree_medicare"
    assert ev["size"] == len(raw) and f"oversize_headers_only:{len(raw)}" in ev["indicators"]
    assert ev["attachments"] == []  # only headers were fetched
    saved = Path(ev["raw_path"])
    assert saved.name.endswith(".eml.gz") and saved.parent.name == "retiree_medicare"
    assert gzip.decompress(saved.read_bytes()).startswith(b"From:")
    assert any(c[:2] == ("uid", "FETCH") and c[3] == "(BODY.PEEK[HEADER])" for c in imap.calls)


def test_junk_folder_resolution(cfg: MailboxConfig) -> None:
    imap = ReadOnlyIMAP(FakeIMAP({"INBOX": {}, "Spam": {}}))
    assert resolve_folders(imap, ("INBOX", "@junk")) == ["INBOX", "Spam"]


def test_read_only_wrapper_refuses_writes() -> None:
    imap = ReadOnlyIMAP(FakeIMAP({"INBOX": {1: b"x"}}))
    for name in ("store", "copy", "move", "expunge", "append", "delete", "uid_store", "send"):
        with pytest.raises(UnsafeIMAPCommand):
            getattr(imap, name)
    with pytest.raises(UnsafeIMAPCommand):
        imap.fetch(1, "(RFC822)")  # would set \\Seen


def test_mail_lure_has_no_outbound_paths() -> None:
    """No SMTP, HTTP or browser code: the lure can't reply, click or fetch."""
    root = Path(__file__).resolve().parents[1] / "mail_lure"
    banned = ("smtplib", "httpx", "requests", "urllib.request", "playwright", "webbrowser", "subprocess", "socket")
    for py in root.glob("*.py"):
        src = py.read_text(encoding="utf-8")
        for mod in banned:
            assert f"import {mod}" not in src and f"from {mod}" not in src, f"{py.name} imports {mod}"
