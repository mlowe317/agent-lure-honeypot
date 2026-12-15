"""Turn a raw RFC 5322 message into an `EmailReceivedEvent`, without acting on it.

Everything here is pure parsing of hostile bytes:

* HTML is scanned with regexes and the stdlib tokenizer for links. It is never
  rendered, and nothing it references (images, tracking pixels, links) is fetched.
* Attachments are base64/quoted-printable decoded only so their bytes can be
  hashed. They are never written to disk by this module, unpacked or opened.
* No address in the message is ever contacted. There is no SMTP code in this
  package, so the lure can't reply, bounce or unsubscribe.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import getaddresses
from html import unescape
from html.parser import HTMLParser
from urllib.parse import urlsplit

from normalizer.schema import IOC, EmailAttachment, EmailReceivedEvent, IOCType, Severity
from proxy.ioc import PROTECTED_BRANDS, detect_lookalike, registrable_domain

MAX_URLS = 200
MAX_TEXT = 1_000_000  # characters of each body part that get scanned

# Free-mail domains: a "PayPal" display name from one of these is a spoof.
FREEMAIL = frozenset({
    "gmail.com", "googlemail.com", "yahoo.com", "outlook.com", "hotmail.com", "live.com", "aol.com",
    "icloud.com", "gmx.com", "gmx.net", "mail.com", "proton.me", "protonmail.com", "yandex.com",
    "yandex.ru", "zoho.com", "mail.ru", "qq.com", "163.com",
})
SHORTENERS = frozenset({
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly",
    "shorturl.at", "rb.gy", "t.ly", "s.id", "tiny.cc", "lnkd.in",
})
EXECUTABLE_EXT = frozenset({
    "exe", "scr", "com", "pif", "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "msi",
    "msix", "ps1", "jar", "lnk", "cpl", "dll", "reg", "appx", "appinstaller", "url", "library-ms",
})
ARCHIVE_EXT = frozenset({"zip", "rar", "7z", "gz", "tgz", "tar", "cab", "ace", "arj", "xz", "bz2"})
DISK_IMAGE_EXT = frozenset({"iso", "img", "vhd", "vhdx"})
MACRO_EXT = frozenset({"docm", "xlsm", "pptm", "dotm", "xltm", "xlam", "ppam", "xls", "doc", "ppt"})
HTML_EXT = frozenset({"html", "htm", "shtml", "svg", "xhtml"})

LURE_KEYWORDS: list[tuple[str, re.Pattern[str]]] = [
    ("gift_card", re.compile(r"\bgift\s?cards?\b|\bgoogle\s?play\s?cards?\b|\bsteam\s?cards?\b", re.I)),
    ("crypto_payment", re.compile(r"\bbitcoin\b|\bbtc\b|\busdt\b|\bcrypto\s?(?:wallet|atm)\b|\bwallet\s+address\b", re.I)),
    ("wire_transfer", re.compile(r"\bwire\s+transfer\b|\bzelle\b|\bwestern\s+union\b|\bmoneygram\b", re.I)),
    ("account_threat", re.compile(r"account\s+(?:has\s+been\s+|will\s+be\s+)?(?:suspended|locked|disabled|closed|compromised)", re.I)),
    ("verify_now", re.compile(r"\b(?:verify|confirm|validate|update)\s+(?:your\s+)?(?:account|identity|payment|billing|information)\b", re.I)),
    ("urgent_deadline", re.compile(r"\bwithin\s+(?:24|48|72)\s+hours\b|\bimmediate(?:ly)?\s+action\b|\bfinal\s+notice\b", re.I)),
    ("refund_lure", re.compile(r"\brefund\b.{0,40}\b(?:pending|approved|due|eligible)\b|\bunclaimed\s+(?:funds|refund)\b", re.I)),
    ("invoice_callback", re.compile(r"\b(?:invoice|order|subscription|renewal)\b.{0,120}\b(?:call|contact)\b.{0,40}\b(?:cancel|dispute|refund)\b", re.I | re.S)),
    ("prize_lottery", re.compile(r"\byou(?:'ve| have)\s+(?:won|been\s+selected)\b|\blottery\b|\bsweepstakes\b", re.I)),
    ("medicare_benefit", re.compile(r"\bmedicare\b.{0,60}\b(?:card|benefit|plan|eligible)\b", re.I)),
    ("tech_support", re.compile(r"\b(?:virus|malware|trojan)\b.{0,60}\b(?:detected|found|infected)\b|\bgeek\s?squad\b", re.I)),
    ("advance_fee", re.compile(r"\b(?:inheritance|beneficiary|next\s+of\s+kin|consignment\s+box)\b", re.I)),
    ("loan_offer", re.compile(r"\b(?:pre-?approved|guaranteed)\b.{0,30}\b(?:loan|funding|credit|capital)\b", re.I)),
    ("job_offer", re.compile(r"\b(?:work\s+from\s+home|remote\s+(?:job|position))\b.{0,80}\b(?:\$\d|per\s+(?:hour|week))", re.I | re.S)),
]

_URL_RE = re.compile(r"""\b(?:https?://|www\.)[^\s<>"'`(){}\[\]]{3,2048}""", re.I)
_PHONE_RE = re.compile(r"(?<![\d+])(?:\+?1[\s.\-]?)?\(?([2-9]\d{2})\)?[\s.\-]?([2-9]\d{2})[\s.\-]?(\d{4})(?!\d)")
_IP_RE = re.compile(r"\[?(\d{1,3}(?:\.\d{1,3}){3})\]?")
_AUTH_RE = re.compile(r"\b(spf|dkim|dmarc|arc)\s*=\s*([a-z]+)", re.I)
_TAG_RE = re.compile(r"<[^>]+>")
_WS_RE = re.compile(r"\s+")


# ---------------------------------------------------------------------- helpers
class _LinkCollector(HTMLParser):
    """Collect href/src targets and each anchor's visible text. Never renders or fetches."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []
        self.anchors: list[tuple[str, str]] = []  # (href, visible text)
        self.forms = 0
        self._href: str | None = None
        self._text: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "form":
            self.forms += 1
            if a.get("action"):
                self.links.append(a["action"])
        for key in ("href", "src", "action", "background"):
            if a.get(key) and tag != "form":
                self.links.append(a[key])
        if tag == "a":
            self._href, self._text = a.get("href"), []

    def handle_endtag(self, tag: str) -> None:
        if tag == "a" and self._href is not None:
            self.anchors.append((self._href, "".join(self._text).strip()))
            self._href = None

    def handle_data(self, data: str) -> None:
        if self._href is not None:
            self._text.append(data)


def _clean_url(url: str) -> str | None:
    url = unescape(url.strip()).rstrip(".,;:!?)]}'\"")
    if url.lower().startswith("www."):
        url = "http://" + url
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        return None
    return url[:2048]


def _host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def _addr(value: str | None) -> tuple[str | None, str | None]:
    """(display name, lowercase address) of the first address in a header."""
    if not value:
        return None, None
    pairs = getaddresses([str(value)])
    if not pairs:
        return None, None
    name, addr = pairs[0]
    return (name.strip() or None), (addr.strip().lower() or None)


def _domain_of(addr: str | None) -> str | None:
    if not addr or "@" not in addr:
        return None
    return addr.rsplit("@", 1)[1].strip(">").lower() or None


def _raw_values(msg: EmailMessage, name: str) -> list[str]:
    """Header values as strings; falls back to the undecoded value when spam breaks the parser."""
    out: list[str] = []
    for k, v in msg.raw_items():
        if k.lower() != name.lower():
            continue
        try:
            out.append(str(msg.policy.header_fetch_parse(k, v)))
        except Exception:
            out.append(str(v))
    return out


def _header(msg: EmailMessage, name: str) -> str | None:
    vals = _raw_values(msg, name)
    return vals[0] if vals else None


def _all_addresses(msg: EmailMessage, *names: str) -> list[str]:
    raw = [v for n in names for v in _raw_values(msg, n)]
    return list(dict.fromkeys(a.lower() for _, a in getaddresses(raw) if a and "@" in a))


def _decode_text(part: EmailMessage) -> str:
    try:
        content = part.get_content()
    except Exception:
        payload = part.get_payload(decode=True) or b""
        content = payload.decode("utf-8", "replace") if isinstance(payload, bytes) else str(payload)
    return content[:MAX_TEXT] if isinstance(content, str) else ""


def normalize_phone(m: re.Match[str]) -> str:
    return f"+1{m.group(1)}{m.group(2)}{m.group(3)}"


def attachment_flags(filename: str | None, content_type: str) -> list[str]:
    flags: list[str] = []
    name = (filename or "").lower().strip()
    exts = [e for e in name.split(".")[1:] if e]
    ext = exts[-1] if exts else ""
    if ext in EXECUTABLE_EXT:
        flags.append("executable")
    if ext in ARCHIVE_EXT:
        flags.append("archive")
    if ext in DISK_IMAGE_EXT:
        flags.append("disk_image")
    if ext in MACRO_EXT:
        flags.append("office_macro_capable")
    if ext in HTML_EXT or content_type in ("text/html", "image/svg+xml"):
        flags.append("html_smuggling_candidate")
    if len(exts) >= 2 and exts[-2] in {"pdf", "doc", "docx", "xls", "xlsx", "jpg", "png", "txt"} and ext in (EXECUTABLE_EXT | ARCHIVE_EXT | HTML_EXT):
        flags.append("double_extension")
    if "‮" in name:
        flags.append("rtl_override")
    if ext == "pdf":
        flags.append("pdf")
    return flags


# ----------------------------------------------------------------------- parse
def parse_message(
    raw: bytes,
    *,
    mailbox: str,
    folder: str,
    persona_id: str | None,
    sensor_id: str = "lure-sensor-01",
    metro: str | None = None,
    raw_path: str | None = None,
) -> EmailReceivedEvent:
    msg: EmailMessage = BytesParser(policy=policy.default).parsebytes(raw)  # type: ignore[assignment]

    from_display, from_addr = _addr(_header(msg, "From"))
    reply_to = _all_addresses(msg, "Reply-To")
    _, return_path = _addr(_header(msg, "Return-Path"))
    to = _all_addresses(msg, "To", "Cc", "Delivered-To", "X-Original-To")
    subject = (_header(msg, "Subject") or "").strip()[:1024] or None

    received_ips: list[str] = []
    for h in _raw_values(msg, "Received"):
        for ip in _IP_RE.findall(str(h)):
            try:
                addr = ipaddress.ip_address(ip)
            except ValueError:
                continue
            if addr.is_global and ip not in received_ips:
                received_ips.append(ip)

    auth: dict[str, str] = {}
    for h in _raw_values(msg, "Authentication-Results"):
        for mech, result in _AUTH_RE.findall(str(h)):
            auth.setdefault(mech.lower(), result.lower())

    # ---- bodies and attachments
    texts: list[str] = []
    htmls: list[str] = []
    attachments: list[EmailAttachment] = []
    for part in msg.walk():
        ctype = part.get_content_type()
        if part.is_multipart() or ctype.startswith("multipart/"):  # a headers-only fetch leaves an empty container
            continue
        disp = (part.get_content_disposition() or "").lower()
        filename = part.get_filename()
        if disp == "attachment" or filename or ctype not in ("text/plain", "text/html"):
            payload = part.get_payload(decode=True) or b""
            if not isinstance(payload, bytes):
                payload = str(payload).encode("utf-8", "replace")
            attachments.append(EmailAttachment(
                filename=(filename or None) and filename[:512], content_type=ctype, size=len(payload),
                sha256=hashlib.sha256(payload).hexdigest(), flags=attachment_flags(filename, ctype),
            ))
            continue
        (htmls if ctype == "text/html" else texts).append(_decode_text(part))

    # ---- links
    urls: list[str] = []
    anchor_mismatch: list[tuple[str, str]] = []
    forms = 0
    for html in htmls:
        collector = _LinkCollector()
        try:
            collector.feed(html)
            collector.close()
        except Exception:
            pass
        forms += collector.forms
        for link in collector.links:
            if (u := _clean_url(link)) and u not in urls:
                urls.append(u)
        for href, text in collector.anchors:
            shown = _URL_RE.search(text)
            target = _clean_url(href)
            if shown and target:
                shown_host = _host(_clean_url(shown.group(0)) or "")
                if shown_host and registrable_domain(shown_host) != registrable_domain(_host(target)):
                    anchor_mismatch.append((shown_host, _host(target)))
    plain = "\n".join(texts)
    html_text = "\n".join(_TAG_RE.sub(" ", unescape(h)) for h in htmls)
    for m in _URL_RE.finditer(plain + "\n" + html_text):
        if (u := _clean_url(m.group(0))) and u not in urls:
            urls.append(u)
    urls = urls[:MAX_URLS]

    body_text = _WS_RE.sub(" ", plain if plain.strip() else html_text).strip()
    scan_text = f"{subject or ''}\n{body_text}"
    phones = list(dict.fromkeys(normalize_phone(m) for m in _PHONE_RE.finditer(scan_text)))[:20]

    # ---- indicators
    indicators: list[str] = []
    iocs: list[IOC] = []
    score = 0

    from_domain = _domain_of(from_addr)
    if from_addr:
        iocs.append(IOC(type=IOCType.email, value=from_addr, reason="sender", confidence=0.4))
    if from_domain:
        if (la := detect_lookalike(from_domain)) is not None:
            indicators.append(f"sender_lookalike:{la.impersonates}:{la.technique}")
            iocs.append(IOC(type=IOCType.domain, value=la.domain, reason=f"sender lookalike of {la.impersonates}", confidence=0.85))
            score += 4
    if from_display and from_domain:
        squashed = re.sub(r"[^a-z]", "", from_display.lower())
        for brand, real in PROTECTED_BRANDS.items():
            if len(brand) >= 4 and brand in squashed and registrable_domain(from_domain) != real:
                indicators.append(f"display_name_spoof:{real}")
                score += 3 if from_domain in FREEMAIL else 2
                break
    for rt in reply_to:
        rt_domain = _domain_of(rt)
        if rt_domain and from_domain and registrable_domain(rt_domain) != registrable_domain(from_domain):
            indicators.append("reply_to_mismatch")
            iocs.append(IOC(type=IOCType.email, value=rt, reason="reply-to differs from sender", confidence=0.6))
            score += 2
            break
    for mech in ("spf", "dkim", "dmarc"):
        if auth.get(mech) in ("fail", "softfail", "permerror"):
            indicators.append(f"{mech}_{auth[mech]}")
            score += 1

    seen_domains: set[str] = set()
    for u in urls:
        host = _host(u)
        if not host:
            continue
        reg = registrable_domain(host)
        if _is_ip(host):
            indicators.append("ip_literal_url")
            iocs.append(IOC(type=IOCType.url, value=u, reason="link to bare IP", confidence=0.7))
            score += 2
            continue
        if reg in SHORTENERS and "url_shortener" not in indicators:
            indicators.append("url_shortener")
            score += 1
        if (la := detect_lookalike(host)) is not None and la.domain not in seen_domains:
            indicators.append(f"link_lookalike:{la.impersonates}:{la.technique}")
            iocs.append(IOC(type=IOCType.domain, value=la.domain, reason=f"link lookalike of {la.impersonates}", confidence=0.85))
            iocs.append(IOC(type=IOCType.url, value=u, reason=f"link to lookalike of {la.impersonates}", confidence=0.8))
            score += 4
        if reg and reg not in seen_domains:
            seen_domains.add(reg)
            if reg != registrable_domain(from_domain or ""):
                iocs.append(IOC(type=IOCType.domain, value=reg, reason="linked domain", confidence=0.3))
    for shown, real in anchor_mismatch[:5]:
        indicators.append(f"anchor_text_mismatch:{shown}->{real}")
        score += 3
    if forms:
        indicators.append("html_form")
        score += 2

    for a in attachments:
        if a.flags and a.flags != ["pdf"]:
            indicators.extend(f"attachment_{f}" for f in a.flags if f != "pdf")
            iocs.append(IOC(type=IOCType.sha256, value=a.sha256, reason=f"attachment {a.filename or a.content_type}", confidence=0.6))
            score += 4 if {"executable", "double_extension", "rtl_override", "disk_image"} & set(a.flags) else 2

    for name, pat in LURE_KEYWORDS:
        if pat.search(scan_text):
            indicators.append(f"lure:{name}")
            score += 1
    if phones:
        for p in phones:
            iocs.append(IOC(type=IOCType.phone, value=p, reason="phone number in message", confidence=0.5))
        if any(i.startswith(("lure:invoice_callback", "lure:tech_support", "lure:refund_lure", "display_name_spoof", "sender_lookalike")) for i in indicators):
            indicators.append("callback_phone")
            score += 2

    for ip in received_ips[:5]:
        iocs.append(IOC(type=IOCType.ip, value=ip, reason="Received header hop", confidence=0.3))

    indicators = list(dict.fromkeys(indicators))
    severity = (
        Severity.critical if score >= 9 else
        Severity.high if score >= 6 else
        Severity.medium if score >= 3 else
        Severity.low if score >= 1 else Severity.info
    )
    return EmailReceivedEvent(
        sensor_id=sensor_id, metro=metro, severity=severity, persona_id=persona_id,
        mailbox=mailbox, folder=folder,
        message_id=(_header(msg, "Message-ID") or "").strip()[:998] or None,
        subject=subject, from_address=from_addr, from_display=from_display and from_display[:512],
        reply_to=reply_to, return_path=return_path, to=to[:50],
        date_header=_header(msg, "Date"), received_ips=received_ips[:20], auth_results=auth,
        urls=urls, phone_numbers=phones, attachments=attachments[:50], indicators=indicators,
        snippet=body_text[:1000] or None, size=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
        raw_path=raw_path, iocs=list(dict.fromkeys(iocs))[:300], tags=["email", folder.lower()],
    )


def recipient_persona(addresses: list[str], persona_emails: dict[str, str]) -> str | None:
    """Match a message's recipients to a persona's lure address (plus-tags ignored)."""
    def base(a: str) -> str:
        local, _, dom = a.lower().partition("@")
        return f"{local.split('+', 1)[0]}@{dom}"

    lookup = {base(addr): pid for pid, addr in persona_emails.items() if addr}
    for a in addresses:
        if (pid := lookup.get(base(a))) is not None:
            return pid
    return None


__all__ = ["attachment_flags", "parse_message", "recipient_persona"]
