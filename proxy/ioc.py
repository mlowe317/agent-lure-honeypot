"""Pure IOC-extraction heuristics used by the mitmproxy addon.

Kept free of mitmproxy imports so they can be unit-tested and reused.
"""

from __future__ import annotations

import math
import re
import unicodedata
from dataclasses import dataclass, field
from functools import lru_cache
from urllib.parse import urljoin, urlsplit

import tldextract

# Offline extractor: uses the bundled Public Suffix List snapshot, never fetches.
_EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

# Brands commonly impersonated by malvertising / tech-support / phishing kits.
PROTECTED_BRANDS: dict[str, str] = {
    "google": "google.com",
    "microsoft": "microsoft.com",
    "office": "office.com",
    "outlook": "outlook.com",
    "apple": "apple.com",
    "icloud": "icloud.com",
    "amazon": "amazon.com",
    "paypal": "paypal.com",
    "facebook": "facebook.com",
    "instagram": "instagram.com",
    "netflix": "netflix.com",
    "chase": "chase.com",
    "wellsfargo": "wellsfargo.com",
    "bankofamerica": "bankofamerica.com",
    "coinbase": "coinbase.com",
    "binance": "binance.com",
    "walmart": "walmart.com",
    "usps": "usps.com",
    "fedex": "fedex.com",
    "irs": "irs.gov",
    "medicare": "medicare.gov",
    "norton": "norton.com",
    "mcafee": "mcafee.com",
}

# Visual confusables folded to their ASCII lookalike before comparison.
_CONFUSABLES = str.maketrans(
    {
        "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b", "9": "g",
        "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ӏ": "l",
        "ԁ": "d", "ѕ": "s", "ј": "j", "ɡ": "g", "ν": "v", "ο": "o", "ρ": "p", "α": "a",
    }
)


# Brand-owned domains that would otherwise trip the combosquat rule.
KNOWN_LEGIT: frozenset[str] = frozenset(
    {
        "googleapis.com", "googleusercontent.com", "googlevideo.com", "googlesyndication.com",
        "googletagmanager.com", "googleadservices.com", "google-analytics.com", "gstatic.com",
        "microsoftonline.com", "office365.com", "microsoftstore.com", "live.com", "bing.com",
        "applecdn.com", "amazonaws.com", "amazon-adsystem.com", "media-amazon.com", "paypalobjects.com",
        "facebook.net", "fbcdn.net", "netflix.net", "nflxvideo.net", "chasecdn.com",
    }
)


@dataclass(frozen=True)
class Lookalike:
    domain: str
    impersonates: str
    technique: str


def registrable_domain(host_or_url: str) -> str:
    host = urlsplit(host_or_url).hostname if "://" in host_or_url else host_or_url
    host = (host or "").lower().rstrip(".")
    ext = _EXTRACT(host)
    return ext.top_domain_under_public_suffix or host


def _decode_idna(label: str) -> str:
    try:
        return label.encode("ascii").decode("idna") if label.startswith("xn--") else label
    except UnicodeError:
        return label


def _skeleton(s: str) -> str:
    s = unicodedata.normalize("NFKC", s.lower()).translate(_CONFUSABLES)
    return s.replace("rn", "m").replace("vv", "w").replace("-", "")


@lru_cache(maxsize=4096)
def _levenshtein(a: str, b: str) -> int:
    if len(a) < len(b):
        a, b = b, a
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def detect_lookalike(host: str, brands: dict[str, str] = PROTECTED_BRANDS) -> Lookalike | None:
    """Flag hosts that imitate a protected brand without being that brand."""
    host = host.lower().rstrip(".")
    reg = registrable_domain(host)
    if not reg:
        return None
    legit = set(brands.values()) | KNOWN_LEGIT
    if reg in legit:
        return None
    ext = _EXTRACT(host)
    sld_raw = ext.domain
    sld = _decode_idna(sld_raw)
    sub = ".".join(_decode_idna(p) for p in ext.subdomain.split(".") if p)

    if sld_raw.startswith("xn--") and sld.isascii() is False:
        skel = _skeleton(sld)
        for brand, real in brands.items():
            if skel == brand or brand in skel:
                return Lookalike(reg, real, "punycode_homoglyph")

    skel = _skeleton(sld)
    for brand, real in brands.items():
        if skel == brand and sld != brand:
            return Lookalike(reg, real, "homoglyph")
        if len(brand) >= 5 and skel != brand and _levenshtein(skel, brand) == 1:
            return Lookalike(reg, real, "typosquat")
        if skel != brand and (
            brand in (_skeleton(t) for t in sld.split("-"))
            or (len(brand) >= 6 and (skel.startswith(brand) or skel.endswith(brand)))
        ):
            return Lookalike(reg, real, "combosquat")
    for brand, real in brands.items():
        if len(brand) >= 5 and re.search(rf"(^|[.-]){re.escape(brand)}([.-]|$)", _skeleton(sub)):
            return Lookalike(reg, real, "brand_in_subdomain")
    return None


# --------------------------------------------------------------------------- JS
_JS_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("eval_atob", re.compile(r"eval\s*\(\s*(?:window\.)?atob\s*\(", re.I)),
    ("dean_edwards_packer", re.compile(r"eval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e\s*,\s*[dr]\s*\)")),
    ("function_constructor", re.compile(r"(?:new\s+)?Function\s*\(\s*(?:atob|unescape|decodeURIComponent)\s*\(")),
    ("fromcharcode_blob", re.compile(r"String\.fromCharCode\s*\((?:\s*\d+\s*,){20,}")),
    ("document_write_unescape", re.compile(r"document\.write\s*\(\s*(?:unescape|atob|decodeURIComponent)\s*\(", re.I)),
    ("hex_escape_blob", re.compile(r"(?:\\x[0-9a-fA-F]{2}){40,}")),
    ("unicode_escape_blob", re.compile(r"(?:\\u[0-9a-fA-F]{4}){30,}")),
    ("jsfuck", re.compile(r"(?:[\[\]\(\)!+]{2,}){60,}")),
    ("obfuscator_io_array", re.compile(r"var\s+_0x[0-9a-f]{4,6}\s*=\s*\[")),
    ("settimeout_string_eval", re.compile(r"setTimeout\s*\(\s*atob\s*\(")),
    ("clipboard_hijack", re.compile(r"navigator\.clipboard\.writeText\s*\([^)]*(?:powershell|mshta|cmd\s*/c)", re.I)),
]
_LONG_TOKEN = re.compile(r"[A-Za-z0-9+/=]{400,}")


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts: dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def detect_obfuscated_js(source: str, *, max_scan: int = 2_000_000) -> list[str]:
    src = source[:max_scan]
    hits = [name for name, pat in _JS_PATTERNS if pat.search(src)]
    for tok in _LONG_TOKEN.findall(src)[:20]:
        if shannon_entropy(tok) > 5.0:
            hits.append("high_entropy_blob")
            break
    return hits


# ---------------------------------------------------------------- client redirects
_META_REFRESH = re.compile(
    r"""<meta[^>]+http-equiv\s*=\s*["']?refresh["']?[^>]*content\s*=\s*["']?\s*\d+\s*;\s*url\s*=\s*['"]?([^"'>\s]+)""",
    re.I,
)
_JS_LOCATION = re.compile(
    r"""(?:window\.|document\.|top\.|self\.)?location(?:\.href)?\s*=\s*["']([^"']+)["']"""
    r"""|location\.(?:replace|assign)\s*\(\s*["']([^"']+)["']\s*\)""",
    re.I,
)


def extract_client_redirects(base_url: str, html: str) -> list[tuple[str, str]]:
    """Return (absolute_url, mechanism) for meta-refresh / JS location redirects in a page."""
    out: list[tuple[str, str]] = []
    for m in _META_REFRESH.finditer(html[:500_000]):
        out.append((urljoin(base_url, m.group(1)), "meta_refresh"))
    for m in _JS_LOCATION.finditer(html[:500_000]):
        target = m.group(1) or m.group(2)
        if target and not target.startswith(("javascript:", "#")):
            out.append((urljoin(base_url, target), "javascript"))
    return out


# ------------------------------------------------------------------ redirect chains
@dataclass
class Chain:
    hops: list[tuple[str, int | None, str]] = field(default_factory=list)  # (url, status, mechanism)

    @property
    def domains(self) -> list[str]:
        seen: list[str] = []
        for url, _, _ in self.hops:
            d = registrable_domain(url)
            if d and d not in seen:
                seen.append(d)
        return seen


class RedirectTracker:
    """Stitch HTTP 3xx / meta-refresh / JS redirects into chains keyed by next URL."""

    def __init__(self, max_pending: int = 10_000) -> None:
        self._pending: dict[tuple[str, str], Chain] = {}
        self._max = max_pending

    @staticmethod
    def _norm(url: str) -> str:
        return url.split("#", 1)[0]

    def on_redirect(self, persona: str, url: str, status: int | None, target: str, mechanism: str = "http") -> None:
        chain = self._pending.pop((persona, self._norm(url)), None) or Chain([(url, None, "initial")])
        if chain.hops and chain.hops[-1][0] == url:
            chain.hops[-1] = (url, status, chain.hops[-1][2])
        else:
            chain.hops.append((url, status, mechanism))
        chain.hops.append((target, None, mechanism))
        if len(self._pending) >= self._max:
            self._pending.pop(next(iter(self._pending)))
        self._pending[(persona, self._norm(target))] = chain

    def on_final(self, persona: str, url: str, status: int | None) -> Chain | None:
        chain = self._pending.pop((persona, self._norm(url)), None)
        if chain is None:
            return None
        chain.hops[-1] = (chain.hops[-1][0], status, chain.hops[-1][2])
        return chain


def is_suspicious_chain(chain: Chain, *, min_hops: int = 3, min_domains: int = 3) -> bool:
    redirects = len(chain.hops) - 1
    return redirects >= min_hops or len(chain.domains) >= min_domains
