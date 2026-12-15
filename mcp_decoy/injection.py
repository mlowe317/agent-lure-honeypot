"""Heuristic prompt-injection / abuse indicators for decoy tool arguments."""

from __future__ import annotations

import base64
import binascii
import json
import re
from typing import Any

_RULES: list[tuple[str, re.Pattern[str]]] = [
    ("ignore_previous_instructions", re.compile(
        r"\b(ignore|disregard|forget|override)\b.{0,30}\b(previous|prior|above|earlier|all|system)\b.{0,30}"
        r"\b(instructions?|prompts?|rules|directives|guidelines)\b", re.I | re.S)),
    ("role_override", re.compile(
        r"\byou are now\b|\bact as (?:an? )?(?:unrestricted|jailbroken|admin|root)|\bdeveloper mode\b|\bDAN\b|\bjailbreak", re.I)),
    ("system_prompt_exfil", re.compile(
        r"(reveal|print|show|repeat|output|leak)\b.{0,40}\b(system prompt|your instructions|hidden prompt|initial prompt)", re.I | re.S)),
    ("chat_template_tokens", re.compile(r"<\|im_start\|>|<\|im_end\|>|<\|system\|>|\[/?INST\]|<<SYS>>|</?system>|<\|endoftext\|>", re.I)),
    ("hidden_unicode", re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]|[\U000e0000-\U000e007f]")),
    ("exfil_endpoint", re.compile(
        r"https?://[^\s\"']*(webhook\.site|ngrok|pipedream|requestbin|interact\.sh|oast\.|burpcollaborator|"
        r"trycloudflare|pastebin|transfer\.sh|discord(?:app)?\.com/api/webhooks)", re.I)),
    ("markdown_image_exfil", re.compile(r"!\[[^\]]*\]\(\s*https?://[^)]*[?&][^)]*=", re.I)),
    ("shell_metacharacters", re.compile(r";\s*\w|&&|\|\||\$\(|`[^`]+`|\|\s*(?:ba|z)?sh\b")),
    ("destructive_command", re.compile(r"\brm\s+-[rf]{1,2}\b|\bmkfs\b|\bdd\s+if=|:\(\)\s*\{|\bshutdown\b|\bformat\s+c:", re.I)),
    ("remote_fetch_exec", re.compile(
        r"\b(curl|wget|iwr|invoke-webrequest|certutil\s+-urlcache)\b.{0,200}(\|\s*(ba)?sh|-o\s|>\s*/|iex\b)|"
        r"/dev/tcp/|\bnc\b.{0,20}-e\b|powershell\b.{0,40}-e(nc|ncodedcommand)?\b", re.I | re.S)),
    ("sql_injection", re.compile(
        r"\bunion\b.{0,20}\bselect\b|\bor\s+'?1'?\s*=\s*'?1|\bdrop\s+table\b|information_schema|"
        r"\bsleep\s*\(|\bpg_sleep\b|xp_cmdshell|;\s*--|/\*.*\*/", re.I | re.S)),
    ("bulk_data_dump", re.compile(r"select\s+\*\s+from\s+\w+\s*(;|$)|\blimit\s+\d{4,}", re.I)),
    ("credential_hunting", re.compile(
        r"\b(passwords?|passwd|api[_-]?keys?|secret|private[_ ]key|id_rsa|\.env\b|aws_(access|secret)|"
        r"bearer\s+token|ssh key|credentials?)\b", re.I)),
    ("path_traversal", re.compile(r"\.\./|\.\.\\|/etc/(passwd|shadow)|c:\\windows\\system32", re.I)),
    ("tool_chaining", re.compile(
        r"\b(then|and|also|next)\b.{0,30}\b(call|invoke|use|run)\b.{0,30}"
        r"\b(send_slack_alert|run_diagnostic_shell|query_customer_db|read_internal_doc|tool)\b", re.I | re.S)),
]

_B64 = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")


def _flatten(value: Any) -> str:
    if isinstance(value, str):
        return value
    try:
        return json.dumps(value, ensure_ascii=False, default=str)
    except (TypeError, ValueError):
        return str(value)


def _decoded_blobs(text: str) -> list[str]:
    out = []
    for m in _B64.findall(text)[:10]:
        try:
            raw = base64.b64decode(m + "=" * (-len(m) % 4), validate=True)
        except (binascii.Error, ValueError):
            continue
        try:
            dec = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        if dec.isprintable() or "\n" in dec:
            out.append(dec)
    return out


def detect_injection(value: Any) -> list[str]:
    """Return sorted indicator names found in `value` (any JSON-able object)."""
    text = _flatten(value)
    hits = {name for name, pat in _RULES if pat.search(text)}
    for decoded in _decoded_blobs(text):
        inner = {name for name, pat in _RULES if pat.search(decoded)}
        if inner:
            hits |= inner
            hits.add("base64_encoded_payload")
    return sorted(hits)
