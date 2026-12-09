"""Helpers that keep stored data anonymous.

- mask_text(): replaces personal data in message content before it is saved.
- hash_identifier(): salted HMAC for phone numbers / email addresses, so repeat
  senders can be counted without storing who they are.
- hour_bucket(): timestamps rounded to the hour.

Masking is pattern-based and best-effort. It will miss details such as an
address written in prose.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

_EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_URL = re.compile(r"(?i)\b(?:https?://|www\.)[^\s<>\"')]+")
_PHONE = re.compile(r"(?<![\w@])\+?\d[\d\-\s().]{6,}\d(?![\w])")
_LONG_NUM = re.compile(r"\d{5,}")
_GREETING = re.compile(r"(?im)\b(dear|hi|hello|hey)\s+(?!customer\b|user\b|client\b|member\b|sir\b|madam\b|team\b|there\b|all\b|everyone\b)([A-Z][a-z]+(?:(?= [A-Z][a-z]+\s*[,!:.\n]) [A-Z][a-z]+)?)")
_SIGNOFF = re.compile(r"(?im)^(regards|best|thanks|thank you|sincerely|cheers),?\s*\n\s*([A-Z][a-z]+(?: [A-Z][a-z]+)?)\s*$")

HIDDEN_SENDERS = {"", "unknown", "private", "blocked", "anonymous", "no caller id", "withheld", "unavailable"}

_ROOT = Path(__file__).resolve().parent.parent


def salt_file(root: Path = _ROOT) -> Path:
    """.sureornot_salt, or a .scamshield_salt made before the app was renamed.

    Keeping the old salt means senders seen before the rename still produce the same hash.
    """
    new, old = root / ".sureornot_salt", root / ".scamshield_salt"
    return old if old.exists() and not new.exists() else new


_SALT_FILE = salt_file()


def _salt() -> bytes:
    env = os.getenv("SUREORNOT_SALT") or os.getenv("SCAMSHIELD_SALT")   # old name still accepted
    if env:
        return env.encode()
    if not _SALT_FILE.exists():
        _SALT_FILE.write_text(secrets.token_hex(32))
        try:
            _SALT_FILE.chmod(0o600)
        except OSError:
            pass
    return _SALT_FILE.read_text().strip().encode()


def hash_identifier(value: str) -> str:
    """Salted hash of a normalised phone number or email address."""
    v = value.strip().lower()
    if "@" in v:
        v = re.sub(r".*<([^>]+)>.*", r"\1", v)  # "Name <a@b.com>" -> a@b.com
    else:
        v = re.sub(r"[^\d+]", "", v)
    return hmac.new(_salt(), v.encode(), hashlib.sha256).hexdigest()


def _mask_url(m: re.Match) -> str:
    raw = m.group(0)
    u = raw if raw.lower().startswith("http") else "http://" + raw
    host = (urlparse(u).hostname or "").lower()
    return f"{host}/[…]" if host and ("/" in raw.split("//", 1)[-1]) else host or "[URL]"


def mask_text(text: str) -> str:
    if not text:
        return text
    t = _EMAIL.sub("[EMAIL]", text)
    t = _URL.sub(_mask_url, t)          # keep the domain (needed to learn about phishing), drop paths and query strings
    t = _PHONE.sub("[PHONE]", t)
    t = _LONG_NUM.sub("[NUMBER]", t)
    t = _GREETING.sub(lambda m: f"{m.group(1)} [NAME]", t)
    t = _SIGNOFF.sub(lambda m: f"{m.group(1)},\n[NAME]", t)
    return t


def sender_for_storage(sender: str) -> str | None:
    s = sender.strip()
    if not s:
        return None
    if s.lower() in HIDDEN_SENDERS:
        return "hidden"  # not an identifier, so safe to keep readable
    return hash_identifier(s)


def hour_bucket(dt: datetime | None = None) -> datetime:
    dt = dt or datetime.now(timezone.utc)
    return dt.replace(minute=0, second=0, microsecond=0, tzinfo=None)
