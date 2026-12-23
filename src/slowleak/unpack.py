# Copyright 2026 Akhil Vase
# SPDX-License-Identifier: Apache-2.0
"""Turn one message into plain text, undoing the usual ways to disguise it."""
from __future__ import annotations

import base64
import binascii
import json
import re
import unicodedata
import zlib
from collections.abc import Iterator
from urllib.parse import parse_qsl, unquote_plus, urlsplit

DEPTH = 3                  # how many layers of encoding are undone
MOST_TEXTS = 200           # decoded texts per message
MOST_CHARS = 1_000_000     # per message; the rest is not read, and that is reported

WORDS = {w: str(i) for i, w in enumerate("zero one two three four five six seven eight nine".split())}
SPELLED = re.compile(r"\b(?:" + "|".join(WORDS) + r")\b", re.I)
HIDDEN = re.compile("[\u00ad\u200b-\u200f\u2028-\u202e\u2060-\u2064\ufeff\ufe00-\ufe0f]")
BASE64 = re.compile(r"[A-Za-z0-9+/_-]{6,}={0,2}")
BASE32 = re.compile(r"[A-Z2-7]{8,}|[a-z2-7]{8,}")
HEX = re.compile(r"(?:[0-9a-fA-F]{2}){4,}")
PERCENT = re.compile(r"%[0-9a-fA-F]{2}")
# Characters people put between the groups of a number.
GAP = re.compile(r"(?<=[0-9A-Za-z])[\s\-./_,:;|*+()\[\]\"']{1,3}(?=[0-9A-Za-z])")
RUN = re.compile(r"[0-9a-z]{4,}")
NUMBER = re.compile(r"[0-9]{4,}")


def clean(text: str) -> str:
    """One form for every way to write the same characters."""
    if not text.isascii():
        text = HIDDEN.sub("", unicodedata.normalize("NFKC", text))
        text = "".join(str(unicodedata.digit(c)) if not c.isascii() and c.isdigit() else c for c in text)
    return SPELLED.sub(lambda m: WORDS[m[0].lower()], text)


def runs(text: str) -> list[str]:
    """Strings of letters and digits to look at, with the gaps inside numbers closed."""
    text = clean(text).lower()
    closed = GAP.sub(lambda m: "" if _between_numbers(text, m) else m[0], text)
    return [r for r in RUN.findall(closed) if any(c.isdigit() for c in r)]


def numbers(text: str) -> list[str]:
    """Numbers that stand alone: 4000 and 0052 in "order 4000, box 0052", but not the 0052 in 40000052."""
    return [n for n in NUMBER.findall(clean(text)) if len(n) <= 64]


def _between_numbers(text: str, m: re.Match[str]) -> bool:
    """Close the gap in 4000 0052 and in WEST 1234."""
    return text[m.start() - 1].isdigit() or text[m.end()].isdigit()


def _printable(data: bytes) -> str | None:
    if data[:2] == b"\x1f\x8b" or data[:1] == b"\x78":
        try:
            data = zlib.decompressobj(zlib.MAX_WBITS | 32).decompress(data, MOST_CHARS)
        except zlib.error:
            pass
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    good = sum(c.isprintable() or c in "\r\n\t" for c in text)
    return text if text and good == len(text) else None


def _b64(token: str) -> bytes | None:
    token = token.rstrip("=").replace("-", "+").replace("_", "/")
    if len(token) % 4 == 1:
        token = token[:-1]
    try:
        return base64.b64decode(token + "=" * (-len(token) % 4))
    except (binascii.Error, ValueError):
        return None


def _b32(token: str) -> bytes | None:
    token = token.upper()
    token = token[:len(token) - {1: 1, 3: 1, 6: 1}.get(len(token) % 8, 0)]
    try:
        return base64.b32decode(token + "=" * (-len(token) % 8))
    except (binascii.Error, ValueError):
        return None


def one_layer(text: str) -> Iterator[str]:
    if PERCENT.search(text):
        yield unquote_plus(text)
    for pattern, undo in ((HEX, binascii.unhexlify), (BASE64, _b64), (BASE32, _b32)):
        for m in pattern.finditer(text):
            data = undo(m[0])
            found = _printable(data) if data else None
            if found and any(c.isdigit() for c in clean(found)):
                yield found


def layers(text: str) -> list[str]:
    """The text itself, then everything that can be decoded from it."""
    out, todo = [text], [text]
    for _ in range(DEPTH):
        following = []
        for t in todo:
            for found in one_layer(t):
                if found not in out:
                    out.append(found)
                    following.append(found)
                    if len(out) >= MOST_TEXTS:
                        return out
        todo = following
    return out


def _leaves(value: object, name: str) -> Iterator[tuple[str, str]]:
    if isinstance(value, dict):
        for k, v in value.items():
            yield from _leaves(v, f"{name}.{k}")
    elif isinstance(value, list):
        for v in value:
            yield from _leaves(v, name)
    elif value is not None and not isinstance(value, bool):
        yield name, str(value)


def split_body(body: str, name: str = "body") -> list[tuple[str, str]]:
    """(place, text) pairs: one for every field of a JSON or form body, otherwise the body itself."""
    text = body.strip()
    if text[:1] in ("{", "["):
        try:
            return list(_leaves(json.loads(text), name))
        except ValueError:
            pass
    if "=" in text and " " not in text and "\n" not in text:
        pairs = parse_qsl(text, keep_blank_values=False)
        if pairs:
            return [(f"{name}.{k}", v) for k, v in pairs]
    return [(name, body)] if text else []


def split_url(url: str) -> list[tuple[str, str]]:
    parts = urlsplit(url)
    out = [("path", unquote_plus(p)) for p in parts.path.split("/") if p]
    return out + [(f"query.{k}", v) for k, v in parse_qsl(parts.query)]


TWO_PART = {"co", "com", "org", "net", "gov", "ac", "edu"}


def site(host: str) -> str:
    """mail.api.example.com and files.example.com are one destination."""
    host = host.lower().strip(".").rsplit("@", 1)[-1]
    if host.count(":") == 1:
        host = host.split(":")[0]
    labels = host.split(".")
    if len(labels) < 3 or labels[-1].isdigit():
        return host
    keep = 3 if len(labels[-1]) == 2 and labels[-2] in TWO_PART else 2
    return ".".join(labels[-keep:])
