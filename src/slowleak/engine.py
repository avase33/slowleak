# Copyright 2026 Akhil Vase
# SPDX-License-Identifier: Apache-2.0
"""The memory: add up small pieces until they can only be one protected record.

A single four-digit piece proves nothing, because any order number might match some customer. What gives a leak away is
that several pieces fit the same customer, close together. The score says how surprising that is, in bits: at 14 bits,
ordinary traffic would need about 16,000 tries to do the same by chance.
"""
from __future__ import annotations

import hmac
import json
import math
import re
import time as clock
from bisect import bisect_right
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, NamedTuple

from . import unpack
from .index import PIECE, Index

STRONG = 8.0                       # bits a second record needs before it adds to the first
SMALL = 24                         # a text with at most this many letters and digits may be a piece of a stream
DIGITS = re.compile(r"\d+")
# The ways a piece can turn up. Each has its own count of chances, because a number that stands alone and equals
# a piece is much rarer than four matching digits somewhere inside a long number.
INSIDE, BACKWARDS, SEAM, ALONE = 0, 1, 2, 100      # ALONE + the length of the number
CODED = re.compile(r"[A-Za-z0-9+/_-]{1,64}={0,2}")


@dataclass(frozen=True)
class Settings:
    alert_bits: float = 14.0
    cover: float = 0.75            # how much of a value has to be out before it counts
    window: float = 30 * 86400.0   # seconds of memory
    trusted: tuple[str, ...] = ()  # destinations that are allowed to have the data


class Piece(NamedTuple):
    start: int                     # position in the protected value
    end: int
    message: int
    way: int                       # INSIDE, BACKWARDS, SEAM or ALONE + length
    shared: float                  # how common this piece is in anybody's traffic
    carried_by: tuple[int, ...]    # the messages it was put together from


class Sent(NamedTuple):
    who: str
    to: str
    time: float


@dataclass(frozen=True)
class Found:
    record: str
    field: str
    covered: tuple[bool, ...]
    pieces: tuple[Piece, ...]
    bits: float


@dataclass(frozen=True)
class Alert:
    scope: str                     # "sender to destination", "sender" or "destination"
    name: str
    bits: float
    found: tuple[Found, ...]
    sent: tuple[Sent, ...]         # the messages that carried the pieces, oldest first

    @property
    def senders(self) -> list[str]:
        return sorted({s.who for s in self.sent})

    @property
    def destinations(self) -> list[str]:
        return sorted({s.to for s in self.sent})


@dataclass
class Held:
    mask: int = 0                  # positions covered by the pieces below, some of which may have gone stale
    pieces: list[Piece] = field(default_factory=list)


@dataclass
class Scope:
    """Everything one sender sent, or one destination received, or one sent to the other."""
    kind: str
    name: str
    chances: dict[int, int] = field(default_factory=dict)                      # for each way: numbers seen so far
    history: dict[int, tuple[list[int], list[int]]] = field(default_factory=dict)   # for each way: message, count after it
    held: dict[int, Held] = field(default_factory=dict)
    partly: dict[int, Found] = field(default_factory=dict)
    told: dict[int, float] = field(default_factory=dict)
    swept: int = 0

    def spend(self, way: int, chances: int, message: int) -> None:
        if chances:
            self.chances[way] = self.chances.get(way, 0) + chances
            messages, counts = self.history.setdefault(way, ([], []))
            if messages and messages[-1] == message:
                counts[-1] = self.chances[way]
            else:
                messages.append(message)
                counts.append(self.chances[way])

    def up_to(self, message: int, way: int) -> int:
        """How many numbers had gone by after this message."""
        messages, counts = self.history.get(way, ([], []))
        i = bisect_right(messages, message)
        return counts[i - 1] if i else 0


class Watcher:
    def __init__(self, index: Index, settings: Settings | None = None) -> None:
        self.index, self.settings = index, settings or Settings()
        self.scopes: dict[tuple[str, str], Scope] = {}
        self.tails: dict[tuple[str, str, str, str], tuple[str, list[int], float]] = {}   # text, message of each character
        self.sent: dict[int, Sent] = {}
        self.seen_by: dict[int, set[str]] = {}
        self.senders: set[str] = set()
        self.number = 0
        self.cut_short = 0                         # messages that were too long to read to the end
        self._windows: set[tuple[int, str]] = set()
        self._positions = sum(index.length)
        self._longest = max(index.length)
        self._has_letters = index.letters
        self._need = [math.ceil(self.settings.cover * (n - k.bit_count())) for n, k in zip(index.length, index.known, strict=True)]
        self._of_record: dict[int, list[int]] = {}
        for value, record in enumerate(index.record_of):
            self._of_record.setdefault(record, []).append(value)

    # ------------------------------------------------------------------ one message
    def observe(self, who: str, to: str, parts: Iterable[tuple[str, str]], time: float | None = None) -> Alert | None:
        """Look at one outgoing message. `parts` are (place, text) pairs, see unpack.split_body."""
        when = clock.time() if time is None else time
        place = unpack.site(to)
        if place in self.settings.trusted:
            return None
        self.number += 1
        if self.number % 5000 == 0:
            self._tidy(when)
        self.senders.add(who)
        self.sent[self.number] = Sent(who, place, when)
        self._windows.clear()
        scopes = [self.scopes.setdefault(k, Scope(*k)) for k in (("sender to destination", f"{who} to {place}"), ("sender", who), ("destination", place))]
        touched: list[set[int]] = [set(), set(), set()]
        room, small = unpack.MOST_CHARS, []
        for slot, text in parts:
            if len(text) > room:
                self.cut_short += 1
                text = text[:room]
            room -= len(text)
            for layer in unpack.layers(text):
                for run in unpack.runs(layer):
                    self._match(run, INSIDE, scopes, touched)
                    self._match(run[::-1], BACKWARDS, scopes, touched)
                for number in unpack.numbers(layer):
                    self._match(number, ALONE + len(number), scopes, touched)
            if 0 < sum(c.isalnum() for c in text[:200]) <= SMALL:
                name = DIGITS.sub("", slot)
                self._join((who, place, name), text, scopes, touched, when)
                self._join((who, "", name), text, scopes[1:2], touched[1:2], when)
                small.append(text)
        if len(small) > 1:
            self._join((who, place, "*"), " ".join(small), scopes, touched, when)
        alerts = []
        for scope, values in zip(scopes, touched, strict=True):
            alert = self._judge(scope, values, when) if values else None
            if alert:
                alerts.append(alert)
            self._sweep(scope, when)
        return alerts[0] if alerts else None       # the most exact scope comes first

    # ------------------------------------------------------------------ streams of tiny pieces
    def _join(self, stream: tuple[str, str, str], text: str, scopes: list[Scope], touched: list[set[int]], when: float) -> None:
        """Put this piece behind the earlier ones from the same place and look across the seams."""
        tidy = "".join(c for c in unpack.clean(text).lower() if c.isascii() and c.isalnum())
        digits = "".join(c for c in tidy if c.isdigit())
        for kind, new in (("digits", digits), ("code", tidy if tidy != digits and self._has_letters else "")):
            old, origin = self._tail((*stream, kind), new, when) if new else ("", [])
            if old:
                self._match(old + new, SEAM, scopes, touched, origin, seam=len(old))
                self._match((old + new)[::-1], SEAM, scopes, touched, origin[::-1], seam=len(old), from_end=True)
        raw = text.strip()
        old, origin = self._tail((*stream, "raw"), raw, when, 96) if CODED.fullmatch(raw) else ("", [])
        if old:
            for skip in range(4):
                for layer in unpack.layers((old + raw)[skip:])[1:]:
                    for run in unpack.runs(layer):
                        self._match(run, SEAM, scopes, touched, origin, seam=max(1, len(run) - len(raw)))

    def _tail(self, key: tuple[str, str, str, str], new: str, when: float, keep: int = 0) -> tuple[str, list[int]]:
        """What came before, and the message that every character of old + new came with."""
        old, origin, last = self.tails.get(key, ("", [], when))
        if when - last > self.settings.window:
            old, origin = "", []
        origin = origin + [self.number] * len(new)
        size = keep or self._longest
        self.tails[key] = ((old + new)[-size:], origin[-size:], when)
        return old, origin

    # ------------------------------------------------------------------ finding pieces
    def _match(self, run: str, way: int, scopes: list[Scope], touched: list[set[int]],
               origin: list[int] | None = None, seam: int = 0, from_end: bool = False) -> None:
        """Find every stretch of `run` that is also a stretch of a protected value.

        With ALONE the whole run has to match. With `seam`, only stretches that reach across that point are new. The rest was looked at before.
        """
        windows = len(run) - PIECE + 1
        if windows <= 0:
            return
        edge = len(run) - seam                     # where the new part ends when the text was turned around
        look_up, seen = self.index.look_up, self._windows
        active: dict[int, int] = {}                # place in the index -> how many windows have matched in a row
        done: list[tuple[int, int, int]] = []      # (last place, windows in a row, last window)
        chances = 0
        for i in range(windows):
            text = run[i:i + PIECE]
            places = look_up(text)
            if way < ALONE and (way, text) not in seen and text.isdigit() and not (seam and (i >= edge if from_end else i + PIECE <= seam)):
                seen.add((way, text))                     # the same number twice in one message is one chance, not two
                chances += 1
            if places is None:
                if active:
                    done += [(p, n, i - 1) for p, n in active.items()]
                    active = {}
                continue
            if active:
                following = {p: active.pop(p - 1, 0) + 1 for p in places}
                done += [(p, n, i - 1) for p, n in active.items()]
                active = following
            else:
                active = dict.fromkeys(places, 1)
        done += [(p, n, windows - 1) for p, n in active.items()]
        if way >= ALONE and (way, run) not in seen:
            seen.add((way, run))
            chances = 1
        for scope in scopes:
            scope.spend(way, chances, self.number)
        if not done:
            return
        alike = Counter((n, last) for _, n, last in done)
        shares: dict[tuple[int, int], float] = {}
        for p, n, last in done:
            size, end = n + PIECE - 1, last + PIECE
            if way >= ALONE and size < len(run) or seam and (end - size >= edge if from_end else end <= seam):
                continue
            shared = shares.get((n, last))
            if shared is None:
                shared = shares[n, last] = max(self._among_values(alike[n, last], size), self._among_senders(run[end - size:end]))
            value, stop = p >> 6, (p & 63) + PIECE
            # Decoded text has other positions than the text it came from, so then every message of the stream is named.
            carried = (self.number,) if origin is None else tuple(sorted(set(origin[end - size:end] if len(origin) == len(run) else origin)))
            piece = Piece(stop - size, stop, self.number, way, shared, carried)
            mask = ((1 << size) - 1) << (stop - size)
            need = self._need[value]
            for scope, hit in zip(scopes, touched, strict=True):
                held = scope.held.get(value)
                if held is None:
                    held = scope.held[value] = Held()
                held.mask |= mask
                held.pieces.append(piece)
                if (held.mask & ~self.index.known[value]).bit_count() >= need:
                    hit.add(value)

    def _among_values(self, alike: int, size: int) -> float:
        """Accounts of one branch start with the same digits, so those digits do not point at one customer."""
        return alike / len(self.index.record_of) if alike > 3 + 3 * self._positions * 10.0 ** -size else 0.0

    def _among_senders(self, text: str) -> float:
        """Everybody types 2026 and the company's own account number."""
        who, common = self.sent[self.number].who, 1.0
        for i in range(len(text) - PIECE + 1):
            places = self.index.look_up(text[i:i + PIECE])
            if places is not None:                 # a place belongs to exactly one piece of text, so it can name it
                others = self.seen_by.setdefault(places[0], set())
                if len(others) < 200:
                    others.add(who)
                count = len(others) - (who in others)
                common = min(common, count / len(self.senders) if count >= 3 else 0.0)
        return common

    # ------------------------------------------------------------------ is it a leak?
    def _judge(self, scope: Scope, values: set[int], when: float) -> Alert | None:
        news = False
        for value in values:
            if not self._refresh(scope, value, when):
                continue
            found = self._weigh(scope, value)
            record = self.index.record_of[value]
            if found and found.bits > 4 and (record not in scope.partly or found.bits > scope.partly[record].bits):
                scope.partly[record] = found
                news = news or record not in scope.told
        if not news:
            return None
        # Busy traffic always holds a few weak hints, so they do not add up. Several strong ones do.
        hints = sorted(((r, f) for r, f in scope.partly.items() if r not in scope.told), key=lambda x: -x[1].bits)
        hints = hints[:1] + [x for x in hints[1:] if x[1].bits > STRONG]
        total = hints[0][1].bits + sum(f.bits - STRONG for _, f in hints[1:])
        if total < self.settings.alert_bits:
            return None
        for record, _ in hints:
            scope.told[record] = when
        found_all = tuple(f for _, f in hints)
        numbers = sorted({n for f in found_all for p in f.pieces for n in p.carried_by})
        return Alert(scope.kind, scope.name, total, found_all, tuple(self.sent[n] for n in numbers if n in self.sent))

    def _refresh(self, scope: Scope, value: int, when: float) -> bool:
        """Drop stale pieces and pieces inside longer ones. Is there still enough to judge?"""
        held = scope.held[value]
        kept: list[Piece] = []
        for p in sorted((p for p in held.pieces if self._alive(scope, p, when)), key=lambda p: (p.start - p.end, -p.message)):
            if not any(k.start <= p.start and p.end <= k.end and min(k.way, ALONE) == min(p.way, ALONE) for k in kept):
                kept.append(p)
        held.pieces, held.mask = kept, 0
        for p in kept:
            held.mask |= ((1 << (p.end - p.start)) - 1) << p.start
        return (held.mask & ~self.index.known[value]).bit_count() >= self._need[value]

    def _alive(self, scope: Scope, p: Piece, when: float) -> bool:
        """A short piece says less with every number sent after it. Below three bits it is not worth keeping."""
        sent = self.sent.get(p.message)
        return sent is not None and sent.time >= when - self.settings.window and scope.chances.get(p.way, 0) - scope.up_to(p.message - 1, p.way) < 10.0 ** (p.end - p.start) / 8

    def _weigh(self, scope: Scope, value: int) -> Found | None:
        best: Found | None = None
        pieces = sorted(scope.held[value].pieces, key=lambda p: (-p.message, -p.way))
        alone = [p for p in pieces if p.way >= ALONE]
        for group in (pieces, alone, [p for p in pieces if p.way == INSIDE]):
            for n in range(1, len(group) + 1):     # the newest piece, the newest two, ...
                found = self._explain(value, group[:n], scope)
                if found and (best is None or found.bits > best.bits):
                    best = found
        return best

    def _explain(self, value: int, pieces: list[Piece], scope: Scope) -> Found | None:
        """How many bits of surprise are in these pieces?

        Chance has to produce every piece within the numbers sent between the first and the last one (that is `span`),
        for any of the records, at any moment, in any arrangement. Each of those choices makes chance more likely.
        """
        length, known = self.index.length[value], self.index.known[value]
        taken = 0
        used: list[tuple[Piece, int]] = []
        for p in sorted(pieces, key=lambda p: (p.start - p.end, -min(p.way, ALONE), -p.message)):
            mask = ((1 << (p.end - p.start)) - 1) << p.start
            new = (mask & ~taken).bit_count()
            if new:
                taken |= mask
                used.append((p, new))
        if (taken & ~known).bit_count() < self._need[value]:
            return None
        bits = -math.log2(len(self.index.records))
        bits -= 2 if len({min(p.way, ALONE) for p, _ in used}) == 1 else 2 * len(used)     # four ways to turn up
        for way in {p.way for p, _ in used}:
            numbers = [p.message for p, _ in used if p.way == way]
            span = max(scope.up_to(max(numbers), way) - scope.up_to(min(numbers) - 1, way), 1)
            bits -= math.log2(max(scope.chances.get(way, 0) / span, 1))
            for p, new in used:
                if p.way == way:
                    bits -= math.log2(min(max(span * 10.0 ** -new, p.shared), 1.0))
        covered = taken | known
        free = length - covered.bit_count()
        bits -= math.log2(math.comb(len(used) + free, free))
        return Found(self.index.records[self.index.record_of[value]], self.index.fields[self.index.field_of[value]],
                     tuple(bool(covered >> i & 1) for i in range(length)), tuple(p for p, _ in used), bits)

    # ------------------------------------------------------------------ forgetting
    def _sweep(self, scope: Scope, when: float) -> None:
        if sum(scope.chances.values()) - scope.swept < 1000:
            return
        scope.swept = sum(scope.chances.values())
        for value in list(scope.held):
            self._refresh(scope, value, when)
            if not scope.held[value].pieces:
                del scope.held[value]
        scope.partly = {r: f for r, f in scope.partly.items() if any(v in scope.held for v in self._of_record[r])}
        scope.told = {r: t for r, t in scope.told.items() if t >= when - self.settings.window}

    def _tidy(self, when: float) -> None:
        """Let go of everything older than the window."""
        oldest = when - self.settings.window
        for number in [n for n, s in self.sent.items() if s.time < oldest]:
            del self.sent[number]
        for key in [k for k, (_, _, last) in self.tails.items() if last < oldest]:
            del self.tails[key]
        first = min(self.sent, default=self.number)
        for name, scope in list(self.scopes.items()):
            for messages, counts in scope.history.values():
                cut = max(bisect_right(messages, first - 1) - 1, 0)
                del messages[:cut], counts[:cut]
            if all(messages[-1] < first for messages, _ in scope.history.values()):
                del self.scopes[name]


    # ------------------------------------------------------------------ across a restart
    def save(self, path: Path) -> None:
        """Write the memory to disk: who sent how much and which pieces fitted, never the numbers themselves.

        Streams of tiny pieces are left out, because they would be readable.
        """
        body = json.dumps({
            "number": self.number, "senders": sorted(self.senders), "sent": {n: list(s) for n, s in self.sent.items()},
            "seen_by": {k: sorted(v) for k, v in self.seen_by.items()},
            "scopes": [[s.kind, s.name, s.chances, s.history, s.told, {v: h.pieces for v, h in s.held.items() if h.pieces}] for s in self.scopes.values()],
        }, separators=(",", ":")).encode()
        new = path.with_name(path.name + ".new")
        new.write_bytes(hmac.digest(self.index.key, body, "sha256").hex().encode() + b"\n" + body)
        new.replace(path)

    def restore(self, path: Path) -> None:
        seal, _, body = path.read_bytes().partition(b"\n")
        if not hmac.compare_digest(hmac.digest(self.index.key, body, "sha256").hex().encode(), seal):
            raise ValueError(f"{path} was changed, or it was made with a different key")
        d = json.loads(body)
        self.number, self.senders = d["number"], set(d["senders"])
        self.sent = {int(n): Sent(*s) for n, s in d["sent"].items()}
        self.seen_by = {int(k): set(v) for k, v in d["seen_by"].items()}
        for kind, name, chances, history, told, held in d["scopes"]:
            scope = self.scopes[kind, name] = Scope(kind, name, {int(w): c for w, c in chances.items()}, {int(w): (m, c) for w, (m, c) in history.items()})
            scope.told = {int(r): t for r, t in told.items()}
            for value, pieces in held.items():
                kept = [Piece(*p[:5], tuple(p[5])) for p in pieces]
                scope.held[int(value)] = Held(0, kept)
                for p in kept:
                    scope.held[int(value)].mask |= ((1 << (p.end - p.start)) - 1) << p.start


def read_event(line: str) -> tuple[str, str, list[tuple[str, str]], float | None]:
    """One line of JSON: who, to, and any of body, url, dns, parts. `time` is seconds or ISO 8601."""
    e: dict[str, Any] = json.loads(line)
    parts: list[tuple[str, str]] = []
    to = str(e.get("to") or "")
    if e.get("url"):
        parts += unpack.split_url(e["url"])
        to = to or unpack.urlsplit(e["url"]).netloc
    if e.get("dns"):
        name = str(e["dns"]).strip(".")
        to = to or unpack.site(name)
        parts += [("label", x) for x in name[:len(name) - len(unpack.site(name))].split(".") if x]
    if e.get("body"):
        body = e["body"]
        parts += unpack.split_body(body if isinstance(body, str) else json.dumps(body))
    parts += [(str(k), str(v)) for k, v in (e.get("parts") or {}).items()]
    if not e.get("who") or not to:
        raise ValueError("needs who and to")
    t = e.get("time")
    return str(e["who"]), to, parts, datetime.fromisoformat(t).timestamp() if isinstance(t, str) else t
