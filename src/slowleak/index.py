# Copyright 2026 Akhil Vase
# SPDX-License-Identifier: Apache-2.0
"""The sealed index: what the tool knows about the protected values.

Every value is cut into overlapping pieces of four characters. Only a keyed fingerprint of each piece is stored,
together with whose value it came from and where in the value it sat. Without the key the file says nothing about the data.
With the key, short pieces can be guessed, so keep the key somewhere else.
"""
from __future__ import annotations

import csv
import hashlib
import hmac
import json
import secrets
import sys
from array import array
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

PIECE = 4
MAGIC = b"SLOWLEAK1\n"
SHORTEST, LONGEST = 8, 64


class IndexProblem(ValueError):
    pass


def new_key() -> str:
    return secrets.token_hex(32)


def read_key(path: Path) -> bytes:
    try:
        key = bytes.fromhex(path.read_text(encoding="ascii").strip())
    except ValueError:
        key = b""
    if len(key) != 32:
        raise IndexProblem(f"{path} is not a slowleak key. Make one with: slowleak key")
    return key


def plain(value: str) -> str:
    return "".join(c for c in value.lower() if c.isascii() and c.isalnum())


def has_digit(piece: str) -> bool:
    return any(c in "0123456789" for c in piece)


@dataclass
class Index:
    key: bytes
    records: list[str] = field(default_factory=list)                 # the label of each record, such as a customer number
    fields: list[str] = field(default_factory=list)
    record_of: array[int] = field(default_factory=lambda: array("I"))
    field_of: array[int] = field(default_factory=lambda: array("B"))
    length: array[int] = field(default_factory=lambda: array("B"))
    known: array[int] = field(default_factory=lambda: array("Q"))    # positions everybody knows, such as a bank's first six digits
    letters: bool = False                                            # do any values contain letters, as an IBAN does?
    places: dict[int, array[int]] = field(default_factory=dict)      # fingerprint -> value number * 64 + position

    def __post_init__(self) -> None:
        self._cache: dict[str, array[int] | None] = {}

    def fingerprint(self, piece: str) -> int:
        return int.from_bytes(hashlib.blake2b(piece.encode(), key=self.key, digest_size=8).digest(), "big")

    def look_up(self, piece: str) -> array[int] | None:
        try:
            return self._cache[piece]
        except KeyError:
            found = self.places.get(self.fingerprint(piece)) if has_digit(piece) else None
            if len(self._cache) > 200_000:
                self._cache.clear()
            self._cache[piece] = found
            return found

    # ------------------------------------------------------------------ building
    def add(self, label: str, values: dict[str, str]) -> None:
        self.records.append(label)
        for name, raw in values.items():
            value = plain(raw)
            if not value:
                continue
            if not SHORTEST <= len(value) <= LONGEST:
                raise IndexProblem(f"{name} of {label} has {len(value)} letters and digits. Only {SHORTEST} to {LONGEST} can be protected")
            if sum(c.isdigit() for c in value) * 2 < len(value):
                raise IndexProblem(f"{name} of {label} is mostly letters. Names and e-mail addresses are too common in normal text to protect this way")
            if name not in self.fields:
                self.fields.append(name)
            number = len(self.record_of)
            self.record_of.append(len(self.records) - 1)
            self.field_of.append(self.fields.index(name))
            self.length.append(len(value))
            self.known.append(0)
            self.letters = self.letters or not value.isdigit()
            for i in range(len(value) - PIECE + 1):
                piece = value[i:i + PIECE]
                if has_digit(piece):
                    self.places.setdefault(self.fingerprint(piece), array("Q")).append(number * 64 + i)

    def settle(self) -> None:
        """Take out pieces that many values have in common. They cost time and do not point at anybody."""
        in_field = [self.field_of.count(f) for f in range(len(self.fields))]
        for mark, places in list(self.places.items()):
            if len(places) <= 20:
                continue
            total = in_field[self.field_of[places[0] >> 6]]
            if len(places) > max(total / 100, 5 * sum(self.length) / 10 ** PIECE):
                del self.places[mark]
                if len(places) > total / 2:
                    for p in places:
                        self.known[p >> 6] |= (2 ** PIECE - 1) << (p & 63)

    @classmethod
    def from_rows(cls, key: bytes, rows: Iterable[dict[str, str]], label: str, protect: list[str]) -> Index:
        index = cls(key)
        for row in rows:
            missing = [c for c in (label, *protect) if c not in row]
            if missing:
                raise IndexProblem(f"no column called {', '.join(missing)}. The file has: {', '.join(row)}")
            index.add(row[label], {c: row[c] or "" for c in protect})
        if not index.record_of:
            raise IndexProblem("there is nothing to protect in that file")
        index.settle()
        return index

    @classmethod
    def from_csv(cls, key: bytes, path: Path, label: str, protect: list[str]) -> Index:
        with path.open(newline="", encoding="utf-8-sig") as f:
            return cls.from_rows(key, csv.DictReader(f), label, protect)

    # ------------------------------------------------------------------ on disk
    def _parts(self) -> Iterator[array[int]]:
        order = sorted(self.places)
        sizes, flat = array("I"), array("Q")
        for k in order:
            sizes.append(len(self.places[k]))
            flat.extend(self.places[k])
        yield from (self.record_of, self.field_of, self.length, self.known, array("Q", order), sizes, flat)

    def save(self, path: Path) -> None:
        parts = list(self._parts())
        if sys.byteorder == "big":
            for p in parts:
                p.byteswap()
        head = json.dumps({"records": self.records, "fields": self.fields, "letters": self.letters, "parts": [[p.typecode, len(p)] for p in parts]}).encode()
        body = MAGIC + len(head).to_bytes(8, "big") + head + b"".join(p.tobytes() for p in parts)
        path.write_bytes(body + hmac.digest(self.key, body, "sha256"))

    @classmethod
    def load(cls, key: bytes, path: Path) -> Index:
        data = path.read_bytes()
        body, seal = data[:-32], data[-32:]
        if not body.startswith(MAGIC):
            raise IndexProblem(f"{path} is not a slowleak index")
        if not hmac.compare_digest(hmac.digest(key, body, "sha256"), seal):
            raise IndexProblem(f"{path} was changed, or it was made with a different key")
        at = len(MAGIC) + 8
        size = int.from_bytes(body[len(MAGIC):at], "big")
        head = json.loads(body[at:at + size])
        at += size
        parts = []
        for code, count in head["parts"]:
            part = array(code)
            end = at + count * part.itemsize
            part.frombytes(body[at:end])
            if sys.byteorder == "big":
                part.byteswap()
            parts.append(part)
            at = end
        index = cls(key, head["records"], head["fields"], parts[0], parts[1], parts[2], parts[3], head["letters"])
        start = 0
        for k, count in zip(parts[4], parts[5], strict=True):
            index.places[k] = parts[6][start:start + count]
            start += count
        return index
