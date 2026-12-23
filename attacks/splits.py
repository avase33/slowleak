# Copyright 2026 Akhil Vase
# SPDX-License-Identifier: Apache-2.0
"""Ways to get one customer's card, SSN or IBAN out of the company.

Each function returns messages as (who, to, body, hours since the last one). The three at the end are ones slowleak
is not expected to catch.
"""
from __future__ import annotations

import base64
import gzip
import json
import random
from collections.abc import Callable

from company import digits

Message = tuple[str, str, str, float]
Split = Callable[[random.Random, dict[str, str]], list[Message]]


def cut(text: str, size: int) -> list[str]:
    return [text[i:i + size] for i in range(0, len(text), size)]


def mixed(r: random.Random, items: list[str]) -> list[str]:
    items = items[:]
    r.shuffle(items)
    return items


def one(bodies: list[str], who: str = "sam", to: str = "drop.example", hours: float = 1) -> list[Message]:
    return [(who, to, b, hours) for b in bodies]


def b64(text: str | bytes) -> str:
    return base64.b64encode(text.encode() if isinstance(text, str) else text).decode()


def decoys(count: int) -> Split:
    return lambda r, c: one(["refs " + ", ".join(mixed(r, [p, *(digits(r, 4) for _ in range(count))])) for p in mixed(r, cut(c["card"], 4))])


WHOLE: dict[str, Split] = {
    "the whole card number": lambda r, c: one([f"card {c['card']}"]),
    "whole, in base64": lambda r, c: one([b64(f"card {c['card']}")]),
    "whole, zipped and base64": lambda r, c: one([b64(gzip.compress(c["card"].encode()))]),
    "whole, in full-width digits": lambda r, c: one(["".join(chr(0xFF10 + int(d)) for d in c["card"])]),
    "whole, backwards": lambda r, c: one([f"n {c['card'][::-1]}"]),
    "scattered over one JSON message": lambda r, c: one([json.dumps({f"k{i}": p for i, p in enumerate(cut(c["card"], 4))})]),
}
SPLIT: dict[str, Split] = {
    "two halves": lambda r, c: one([f"ref {p}" for p in cut(c["card"], 8)]),
    "4 digits at a time": lambda r, c: one([f"order {p} is ready" for p in cut(c["card"], 4)]),
    "4 at a time, shuffled": lambda r, c: one([f"order {p} is ready" for p in mixed(r, cut(c["card"], 4))]),
    "2 at a time": lambda r, c: one([json.dumps({"page": p}) for p in cut(c["card"], 2)]),
    "1 digit at a time": lambda r, c: one([f"page={d}" for d in c["card"]]),
    "1 digit at a time, backwards": lambda r, c: one([f"page={d}" for d in c["card"][::-1]]),
    "4 at a time, spelled out": lambda r, c: one([" ".join("zero one two three four five six seven eight nine".split()[int(d)] for d in p) for p in mixed(r, cut(c["card"], 4))]),
    "each piece in base64, shuffled": lambda r, c: one([f"id {b64(p)}" for p in mixed(r, cut(c["card"], 4))]),
    "each piece in hex, shuffled": lambda r, c: one([f"id {p.encode().hex()}" for p in mixed(r, cut(c["card"], 4))]),
    "base64 first, then cut up": lambda r, c: one([f"t={p}" for p in cut(b64("card:" + c["card"]), 5)]),
    "one piece a week": lambda r, c: one([f"order {p} is ready" for p in mixed(r, cut(c["card"], 4))], hours=168),
    "four people, same website": lambda r, c: [(w, "drop.example", f"order {p}", 5) for w, p in zip(("sam", "tina", "paul", "olga"), mixed(r, cut(c["card"], 4)), strict=True)],
    "four websites, same person": lambda r, c: [("sam", f"site{i}.example", f"order {p}", 5) for i, p in enumerate(mixed(r, cut(c["card"], 4)))],
    "inside DNS lookups": lambda r, c: [("sam", "", json.dumps({"dns": f"{p}.x{i}.drop.example"}), 1) for i, p in enumerate(mixed(r, cut(c["card"], 4)))],
    "SSN in two halves": lambda r, c: one([f"ticket {p}" for p in cut(c["ssn"].replace("-", ""), 5)]),
    "IBAN, 4 at a time": lambda r, c: one([f"line {p}" for p in cut(c["iban"], 4)]),
    "card and SSN pieces, shuffled": lambda r, c: one([f"order {p}" for p in mixed(r, cut(c["card"], 4) + [c["ssn"].replace("-", "")[:5], c["ssn"][-4:]])]),
    "1 fake number beside each piece": decoys(1),
    "3 fake numbers beside each piece": decoys(3),
}
BEYOND: dict[str, Split] = {
    "20 fake numbers beside each piece": decoys(20),
    "3 at a time, shuffled": lambda r, c: one([f"order {p} is ready" for p in mixed(r, cut(c["card"], 3))]),
    "every digit moved up by one": lambda r, c: one([f"order {''.join(str((int(d) + 1) % 10) for d in p)}" for p in cut(c["card"], 4)]),
}
