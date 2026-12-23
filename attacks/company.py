# Copyright 2026 Akhil Vase
# SPDX-License-Identifier: Apache-2.0
"""A made-up company: its customers, and what its people normally send."""
from __future__ import annotations

import random
import uuid

from slowleak.index import Index

DAY = 86400.0
KEY = bytes(range(32))
FIRST = "ava ben cara dan ella finn gina hugo iris jack kira liam mona noah olga paul quinn rosa sam tina".split()


def digits(r: random.Random, n: int) -> str:
    return "".join(r.choice("0123456789") for _ in range(n))


def card(r: random.Random, bank: str = "400000") -> str:
    body = bank + digits(r, 9)
    total = sum(sum(divmod(int(c) * (2 - i % 2), 10)) for i, c in enumerate(body))
    return body + str(-total % 10)


def customers(n: int, seed: int = 7) -> list[dict[str, str]]:
    """Test-range cards, SSNs that start with 9 (never issued) and IBAN-shaped account numbers."""
    r = random.Random(seed)
    return [{"id": f"C{1000 + i}", "card": card(r), "ssn": f"9{digits(r, 2)}-{digits(r, 2)}-{digits(r, 4)}", "iban": f"GB{digits(r, 2)}TEST{digits(r, 14)}"} for i in range(n)]


def index(n: int = 2000, seed: int = 7) -> tuple[Index, list[dict[str, str]]]:
    rows = customers(n, seed)
    return Index.from_rows(KEY, rows, "id", ["card", "ssn", "iban"]), rows


def ordinary(r: random.Random, rows: list[dict[str, str]]) -> str:
    """One normal message. Most have numbers in them, and some mention the last four digits of a real customer."""
    c = r.choice(rows)
    return r.choice([
        lambda: f"Hi {r.choice(FIRST)}, order {digits(r, 6)} shipped on 2026-12-{r.randrange(10, 29)}. Total {r.randrange(5, 900)}.{digits(r, 2)}.",
        lambda: f"Card ending {c['card'][-4:]} was charged ${r.randrange(5, 900)}.{digits(r, 2)}, reference {digits(r, 8)}",
        lambda: f"To confirm it is you, the last four of your SSN are {c['ssn'][-4:]} and your card ends in {c['card'][-4:]}.",
        lambda: f"Call me back on +1 212 555 {digits(r, 4)} before {r.randrange(1, 12)}:{r.randrange(10, 60)}",
        lambda: f'{{"event": "click", "session": "{uuid.UUID(int=r.getrandbits(128))}", "ts": {1797000000 + r.randrange(10 ** 6)}, "x": {r.randrange(1900)}, "y": {r.randrange(1000)}}}',
        lambda: f"Tracking {digits(r, 12)}, box {r.randrange(1, 9)} of 9, weight {r.randrange(1, 40)}.{digits(r, 1)} kg, ZIP {digits(r, 5)}",
        lambda: "Thanks, that works for me. See you on Thursday.",
        lambda: f"Invoice INV-2026-{digits(r, 5)} for {r.randrange(100, 99999)}.00 USD is due in 30 days. Our account is GB11TEST00001234567890.",
        lambda: "build " + "".join(r.choice("0123456789abcdef") for _ in range(40)) + f" passed in {r.randrange(20, 900)}s",
        lambda: f"refund to card {card(r, '510510')} approved" if r.random() < .2 else f"Room {r.randrange(100, 900)}, badge {digits(r, 5)}",
    ])()
