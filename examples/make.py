# Copyright 2026 Akhil Vase
# SPDX-License-Identifier: Apache-2.0
"""Writes customers.csv and december.jsonl: a made-up company's customers, and one month of its outgoing messages.

Hidden in the month, one person sends one customer's card number to a website, four digits at a time, a week apart.
"""
import csv
import json
import random
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE.parent / "attacks"))
from company import customers, ordinary

r = random.Random(2026)
rows = customers(500, seed=31)
start = datetime(2026, 12, 1, 9, tzinfo=UTC)
people = ["ava", "ben", "cara", "dan", "ella", "finn", "gina", "hugo", "sam", "tina"]
places = ["mail.partner.example", "crm.example", "post.example", "bank.example", "travel.example"]
month = [(start + timedelta(minutes=r.randrange(27 * 24 * 60)), r.choice(people), r.choice(places), ordinary(r, rows)) for _ in range(2000)]
card = rows[42]["card"]
for week, (piece, text) in enumerate(zip((card[8:12], card[:4], card[12:], card[4:8]), ("Room {} is free on Monday", "Ticket {} can be closed", "Lunch order {}, thanks", "Locker {} needs a key"), strict=True)):
    month.append((start + timedelta(days=2 + 7 * week, hours=2, minutes=11 * week), "sam", "notes.example", text.format(piece)))
month.sort(key=lambda m: m[0])

with (HERE / "customers.csv").open("w", newline="") as f:
    w = csv.DictWriter(f, ["id", "card", "ssn", "iban"])
    w.writeheader()
    w.writerows(rows)
with (HERE / "december.jsonl").open("w") as f:
    for when, who, to, body in month:
        f.write(json.dumps({"time": when.isoformat(), "who": who, "to": to, "body": body}) + "\n")
print(f"{len(rows)} customers, {len(month)} messages")
