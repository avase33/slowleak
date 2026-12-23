# Copyright 2026 Akhil Vase
# SPDX-License-Identifier: Apache-2.0
"""python attacks/run.py [tries] [seed]  -> how many leaks are caught, with memory and without it."""
from __future__ import annotations

import json
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from company import index, ordinary
from splits import BEYOND, SPLIT, WHOLE

from slowleak.engine import Watcher, read_event
from slowleak.unpack import split_body

NOW = 1797000000.0


def play(watcher, messages, record, background=None, forget=False):
    """Send the messages and return after how many the leak was reported, or 0."""
    time = NOW
    for n, (who, to, body, hours) in enumerate(messages, 1):
        time += hours * 3600
        if background:
            for _ in range(5):                       # the same person keeps doing normal work
                watcher.observe(who, background[0].choice(["mail.partner.example", "crm.example", "bank.example"]), split_body(ordinary(*background)), time - 60)
        parts = split_body(body)
        if '"dns"' in body:
            _, to, parts, _ = read_event(json.dumps({"who": who, **json.loads(body)}))
        if forget:
            watcher = Watcher(watcher.index, watcher.settings)
        alert = watcher.observe(who, to, parts, time)
        if alert and any(f.record == record for f in alert.found):
            return n
    return 0


def rate(split, sealed, rows, tries, forget=False, seed=0):
    caught = 0
    for t in range(tries):
        r = random.Random(f"{seed} {t}")
        c = r.choice(rows)
        caught += bool(play(Watcher(sealed), split(r, c), c["id"], (r, rows), forget))
    return caught


def main() -> None:
    tries = int(sys.argv[1]) if len(sys.argv) > 1 else 50
    seed = int(sys.argv[2]) if len(sys.argv) > 2 else 0
    sealed, rows = index(seed=seed + 7)
    out = {}
    for title, group in (("Everything in one message", WHOLE), ("Split up", SPLIT), ("Known to get past it", BEYOND)):
        print(f"\n{title:38}{'one message at a time':>24}{'slowleak':>12}")
        for name, split in group.items():
            without, with_memory = rate(split, sealed, rows, tries, True, seed), rate(split, sealed, rows, tries, False, seed)
            out[name] = [without, with_memory, tries]
            print(f"  {name:36}{f'{without} of {tries}':>24}{f'{with_memory} of {tries}':>12}", flush=True)
    Path(__file__).with_name("results.json").write_text(json.dumps(out, indent=1) + "\n")


if __name__ == "__main__":
    main()
