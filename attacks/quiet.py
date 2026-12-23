# Copyright 2026 Akhil Vase
# SPDX-License-Identifier: Apache-2.0
"""python attacks/quiet.py [messages] [seed]  -> false alarms in normal traffic, and what the score is worth."""
from __future__ import annotations

import random
import sys
import sysconfig
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from company import DAY, index, ordinary

from slowleak.engine import Settings, Watcher
from slowleak.unpack import split_body

NOW = 1797000000.0
LEVELS = (6, 8, 10, 12, 14, 16)


def office(count, rows, seed):
    """60 people write to 40 places over 30 days."""
    r = random.Random(seed)
    for i in range(count):
        yield f"p{int(r.triangular(0, 60, 5))}", f"s{int(r.triangular(0, 40, 3))}.example", ordinary(r, rows), NOW + i * 30 * DAY / count


def real_text(count, seed):
    """Pieces of the Python standard library: real text, real numbers, nothing to do with the customers."""
    r = random.Random(seed)
    files = sorted(Path(sysconfig.get_paths()["stdlib"]).glob("*.py")) + sorted(Path(sysconfig.get_paths()["stdlib"]).glob("encodings/*.py"))
    lines = [x for f in files for x in f.read_text(encoding="utf-8", errors="ignore").split("\n") if x.strip()]
    for i in range(count):
        at = r.randrange(len(lines) - 6)
        yield f"p{r.randrange(20)}", f"s{r.randrange(15)}.example", "\n".join(lines[at:at + 5]), NOW + i * 30 * DAY / count


def false_alarms(messages, sealed):
    """Alerts at a very low bar, to see how the count falls as the bar goes up."""
    watcher, scores, total = Watcher(sealed, Settings(alert_bits=LEVELS[0])), Counter(), 0
    for who, to, body, time in messages:
        total += 1
        alert = watcher.observe(who, to, split_body(body), time)
        if alert:
            for level in LEVELS:
                scores[level] += alert.bits >= level
    return total, scores


def main() -> None:
    count = int(sys.argv[1]) if len(sys.argv) > 1 else 20000
    seed = int(sys.argv[2]) if len(sys.argv) > 2 else 0
    sealed, rows = index(seed=seed + 7)
    print(f"{'false alarms at a score of':34}" + "".join(f"{x:>7}" for x in LEVELS))
    for name, messages in (("office messages", office(count, rows, seed)), ("real text", real_text(count // 2, seed))):
        total, scores = false_alarms(messages, sealed)
        print(f"{total:>7,} {name:26}" + "".join(f"{scores[x]:>7}" for x in LEVELS), flush=True)


if __name__ == "__main__":
    main()
