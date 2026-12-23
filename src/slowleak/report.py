# Copyright 2026 Akhil Vase
# SPDX-License-Identifier: Apache-2.0
"""Show an alert without repeating the data that leaked."""
from __future__ import annotations

from typing import Any

from .engine import Alert

CREDIT = "slowleak by Akhil Vase"


def _span(seconds: float) -> str:
    for size, name in ((86400, "day"), (3600, "hour"), (60, "minute")):
        if seconds >= size:
            n = round(seconds / size)
            return f"over {n} {name}{'s' * (n != 1)}"
    return "within a minute"


def _several(names: list[str], word: str) -> str:
    return names[0] if len(names) == 1 else f"{len(names)} {word}: {', '.join(names[:5])}{', ...' if len(names) > 5 else ''}"


def text(a: Alert) -> str:
    count = len(a.sent)
    out = [f"LEAK  {_several(a.senders, 'senders')}  >  {_several(a.destinations, 'destinations')}"]
    for f in a.found[:10]:
        parts = len({n for p in f.pieces for n in p.carried_by})
        pieces = "" if parts == 1 else f", in {parts} messages"
        out.append(f"  {f.record}  {f.field:6} [{''.join('#' if c else '.' for c in f.covered)}]  {sum(f.covered)} of {len(f.covered)}{pieces}")
    if len(a.found) > 10:
        out.append(f"  and {len(a.found) - 10} more records")
    out.append(f"  {count} message{'s' * (count != 1)}{' ' + _span(a.sent[-1].time - a.sent[0].time) if count > 1 else ''}")
    out.append(f"  By chance: about 1 in {2 ** min(a.bits, 60):,.0f}")
    return "\n".join(out) + "\n"


def as_dict(a: Alert) -> dict[str, Any]:
    return {
        "scope": a.scope, "senders": a.senders, "destinations": a.destinations, "bits": round(a.bits, 1),
        "found": [{"record": f.record, "field": f.field, "covered": "".join("#" if c else "." for c in f.covered), "messages": len({n for p in f.pieces for n in p.carried_by}), "bits": round(f.bits, 1)} for f in a.found],
        "messages": [{"who": s.who, "to": s.to, "time": s.time} for s in a.sent], "tool": CREDIT}
