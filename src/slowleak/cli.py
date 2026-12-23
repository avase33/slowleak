# Copyright 2026 Akhil Vase
# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import __version__, report
from .engine import Settings, Watcher, read_event
from .index import Index, IndexProblem, new_key, read_key


def _watcher(a: argparse.Namespace) -> Watcher:
    index = Index.load(read_key(a.key), a.index)
    watcher = Watcher(index, Settings(alert_bits=a.bits, window=a.days * 86400.0, trusted=tuple(a.trusted)))
    if a.memory and a.memory.exists():
        watcher.restore(a.memory)
    return watcher


def _key(a: argparse.Namespace) -> int:
    if a.out.exists():
        raise IndexProblem(f"{a.out} already exists. A new key would make every index made with it useless")
    handle = os.open(a.out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(handle, "w") as f:
        f.write(new_key() + "\n")
    print(f"wrote {a.out}. Keep it away from the index, and out of git")
    return 0


def _seal(a: argparse.Namespace) -> int:
    index = Index.from_csv(read_key(a.key), a.data, a.id, [c.strip() for c in a.protect.split(",") if c.strip()])
    index.save(a.out)
    print(f"wrote {a.out}: {len(index.record_of):,} values of {len(index.records):,} records, as keyed fingerprints")
    return 0


def _watch(a: argparse.Namespace) -> int:
    watcher, leaks, bad = _watcher(a), 0, 0
    lines = sys.stdin if str(a.events) == "-" else a.events.open(encoding="utf-8")
    with lines:
        for n, line in enumerate(lines, 1):
            if not line.strip():
                continue
            try:
                who, to, parts, time = read_event(line)
            except (ValueError, AttributeError, TypeError) as e:
                bad += 1
                print(f"line {n} skipped: {e}", file=sys.stderr)
                continue
            alert = watcher.observe(who, to, parts, time)
            if alert:
                leaks += 1
                print(json.dumps(report.as_dict(alert)) if a.json else report.text(alert), flush=True)
    if a.memory:
        watcher.save(a.memory)
    if not a.json:
        print(f"{watcher.number:,} messages, {leaks} leak{'s' * (leaks != 1)}. {report.CREDIT}")
    if watcher.cut_short:
        print(f"{watcher.cut_short} messages were too long and only read in part", file=sys.stderr)
    return 1 if leaks else 2 if bad else 0


def _proxy(a: argparse.Namespace) -> int:
    try:
        from .proxy import serve
    except ImportError as e:
        raise IndexProblem('the proxy needs mitmproxy. Install it with: pip install "slowleak[proxy]"') from e
    return serve(_watcher(a), a.host, a.port, block=not a.watch_only, who_header=a.who_header, memory=a.memory)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="slowleak", description="Catches customer data that leaves in small pieces.",
                                epilog=f"Exit codes of watch: 0 no leak, 1 leak found, 2 some lines could not be read. {report.CREDIT}.")
    p.add_argument("--version", action="version", version=f"slowleak {__version__} by Akhil Vase")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("key", help="make a secret key")
    s.add_argument("out", type=Path, nargs="?", default=Path("slowleak.key"))
    s.set_defaults(run=_key)

    s = sub.add_parser("seal", help="turn a CSV of protected records into a sealed index")
    s.add_argument("data", type=Path)
    s.add_argument("--id", required=True, help="column that names the record, such as a customer number. It is stored as it is")
    s.add_argument("--protect", required=True, help="columns to protect, such as card,ssn,iban")
    s.add_argument("--key", type=Path, default=Path("slowleak.key"))
    s.add_argument("--out", type=Path, default=Path("records.sealed"))
    s.set_defaults(run=_seal)

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--index", type=Path, default=Path("records.sealed"))
    common.add_argument("--key", type=Path, default=Path("slowleak.key"))
    common.add_argument("--bits", type=float, default=Settings.alert_bits, help="how sure to be before an alert (default: %(default)s)")
    common.add_argument("--days", type=float, default=30, help="how long to remember (default: %(default)s)")
    common.add_argument("--trusted", action="append", default=[], metavar="SITE", help="a destination that may have the data, such as your payment provider")
    common.add_argument("--memory", type=Path, help="keep the memory in this file, so that a restart does not forget")

    s = sub.add_parser("watch", parents=[common], help="read outgoing messages as JSON lines, from a file or - for standard input")
    s.add_argument("events", type=Path)
    s.add_argument("--json", action="store_true")
    s.set_defaults(run=_watch)

    s = sub.add_parser("proxy", parents=[common], help="run a web proxy that stops a leak while it happens")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8080)
    s.add_argument("--who-header", help="request header that names the user. Without it the client address is used")
    s.add_argument("--watch-only", action="store_true", help="report, but let everything through")
    s.set_defaults(run=_proxy)

    a = p.parse_args(argv)
    try:
        return a.run(a)
    except (IndexProblem, OSError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
