# Copyright 2026 Akhil Vase
# SPDX-License-Identifier: Apache-2.0
"""A web proxy that remembers. mitmproxy does the networking, slowleak decides."""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path

from mitmproxy import http
from mitmproxy.options import Options
from mitmproxy.tools.dump import DumpMaster

from . import report, unpack
from .engine import Watcher

SKIP = {"host", "content-length", "content-type", "accept", "accept-encoding", "accept-language", "connection", "proxy-connection", "user-agent", "proxy-authorization"}


class Gate:
    def __init__(self, watcher: Watcher, block: bool = True, who_header: str | None = None, memory: Path | None = None) -> None:
        self.watcher, self.block, self.who_header, self.memory = watcher, block, who_header, memory
        self.stopped: set[tuple[str, str]] = set()   # (sender, site); "" stands for all

    def request(self, flow: http.HTTPFlow) -> None:
        r = flow.request
        address = flow.client_conn.peername
        who = r.headers.pop(self.who_header, "") if self.who_header else ""
        who = who or (address[0] if address else "unknown")
        to = unpack.site(r.pretty_host)
        if not self._is_stopped(who, to):
            parts = unpack.split_url(r.path) + unpack.split_body(r.get_text(strict=False) or "")
            parts += [(f"header.{k.lower()}", v) for k, v in r.headers.items(multi=True) if k.lower() not in SKIP]
            alert = self.watcher.observe(who, to, parts)
            if alert:
                print(report.text(alert), flush=True)
                if self.memory:
                    self.watcher.save(self.memory)
                one_sender, one_site = len(alert.senders) == 1, len(alert.destinations) == 1
                self.stopped.add((alert.senders[0] if one_sender else "", alert.destinations[0] if one_site else ""))
        if self.block and self._is_stopped(who, to) and to not in self.watcher.settings.trusted:
            flow.response = http.Response.make(403, b"Stopped by slowleak: customer data was leaving in pieces.\n", {"content-type": "text/plain"})

    def _is_stopped(self, who: str, to: str) -> bool:
        return any(k in self.stopped for k in ((who, to), (who, ""), ("", to)))

    def done(self) -> None:
        if self.memory:
            self.watcher.save(self.memory)


def serve(watcher: Watcher, host: str, port: int, block: bool = True, who_header: str | None = None, memory: Path | None = None) -> int:
    async def run() -> None:
        master = DumpMaster(Options(listen_host=host, listen_port=port), with_termlog=False, with_dumper=False)
        master.addons.add(Gate(watcher, block, who_header, memory))
        print(f"{report.CREDIT}: listening on {host}:{port}, {'stopping' if block else 'only reporting'} leaks", flush=True)
        await master.run()
    try:
        asyncio.run(run())
    except KeyboardInterrupt:
        print("stopped", file=sys.stderr)
    return 0
