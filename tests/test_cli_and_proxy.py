# Copyright 2026 Akhil Vase
# SPDX-License-Identifier: Apache-2.0
import csv
import http.server
import json
import os
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

import pytest
from splits import cut

from slowleak.cli import main


@pytest.fixture
def ready(company, tmp_path, monkeypatch):
    _, rows = company
    monkeypatch.chdir(tmp_path)
    with open("customers.csv", "w", newline="") as f:
        w = csv.DictWriter(f, list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    assert main(["key"]) == 0
    assert main(["seal", "customers.csv", "--id", "id", "--protect", "card,ssn,iban"]) == 0
    return rows


def events(name, bodies, **more):
    with open(name, "w") as f:
        for i, b in enumerate(bodies):
            f.write(json.dumps({"time": f"2026-12-{10 + i}T09:00:00+00:00", "who": "sam", "to": "drop.example", "body": b, **more}) + "\n")


def test_watch(ready, capsys):
    pieces = cut(ready[4]["card"], 4)
    events("e.jsonl", [f"order {p}" for p in pieces])
    capsys.readouterr()
    assert main(["watch", "e.jsonl"]) == 1
    out = capsys.readouterr().out
    assert ready[4]["id"] in out and "over 2 days" in out and "by Akhil Vase" in out
    assert not any(p in out for p in pieces[1:]), "a report must not repeat the data"
    assert main(["watch", "e.jsonl", "--json"]) == 1
    assert json.loads(capsys.readouterr().out)["found"][0]["record"] == ready[4]["id"]
    events("quiet.jsonl", ["hello", "order 123456"])
    assert main(["watch", "quiet.jsonl"]) == 0
    open("quiet.jsonl", "a").write("not json\n{}\n")
    assert main(["watch", "quiet.jsonl"]) == 2


def test_watch_remembers_between_runs(ready):
    pieces = [f"order {p}" for p in cut(ready[4]["card"], 4)]
    events("a.jsonl", pieces[:2])
    events("b.jsonl", pieces[2:])
    assert main(["watch", "a.jsonl", "--memory", "m"]) == 0
    assert main(["watch", "b.jsonl", "--memory", "m"]) == 1
    assert main(["watch", "b.jsonl"]) == 0


def test_mistakes_are_explained(ready, capsys):
    assert main(["key"]) == 3 and "already exists" in capsys.readouterr().err
    assert main(["watch", "nothing.jsonl"]) == 3
    assert main(["seal", "customers.csv", "--id", "id", "--protect", "phone"]) == 3 and "no column called phone" in capsys.readouterr().err
    assert os.name == "nt" or os.stat("slowleak.key").st_mode & 0o077 == 0


def test_the_proxy_stops_a_leak_half_way(ready, monkeypatch):
    pytest.importorskip("mitmproxy")
    for name in ("no_proxy", "NO_PROXY"):
        monkeypatch.delenv(name, raising=False)
    got = []

    class Outside(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            got.append(self.rfile.read(int(self.headers["content-length"])).decode())
            self.send_response(200)
            self.end_headers()

        def log_message(self, *_):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Outside)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    proxy = subprocess.Popen([sys.executable, "-m", "slowleak.cli", "proxy", "--port", str(port), "--who-header", "x-user"], stdout=subprocess.PIPE, text=True)
    try:
        assert "listening" in proxy.stdout.readline()
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": f"http://127.0.0.1:{port}"}))

        def send(who, body):
            for _ in range(50):
                try:
                    request = urllib.request.Request(f"http://127.0.0.1:{server.server_port}/form", body.encode(), {"x-user": who})
                    return opener.open(request, timeout=10).status
                except urllib.error.HTTPError as e:
                    return e.code
                except urllib.error.URLError:
                    time.sleep(0.1)
            raise AssertionError("proxy did not start")

        pieces = cut(ready[4]["card"], 4)
        answers = [send("sam", f"order={p}") for p in pieces]
        assert answers[:2] == [200, 200] and answers[-1] == 403
        assert "".join(g.split("=")[1] for g in got) != ready[4]["card"], "the whole number got out"
        assert send("tina", "order=1234") == 200, "other people can go on working"
        assert send("sam", "order=1234") == 403
    finally:
        proxy.terminate()
        proxy.wait(10)
        server.shutdown()
