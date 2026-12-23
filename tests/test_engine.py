# Copyright 2026 Akhil Vase
# SPDX-License-Identifier: Apache-2.0
import random

import pytest
from company import DAY, KEY, card, digits, ordinary
from run import NOW, play
from splits import BEYOND, SPLIT, WHOLE, cut

from slowleak.engine import INSIDE, SEAM, Scope, Settings, Watcher
from slowleak.index import PIECE, Index, plain
from slowleak.unpack import split_body

HARD = {"four websites, same person", "3 fake numbers beside each piece"}      # caught part of the time, see attacks/run.py


def say(watcher, *bodies, who="sam", to="drop.example", start=NOW, gap=3600.0):
    """Send the messages, return the first alert."""
    for i, b in enumerate(bodies):
        alert = watcher.observe(who, to, split_body(b), start + i * gap)
        if alert:
            return alert
    return None


@pytest.mark.parametrize("name", [*WHOLE, *(n for n in SPLIT if n not in HARD)])
def test_leaks_are_caught(name, company):
    index, rows = company
    caught = 0
    for t in range(6):
        r = random.Random(t)
        c = r.choice(rows)
        caught += bool(play(Watcher(index), {**WHOLE, **SPLIT}[name](r, c), c["id"], (r, rows)))
    assert caught >= 5


@pytest.mark.parametrize("name", ["4 at a time, shuffled", "1 digit at a time", "card and SSN pieces, shuffled"])
def test_an_alert_means_most_of_the_value_is_out(name, company):
    index, rows = company
    watcher = Watcher(index, Settings(alert_bits=1))
    for who, to, body, hours in SPLIT[name](random.Random(2), rows[5]):
        alert = watcher.observe(who, to, split_body(body), NOW + hours * 3600)
        for f in alert.found if alert else ():
            assert sum(f.covered) >= 0.8 * len(f.covered), "the known digits plus three quarters of the rest"


@pytest.mark.parametrize("name", SPLIT)
def test_no_single_message_gives_a_split_leak_away(name, company):
    index, rows = company
    r = random.Random(1)
    assert not play(Watcher(index), SPLIT[name](r, rows[5]), rows[5]["id"], forget=True)


@pytest.mark.parametrize("name", ["3 at a time, shuffled", "every digit moved up by one"])
def test_limits_are_what_the_readme_says(name, company):
    index, rows = company
    assert not play(Watcher(index), BEYOND[name](random.Random(1), rows[5]), rows[5]["id"])


def test_normal_work_is_quiet(company):
    index, rows = company
    watcher, r = Watcher(index), random.Random(5)
    for i in range(1500):
        assert not watcher.observe(f"p{r.randrange(12)}", f"s{r.randrange(9)}.example", split_body(ordinary(r, rows)), NOW + i * 600)


def test_last_four_digits_alone_are_fine(company):
    index, rows = company
    watcher = Watcher(index)
    for i in range(40):
        assert not say(watcher, f"your card ends in {rows[3]['card'][-4:]} and your SSN in {rows[3]['ssn'][-4:]}", start=NOW + i * 60)


# ---------------------------------------------------------------------- the matcher against a plain search
def slow_search(run, values, seam=0, from_end=False):
    """Every longest stretch that `run` shares with a value, found the obvious way."""
    out = set()
    for v, value in enumerate(values):
        for i in range(len(run)):
            for j in range(len(value)):
                if i and j and run[i - 1] == value[j - 1]:
                    continue
                n = 0
                while i + n < len(run) and j + n < len(value) and run[i + n] == value[j + n]:
                    n += 1
                reaches = not seam or (i < len(run) - seam if from_end else i + n > seam)
                if n >= PIECE and reaches:
                    out.add((v, j, j + n))
    return out


@pytest.mark.parametrize("seed", range(150))
def test_matcher_agrees_with_a_plain_search(seed):
    r = random.Random(seed)
    few = "0123"[:r.randrange(2, 5)]               # few different digits, so that many things match
    values = ["".join(r.choice(few) for _ in range(r.randrange(8, 17))) for _ in range(5)]
    index = Index(KEY)
    for i, v in enumerate(values):
        index.add(str(i), {"card": v})
    watcher = Watcher(index, Settings(cover=2.0))  # never enough, so nothing is thrown away
    watcher.number, watcher.sent[1] = 1, __import__("slowleak.engine", fromlist=["Sent"]).Sent("a", "b", 0.0)
    run = "".join(r.choice(few) for _ in range(r.randrange(4, 30)))
    seam = r.choice([0, r.randrange(1, len(run))])
    from_end = bool(seam) and r.random() < 0.5
    scope = Scope("sender", "a")
    watcher._match(run, SEAM if seam else INSIDE, [scope], [set()], seam=seam, from_end=from_end)
    found = {(v, p.start, p.end) for v, held in scope.held.items() for p in held.pieces}
    expected = slow_search(run, values, seam, from_end)
    # The matcher cuts a stretch where a piece was left out of the index; nothing is left out here.
    assert found == expected


# ---------------------------------------------------------------------- memory
def test_old_pieces_are_forgotten(company):
    index, rows = company
    pieces = [f"order {p}" for p in cut(rows[8]["card"], 4)]
    assert say(Watcher(index), *pieces, gap=5 * DAY)
    assert not say(Watcher(index), *pieces, gap=40 * DAY)


def test_repeating_one_piece_is_not_more_evidence(company):
    index, rows = company
    assert not say(Watcher(index), *[f"order {rows[8]['card'][6:10]}"] * 50)


def test_trusted_places_may_have_the_data(company):
    index, rows = company
    assert not say(Watcher(index, Settings(trusted=("bank.example",))), rows[8]["card"], to="api.bank.example")
    assert say(Watcher(index, Settings(trusted=("bank.example",))), rows[8]["card"], to="bank.example.evil.example")


def test_one_leak_is_reported_once(company):
    index, rows = company
    watcher = Watcher(index)
    assert say(watcher, rows[8]["card"])
    assert not say(watcher, rows[8]["card"], start=NOW + 60)
    assert say(watcher, rows[9]["card"], start=NOW + 120).found[0].record == rows[9]["id"]


def test_the_alert_names_the_messages_that_carried_it(company):
    index, rows = company
    watcher = Watcher(index)
    p = cut(rows[8]["card"], 4)
    say(watcher, "hello", f"order {p[1]}", "lunch?", f"order {p[3]}")
    alert = say(watcher, f"order {p[2]}", start=NOW + 5 * 3600)
    assert alert and alert.scope == "sender to destination" and alert.found[0].record == rows[8]["id"]
    assert [s.time for s in alert.sent] == [NOW + 3600, NOW + 3 * 3600, NOW + 5 * 3600]


def test_a_restart_does_not_forget(company, tmp_path):
    index, rows = company
    p = [f"order {x}" for x in cut(rows[8]["card"], 4)]
    first = Watcher(index)
    assert not say(first, *p[:3][:2])
    first.save(tmp_path / "m")
    assert plain(rows[8]["card"])[4:8].encode() not in (tmp_path / "m").read_bytes().split(b"scopes")[0][65:]
    second = Watcher(index)
    second.restore(tmp_path / "m")
    alert = say(second, *p[2:], start=NOW + 3 * 3600)
    assert alert and len(alert.sent) == 3
    assert not say(Watcher(index), *p[2:])
    raw = bytearray((tmp_path / "m").read_bytes())
    raw[-3] ^= 1
    (tmp_path / "m").write_bytes(raw)
    with pytest.raises(ValueError, match="was changed"):
        Watcher(index).restore(tmp_path / "m")


def test_memory_does_not_grow_for_ever(company):
    index, rows = company
    watcher, r = Watcher(index, Settings(window=DAY)), random.Random(3)
    sizes = []
    for i in range(20_000):
        watcher.observe(f"p{r.randrange(5)}", f"s{r.randrange(5)}.example", [("body", f"order {digits(r, 6)}")], NOW + i * 60)
        if i % 5000 == 4999:
            sizes.append(sum(len(m) for s in watcher.scopes.values() for m, _ in s.history.values()) + len(watcher.sent) + sum(len(h.pieces) for s in watcher.scopes.values() for h in s.held.values()))
    assert sizes[-1] < sizes[0] * 1.5


# ---------------------------------------------------------------------- the score
def test_noise_lowers_the_score(company):
    index, rows = company
    scores = []
    for fakes in (0, 1, 2):
        r = random.Random(4)
        bodies = [" ".join([p, *(digits(r, 4) for _ in range(fakes))]) for p in cut(rows[8]["card"], 4)]
        alert = say(Watcher(index, Settings(alert_bits=1)), *(b.replace(" ", " ref ") for b in bodies))
        scores.append(alert.bits if alert else 0)
    assert scores[0] > scores[1] > scores[2]


def test_numbers_everybody_sends_do_not_count():
    r = random.Random(1)
    rows = [{"id": str(i), "card": card(r)} for i in range(500)]
    rows[0]["card"] = "4000002026314159"
    index = Index.from_rows(KEY, rows, "id", ["card"])
    pieces = ["ref 3141", "in 2026", "row 4159"]
    all_of_it = Settings(alert_bits=1, cover=1.0)
    alone, busy = Watcher(index, all_of_it), Watcher(index, all_of_it)
    for i in range(30):
        busy.observe(f"other{i}", f"x{i}.example", [("body", "happy 2026")], NOW)
    assert say(alone, *pieces).bits > say(busy, *pieces).bits + 5


def test_tiny_pieces_are_traced_back_to_every_message(company):
    index, rows = company
    alert = say(Watcher(index), "hello", *[f"page={d}" for d in rows[8]["card"]])
    # The bank's first six digits prove nothing, so the trail starts after them.
    assert alert and 8 <= len(alert.sent) <= 16 and alert.sent[0].time > NOW + 3600


def test_a_long_mixed_month_does_not_crash(company):
    """Many streams, many scopes, and pieces that only ever turn up at seams."""
    index, rows = company
    watcher, r = Watcher(index, Settings(alert_bits=6)), random.Random(9)
    for i in range(3000):
        c = r.choice(rows)
        body = r.choice([c["card"][r.randrange(12):][:4], digits(r, r.randrange(1, 9)), f"a={digits(r, 2)}&b={digits(r, 3)}", ordinary(r, rows), c["iban"][:r.randrange(3, 9)]])
        watcher.observe(f"p{r.randrange(3)}", f"s{r.randrange(3)}.example", split_body(body), NOW + i * 900)
