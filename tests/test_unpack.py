# Copyright 2026 Akhil Vase
# SPDX-License-Identifier: Apache-2.0
import base64
import gzip

import pytest

from slowleak import unpack

CARD = "4000005260181590"
B64 = base64.b64encode(CARD.encode()).decode()


@pytest.mark.parametrize("text", [
    CARD, "4000 0052 6018 1590", "4000-0052-6018-1590", "card:4000.0052.6018.1590!", f"x{CARD}y", "4000\n0052\n6018\n1590",
    "four zero zero zero zero zero five two six zero one eight one five nine zero",
    "".join(chr(0xFF10 + int(c)) for c in CARD), "".join(chr(0x0660 + int(c)) for c in CARD), "\u200b".join(CARD),
    B64, B64.rstrip("="), base64.b32encode(CARD.encode()).decode(), base64.b32encode(CARD.encode()).decode().lower().rstrip("="), CARD.encode().hex(),
    "".join(f"%{ord(c):02x}" for c in CARD), base64.b64encode(gzip.compress(CARD.encode())).decode(),
    base64.b64encode(B64.encode()).decode(), base64.b64encode(CARD.encode().hex().encode()).decode()])
def test_the_number_is_found(text):
    assert any(CARD in run for layer in unpack.layers(text) for run in unpack.runs(layer))


def test_four_layers_is_too_deep():
    text = CARD
    for _ in range(4):
        text = base64.b64encode(text.encode()).decode()
    assert not any(CARD in run for layer in unpack.layers(text) for run in unpack.runs(layer))


def test_words_stay_words():
    assert unpack.runs("Thanks, see you on Thursday at the office") == []
    assert unpack.numbers("order 4000, box 0052x, 40000052, 12") == ["4000", "0052", "40000052"]


@pytest.mark.parametrize("body,parts", [
    ('{"a": {"b": ["1", 2]}, "c": true, "d": null}', [("body.a.b", "1"), ("body.a.b", "2")]),
    ("a=1&b=2%203", [("body.a", "1"), ("body.b", "2 3")]), ("hello there", [("body", "hello there")]), ("{broken", [("body", "{broken")]), ("", [])])
def test_bodies(body, parts):
    assert unpack.split_body(body) == parts


@pytest.mark.parametrize("host,site", [("a.b.example.com", "example.com"), ("Example.COM.", "example.com"), ("x.shop.co.uk", "shop.co.uk"), ("10.0.0.1", "10.0.0.1"),
                                       ("sam@mail.example.com", "example.com"), ("example.com:8443", "example.com"), ("localhost", "localhost"), ("a.example.de", "example.de")])
def test_sites(host, site):
    assert unpack.site(host) == site


def test_a_zip_bomb_is_cut():
    bomb = base64.b64encode(gzip.compress(b"1" * 50_000_000)).decode()
    assert max(map(len, unpack.layers(bomb))) <= unpack.MOST_CHARS
