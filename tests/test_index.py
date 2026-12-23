# Copyright 2026 Akhil Vase
# SPDX-License-Identifier: Apache-2.0
import pytest

from slowleak.index import Index, IndexProblem, new_key, plain, read_key

KEY = b"k" * 32


def test_file_round_trip_and_no_values_inside(company, tmp_path):
    index, rows = company
    path = tmp_path / "x.sealed"
    index.save(path)
    again = Index.load(index.key, path)
    assert again == index
    raw = path.read_bytes()
    for row in rows[:200]:
        for name in ("card", "ssn", "iban"):
            value = plain(row[name])
            assert value.encode() not in raw and value[-8:].encode() not in raw


def test_changed_file_and_wrong_key_are_refused(company, tmp_path):
    index, _ = company
    path = tmp_path / "x.sealed"
    index.save(path)
    with pytest.raises(IndexProblem, match="different key"):
        Index.load(b"z" * 32, path)
    data = bytearray(path.read_bytes())
    data[len(data) // 2] ^= 1
    path.write_bytes(data)
    with pytest.raises(IndexProblem, match="was changed"):
        Index.load(index.key, path)
    path.write_bytes(b"hello" * 20)
    with pytest.raises(IndexProblem, match="not a slowleak index"):
        Index.load(index.key, path)


def test_keys(tmp_path):
    path = tmp_path / "k"
    path.write_text(new_key())
    assert len(read_key(path)) == 32
    path.write_text("password")
    with pytest.raises(IndexProblem, match="not a slowleak key"):
        read_key(path)


@pytest.mark.parametrize("value,message", [("1234567", "Only 8 to 64"), ("1" * 65, "Only 8 to 64"), ("jane.doe@example.com", "mostly letters")])
def test_values_that_cannot_be_protected(value, message):
    with pytest.raises(IndexProblem, match=message):
        Index(KEY).add("C1", {"x": value})


def test_wrong_column():
    with pytest.raises(IndexProblem, match="no column called crad"):
        Index.from_rows(KEY, [{"id": "1", "card": "4000005260181590"}], "id", ["crad"])
    with pytest.raises(IndexProblem, match="nothing to protect"):
        Index.from_rows(KEY, [{"id": "1", "card": ""}], "id", ["card"])


def test_the_banks_first_digits_count_as_known(company):
    index, rows = company
    card = next(v for v in range(9) if index.fields[index.field_of[v]] == "card")
    assert index.known[card] & 0b111111 == 0b111111
    assert index.look_up("4000") is None


def test_fingerprints_depend_on_the_key():
    rows = [{"id": "1", "card": "4000005260181590"}]
    one, other = (Index.from_rows(k * 32, rows, "id", ["card"]) for k in (b"a", b"b"))
    assert len(one.places) > 8 and not set(one.places) & set(other.places)
