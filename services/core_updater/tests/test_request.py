import json

import pytest

from core_updater.errors import Refused
from core_updater.request import Request, parse_request

GOOD = {"op": "install", "id": "example", "version": "1.2.3"}


def test_a_request():
    assert parse_request(json.dumps(GOOD).encode()) == Request("install", "example", "1.2.3")
    assert parse_request(json.dumps({**GOOD, "op": "update"}).encode()).op == "update"
    assert parse_request(json.dumps({**GOOD, "redamon": "9.0.0"}).encode()) == Request("install", "example", "1.2.3", redamon="9.0.0")


@pytest.mark.parametrize("raw", [
    b"", b"{", b"[]", b"null", b'"install"', b"\xff",
    json.dumps(GOOD).encode() + b" " * 1024,
    b'{"op": "install", "id": "example", "id": "other", "version": "1.2.3"}',
    b"[" * 1000,
], ids=["empty", "cut", "a list", "null", "a string", "not UTF-8", "over 1 KiB", "a key twice", "too deep"])
def test_what_is_no_request(raw):
    with pytest.raises(Refused):
        parse_request(raw)


@pytest.mark.parametrize("change", [
    {"op": "remove"}, {"op": "exec"}, {"op": ["install"]}, {"op": None}, {"path": "/etc"}, {"version": None},
    {"id": "../x"}, {"id": "Example"}, {"id": "example\n"}, {"id": "-x"}, {"id": 7}, {"id": "core"},
    {"version": "1.2"}, {"version": "latest"}, {"version": "1.2.3\n"}, {"version": 1}, {"version": "1.2.3; rm"},
    {"redamon": "9"}, {"redamon": None}, {"redamon": 9},
], ids=str)
def test_a_request_with_anything_else_in_it(change):
    with pytest.raises(Refused):
        parse_request(json.dumps({**GOOD, **change}).encode())


def test_a_removal():
    ask = {"op": "remove", "id": "example", "deleteData": True}
    assert parse_request(json.dumps(ask).encode()) == Request("remove", "example", None, True)
    assert parse_request(json.dumps({**ask, "deleteData": False}).encode()).delete_data is False


@pytest.mark.parametrize("change", [
    {"deleteData": "false"}, {"deleteData": 1}, {"deleteData": None}, {"version": "1.0.0"}, {"id": "../x"},
    {"volumes": ["postgres_data"]}, {"redamon": "9.0.0"},
], ids=str)
def test_a_removal_with_anything_else_in_it(change):
    with pytest.raises(Refused):
        parse_request(json.dumps({"op": "remove", "id": "example", "deleteData": True, **change}).encode())
    with pytest.raises(Refused, match="exactly deleteData, id, op"):
        parse_request(b'{"op": "remove", "id": "example"}')


@pytest.mark.parametrize("field", list(GOOD))
def test_a_request_that_misses_a_field(field):
    with pytest.raises(Refused):
        parse_request(json.dumps({k: v for k, v in GOOD.items() if k != field}).encode())
