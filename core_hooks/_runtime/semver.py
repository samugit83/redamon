"""Versions and ranges, the grammar of webapp/src/lib/semver.ts.

Both run webapp/src/lib/plugins/__fixtures__/semver-cases.json, so a change here is a change
there: a plugin the webapp accepts must not be refused by a service.
"""
import re

_PART = r"(0|[1-9][0-9]{0,8})"
_VERSION = re.compile(rf"{_PART}\.{_PART}\.{_PART}")
_COMPARATOR = re.compile(rf"(>=|<=|>|<|=)({_VERSION.pattern})")
_MAX_COMPARATORS = 4


class RangeSyntaxError(ValueError):
    pass


def parse_version(value: object) -> tuple[int, int, int]:
    m = _VERSION.fullmatch(value) if isinstance(value, str) else None
    if m is None:
        raise RangeSyntaxError(f"{value!r} is not a version: expected x.y.z, digits only")
    return int(m[1]), int(m[2]), int(m[3])


def parse_range(value: object) -> list[tuple[str, tuple[int, int, int]]]:
    if not isinstance(value, str):
        raise RangeSyntaxError("a version range must be a string")
    tokens = [t for t in value.split(" ") if t]
    if not 1 <= len(tokens) <= _MAX_COMPARATORS:
        raise RangeSyntaxError(f"a version range has 1 to {_MAX_COMPARATORS} comparators")
    out = []
    for token in tokens:
        m = _COMPARATOR.fullmatch(token)
        if m is None:
            raise RangeSyntaxError(f"{token!r} is not a comparator glued to a version x.y.z")
        out.append((m[1], parse_version(m[2])))
    return out


def satisfies(version: str, range_: str) -> bool:
    v = parse_version(version)
    holds = {">=": v.__ge__, ">": v.__gt__, "<=": v.__le__, "<": v.__lt__, "=": v.__eq__}
    return all(holds[op](bound) for op, bound in parse_range(range_))
