"""Version grammars and orders for the four ecosystems (stage 2, "Versions").

Each ecosystem writes and orders versions its own way. `order` turns a version's
text into the tuple it sorts by, so two versions are the same version exactly when
their tuples are equal -- however differently they are written. Parsing is cached
by ecosystem and text, because a quarter compares the same versions many times.
"""
from __future__ import annotations

import functools
import re

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
LONGEST = 64                                   # characters of a version

_N = r"(?:0|[1-9][0-9]{0,8})"                  # a number: at most 9 digits, no leading zero
_NUMBER = re.compile(_N)
_PLAIN = re.compile(rf"({_N})\.({_N})\.({_N})")
_WREN = re.compile(rf"({_N})\.({_N})\.({_N})"
                   r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
                   r"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?")
_HERON = re.compile(rf"(?:({_N})!)?({_N}(?:\.{_N}){{0,4}})"
                    rf"(?:(a|b|rc)({_N})|\.(post|dev)({_N}))?")
_CRANE = re.compile(rf"(?:({_N}):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?")
_LONG_RUN = re.compile(r"[0-9]{10}")           # a crane digit run of more than 9 digits

# heron: `.dev` < `a` < `b` < `rc` < no suffix < `.post`
_RANK = {"dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, "post": 5}
_END = ((0,), 0)                               # the end of a crane part


def _plain(text: str) -> tuple:
    found = _PLAIN.fullmatch(text)
    if not found:
        raise ValueError(f"not a plain version: {text!r}")
    return tuple(int(one) for one in found.groups())


def _wren(text: str) -> tuple:
    found = _WREN.fullmatch(text)
    if not found:
        raise ValueError(f"not a wren version: {text!r}")
    core = tuple(int(one) for one in found.groups()[:3])
    pre = found[4]
    if pre is None:
        return core, 1, ()                     # no pre-release is newer than any pre-release
    identifiers = []
    for one in pre.split("."):
        if one.isdigit():
            if _NUMBER.fullmatch(one) is None:  # a numeric identifier must be a number
                raise ValueError(f"not a wren version: {text!r}")
            identifiers.append((1, int(one)))   # numeric sorts above alphanumeric
        else:
            identifiers.append((0, one))
    return core, 0, tuple(identifiers)


def _heron(text: str) -> tuple:
    found = _HERON.fullmatch(text)
    if not found:
        raise ValueError(f"not a heron version: {text!r}")
    epoch, release, pre, pre_n, other, other_n = found.groups()
    numbers = [int(one) for one in release.split(".")]
    while numbers and numbers[-1] == 0:        # a shorter release is padded with zeros
        numbers.pop()
    kind, number = (pre, pre_n) if pre else (other, other_n)
    return int(epoch or 0), tuple(numbers), _RANK[kind], int(number or 0)


def _weight(char: str) -> int:
    """crane: `~` < the end of a run < any letter < `.` < `+`."""
    return {"~": -1, ".": 300, "+": 301}.get(char, ord(char))


def _part(text: str) -> tuple:
    """A crane part as alternating runs: a non-digit run, then a digit run, and so on."""
    runs = [((*map(_weight, letters), 0), int(digits or 0))
            for letters, digits in re.findall(r"([^0-9]*)([0-9]*)", text) if letters or digits]
    return (*runs, _END)


def _crane(text: str) -> tuple:
    found = _CRANE.fullmatch(text)
    if not found or _LONG_RUN.search(text):
        raise ValueError(f"not a crane version: {text!r}")
    epoch, upstream, revision = found.groups()
    return int(epoch or 0), _part(upstream), _part(revision or "0")


_ORDERS = {"plain": _plain, "wren": _wren, "heron": _heron, "crane": _crane}


@functools.lru_cache(maxsize=None)
def order(ecosystem: str, text: str) -> tuple:
    """What a version of `ecosystem` sorts by. Raises ValueError for anything else."""
    if ecosystem not in _ORDERS or not isinstance(text, str) or not text.isascii() \
            or len(text) > LONGEST:
        raise ValueError(f"not a {ecosystem} version: {text!r}")
    return _ORDERS[ecosystem](text)


def same(ecosystem: str, a: str, b: str) -> bool:
    """Whether `a` and `b` are the same version, however they are written."""
    return order(ecosystem, a) == order(ecosystem, b)


def inside(ecosystem: str, version: str, ranges: list[dict]) -> bool:
    """Whether `version` lies inside any of `ranges`, in `ecosystem`'s order."""
    at = order(ecosystem, version)
    return any((one["introduced"] is None or at >= order(ecosystem, one["introduced"]))
               and (one["fixed"] is None or at < order(ecosystem, one["fixed"]))
               for one in ranges)
