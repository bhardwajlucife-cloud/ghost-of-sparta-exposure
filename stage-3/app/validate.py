"""Strict validation of the shapes the specification names.

Every helper raises `422 validation_failed` rather than returning a sentinel, so a
caller reads as the contract does: a field is either exactly right or the request
is refused. Booleans are not integers here, and an object with a field that is not
named for it is refused.
"""
from __future__ import annotations

import re

from .errors import validation

# §3: three non-negative integers of at most 9 digits, no leading zero.
VERSION = re.compile(r"(?:0|[1-9][0-9]{0,8})\.(?:0|[1-9][0-9]{0,8})\.(?:0|[1-9][0-9]{0,8})")
# §3: package names.
NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
# §3: team, deployment and advisory ids.
IDENT = re.compile(r"[A-Za-z0-9_.:-]{1,64}")

# stage 2: the ecosystems a package may belong to.
ECOSYSTEMS = ("plain", "wren", "heron", "crane")
PLAIN = "plain"


def is_int(value) -> bool:
    """Whether `value` is an integer and not a boolean."""
    return isinstance(value, int) and not isinstance(value, bool)


def parse_version(value, name: str = "version") -> tuple[int, int, int]:
    """A version as comparable numbers (§3)."""
    if not isinstance(value, str) or VERSION.fullmatch(value) is None:
        raise validation(f"{name} must be MAJOR.MINOR.PATCH")
    major, minor, patch = value.split(".")
    return (int(major), int(minor), int(patch))


def package_name(value, name: str = "package") -> str:
    """A package name (§3)."""
    if not isinstance(value, str) or NAME.fullmatch(value) is None:
        raise validation(f"{name} must match ^[a-z0-9][a-z0-9-]{{0,63}}$")
    return value


def identifier(value, name: str = "id") -> str:
    """A team, deployment or advisory id (§3)."""
    if not isinstance(value, str) or IDENT.fullmatch(value) is None:
        raise validation(f"{name} must match ^[A-Za-z0-9_.:-]{{1,64}}$")
    return value


def ecosystem(value, name: str = "ecosystem") -> str:
    """An ecosystem name (stage 2, "Ecosystems")."""
    if not isinstance(value, str) or value not in ECOSYSTEMS:
        raise validation(f"{name} must be one of {', '.join(ECOSYSTEMS)}")
    return value


def integer(value, name: str, low: int | None = None, high: int | None = None) -> int:
    """An integer, optionally inside a closed range."""
    if not is_int(value):
        raise validation(f"{name} must be an integer")
    if low is not None and value < low:
        raise validation(f"{name} must be at least {low}")
    if high is not None and value > high:
        raise validation(f"{name} must be at most {high}")
    return value


def mapping(value, name: str, fields) -> dict:
    """An object whose fields are exactly `fields` (§4: no unnamed field)."""
    if not isinstance(value, dict):
        raise validation(f"{name} must be an object")
    unknown = sorted(set(value) - set(fields))
    if unknown:
        raise validation(f"{name} has field(s) it does not name: {', '.join(unknown)}")
    return value


def field(body: dict, name: str):
    """A required field of `body`."""
    if name not in body:
        raise validation(f"{name} is required")
    return body[name]


def text(value, name: str) -> str:
    """A non-empty string."""
    if not isinstance(value, str) or not value:
        raise validation(f"{name} must be a non-empty string")
    return value


def windows(value, name: str = "windows") -> list[int]:
    """A non-empty list of distinct integers from 0 to 6 (§4)."""
    if not isinstance(value, list) or not value:
        raise validation(f"{name} must be a non-empty list")
    seen: set[int] = set()
    for one in value:
        integer(one, name, 0, 6)
        if one in seen:
            raise validation(f"{name} must hold distinct days")
        seen.add(one)
    return list(value)
