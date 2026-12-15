"""Canonical JSON: the only byte form that is ever hashed or signed.

UTF-8, keys sorted by code point, no insignificant whitespace, no floats. This is the subset of
RFC 8785 (JCS) that our documents need; for documents without floats the output is identical.

A lone surrogate (a string read from hostile JSON that escapes half of a surrogate pair) has no
UTF-8 form. It is written as the same JSON escape it was read from, which reads back as the same
string, so the bytes, and any digest or signature over them, are the same every time. Nothing
untrusted can make encoding fail.
"""

import hashlib
import json
import unicodedata
from collections.abc import Mapping, Sequence
from typing import TypeAlias, Union

from superscrubber104.core.errors import SerializationError

# Union[] rather than "|": a recursive alias needs string forward references.
JSON: TypeAlias = Union[str, int, bool, list["JSON"], dict[str, "JSON"], None]  # noqa: UP007


def _check(value: object, where: str) -> None:
    if value is None or isinstance(value, bool | int):
        return
    if isinstance(value, str):
        if unicodedata.normalize("NFC", value) != value:
            raise SerializationError(f"{where}: string is not NFC-normalised")
        return
    if isinstance(value, float):
        raise SerializationError(f"{where}: floats are not allowed in canonical documents")
    if isinstance(value, Mapping):
        for key, item in value.items():
            if not isinstance(key, str):
                raise SerializationError(f"{where}: object keys must be strings, got {key!r}")
            _check(key, where)
            _check(item, f"{where}.{key}")
        return
    if isinstance(value, Sequence):
        for index, item in enumerate(value):
            _check(item, f"{where}[{index}]")
        return
    raise SerializationError(f"{where}: {type(value).__name__} is not a JSON value")


def canonical_bytes(data: JSON) -> bytes:
    """Encode ``data`` canonically. Raises SerializationError for non-canonical input."""
    _check(data, "$")
    return json.dumps(
        data, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8", "backslashreplace")


def sha256_digest(raw: bytes) -> str:
    """Digest string in OCI form: ``sha256:<hex>``."""
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def digest(data: JSON) -> str:
    """Digest of the canonical encoding of ``data``."""
    return sha256_digest(canonical_bytes(data))


def jsonable(value: object) -> JSON:
    """Coerce handler-supplied metadata into canonical JSON.

    Canonical documents carry no floats, so floats become decimal strings. Strings are
    NFC-normalised, bytes become hex, and anything else is stringified.
    """
    if value is None or isinstance(value, bool | int):
        return value
    if isinstance(value, str):
        return unicodedata.normalize("NFC", value)
    if isinstance(value, float):
        return repr(value)
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, Mapping):
        return {str(jsonable(k)): jsonable(v) for k, v in value.items()}
    if isinstance(value, set | frozenset):
        return sorted((jsonable(v) for v in value), key=repr)
    if isinstance(value, Sequence):
        return [jsonable(v) for v in value]
    return str(value)
