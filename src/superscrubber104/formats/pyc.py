"""Python bytecode (``.pyc``), read statically.

A ``.pyc`` is a 16-byte header and a marshalled code object. ``marshal.loads`` is not meant
for untrusted data, so it is never called on one: :func:`canonical` reads the marshal format
here, in Python, into plain tuples, without building a code object or anything else that could
run. Two serialisations of the same code (references, interning, a frozenset's order under
another hash seed) read to the same tree, so bytecode can be compared with the code its source
compiles to.

Only the marshal layout of the running Python's code objects is read (3.11 and later share it);
a file for another version is recognised by its magic number and not compared.
"""

import importlib.util
import re
import struct
from dataclasses import dataclass
from typing import Any

MAGIC = importlib.util.MAGIC_NUMBER
_FLAG_REF = 0x80
_MAX_DEPTH = 1000
_MAX_OBJECTS = 20_000_000
_STRINGS = frozenset(b"tuaAzZ")
# __pycache__/<name>.<tag>[.opt-N].pyc; the tag names the implementation and version
CACHED = re.compile(r"^(?P<stem>[^.]+)\.(?P<tag>[a-z]+-\d+)(?:\.opt-(?P<opt>[12]))?\.pyc$")


class PycError(ValueError):
    """The bytecode could not be read."""


@dataclass(frozen=True)
class Header:
    magic: bytes
    hash_based: bool
    check_source: bool
    mtime: int | None
    source_size: int | None
    source_hash: bytes | None

    @property
    def validation(self) -> str:
        """How the interpreter decides whether to use it instead of its source."""
        if not self.hash_based:
            return "timestamp"
        return "checked-hash" if self.check_source else "unchecked-hash"


def looks_like(head: bytes) -> bool:
    return len(head) >= 16 and head[2:4] == b"\r\n"


def header(data: bytes) -> Header:
    if not looks_like(data):
        raise PycError("not a .pyc header")
    (flags,) = struct.unpack_from("<I", data, 4)
    if flags & 1:
        return Header(data[:4], True, bool(flags & 2), None, None, data[8:16])
    mtime, size = struct.unpack_from("<II", data, 8)
    return Header(data[:4], False, False, mtime, size, None)


def version_of(magic: bytes) -> int:
    return int.from_bytes(magic[:2], "little")


class _Reader:
    def __init__(self, data: bytes) -> None:
        self.data, self.at, self.refs, self.count = data, 0, list[Any](), 0

    def take(self, size: int) -> bytes:
        if size < 0 or self.at + size > len(self.data):
            raise PycError("truncated")
        piece = self.data[self.at : self.at + size]
        self.at += size
        return piece

    def int32(self) -> int:
        return int(struct.unpack("<i", self.take(4))[0])

    def size(self) -> int:
        value = self.int32()
        if value < 0 or value > len(self.data):
            raise PycError(f"implausible size {value}")
        return value

    def read(self, depth: int = 0) -> Any:
        if depth > _MAX_DEPTH:
            raise PycError("nested too deeply")
        self.count += 1
        if self.count > _MAX_OBJECTS:
            raise PycError("too many objects")
        byte = self.take(1)[0]
        code, ref = byte & ~_FLAG_REF, bool(byte & _FLAG_REF)
        slot = None
        if ref:
            slot = len(self.refs)
            self.refs.append(None)  # reserved: a container's children come before it is done

        def done(value: Any) -> Any:
            if slot is not None:
                self.refs[slot] = value
            return value

        kind = chr(code)
        if kind == "0":
            return done(("null",))
        if kind == "N":
            return done(("none",))
        if kind in "FT":
            return done(("bool", kind == "T"))
        if kind == "S":
            return done(("stopiteration",))
        if kind == ".":
            return done(("ellipsis",))
        if kind == "i":
            return done(("int", self.int32()))
        if kind == "l":
            digits = self.int32()
            if abs(digits) > len(self.data):
                raise PycError("implausible integer")
            value = 0
            for index in range(abs(digits)):
                (digit,) = struct.unpack("<H", self.take(2))
                value |= digit << (15 * index)
            return done(("int", -value if digits < 0 else value))
        if kind == "g":
            return done(("float", self.take(8)))
        if kind == "y":
            return done(("complex", self.take(16)))
        if kind == "s":
            return done(("bytes", self.take(self.size())))
        if code in _STRINGS:
            size = self.take(1)[0] if kind in "zZ" else self.size()
            raw = self.take(size)
            text = raw.decode("utf-8", "surrogatepass") if kind in "tu" else raw.decode("latin-1")
            return done(("str", text))
        if kind in "()[<>":
            count = self.take(1)[0] if kind == ")" else self.size()
            items = tuple(self.read(depth + 1) for _ in range(count))
            if kind in "<>":
                return done(("set", frozenset(items)))
            return done(("list" if kind == "[" else "tuple", items))
        if kind == "{":
            pairs = []
            while True:
                key = self.read(depth + 1)
                if key == ("null",):
                    break
                pairs.append((key, self.read(depth + 1)))
            return done(("dict", frozenset(pairs)))
        if kind == "c":
            numbers = tuple(self.int32() for _ in range(5))
            fields = tuple(self.read(depth + 1) for _ in range(8))  # code ... qualname
            firstline = self.int32()
            tables = tuple(self.read(depth + 1) for _ in range(2))
            return done(("code", numbers, fields, firstline, tables))
        if kind == "r":
            index = self.int32()
            if not 0 <= index < len(self.refs) or self.refs[index] is None:
                raise PycError("a reference to nothing")
            return self.refs[index]
        raise PycError(f"unknown marshal type {code:#x}")


def canonical(data: bytes) -> Any:
    """The marshalled object in ``data`` as nested tuples. Raises PycError."""
    reader = _Reader(data)
    try:
        value = reader.read()
    except (RecursionError, UnicodeDecodeError, struct.error) as exc:
        raise PycError(str(exc)[:200]) from exc
    if reader.at != len(data):
        raise PycError(f"{len(data) - reader.at} bytes after the code object")
    return value


def filename_of(tree: Any) -> str | None:
    """The file name a module's code object was compiled with."""
    if not (isinstance(tree, tuple) and tree and tree[0] == "code"):
        return None
    filename = tree[2][5]
    return filename[1] if filename[0] == "str" else None
