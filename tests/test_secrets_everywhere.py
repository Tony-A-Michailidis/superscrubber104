"""Secrets in every byte of every file: binaries by their printable strings (ASCII and UTF-16),
lines longer than a block cut with an overlap, files of any size, and archives by their members
only. Credentials are assembled at run time; the repository holds no credential-shaped string."""

import io
import zipfile
from pathlib import Path

from tests.models_helpers import findings_of, inspect
from tests.software_fixtures import write

AWS_KEY = "AKIA" + "Q7XZ3M4N5P6R7S8T"
PASSWORD = "Tr0ub4dor&" + "3xKq9z"
PEM = "-----BEGIN RSA " + "PRIVATE KEY-----\n" + "MIIEow" + "A" * 58 + "\n"
MIB = 1 << 20


def _hits(files: dict[str, bytes | str], tmp_path: Path) -> list[tuple[str, dict[str, object]]]:
    found = findings_of(inspect(write(tmp_path / "d", files))).get("secret.detected", [])
    return sorted((f.subject.display, dict(f.detail)) for f in found)


def test_binary_files_are_searched_in_their_strings(tmp_path: Path) -> None:
    elf = b"\x7fELF\x02\x01\x01" + b"\0" * 100 + f"key={AWS_KEY}".encode() + b"\0" * 50
    utf16 = "﻿$password = '" + PASSWORD + "'\r\n"
    pem = b"\x00\x01\x02" + PEM.encode() + b"\x00"
    hits = _hits(
        {
            "bin/tool": elf,
            "scripts/setup.ps1": utf16.encode("utf-16-le"),
            "lib/blob.bin": pem,
        },
        tmp_path,
    )
    by_file = {name.split("#")[0]: detail for name, detail in hits}
    assert by_file["bin/tool"]["type"] == "aws-access-key-id"
    assert by_file["bin/tool"]["offset"] == 107 and by_file["bin/tool"]["encoding"] == "ascii"
    assert "line" not in by_file["bin/tool"]
    assert by_file["scripts/setup.ps1"]["type"] == "password-assignment"
    assert by_file["scripts/setup.ps1"]["encoding"] == "utf-16le"
    assert by_file["lib/blob.bin"]["type"] == "private-key"
    assert "looksLike" not in by_file["lib/blob.bin"]  # its body follows, as the next string
    assert [name for name, _ in hits if name.startswith("bin/tool")] == ["bin/tool#byte 107"]


def test_a_secret_on_a_cut_is_found_once(tmp_path: Path) -> None:
    """A line longer than 1 MiB is cut; the next piece repeats 4 KiB, so a key on the cut is
    whole in one piece. A string in a binary that crosses an 8 MiB block is carried whole."""
    line = "x" * (8 * MIB - 10) + f" {AWS_KEY} " + "y" * 100 + "\n"
    binary = b"\0" * (8 * MIB - 10) + AWS_KEY.encode() + b"\0" * 10
    hits = _hits({"data/one-line.json": line, "data/blob.bin": binary}, tmp_path)
    assert [(n, d["type"]) for n, d in hits] == [
        ("data/blob.bin#byte 8388598", "aws-access-key-id"),
        ("data/one-line.json#line 1", "aws-access-key-id"),
    ]


def test_every_byte_of_a_large_file_is_searched(tmp_path: Path) -> None:
    text = ("# filler\n" * (20 * MIB // 9)) + f'DB_PASSWORD = "{PASSWORD}"\n'
    hits = _hits({"conf/big.ini": text}, tmp_path)
    assert [d["type"] for _, d in hits] == ["password-assignment"]


def test_an_archive_is_searched_by_its_members_not_its_bytes(tmp_path: Path) -> None:
    stored = io.BytesIO()
    with zipfile.ZipFile(stored, "w", zipfile.ZIP_STORED) as archive:
        archive.writestr("app/settings.py", f'KEY = "{AWS_KEY}"\n')
    hits = _hits({"vendor/app.zip": stored.getvalue()}, tmp_path)
    assert [n for n, _ in hits] == ["vendor/app.zip!/app/settings.py#line 1"]
    assert all(d.get("line") == 1 for _, d in hits)
