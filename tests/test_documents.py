"""Active content in documents: every byte read, compressed parts decoded within the allowance,
and what could not be read recorded as not assessed, never passed."""

import base64
import struct
import zlib
from collections.abc import Callable
from pathlib import Path

from superscrubber104.core.model import Result, Severity
from superscrubber104.handlers.documents import _lzw
from tests.data_fixtures import office_zip, pdf_bytes
from tests.models_helpers import findings_of, inspect
from tests.software_fixtures import write

RULE = "document.active-content"
MIB = 1 << 20


def _results(tmp_path: Path, files: dict[str, bytes | str]) -> dict[str, dict[str, object]]:
    """For each file: what was found, its severity, and the not-assessed reason."""
    out: dict[str, dict[str, object]] = {}
    for f in findings_of(inspect(write(tmp_path / "d", files))).get(RULE, []):
        entry = out.setdefault(f.subject.artifact.path, {})
        if f.result is Result.NOT_ASSESSED:
            entry["unread"] = f.not_assessed_reason
        else:
            entry["found"], entry["severity"] = f.detail["found"], f.severity
    return out


def _run_length(data: bytes) -> bytes:
    pieces = (data[i : i + 128] for i in range(0, len(data), 128))
    return b"".join(bytes([len(p) - 1]) + p for p in pieces) + b"\x80"


_ENCODERS: dict[bytes, Callable[[bytes], bytes]] = {
    b"/FlateDecode": zlib.compress,
    b"/ASCII85Decode": lambda d: base64.a85encode(d) + b"~>",
    b"/ASCIIHexDecode": lambda d: d.hex().encode() + b">",
    b"/RunLengthDecode": _run_length,
}


def _objstm(content: bytes, filters: list[bytes], dictionary_extra: bytes = b"") -> bytes:
    """A PDF whose only dictionary with active content is inside an object stream."""
    encoded = content
    for name in reversed(filters):  # the first filter listed is the first undone
        encoded = _ENCODERS[name](encoded)
    names = b"[" + b" ".join(filters) + b"]"
    return (
        b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n"
        b"2 0 obj\n<< /Type /ObjStm /N 1 /First 4 /Filter " + names + b" /Length 5 0 R"
        + dictionary_extra + b" >>\nstream\n" + encoded + b"\nendstream\nendobj\n"
        b"5 0 obj\n" + str(len(encoded)).encode() + b"\nendobj\n"
        b"trailer\n<< /Root 1 0 R >>\n%%EOF\n"
    )  # fmt: skip


LAUNCH = b"3 0 << /S /Launch /F (cmd.exe) >>"


def test_object_streams_through_every_standard_filter(tmp_path: Path) -> None:
    files: dict[str, bytes | str] = {
        "a85.pdf": _objstm(LAUNCH, [b"/ASCII85Decode", b"/FlateDecode"]),
        "hex.pdf": _objstm(LAUNCH, [b"/ASCIIHexDecode"]),
        "rl.pdf": _objstm(LAUNCH, [b"/RunLengthDecode", b"/FlateDecode"]),
        # an indirect /Length: read to `endstream`, and the stream after it still read
        "two.pdf": _objstm(b"3 0 << /Pages 4 0 R >>", [b"/FlateDecode"])[:-30]
        + b"6 0 obj\n<< /Type /ObjStm /Filter /FlateDecode /Length 9 0 R >>\nstream\n"
        + zlib.compress(LAUNCH)
        + b"\nendstream\nendobj\ntrailer\n<< >>\n%%EOF\n",
        # the type written with escapes, so a reader that looks for /ObjStm does not see it
        "escaped.pdf": _objstm(LAUNCH, [b"/FlateDecode"]).replace(b"/ObjStm", b"/Obj#53t#6d"),
    }
    results = _results(tmp_path, files)
    for name in files:
        assert results[name].get("found") == ["launch action"], (name, results.get(name))
        assert "unread" not in results[name], (name, results[name])


def test_lzw_as_the_pdf_reference_encodes_it() -> None:
    # The worked example in ISO 32000-1, 7.4.4.2.
    assert _lzw(bytes.fromhex("800b6050220c0c8501")) == b"-----A---B"


def test_what_cannot_be_read_is_never_passed(tmp_path: Path) -> None:
    padded = _objstm(LAUNCH, [b"/FlateDecode"], b" /Padding [" + b"0 " * 4000 + b"]")
    encrypted = _objstm(LAUNCH, [b"/FlateDecode"]).replace(
        b"<< /Root 1 0 R >>", b"<< /Root 1 0 R /Encrypt 7 0 R >>"
    )
    bomb = _objstm(b"\0" * (20 * MIB) + LAUNCH, [b"/FlateDecode"])
    files: dict[str, bytes | str] = {
        "encrypted.pdf": encrypted,
        "unknown-filter.pdf": _objstm(LAUNCH, [b"/FlateDecode"]).replace(
            b"[/FlateDecode]", b"[/JBIG2Decode]"
        ),
        "padded.pdf": padded,
        "bomb.pdf": bomb,
        "broken.pdf": _objstm(LAUNCH, [b"/FlateDecode"]).replace(
            zlib.compress(LAUNCH), b"not deflate at all"
        ),
    }
    results = _results(tmp_path, files)
    assert "encrypted" in str(results["encrypted.pdf"]["unread"])
    assert "does not decode" in str(results["unknown-filter.pdf"]["unread"])
    assert "longer than this tool reads" in str(results["padded.pdf"]["unread"])
    assert "allowance" in str(results["bomb.pdf"]["unread"])
    assert "could not be decoded" in str(results["broken.pdf"]["unread"])
    assert all("found" not in r for r in results.values())


def test_markers_past_the_first_blocks_are_found(tmp_path: Path) -> None:
    filler = b"%" + b"x" * 80 + b"\n"
    late = filler * (9 * MIB // len(filler))  # past two 4 MiB blocks
    results = _results(
        tmp_path,
        {
            "late.pdf": pdf_bytes(b"/Pages 2 0 R")[:-6] + late + b"/OpenAction << /JS (1) >>\n%%EOF\n",
            "late.rtf": b"{\\rtf1 " + late + b"{\\object\\objocx{\\*\\objdata 01}}}",
            "late.svg": b"<svg>" + late + b"<foreignObject><iframe src=x></iframe></foreignObject></svg>",
        },
    )  # fmt: skip
    assert results["late.pdf"]["found"] == ["javascript"]
    assert results["late.rtf"]["found"] == ["embedded OLE object"]
    assert results["late.svg"]["found"] == ["embedded HTML content"]


def test_macro_sheets_dde_and_renamed_macros_in_office_files(tmp_path: Path) -> None:
    content_types = (
        b'<?xml version="1.0"?><Types><Override PartName="/xl/hidden/thing.bin" '
        b'ContentType="application/vnd.ms-office.vbaProject"/></Types>'
    )
    results = _results(
        tmp_path,
        {
            "xlm.xlsm": office_zip({"xl/macrosheets/sheet1.xml": b"<xm:macrosheet/>"}),
            "renamed.xlsm": office_zip(
                {"[Content_Types].xml": content_types, "xl/hidden/thing.bin": b"\0" * 8}
            ),
            "dde.docx": office_zip(
                {
                    "word/document.xml": b'<w:document><w:r><w:instrText xml:space="preserve"> '
                    b'DDEAUTO c:\\\\windows\\\\system32\\\\cmd.exe "/k calc"</w:instrText>'
                    b"</w:r></w:document>"
                }
            ),
            "dde.xlsx": office_zip(
                {"xl/externalLinks/externalLink1.xml": b'<externalLink><ddeLink ddeService="cmd"/>'}
            ),
        },
    )
    assert results["xlm.xlsm"] == {"found": ["Excel 4.0 macro sheets"], "severity": Severity.HIGH}
    assert results["renamed.xlsm"]["found"] == ["VBA macros"]
    assert results["dde.docx"] == {"found": ["DDE field"], "severity": Severity.HIGH}
    assert results["dde.xlsx"] == {"found": ["DDE link"], "severity": Severity.HIGH}


def _ole(body: bytes) -> bytes:
    return b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\0" * 504 + body


def test_macro_sheets_and_dde_in_legacy_office_files(tmp_path: Path) -> None:
    name = b"Macro1"
    boundsheet = b"\x85\x00" + struct.pack("<H", 8 + len(name)) + b"\0\0\0\0" + b"\x02\x01"
    boundsheet += bytes([len(name), 0]) + name
    worksheet = b"\x85\x00" + struct.pack("<H", 8 + 6) + b"\0\0\0\0\x00\x00" + b"\x06\x00Sheet1"
    results = _results(
        tmp_path,
        {
            "hidden.xls": _ole(worksheet + boundsheet),
            "plain.xls": _ole(worksheet),
            "dde.doc": _ole(b"\x13 DDEAUTO cmd.exe \x14"),
            "dde16.doc": _ole("\x13 DDE cmd.exe \x14".encode("utf-16-le")),
        },
    )
    assert results["hidden.xls"]["found"] == ["Excel 4.0 macro sheets"]
    assert "plain.xls" not in results
    assert results["dde.doc"]["found"] == ["DDE field"]
    assert results["dde16.doc"]["found"] == ["DDE field"]


def test_names_are_read_from_dictionaries_not_from_binary_stream_data(tmp_path: Path) -> None:
    """Inside a stream is binary data (fonts, images), where three bytes spell /JS by chance:
    found on a real 6 MB public PDF. An object stream that is not compressed is read as one."""
    image = b"\x89\xd3/JS\x06\x17b\xc3" * 4
    chance = (
        b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n"
        b"2 0 obj\n<< /Type /XObject /Subtype /Image /Length " + str(len(image)).encode()
        + b" >>\nstream\n" + image + b"\nendstream\nendobj\ntrailer\n<< >>\n%%EOF\n"
    )  # fmt: skip
    plain = (
        b"%PDF-1.7\n2 0 obj\n<< /Type /ObjStm /N 1 /First 4 /Length " + str(len(LAUNCH)).encode()
        + b" >>\nstream\n" + LAUNCH + b"\nendstream\nendobj\ntrailer\n<< >>\n%%EOF\n"
    )  # fmt: skip
    results = _results(tmp_path, {"chance.pdf": chance, "plain.pdf": plain})
    assert "chance.pdf" not in results
    assert results["plain.pdf"]["found"] == ["launch action"]


def test_broken_object_streams_are_gaps_never_errors(tmp_path: Path) -> None:
    good = _objstm(LAUNCH, [b"/ASCII85Decode", b"/FlateDecode"])
    broken: dict[str, bytes | str] = {
        "no-endstream.pdf": _objstm(LAUNCH, [b"/FlateDecode"]).split(b"\nendstream")[0],
        "past-the-end.pdf": _objstm(LAUNCH, [b"/FlateDecode"]).replace(
            b"/Length 5 0 R", b"/Length 999999"
        ),
        "bad-a85.pdf": _objstm(LAUNCH, [b"/ASCII85Decode"]).replace(b"~>", b"\xff\xfe~>"),
        "bad-hex.pdf": _objstm(LAUNCH, [b"/ASCIIHexDecode"]).replace(b">\nendstream", b"zz"),
        "bad-lzw.pdf": _objstm(LAUNCH, [b"/ASCIIHexDecode"]).replace(
            b"[/ASCIIHexDecode]", b"[/LZWDecode]"
        ),
        "bad-rl.pdf": _objstm(LAUNCH, [b"/RunLengthDecode"])[:-60],
        "cut.pdf": good[: len(good) // 2],
    }
    result = inspect(write(tmp_path / "d", broken))
    found = findings_of(result)
    assert not found.get("inventory.handler.error"), found.get("inventory.handler.error")
    passed = {c.rule: c.passed for c in result.assessment.coverage}
    decided = {f.subject.artifact.path for f in found.get(RULE, [])}
    # each is a gap, a finding, or both; none passed for want of reading it
    assert decided == set(broken), set(broken) - decided
    assert passed[RULE] == 0
