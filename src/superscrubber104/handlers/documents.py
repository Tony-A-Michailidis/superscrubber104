"""Documents that can run code or fetch content when they are opened.

* Office Open XML (``.docx``, ``.xlsm``, ``.pptx``, ...): VBA projects, Excel 4.0 macro sheets,
  ActiveX controls, embedded OLE objects (each by part name and by declared content type), DDE
  links and fields, and relationships to external templates or objects (remote template
  injection).
* Legacy Office (OLE2 ``.doc``, ``.xls``, ``.ppt``): VBA storage, embedded packages, Excel 4.0
  macro sheets (``BOUNDSHEET`` records) and DDE fields.
* PDF: JavaScript, launch actions, embedded files, rich media, XFA forms, form submission. Names
  are decoded (``/J#61vaScript``) and compressed object streams are opened, which is where
  modern PDFs keep their dictionaries.
* RTF: embedded OLE objects (the usual carrier for equation-editor exploits).
* SVG: scripts, event handlers and embedded HTML content.

Every byte is read, at any size. Compressed parts are decoded within the policy's archive
expansion allowance for the file. What could not be read (an encrypted PDF's object streams, a
filter this tool does not decode, a part past the allowance) is recorded as not assessed, never
passed.

This is a static look for the constructs that carry active content, not a malware verdict.
"""

import base64
import re
import zipfile
import zlib
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from typing import IO, ClassVar

from superscrubber104 import __version__
from superscrubber104.archive import ARCHIVE_ERRORS
from superscrubber104.core.interfaces import ArtifactView, Context, Detection, Inspection
from superscrubber104.core.model import Severity, Subject, ToolRef
from superscrubber104.handlers.common import name_of

TOOL = ToolRef("superscrubber104.documents", __version__)
_OOXML = frozenset(
    {
        "docx", "docm", "dotx", "dotm", "xlsx", "xlsm", "xlsb", "xltx", "xltm", "xlam", "pptx",
        "pptm", "potx", "potm", "ppsx", "ppsm", "ppam",
    }
)  # fmt: skip
_OLE = frozenset(["doc", "dot", "xls", "xlt", "xla", "ppt", "pot", "pps"])
_OLE_EXCEL = frozenset(["xls", "xlt", "xla"])
_OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
_PDF_NAMES = {
    b"JavaScript": ("javascript", Severity.HIGH),
    b"JS": ("javascript", Severity.HIGH),
    b"Launch": ("launch action", Severity.HIGH),
    b"EmbeddedFile": ("embedded file", Severity.MEDIUM),
    b"RichMedia": ("rich media", Severity.MEDIUM),
    b"XFA": ("XFA form", Severity.MEDIUM),
    b"SubmitForm": ("form submission", Severity.MEDIUM),
    b"ImportData": ("data import", Severity.MEDIUM),
    b"GoToE": ("go to embedded file", Severity.MEDIUM),
}
_PDF_NAME = re.compile(rb"/([A-Za-z0-9#]{2,40})")
_HEX = re.compile(rb"#([0-9A-Fa-f]{2})")
_STREAM = re.compile(rb"(?<!end)stream\r?\n")
_END = re.compile(rb"endstream")
_ENDSTREAM = b"endstream"
_BLOCK = 4 << 20
_OVERLAP = 8192  # covers every marker, and the dictionary in front of a `stream` keyword
_LOOKBACK = 4096  # how far before `stream` its dictionary is looked for
_BUFFERED_FILTER_LIMIT = 256 << 20  # an encoded stream decoded whole (not Flate alone)
_RELS_LIMIT = 64 << 20
_XLM_TYPES = (b"application/vnd.ms-excel.macrosheet", b"application/vnd.ms-excel.intlmacrosheet")


@dataclass
class _Read:
    """What a reader found, and what it could not read."""

    found: dict[str, Severity] = field(default_factory=dict)
    gaps: list[str] = field(default_factory=list)

    def add(self, what: str, severity: Severity) -> None:
        if what not in self.found or severity.rank > self.found[what].rank:
            self.found[what] = severity


def _utf16(text: str) -> bytes:
    return text.encode("utf-16-le")


def _extension(view: ArtifactView) -> str:
    name = name_of(view.ref).lower()
    return name.rsplit(".", 1)[-1] if "." in name else ""


def _chunks(stream: IO[bytes], overlap: int = _OVERLAP) -> Iterator[tuple[int, bytes]]:
    """Every byte, in overlapping chunks, so a marker split across a boundary is still seen.
    Yields the offset in the stream of each chunk's first byte, and the chunk."""
    tail, offset = b"", 0
    while block := stream.read(_BLOCK):
        yield offset - len(tail), tail + block
        offset += len(block)
        tail = block[-overlap:] if len(block) >= overlap else (tail + block)[-overlap:]


def _search(stream: IO[bytes], patterns: dict[re.Pattern[bytes], tuple[str, Severity]]) -> _Read:
    read = _Read()
    for _, chunk in _chunks(stream):
        for pattern, (what, severity) in patterns.items():
            if pattern.search(chunk):
                read.add(what, severity)
    return read


# --- Office Open XML ----------------------------------------------------------------------------

_DDE_WORD = re.compile(
    rb"(?i)<w:instrText\b[^>]*>\s*DDE(?:AUTO)?\b|\bw:instr\s*=\s*[\"']\s*DDE(?:AUTO)?\b"
)
_DDE_EXCEL = re.compile(rb"<(?:\w+:)?ddeLink\b")


def _read_part(
    archive: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    patterns: tuple[tuple[re.Pattern[bytes], str], ...],
    budget: list[int],
    read: _Read,
) -> None:
    """Search one part, every byte, against the document's remaining expansion allowance."""
    with archive.open(info) as part:
        for _, chunk in _chunks(part):
            budget[0] -= min(len(chunk), _BLOCK)
            if budget[0] < 0:
                read.gaps.append(
                    f"{info.filename[:200]}: the parts expand beyond the allowance for this file"
                )
                return
            for pattern, what in patterns:
                if pattern.search(chunk):
                    read.add(what, Severity.HIGH)


def _ooxml(view: ArtifactView, allowance: int) -> _Read:
    read = _Read()
    budget = [allowance]
    with view.open() as stream, zipfile.ZipFile(stream) as archive:
        infos = archive.infolist()
        names = [i.filename.lower() for i in infos]
        if any(n.endswith("vbaproject.bin") for n in names):
            read.add("VBA macros", Severity.MEDIUM)
        if any("/activex/" in n for n in names):
            read.add("ActiveX controls", Severity.MEDIUM)
        if any("/embeddings/" in n for n in names):
            read.add("embedded objects", Severity.MEDIUM)
        if any("/macrosheets/" in n or "/intlmacrosheets/" in n for n in names):
            read.add("Excel 4.0 macro sheets", Severity.HIGH)
        for info in infos:
            name = info.filename.lower()
            if name == "[content_types].xml":
                # What each part is, whatever it is called: a renamed VBA project or macro
                # sheet is still declared as one for Office to load it.
                if info.file_size > _RELS_LIMIT:
                    read.add("content types too large to check", Severity.HIGH)
                    continue
                types = archive.read(info)
                if b"application/vnd.ms-office.vbaproject" in types.lower():
                    read.add("VBA macros", Severity.MEDIUM)
                if any(t in types for t in _XLM_TYPES):
                    read.add("Excel 4.0 macro sheets", Severity.HIGH)
                if b"application/vnd.ms-office.activex" in types.lower():
                    read.add("ActiveX controls", Severity.MEDIUM)
                if b"oleobject" in types.lower():
                    read.add("embedded objects", Severity.MEDIUM)
            elif name.endswith(".rels"):
                if info.file_size > _RELS_LIMIT:
                    # a relationships part is a few kilobytes; one this large is not read, and a
                    # document that cannot be checked for external links is reported, not passed
                    read.add("relationships part too large to check", Severity.HIGH)
                    continue
                rels = archive.read(info).decode("utf-8", "replace")
                for rel in re.findall(r"<Relationship\b[^>]*>", rels):
                    if 'TargetMode="External"' not in rel:
                        continue
                    kind = re.search(r'Type="[^"]*/([A-Za-z]+)"', rel)
                    kind_name = kind.group(1) if kind else "unknown"
                    if kind_name in ("attachedTemplate", "oleObject", "frame", "subDocument"):
                        read.add(f"external {kind_name}", Severity.HIGH)
            elif name.startswith("word/") and name.endswith(".xml"):
                _read_part(archive, info, ((_DDE_WORD, "DDE field"),), budget, read)
            elif name.startswith("xl/externallinks/") and name.endswith(".xml"):
                _read_part(archive, info, ((_DDE_EXCEL, "DDE link"),), budget, read)
            if budget[0] < 0:
                break
    return read


# --- legacy Office ------------------------------------------------------------------------------

_OLE_MARKERS = {
    re.compile(re.escape(_utf16("_VBA_PROJECT"))): ("VBA macros", Severity.MEDIUM),
    re.compile(re.escape(_utf16("Macros"))): ("VBA macros", Severity.MEDIUM),
    re.compile(re.escape(_utf16("\x01Ole10Native"))): ("embedded package", Severity.HIGH),
    re.compile(re.escape(_utf16("ObjectPool"))): ("embedded objects", Severity.MEDIUM),
    # A Word field code starts with 0x13; DDE and DDEAUTO fields run a command when updated.
    re.compile(rb"\x13 *DDE(?:AUTO)? "): ("DDE field", Severity.HIGH),
    re.compile(rb"\x13\x00(?: \x00)*D\x00D\x00E\x00(?:A\x00U\x00T\x00O\x00)? \x00"): (
        "DDE field",
        Severity.HIGH,
    ),
}
# BIFF8 BOUNDSHEET: record 0x0085, its length, the sheet's offset (4), visibility (1), type (1),
# then the name's length and flags. Type 1 is an Excel 4.0 macro sheet.
_BOUNDSHEET = re.compile(rb"\x85\x00(..)....([\x00-\x02])\x01(.)(.)", re.S)


def _xlm(chunk: bytes) -> bool:
    for match in _BOUNDSHEET.finditer(chunk):
        length = int.from_bytes(match.group(1), "little")
        chars, flags = match.group(3)[0], match.group(4)[0]
        # BIFF8 names carry a flags byte (bit 0: two bytes a character); BIFF5 names do not.
        biff8 = flags in (0, 1) and length == 8 + chars * (2 if flags else 1)
        if chars and (biff8 or length == 7 + chars):
            return True
    return False


def _ole(view: ArtifactView, excel: bool) -> _Read:
    read = _Read()
    with view.open() as stream:
        for _, chunk in _chunks(stream):
            for pattern, (what, severity) in _OLE_MARKERS.items():
                if pattern.search(chunk):
                    read.add(what, severity)
            if excel and _xlm(chunk):
                read.add("Excel 4.0 macro sheets", Severity.HIGH)
    return read


# --- PDF ----------------------------------------------------------------------------------------

_FILTERS = {
    b"FlateDecode": "flate",
    b"Fl": "flate",
    b"ASCIIHexDecode": "hex",
    b"AHx": "hex",
    b"ASCII85Decode": "a85",
    b"A85": "a85",
    b"LZWDecode": "lzw",
    b"LZW": "lzw",
    b"RunLengthDecode": "rl",
    b"RL": "rl",
}
_FILTER = re.compile(rb"/Filter\s*(\[[^\]]*\]|/[A-Za-z0-9#]+)")
_LENGTH = re.compile(rb"/Length\s+(\d+)(?!\s+\d+\s+R)")


def _unescape(data: bytes) -> bytes:
    return _HEX.sub(lambda m: bytes([int(m.group(1), 16)]), data)


def _pdf_names(data: bytes, read: _Read) -> None:
    for match in _PDF_NAME.finditer(data):
        name = _unescape(match.group(1))
        if name in _PDF_NAMES:
            read.add(*_PDF_NAMES[name])


@dataclass
class _Body:
    offset: int  # where the encoded stream starts
    length: int | None  # from /Length when it is a direct number
    filters: list[str | None]  # None: a filter this tool does not decode
    predictor: bool
    complete: bool  # the whole dictionary was in view


def _escaped(word: str) -> bytes:
    """A pattern for a PDF name written with any of its characters as #xx escapes."""
    return b"".join(
        b"(?:%s|#%s|#%s)"
        % (re.escape(c).encode(), f"{ord(c):02x}".encode(), f"{ord(c):02X}".encode())
        for c in word
    )


_OBJ = re.compile(rb"\bobj\b")
_OBJSTM = re.compile(rb"/" + _escaped("ObjStm") + rb"(?![A-Za-z0-9#])")


def _body(offset: int, dictionary: bytes, complete: bool) -> _Body:
    dictionary = _unescape(dictionary)
    found = _FILTER.search(dictionary)
    names = re.findall(rb"/([A-Za-z0-9]+)", found.group(1)) if found else []
    length = _LENGTH.search(dictionary)
    predictor = re.search(rb"/Predictor\s+(\d+)", dictionary)
    return _Body(
        offset=offset,
        length=int(length.group(1)) if length else None,
        filters=[_FILTERS.get(n) for n in names],
        predictor=bool(predictor and int(predictor.group(1)) > 1),
        complete=complete,
    )


def _lzw(data: bytes) -> bytes:
    """PDF LZW (early change on): 9- to 12-bit codes, 256 clears, 257 ends."""
    out = bytearray()
    table: list[bytes] = [bytes([i]) for i in range(256)] + [b"", b""]
    width, bits, value, previous = 9, 0, 0, b""
    for byte in data:
        value = (value << 8) | byte
        bits += 8
        while bits >= width:
            bits -= width
            code = (value >> bits) & ((1 << width) - 1)
            if code == 256:
                table, width, previous = table[:258], 9, b""
                continue
            if code == 257:
                return bytes(out)
            if code < len(table):
                entry = table[code]
                if previous:
                    table.append(previous + entry[:1])
            elif previous and code == len(table):
                entry = previous + previous[:1]
                table.append(entry)
            else:
                raise ValueError("LZW code out of range")
            out += entry
            previous = entry
            if len(table) + 1 >= (1 << width) and width < 12:
                width += 1
    return bytes(out)


def _run_length(data: bytes) -> bytes:
    out, index = bytearray(), 0
    while index < len(data):
        length = data[index]
        if length == 128:
            break
        if length < 128:
            out += data[index + 1 : index + 2 + length]
            index += length + 2
        else:
            out += data[index + 1 : index + 2] * (257 - length)
            index += 2
    return bytes(out)


def _ascii_hex(data: bytes) -> bytes:
    digits = re.sub(rb"[^0-9A-Fa-f]", b"", data.split(b">", 1)[0])
    return bytes.fromhex((digits + b"0" if len(digits) % 2 else digits).decode())


def _ascii85(data: bytes) -> bytes:
    text = re.sub(rb"\s", b"", data.split(b"~>", 1)[0]).removeprefix(b"<~")
    return base64.a85decode(text)


_WHOLE = {"hex": _ascii_hex, "a85": _ascii85, "lzw": _lzw, "rl": _run_length}


class _Scanner:
    """Decoded object-stream bytes, searched for names in overlapping pieces, against the
    allowance."""

    def __init__(self, read: _Read, allowance: int) -> None:
        self.read, self.left, self.tail = read, allowance, b""

    def feed(self, data: bytes) -> bool:
        """False once the allowance is spent."""
        self.left -= len(data)
        if self.left < 0:
            return False
        piece = self.tail + data
        _pdf_names(piece, self.read)
        self.tail = piece[-256:]
        return True


class _Cursor:
    """A forward-only reader that can hand back what it read too far."""

    def __init__(self, stream: IO[bytes]) -> None:
        self.stream, self.pending, self.position = stream, b"", 0

    def read(self, size: int) -> bytes:
        if self.pending:
            data, self.pending = self.pending[:size], self.pending[size:]
        else:
            data = self.stream.read(size)
        self.position += len(data)
        return data

    def unread(self, data: bytes) -> None:
        self.pending = data + self.pending
        self.position -= len(data)


def _encoded(cursor: _Cursor, body: _Body) -> Iterator[bytes]:
    """The encoded stream: /Length bytes, or up to `endstream`."""
    while cursor.position < body.offset:
        if not cursor.read(min(body.offset - cursor.position, _BLOCK)):
            raise ValueError("the file ends before the stream")
    if body.length is not None:
        left = body.length
        while left > 0:
            block = cursor.read(min(left, _BLOCK))
            if not block:
                raise ValueError("the file ends inside the stream")
            left -= len(block)
            yield block
        return
    held = b""
    while block := cursor.read(_BLOCK):
        data = held + block
        end = data.find(_ENDSTREAM)
        if end >= 0:
            cursor.unread(data[end:])
            yield data[:end]
            return
        keep = len(_ENDSTREAM) - 1
        yield data[:-keep]
        held = data[-keep:]
    raise ValueError("the stream has no endstream")


def _decode(blocks: Iterator[bytes], filters: list[str], scanner: _Scanner) -> bool:
    """Decode one object stream into the scanner. Flate as the last filter streams; the others
    are decoded whole. False once the allowance is spent."""
    *whole, last = filters
    if whole or last != "flate":
        buffered = bytearray()
        for block in blocks:
            buffered += block
            if len(buffered) > _BUFFERED_FILTER_LIMIT:
                raise ValueError(f"more than {_BUFFERED_FILTER_LIMIT >> 20} MiB to decode whole")
        decoded = bytes(buffered)
        for name in whole:
            if name == "flate":
                inflater = zlib.decompressobj()
                decoded = inflater.decompress(decoded, _BUFFERED_FILTER_LIMIT)
                if inflater.unconsumed_tail:
                    raise ValueError(f"inflates past {_BUFFERED_FILTER_LIMIT >> 20} MiB")
            else:
                decoded = _WHOLE[name](decoded)
        if last != "flate":
            return scanner.feed(_WHOLE[last](decoded))
        blocks = iter([decoded])
    inflater = zlib.decompressobj()
    for block in blocks:
        data = inflater.decompress(block, 1 << 20)
        while True:
            if not scanner.feed(data):
                return False
            if not inflater.unconsumed_tail:
                break
            data = inflater.decompress(inflater.unconsumed_tail, 1 << 20)
        if inflater.eof:
            break
    return scanner.feed(inflater.flush())


def _object_streams(view: ArtifactView, read: _Read) -> tuple[list[_Body], bool]:
    """Names are searched for outside streams (inside them is binary data, where three bytes
    can spell /JS by chance); the compressed object streams are found, in file order, with
    whether the file is encrypted. An object stream is known by its /ObjStm name between the
    start of its object and its `stream` keyword, however far apart they are."""
    bodies: list[_Body] = []
    encrypted = False
    last = -1  # the last event handled, so the overlap is not handled twice
    object_at, objstm = -1, False
    inside, outside_from = False, 0  # in a stream; where the bytes outside one began
    encrypt = re.compile(rb"/" + _escaped("Encrypt") + rb"(?![A-Za-z0-9#])")
    with view.open() as stream:
        for offset, chunk in _chunks(stream):
            events = sorted(
                [(m.start(), "obj", m) for m in _OBJ.finditer(chunk)]
                + [(m.start(), "objstm", m) for m in _OBJSTM.finditer(chunk)]
                + [(m.start(), "stream", m) for m in _STREAM.finditer(chunk)]
                + [(m.start(), "end", m) for m in _END.finditer(chunk)],
                key=lambda e: e[0],
            )
            for at, kind, match in events:
                if offset + at <= last:
                    continue
                last = offset + at
                if kind == "end":
                    if inside:
                        inside, outside_from = False, offset + match.end()
                    continue
                if inside:
                    continue
                if kind == "obj":
                    object_at, objstm = offset + at, False
                elif kind == "objstm":
                    objstm = True
                else:  # a stream begins: what came before it is searched
                    outside = chunk[max(0, outside_from - offset) : at]
                    _pdf_names(outside, read)
                    encrypted = encrypted or bool(encrypt.search(outside))
                    inside = True
                    if objstm:
                        begin = max(0, at - _LOOKBACK)
                        complete = object_at >= offset + begin
                        window = chunk[max(begin, object_at - offset) : at]
                        bodies.append(_body(offset + match.end(), window, complete))
                        objstm = False
            if not inside:
                outside = chunk[max(0, outside_from - offset) :]
                _pdf_names(outside, read)
                encrypted = encrypted or bool(encrypt.search(outside))
    if objstm:
        read.gaps.append("an object stream is declared but its stream never begins")
    return bodies, encrypted


def _pdf(view: ArtifactView, allowance: int) -> _Read:
    read = _Read()
    bodies, encrypted = _object_streams(view, read)
    if not bodies:
        return read
    if encrypted:
        read.gaps.append(
            f"the PDF is encrypted: its {len(bodies)} compressed object stream(s) cannot be read"
        )
        return read
    scanner = _Scanner(read, allowance)
    with view.open() as stream:
        cursor = _Cursor(stream)
        for index, body in enumerate(bodies):
            where = f"object stream {index + 1} of {len(bodies)} (at byte {body.offset})"
            if not body.complete:
                read.gaps.append(f"{where}: its dictionary is longer than this tool reads")
                continue
            if None in body.filters or body.predictor:
                read.gaps.append(f"{where}: a filter or predictor this tool does not decode")
                continue
            if body.offset < cursor.position:
                read.gaps.append(f"{where}: overlaps the stream before it")
                continue
            blocks = _encoded(cursor, body)
            try:
                within = (
                    _decode(blocks, [f for f in body.filters if f], scanner)
                    if body.filters
                    else all(scanner.feed(block) for block in blocks)  # not compressed
                )
                for _ in blocks:  # what the decoder did not need, read past
                    pass
            except (zlib.error, ValueError) as exc:
                read.gaps.append(f"{where}: could not be decoded: {exc}"[:300])
                if body.length is None:
                    read.gaps.append("the object streams after it were not read")
                    break
                continue
            if not within:
                read.gaps.append(
                    f"{where}: the object streams expand beyond the allowance for this file"
                )
                break
    return read


# --- RTF and SVG --------------------------------------------------------------------------------

_RTF_MARKERS = {
    re.compile(rb"\\obj(?:data|emb|link|autlink|update|ocx|html|class)\b"): (
        "embedded OLE object",
        Severity.HIGH,
    ),
}
_SVG_MARKERS = {
    re.compile(rb"(?i)<script\b|\son[a-z]+\s*=|javascript:"): ("script", Severity.MEDIUM),
    re.compile(rb"(?i)<(?:iframe|embed|object)\b"): ("embedded HTML content", Severity.MEDIUM),
}


def _rtf(view: ArtifactView, allowance: int) -> _Read:
    with view.open() as stream:
        return _search(stream, _RTF_MARKERS)


def _svg(view: ArtifactView, allowance: int) -> _Read:
    with view.open() as stream:
        return _search(stream, _SVG_MARKERS)


def _format(view: ArtifactView) -> str | None:
    head = view.head(1024)
    extension = _extension(view)
    if head.startswith(b"PK\x03\x04") and extension in _OOXML:
        return "ooxml"
    if head.startswith(_OLE_MAGIC) and extension in _OLE:
        return "ole"
    if head.startswith(b"%PDF-"):
        return "pdf"
    if head.startswith(b"{\\rt"):
        return "rtf"
    if extension == "svg" and b"<svg" in head:
        return "svg"
    return None


class DocumentHandler:
    name = "documents"
    version = "2"
    kinds = frozenset(
        {"document.office", "document.office-legacy", "document.pdf", "document.rtf", "image.svg"}
    )
    _KINDS: ClassVar[dict[str, str]] = {
        "ooxml": "document.office",
        "ole": "document.office-legacy",
        "pdf": "document.pdf",
        "rtf": "document.rtf",
        "svg": "image.svg",
    }
    _READERS: ClassVar[dict[str, Callable[[ArtifactView, int], _Read]]] = {
        "ooxml": _ooxml,
        "pdf": _pdf,
        "rtf": _rtf,
        "svg": _svg,
    }

    def detect(self, artifact: ArtifactView) -> Detection | None:
        fmt = _format(artifact)
        return Detection(self._KINDS[fmt], 70) if fmt else None

    def inspect(self, artifact: ArtifactView, ctx: Context) -> Inspection:
        fmt = _format(artifact)
        assert fmt is not None  # noqa: S101 - only called after detect()
        subject = Subject.of_artifact(artifact.ref)
        allowance = ctx.policy.limits.archive.allowance(artifact.size)
        try:
            if fmt == "ole":
                read = _ole(artifact, _extension(artifact) in _OLE_EXCEL)
            else:
                read = self._READERS[fmt](artifact, allowance)
        except (*ARCHIVE_ERRORS, KeyError) as exc:
            ctx.recorder.not_assessed(
                ("document.active-content",),
                subject,
                tool=TOOL,
                reason=f"the document could not be read: {exc}"[:300],
            )
            return Inspection(kind=self._KINDS[fmt])
        if read.found:
            worst = max(read.found.values(), key=lambda s: s.rank)
            ctx.recorder.fail(
                "document.active-content",
                subject,
                tool=TOOL,
                detail={"format": fmt, "found": sorted(read.found)},
                attributes={"format": fmt},
                severity=worst,
            )
        if read.gaps:
            # Part of the document was not read: what is in it is not known, found or not.
            ctx.recorder.not_assessed(
                ("document.active-content",),
                Subject.of_artifact(artifact.ref, locator="unread parts"),
                tool=TOOL,
                reason="; ".join(read.gaps)[:300],
            )
        elif not read.found:
            ctx.recorder.passed("document.active-content")
        metadata: dict[str, object] = {"activeContent": sorted(read.found)}
        if read.gaps:
            metadata["unread"] = [g[:300] for g in read.gaps[:20]]
        return Inspection(kind=self._KINDS[fmt], metadata={"document": metadata})
