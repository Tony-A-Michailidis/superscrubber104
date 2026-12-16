"""Credentials in any file: source, configs, notebooks, datasets, files inside image layers, and
the readable strings of binary files (compiled code, databases, model files).

This runs on every artifact, including archive members, so a key left in a container layer
or a wheel is found as readily as one in the project's own code. Every byte is read, at any
size. A text file is searched line by line; a line longer than 1 MiB is searched in pieces that
overlap by 4 KiB. A binary file is searched in its printable runs (ASCII, and UTF-16 as Windows
stores text), each reported by its byte offset. Archives are not searched as bytes: their
members are, one by one. Patterns are for credentials
with a recognisable shape (cloud keys, platform tokens, private keys) plus a generic
``password = "..."`` assignment that ignores placeholders and low-entropy values.

The secret itself is never recorded: a finding carries the type, the line and the length. Hits
under test, example and fixture paths are reported at low severity, because packages routinely
ship dummy keys for their own tests.
"""

import base64
import binascii
import json
import math
import re
from collections import Counter, defaultdict
from collections.abc import Iterator
from dataclasses import dataclass

from superscrubber104 import __version__
from superscrubber104.archive import detect_format
from superscrubber104.core.interfaces import ArtifactView, Context, Detection, Inspection
from superscrubber104.core.model import UNCLASSIFIED, ArtifactRef, Severity, Subject, ToolRef
from superscrubber104.handlers.common import (
    TEST_CONTEXT,
    TEST_PATH,
    THIRD_PARTY_ORIGIN,
    full_path,
    third_party,
)

TOOL = ToolRef("superscrubber104.secrets", __version__)
_LINE_LIMIT = 1 << 20
_SPLIT_OVERLAP = 4096  # a line cut into pieces: what each piece repeats of the one before
_RUN = re.compile(rb"[\x20-\x7e\t]{8,}")  # a printable run in a binary file
_RUN16 = re.compile(rb"(?:[\x20-\x7e\t]\x00){8,}")  # the same, in UTF-16LE
_RUN_CARRY = 64 << 10  # a run touching a block's end is carried whole up to this length
H, M = Severity.HIGH, Severity.MEDIUM


@dataclass(frozen=True, slots=True)
class _Kind:
    name: str
    severity: Severity
    pattern: str


_KINDS = (
    _Kind("aws-access-key-id", H, r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    _Kind("github-token", H, r"\bgh[pousr]_[A-Za-z0-9]{36,255}\b"),
    _Kind("github-fine-grained-token", H, r"\bgithub_pat_[A-Za-z0-9_]{60,255}\b"),
    _Kind("gitlab-token", H, r"\bglpat-[A-Za-z0-9_-]{20,}\b"),
    _Kind("slack-token", H, r"\bxox[abposr]-[A-Za-z0-9-]{10,}\b"),
    _Kind("slack-webhook", H, r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/\w{16,}"),
    _Kind("anthropic-api-key", H, r"\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{80,}"),
    _Kind("openai-api-key", H, r"\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,}"),
    _Kind("openai-api-key", H, r"\bsk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}\b"),
    _Kind("huggingface-token", H, r"\bhf_[A-Za-z0-9]{34,40}\b"),
    _Kind("google-api-key", H, r"\bAIza[0-9A-Za-z_-]{35}\b"),
    _Kind("stripe-live-key", H, r"\b[rs]k_live_[0-9A-Za-z]{24,}\b"),
    _Kind("npm-token", H, r"\bnpm_[A-Za-z0-9]{36}\b"),
    _Kind("pypi-token", H, r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}"),
    _Kind("azure-storage-key", H, r"\bAccountKey=[A-Za-z0-9+/]{86}=="),
    _Kind("private-key", H, r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY"),
    _Kind("jwt", M, r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{16,}"),
    _Kind(
        "url-credentials",
        M,
        r"\b[a-z][a-z0-9+.-]{1,20}://[^\s/:@'\"<>]{1,64}:(?P<urlpass>[^\s/@'\"<>]{6,128})@[\w.-]+",
    ),
    _Kind(
        "password-assignment",
        M,
        r"(?i:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token"
        r"|client[_-]?secret)\b[\"']?\s*[:=]\s*[\"'](?P<value>[^\"'\s]{8,128})[\"']",
    ),
)
_PATTERN = re.compile("|".join(f"(?P<k{i}>{k.pattern})" for i, k in enumerate(_KINDS)))
# Literals at least one of which every pattern contains, lower-cased. Finding them with
# bytes.find runs at memory speed; only the lines that hold one go through the patterns.
_TRIGGERS = tuple(
    t.encode()
    for t in (
        "akia", "asia", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "glpat-", "xox",
        "hooks.slack", "sk-", "hf_", "aiza", "_live_", "npm_", "pypi-", "accountkey=",
        "private key", "eyj", "://", "passw", "secret", "api_key", "api-key", "apikey",
        "access_token", "access-token", "accesstoken", "auth_token", "auth-token", "authtoken",
    )
)  # fmt: skip
_BLOCK = 8 << 20
_LONG_LINE = 4096
_BEFORE, _AFTER = 160, 640  # window around a trigger in a long line
_PEM_INLINE = re.compile(r"-----(?:\\r)?\\n[A-Za-z0-9+/=]{40,}")  # JSON: "...KEY-----\nMII..."
_PEM_END = " \t\r\n\"'`,;)"  # what may follow a header that stands alone on its line
_PEM_BODY = re.compile(r"^\s*(?:[A-Za-z0-9+/=]{40,}|Proc-Type:|b3BlbnNzaC1rZXktdjE)")
_PLACEHOLDER = re.compile(
    r"(?i)(\$\{|\{\{|%\(|<[a-z_]+>|^\*+$|x{4,}|change.?me|example|placeholder|your[_-]|dummy"
    r"|redacted|secret|password|passw0rd|token|^test|fake|sample|\.\.\.)"
)
# A value that names where the secret is kept (GIT_AUTH_HEADER, as BuildKit's provenance
# records build secrets) is a reference, not a secret.
_VARIABLE_NAME = re.compile(r"[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+")
# Vendors' documented example credentials (AWS's documentation key ends in EXAMPLE) and obvious
# dummies. Never quote one here: the repository holds no credential-shaped string at all.
_EXAMPLE = re.compile(r"(?i)example|x{6,}|0{10,}|dummy|fake|sample|placeholder")


def _entropy(value: str) -> float:
    counts = Counter(value)
    return -sum(n / len(value) * math.log2(n / len(value)) for n in counts.values())


def _plausible(kind: _Kind, match: re.Match[str]) -> bool:
    """False for what looks like a documentation example, a placeholder or a low-entropy value.

    Such a value is still recorded, at the same severity, with ``looksLike`` saying why it may
    be harmless: whether it is, is the site's policy to decide, not this check's.
    """
    value = match.group("value") or match.group("urlpass")
    if value is None:  # a typed token: only documented examples and dummies are dropped
        return not _EXAMPLE.search(match.group(0))
    return (
        not _PLACEHOLDER.search(value)
        and not _VARIABLE_NAME.fullmatch(value)
        and _entropy(value) >= 3.0
    )


_VERIFY_KEY = re.compile(r"""\bverifyToken["']?\s*:\s*["']?$""")
_VERIFY_CLAIMS = frozenset({"hash", "version"})


def _hf_verify_token(line: str, match: re.Match[str]) -> bool:
    """A Hugging Face evaluation receipt rather than a credential: recorded, with ``looksLike``.

    Model cards record verified evaluation results with a ``verifyToken``: a JWT Hugging Face
    signs over the result's hash, public by design. Both must hold, so that a real token cannot
    pass by being put under that key: it is the value of ``verifyToken``, and its payload holds
    nothing but ``hash`` and ``version``.
    """
    if not _VERIFY_KEY.search(line[: match.start()]):
        return False
    payload = match.group(0).split(".")[1]
    try:
        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    except (ValueError, binascii.Error):
        return False
    return isinstance(claims, dict) and bool(claims) and set(claims) <= _VERIFY_CLAIMS


PLACEHOLDER = "placeholder or example"
RECEIPT = "Hugging Face evaluation receipt"
HEADER_ONLY = "private-key header without a key body"


def _context(ref: ArtifactRef) -> str | None:
    """Whether a hit is in a test or example (an attribute for the policy, never a filter)."""
    return TEST_CONTEXT if TEST_PATH.search(full_path(ref)) else None


def _blocks(view: ArtifactView) -> Iterator[bytes]:
    """Whole lines, in blocks of about ``_BLOCK`` bytes, every byte of the file. A line longer
    than ``_LINE_LIMIT`` is cut, and the next piece repeats the last ``_SPLIT_OVERLAP`` bytes,
    so a credential on the cut is still whole in one piece (found in both, it is recorded
    once). The repeated bytes hold no newline, so line numbers stay right."""
    carry = b""
    with view.open() as stream:
        while chunk := stream.read(_BLOCK):
            data = carry + chunk
            cut = data.rfind(b"\n") + 1
            if cut == 0 and len(data) < _LINE_LIMIT:
                carry = data
                continue
            if cut == 0:
                carry = data[-_SPLIT_OVERLAP:]
                yield data
                continue
            carry = data[cut:]
            yield data[:cut]
    if carry:
        yield carry


def _trailing(data: bytes, reversed_run: re.Pattern[bytes]) -> int:
    """Where the printable stretch that runs to the end of ``data`` begins, however short: it
    may go on in the next block. Looked at no further back than a run is carried."""
    window = data[-(_RUN_CARRY + 2) :]
    match = reversed_run.match(window[::-1])
    return len(data) - (match.end() if match else 0)


_TAIL = re.compile(rb"[\x20-\x7e\t]*")
_TAIL16 = re.compile(rb"(?:\x00[\x20-\x7e\t])*")  # UTF-16LE pairs, read backwards


def _strings(view: ArtifactView, places: list[tuple[int, str]]) -> Iterator[bytes]:
    """The printable runs of a binary file, every byte read, as lines of text: each block of
    runs is yielded with ``places`` holding each run's (byte offset, encoding), in order. A run
    that reaches a block's end is carried into the next block whole (up to ``_RUN_CARRY``; a
    longer one is cut with an overlap, like a long line)."""
    base, data = 0, b""
    with view.open() as stream:
        while True:
            block = stream.read(_BLOCK)
            data += block
            # Runs end before `emit`; the next block starts at `keep`.
            if not block:
                emit = keep = len(data)
            else:
                emit = keep = min(_trailing(data, _TAIL), _trailing(data, _TAIL16))
                if len(data) - keep > _RUN_CARRY:  # too long to carry: cut, with an overlap
                    emit, keep = len(data), len(data) - _SPLIT_OVERLAP
            runs = [(m.start(), m.group(), "ascii") for m in _RUN.finditer(data, 0, emit)]
            runs += [
                (m.start(), m.group()[::2], "utf-16le") for m in _RUN16.finditer(data, 0, emit)
            ]
            runs.sort(key=lambda r: (r[0], r[2]))
            places.clear()
            places.extend((base + start, encoding) for start, _, encoding in runs)
            if runs:
                yield b"\n".join(text for _, text, _ in runs) + b"\n"
            if not block:
                return
            base += keep
            data = data[keep:]


def _is_word(byte: int) -> bool:
    return byte == 0x5F or 0x30 <= byte <= 0x39 or 0x41 <= byte <= 0x5A or 0x61 <= byte <= 0x7A


def _widen(block: bytes, at: int, step: int, limit: int) -> int:
    """Move a window edge out to the end of the word it cuts, so ``\\b`` keeps its meaning."""
    for _ in range(64):
        if at == limit or not _is_word(block[at - 1 if step < 0 else at]):
            break
        at += step
    return at


def _candidates(block: bytes) -> list[tuple[int, int, list[tuple[int, int]]]]:
    """Each line holding a trigger literal: (start, end, windows to search), in order.

    A short line is searched whole. A long one (minified JSON, a data file on one line) is
    searched only around its triggers, so a megabyte line costs what its matches cost.
    """
    low = block.lower()  # ASCII only, so offsets are unchanged
    hits: dict[int, list[int]] = defaultdict(list)
    ends: dict[int, int] = {}
    for literal in _TRIGGERS:
        at = low.find(literal)
        while at != -1:
            if literal == b"://" and low.find(b"@", at, at + 200) == -1:
                at = low.find(literal, at + 3)  # credentials in a URL need user:pass@
                continue
            start = low.rfind(b"\n", 0, at) + 1
            end = ends.get(start)
            if end is None:
                end = low.find(b"\n", at)
                end = len(low) if end == -1 else end
                ends[start] = end
            hits[start].append(at)
            at = low.find(literal, end if end - start <= _LONG_LINE else at + len(literal))
    lines = []
    for start in sorted(hits):
        end = ends[start]
        if end - start <= _LONG_LINE:
            lines.append((start, end, [(start, end)]))
            continue
        windows: list[tuple[int, int]] = []
        for at in sorted(hits[start]):
            low_edge = _widen(block, max(start, at - _BEFORE), -1, start)
            high_edge = _widen(block, min(end, at + _AFTER), 1, end)
            if windows and low_edge <= windows[-1][1]:
                windows[-1] = (windows[-1][0], max(windows[-1][1], high_edge))
            else:
                windows.append((low_edge, high_edge))
        lines.append((start, end, windows))
    return lines


def is_text(head: bytes) -> bool:
    if not head or b"\x00" in head:
        return False
    try:
        head[: max(len(head) - 3, 1)].decode("utf-8")
    except UnicodeDecodeError:
        return False
    return True


@dataclass(frozen=True, slots=True)
class _Where:
    """Where a hit is: a line of a text file, or a byte offset in a binary file."""

    locator: str
    detail: dict[str, object]
    key: str  # the finding's discriminator after the type: the line, as before, or "@offset"


def _line_of(number: int) -> _Where:
    return _Where(f"line {number}", {"line": number}, str(number))


class SecretsHandler:
    """Runs on every artifact but an archive (whose members it runs on); never classifies one."""

    name = "secrets"
    version = "1"
    kinds: frozenset[str] = frozenset()

    def detect(self, artifact: ArtifactView) -> Detection | None:
        head = artifact.head(65536)
        if not head or (not is_text(head) and detect_format(head) is not None):
            return None  # empty, or an archive: its members are searched instead
        return Detection(UNCLASSIFIED, 0)

    def inspect(self, artifact: ArtifactView, ctx: Context) -> Inspection:
        recorder = ctx.recorder
        test_path = _context(artifact.ref)
        found = 0
        pending_key: tuple[_Where, _Kind] | None = None
        first_line = 1  # line number of the current block's first line
        text = is_text(artifact.head(65536))
        places: list[tuple[int, str]] = []  # a binary block's runs: (byte offset, encoding)
        blocks = _blocks(artifact) if text else _strings(artifact, places)

        def where(number: int) -> _Where:
            if text:
                return _line_of(number)
            offset, encoding = places[number - first_line]
            return _Where(f"byte {offset}", {"offset": offset, "encoding": encoding}, f"@{offset}")

        for block in blocks:
            if pending_key is not None:  # a key header ended the previous block
                body = block.lstrip(b"\r\n").split(b"\n", 1)[0].decode("utf-8", "replace")
                looks = None if _PEM_BODY.match(body) else HEADER_ONLY
                found += self._record(ctx, artifact, *pending_key, test_path, None, looks)
                pending_key = None
            counted, number = 0, first_line
            for start, end, windows in _candidates(block):
                number += block.count(b"\n", counted, start)
                counted = start
                header = None
                for low_edge, high_edge in windows:
                    line = block[low_edge:high_edge].decode("utf-8", "replace")
                    found, header = self._line(ctx, artifact, where(number), line, test_path, found)
                if header is not None:
                    following = block[end + 1 :].lstrip(b"\r\n").split(b"\n", 1)[0]
                    if end >= len(block) - 1:
                        pending_key = (where(number), header)
                    else:  # a key header with no key body is recorded too, marked so
                        body_follows = _PEM_BODY.match(following.decode("utf-8", "replace"))
                        looks = None if body_follows else HEADER_ONLY
                        found += self._record(
                            ctx, artifact, where(number), header, test_path, None, looks
                        )
            first_line += block.count(b"\n")
        if pending_key is not None:  # a key header on the file's last line, with nothing after
            found += self._record(ctx, artifact, *pending_key, test_path, None, HEADER_ONLY)
        if not found:
            recorder.passed("secret.detected")
        return Inspection(kind=UNCLASSIFIED)

    def _line(
        self,
        ctx: Context,
        view: ArtifactView,
        place: _Where,
        line: str,
        test_path: str | None,
        found: int,
    ) -> tuple[int, _Kind | None]:
        """Record what one line holds. Returns the new count, and a private-key header that
        stands alone on its line (its body, on the next line, decides whether it is a key)."""
        header: _Kind | None = None
        for match in _PATTERN.finditer(line):
            index = int(next(k for k, v in match.groupdict().items() if v and k[0] == "k")[1:])
            kind = _KINDS[index]
            if kind.name == "private-key":
                rest = line[match.end() :]
                if _PEM_INLINE.match(rest):
                    found += self._record(ctx, view, place, kind, test_path)
                elif rest.startswith("-----") and not rest[5:].strip(_PEM_END):
                    header = kind  # the next line says whether a key body follows
                else:  # a header among other text (a parser's constant): recorded, marked
                    found += self._record(ctx, view, place, kind, test_path, None, HEADER_ONLY)
                continue
            looks = (
                RECEIPT
                if kind.name == "jwt" and _hf_verify_token(line, match)
                else None
                if _plausible(kind, match)
                else PLACEHOLDER
            )
            found += self._record(ctx, view, place, kind, test_path, len(match[0]), looks)
        return found, header

    def _record(
        self,
        ctx: Context,
        view: ArtifactView,
        place: _Where,
        kind: _Kind,
        test_path: str | None,
        length: int | None = None,
        looks: str | None = None,
    ) -> int:
        detail: dict[str, object] = {"type": kind.name, **place.detail}
        attributes = {"type": kind.name}
        if length is not None:
            detail["length"] = length
        if test_path:  # where it is: for the policy, never a lower severity here
            detail["context"] = attributes["context"] = test_path
        if looks:  # what it looks like: for the policy, never a reason to drop it
            detail["looksLike"] = attributes["looksLike"] = looks
        if third_party(view.ref):  # a published package's own file, usually its documentation
            detail["origin"] = attributes["origin"] = THIRD_PARTY_ORIGIN
        ctx.recorder.fail(
            "secret.detected",
            Subject.of_artifact(view.ref, locator=place.locator),
            tool=TOOL,
            detail=detail,
            attributes=attributes,
            severity=kind.severity,
            discriminator=f"{kind.name}:{place.key}",
        )
        return 1
