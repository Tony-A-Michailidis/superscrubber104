"""Jar signatures, verified statically: the signature block, the signature file, the manifest
and every entry.

A signed jar holds ``META-INF/X.SF`` (digests of the manifest and its sections), a CMS signature
over it (``META-INF/X.RSA``, ``.DSA`` or ``.EC``) and ``META-INF/MANIFEST.MF`` (a digest of every
entry). A signature earns trust only for what it covers: the CMS signature must verify against a
certificate pinned for ``package.jar``, the signature file's digest of the manifest must match,
and every entry's digest must match the manifest. An entry the manifest does not list is not
covered by the signature at all, and is reported, never assumed signed.
"""

import base64
import hashlib
import re
import zipfile
from dataclasses import dataclass, field

from superscrubber104.archive import ARCHIVE_ERRORS, capped
from superscrubber104.core.interfaces import ArtifactView, Context
from superscrubber104.core.model import Result, Subject, ToolRef, TrustLevel, Verification
from superscrubber104.formats import cms
from superscrubber104.trust import record_time_gaps, x509_certificates

_BLOCK = re.compile(r"^META-INF/([^/]+)\.(RSA|DSA|EC)$", re.IGNORECASE)
_SIGNATURE_FILES = re.compile(r"^META-INF/(?:[^/]+\.(?:SF|RSA|DSA|EC)|SIG-[^/]*)$", re.IGNORECASE)
_ALGORITHMS = {"SHA-256": "sha256", "SHA-384": "sha384", "SHA-512": "sha512", "SHA1": "sha1",
               "SHA-1": "sha1"}  # fmt: skip
_ENTRY_LIMIT = 1 << 30  # bytes of one entry hashed; past it, a recorded gap


@dataclass
class Outcome:
    signer: str | None = None
    anchor: str | None = None
    problems: list[str] = field(default_factory=list)  # tampering: the signature does not hold
    untrusted: str | None = None  # it verifies, but no pinned certificate vouches for it
    uncovered: list[str] = field(default_factory=list)  # entries no signature covers
    gaps: list[str] = field(default_factory=list)  # what could not be checked
    details: dict[str, object] = field(default_factory=dict)  # times, from the CMS check


def _sections(text: bytes) -> tuple[dict[str, str], list[tuple[str, bytes, dict[str, str]]]]:
    """(main attributes, [(Name, raw bytes as signed, attributes)]) of a manifest or SF file.

    A section's raw bytes are its lines and the blank line that ends it, line endings as they
    are: that is what a signature file's per-section digests cover.
    """
    raw_sections: list[bytes] = []
    current = b""
    for line in text.splitlines(keepends=True):
        current += line
        if line in (b"\n", b"\r\n"):
            raw_sections.append(current)
            current = b""
    if current.strip():
        raw_sections.append(current)
    main: dict[str, str] = {}
    entries: list[tuple[str, bytes, dict[str, str]]] = []
    for index, raw in enumerate(raw_sections):
        attributes: dict[str, str] = {}
        key = None
        for text_line in raw.decode("utf-8", "replace").splitlines():
            if text_line.startswith(" ") and key:
                attributes[key] += text_line[1:]
            elif ":" in text_line:
                key, value = text_line.split(":", 1)
                attributes[key] = value.strip()
        if index == 0 and "Name" not in attributes:
            main = attributes
        elif "Name" in attributes:
            entries.append((attributes["Name"], raw, attributes))
    return main, entries


def _digests(attributes: dict[str, str], suffix: str) -> list[tuple[str, bytes]]:
    out = []
    for key, value in attributes.items():
        if key.endswith(suffix):
            algorithm = _ALGORITHMS.get(key[: -len(suffix)].upper())
            if algorithm:
                try:
                    out.append((algorithm, base64.b64decode(value, validate=True)))
                except ValueError:
                    continue
    return out


def verify_jar(view: ArtifactView, ctx: Context) -> Outcome:
    outcome = Outcome()
    anchors = x509_certificates(ctx, "package.jar")
    stamps = x509_certificates(ctx, "timestamp")
    with view.open() as stream, zipfile.ZipFile(stream) as archive:
        names = archive.namelist()
        blocks = [(m[1], n) for n in names if (m := _BLOCK.match(n))]
        if "META-INF/MANIFEST.MF" not in names:
            outcome.problems.append("the jar is signed but has no META-INF/MANIFEST.MF")
            return outcome
        manifest = archive.read("META-INF/MANIFEST.MF")
        _, entries = _sections(manifest)
        verified_any = False
        for base, block in blocks:
            sf_name = next((n for n in names if n.upper() == f"META-INF/{base.upper()}.SF"), None)
            if sf_name is None:
                outcome.problems.append(f"{block} has no signature file")
                continue
            sf = archive.read(sf_name)
            result = cms.verify(archive.read(block), sf, anchors, stamps)
            outcome.details.update(result.details)
            if result.unreadable:  # a parser's failure is a gap, never a verdict of tampering
                outcome.gaps.append(f"{block}: {result.reason}")
                continue
            if not result.signature_valid:  # altered: it does not hold
                outcome.problems.append(f"{block}: {result.reason}")
                continue
            outcome.signer = outcome.signer or result.signer
            if result.valid:
                outcome.signer, outcome.anchor = result.signer, result.anchor
            else:  # it holds, but no pinned certificate vouches for it
                outcome.untrusted = result.reason
            verified_any = True
            main, sf_sections = _sections(sf)
            whole = _digests(main, "-Digest-Manifest")
            if whole:
                if not any(hashlib.new(a, manifest).digest() == d for a, d in whole):
                    outcome.problems.append(f"{sf_name}: the manifest does not match its digest")
            else:  # no whole-manifest digest: every manifest section must match the SF's
                by_name = {n: raw for n, raw, _ in entries}
                for name, _, attributes in sf_sections:
                    raw = by_name.get(name)
                    signed = _digests(attributes, "-Digest")
                    if raw is None or not any(hashlib.new(a, raw).digest() == d for a, d in signed):
                        outcome.problems.append(
                            f"{sf_name}: manifest section {name} does not match"
                        )
        if not verified_any:
            return outcome
        in_manifest = {name: attributes for name, _, attributes in entries}
        for name, attributes in in_manifest.items():
            digests = _digests(attributes, "-Digest")
            if not digests:
                continue
            if name not in names:
                outcome.problems.append(f"{name} is listed in the manifest but missing")
                continue
            info = archive.getinfo(name)
            if info.file_size > _ENTRY_LIMIT:
                outcome.gaps.append(f"{name} is too large to hash ({info.file_size} bytes)")
                continue
            algorithm, expected = digests[0]
            h = hashlib.new(algorithm)
            with archive.open(info) as member:
                bounded = capped(member, _ENTRY_LIMIT)  # its declared size is not trusted
                while chunk := bounded.read(1 << 20):
                    h.update(chunk)
            if h.digest() != expected:
                outcome.problems.append(f"{name} does not match its signed digest")
        for name in names:
            if name.endswith("/") or name == "META-INF/MANIFEST.MF" or _SIGNATURE_FILES.match(name):
                continue
            if name not in in_manifest:
                outcome.uncovered.append(name)
    return outcome


def record(view: ArtifactView, ctx: Context, tool: ToolRef) -> tuple[Verification, ...]:
    """Verify a signed jar and record what was found; the verification, if it holds."""
    subject = Subject.of_artifact(view.ref)
    try:
        outcome = verify_jar(view, ctx)
    except (*ARCHIVE_ERRORS, KeyError) as exc:
        ctx.recorder.not_assessed(
            ("package.signature.invalid", "package.signature.untrusted"),
            subject,
            tool=tool,
            reason=f"the jar signature could not be checked: {exc}"[:300],
        )
        return ()
    for gap in outcome.gaps:
        ctx.recorder.not_assessed(
            ("package.signature.invalid",), subject, tool=tool, reason=gap[:300]
        )
    if outcome.signer is None and not outcome.problems:  # nothing could be read: gaps only
        if not outcome.gaps:
            ctx.recorder.not_assessed(
                ("package.signature.invalid", "package.signature.untrusted"),
                subject,
                tool=tool,
                reason="the jar's signature could not be read",
            )
        return ()
    if outcome.problems:
        ctx.recorder.fail(
            "package.signature.invalid",
            subject,
            tool=tool,
            detail={"format": "jar", "problems": outcome.problems[:20], "signer": outcome.signer},
        )
        return ()
    ctx.recorder.passed("package.signature.invalid")
    record_time_gaps(ctx, subject, tool, outcome.details)
    if outcome.uncovered:  # content the signature does not cover is not signed content
        ctx.recorder.fail(
            "package.signature.missing",
            subject,
            tool=tool,
            detail={
                "format": "jar",
                "what": "entries the signature does not cover",
                "count": len(outcome.uncovered),
                "entries": outcome.uncovered[:50],
            },
        )
    if outcome.anchor is None:
        ctx.recorder.fail(
            "package.signature.untrusted",
            subject,
            tool=tool,
            detail={"format": "jar", "signer": outcome.signer, "reason": outcome.untrusted},
        )
        return ()
    ctx.recorder.passed("package.signature.untrusted")
    if outcome.uncovered:
        return ()
    return (
        Verification(
            "jar-signature",
            TrustLevel.SIGNATURE,
            Result.PASS,
            signer=outcome.signer,
            anchor=outcome.anchor,
        ),
    )
