"""NuGet package signatures (``.signature.p7s``), verified statically.

The signature is CMS SignedData whose own content says what it signs::

    Version:1

    2.16.840.1.101.3.4.2.1-Hash:<base64 digest>

The digest is of the package as it was before the signature entry was added: every byte up to
the signature's local entry, the central directory without the signature's record, and the end
of central directory record with its counts, size and offset adjusted. NuGet requires the
signature to be the last entry; anything else is reported. Checked on a real package from
nuget.org (Humanizer.Core 2.14.1): the digest computed here matches the one its author signed.

The package digest must match (an altered package is ``package.signature.invalid``) and the CMS
signature must verify to a certificate pinned for ``package.nuget``. Repository countersignatures
and timestamps are not verified; the primary signature decides. Packages are hashed streamed.
"""

import base64
import hashlib
import re
import struct
import zipfile
from dataclasses import dataclass, field

from superscrubber104.archive import ARCHIVE_ERRORS
from superscrubber104.core.interfaces import ArtifactView, Context
from superscrubber104.core.model import Result, Subject, ToolRef, TrustLevel, Verification
from superscrubber104.formats import cms
from superscrubber104.trust import record_time_gaps, x509_certificates

_SIGNATURE = ".signature.p7s"
_HASHES = {
    "2.16.840.1.101.3.4.2.1": "sha256",
    "2.16.840.1.101.3.4.2.2": "sha384",
    "2.16.840.1.101.3.4.2.3": "sha512",
}
_HASH_LINE = re.compile(r"^([0-9.]+)-Hash:([A-Za-z0-9+/=]+)$", re.M)
_EOCD = b"PK\x05\x06"
_SEARCH = 22 + 0xFFFF  # the end record and the longest comment


class PackageHashError(ValueError):
    """The package breaks NuGet's signing rules: its signature cannot cover it as signed."""


class UnreadablePackage(PackageHashError):
    """The package cannot be read for hashing here (ZIP64, a damaged directory): a gap."""


@dataclass
class Outcome:
    signer: str | None = None
    anchor: str | None = None
    problems: list[str] = field(default_factory=list)
    untrusted: str | None = None
    gaps: list[str] = field(default_factory=list)
    details: dict[str, object] = field(default_factory=dict)
    countersignatures: list[cms.Result] = field(default_factory=list)
    repository_pinned: bool = False


def package_digest(view: ArtifactView, algorithm: str) -> bytes:
    """The digest of the package without its signature entry, as NuGet signs it, streamed."""
    size = view.size
    with view.open() as stream:
        stream.seek(max(0, size - _SEARCH))
        tail = stream.read()
        at = tail.rfind(_EOCD)
        if at < 0 or len(tail) - at < 22:
            raise UnreadablePackage("no end of central directory record")
        eocd = tail[at:]
        (_, disk, cd_disk, on_disk, total, cd_size, cd_offset, comment_len) = struct.unpack(
            "<IHHHHIIH", eocd[:22]
        )
        if 0xFFFF in (on_disk, total) or 0xFFFFFFFF in (cd_size, cd_offset):
            raise UnreadablePackage("ZIP64 packages are not read")
        stream.seek(cd_offset)
        directory = stream.read(cd_size)
        records: list[tuple[bytes, int, bytes]] = []
        pos = 0
        while pos < len(directory):
            if directory[pos : pos + 4] != b"PK\x01\x02":
                raise UnreadablePackage("malformed central directory")
            name_len, extra_len, comment = struct.unpack("<HHH", directory[pos + 28 : pos + 34])
            local = struct.unpack("<I", directory[pos + 42 : pos + 46])[0]
            end = pos + 46 + name_len + extra_len + comment
            records.append((directory[pos + 46 : pos + 46 + name_len], local, directory[pos:end]))
            pos = end
        signature = [r for r in records if r[0] == _SIGNATURE.encode()]
        if len(signature) != 1:
            raise PackageHashError("the package does not hold exactly one signature entry")
        _, sig_local, sig_record = signature[0]
        if any(local > sig_local for _, local, _ in records):
            raise PackageHashError("the signature entry is not the last entry of the package")
        h = hashlib.new(algorithm)
        stream.seek(0)
        left = sig_local
        while left > 0:
            block = stream.read(min(1 << 20, left))
            if not block:
                raise PackageHashError("the package ends before its signature entry")
            h.update(block)
            left -= len(block)
    h.update(b"".join(r[2] for r in records if r[0] != _SIGNATURE.encode()))
    h.update(
        struct.pack(
            "<IHHHHIIH",
            0x06054B50,
            disk,
            cd_disk,
            on_disk - 1,
            total - 1,
            cd_size - len(sig_record),
            sig_local,  # the directory now starts where the signature entry did
            comment_len,
        )
    )
    h.update(eocd[22 : 22 + comment_len])
    return h.digest()


def verify_package(view: ArtifactView, ctx: Context) -> Outcome:
    outcome = Outcome()
    with view.open() as stream, zipfile.ZipFile(stream) as archive:
        p7s = archive.read(_SIGNATURE)
    try:
        signed = cms.parse(p7s)
    except (cms.CMSError, IndexError, ValueError) as exc:
        outcome.gaps.append(f"unreadable signature: {exc}")
        return outcome
    content = (signed.content or b"").decode("utf-8", "replace")
    listed = _HASH_LINE.findall(content)
    if not content.startswith("Version:1") or not listed:
        outcome.gaps.append("the signature content is not a NuGet package hash")
        return outcome
    oid, encoded = listed[0]
    algorithm = _HASHES.get(oid)
    if algorithm is None:
        outcome.gaps.append(f"unsupported package hash algorithm {oid}")
        return outcome
    try:
        actual = package_digest(view, algorithm)
    except UnreadablePackage as exc:
        outcome.gaps.append(str(exc))
        return outcome
    except PackageHashError as exc:
        outcome.problems.append(str(exc))
        return outcome
    if base64.b64decode(encoded) != actual:
        outcome.problems.append("the package does not match the digest its signature covers")
        return outcome
    stamps = x509_certificates(ctx, "timestamp")
    result = cms.verify(p7s, None, x509_certificates(ctx, "package.nuget"), stamps)
    outcome.details = result.details
    repository = x509_certificates(ctx, "package.nuget.repository")
    outcome.repository_pinned = bool(repository)
    for counter in cms.countersignatures(p7s, repository, stamps):
        outcome.countersignatures.append(counter)
    if result.unreadable:
        outcome.gaps.append(str(result.reason))
    elif not result.signature_valid:
        outcome.problems.append(str(result.reason))
    else:
        outcome.signer = result.signer
        if result.valid:
            outcome.anchor = result.anchor
        else:
            outcome.untrusted = result.reason
    return outcome


def record(view: ArtifactView, ctx: Context, tool: ToolRef) -> tuple[Verification, ...]:
    subject = Subject.of_artifact(view.ref)
    try:
        outcome = verify_package(view, ctx)
    except (*ARCHIVE_ERRORS, KeyError) as exc:
        outcome = Outcome(gaps=[f"the package could not be read: {exc}"])
    for gap in outcome.gaps:
        ctx.recorder.not_assessed(
            ("package.signature.invalid", "package.signature.untrusted"),
            subject,
            tool=tool,
            reason=gap[:300],
        )
    if outcome.problems:
        ctx.recorder.fail(
            "package.signature.invalid",
            subject,
            tool=tool,
            detail={"format": "nuget", "problems": outcome.problems, "signer": outcome.signer},
        )
        return ()
    if outcome.signer is None:
        return ()
    checks = list(_countersigned(outcome, subject, ctx, tool))
    if any(c is None for c in checks):  # an altered countersignature: recorded as invalid
        return ()
    ctx.recorder.passed("package.signature.invalid")
    record_time_gaps(ctx, subject, tool, outcome.details)
    if outcome.anchor is None:
        ctx.recorder.fail(
            "package.signature.untrusted",
            subject,
            tool=tool,
            detail={"format": "nuget", "signer": outcome.signer, "reason": outcome.untrusted},
        )
        return ()
    ctx.recorder.passed("package.signature.untrusted")
    return (
        Verification(
            "nuget-signature",
            TrustLevel.SIGNATURE,
            Result.PASS,
            signer=outcome.signer,
            anchor=outcome.anchor,
        ),
        *(c for c in checks if c is not None),
    )


def _countersigned(
    outcome: Outcome, subject: Subject, ctx: Context, tool: ToolRef
) -> list[Verification | None]:
    """The repository countersignatures: each verified over the author's signature. None marks
    one that was altered (recorded as invalid); gaps and untrusted ones are recorded too."""
    out: list[Verification | None] = []
    for counter in outcome.countersignatures:
        if counter.unreadable:
            ctx.recorder.not_assessed(
                ("package.signature.invalid",), subject, tool=tool, reason=str(counter.reason)
            )
        elif not counter.signature_valid:
            ctx.recorder.fail(
                "package.signature.invalid",
                subject,
                tool=tool,
                detail={"format": "nuget", "countersignature": counter.reason},
            )
            out.append(None)
        elif not counter.valid and not outcome.repository_pinned:
            ctx.recorder.not_assessed(
                ("package.signature.untrusted",),
                subject,
                tool=tool,
                reason="the repository countersignature holds, but no certificate is pinned for "
                "package.nuget.repository",
            )
        elif not counter.valid:
            ctx.recorder.fail(
                "package.signature.untrusted",
                subject,
                tool=tool,
                detail={
                    "format": "nuget",
                    "countersigner": counter.signer,
                    "reason": counter.reason,
                },
            )
        else:
            record_time_gaps(ctx, subject, tool, counter.details)
            out.append(
                Verification(
                    "nuget-repository-signature",
                    TrustLevel.SIGNATURE,
                    Result.PASS,
                    signer=counter.signer,
                    anchor=counter.anchor,
                )
            )
    return out
