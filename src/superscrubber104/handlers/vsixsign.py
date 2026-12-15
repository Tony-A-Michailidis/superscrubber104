"""VS Code Marketplace signatures for ``.vsix`` packages, verified statically.

The Marketplace signs every extension it serves and publishes the signature as a separate asset,
a zip (``<extension>.sigzip``) holding ``.signature.manifest`` and ``.signature.p7s``. The
manifest is JSON: the package's size and SHA-256, and each entry's (keyed by its base64 name).
The CMS signature covers the manifest. A delivery carries the ``.sigzip`` beside the ``.vsix``.

Checked here: the CMS signature over the manifest, to a certificate pinned for ``ide.vsix``; the
package's size and digest against the manifest; every entry against the manifest. When the
manifest gives no digest for the whole package, only the entries it lists and that match are
signed: any other entry (or a name held twice) is reported as not covered, and the package gets no
signature verification. Checked on a
real extension from the Marketplace (redhat.vscode-yaml 1.15.0, signed by Microsoft's Visual
Studio Marketplace certificate): it verifies, and its signer sent the signed attributes unsorted,
which the CMS reader handles.
"""

import base64
import binascii
import hashlib
import io
import json
import zipfile
from dataclasses import dataclass, field

from superscrubber104.archive import ARCHIVE_ERRORS, capped
from superscrubber104.core.interfaces import ArtifactView, Context
from superscrubber104.core.model import Result, Subject, ToolRef, TrustLevel, Verification
from superscrubber104.formats import cms
from superscrubber104.handlers.common import name_of, read_bytes
from superscrubber104.trust import record_time_gaps, x509_certificates

_SIGZIP_LIMIT = 16 << 20
_ENTRY_LIMIT = 1 << 30


@dataclass
class Outcome:
    signer: str | None = None
    anchor: str | None = None
    problems: list[str] = field(default_factory=list)
    untrusted: str | None = None
    gaps: list[str] = field(default_factory=list)
    missing: str | None = None
    uncovered: list[str] = field(default_factory=list)  # entries no signature covers
    details: dict[str, object] = field(default_factory=dict)


def _sigzip(view: ArtifactView) -> ArtifactView | None:
    name = name_of(view.ref)
    stem = name[: -len(".vsix")] if name.lower().endswith(".vsix") else name
    for candidate in (f"{stem}.sigzip", f"{name}.sigzip"):
        if (found := view.resolve(candidate)) is not None:
            return found
    return None


def verify_vsix(view: ArtifactView, ctx: Context) -> Outcome:
    outcome = Outcome()
    if view.ref.member:
        outcome.gaps.append("a .vsix inside an archive: its .sigzip beside it cannot be resolved")
        return outcome
    sigzip = _sigzip(view)
    if sigzip is None:
        outcome.missing = "no Marketplace signature (.sigzip) is delivered beside it"
        return outcome
    try:
        with zipfile.ZipFile(io.BytesIO(read_bytes(sigzip, _SIGZIP_LIMIT))) as signature:
            manifest = signature.read(".signature.manifest")
            p7s = signature.read(".signature.p7s")
        listed = json.loads(manifest)
        package = listed["package"]
        entries = listed["entries"]
    except (*ARCHIVE_ERRORS, KeyError, TypeError) as exc:
        outcome.gaps.append(f"the .sigzip could not be read: {exc}"[:300])
        return outcome
    if not isinstance(package, dict) or not isinstance(entries, dict):
        outcome.gaps.append("the .sigzip's manifest is not in the expected form")
        return outcome
    result = cms.verify(
        p7s, manifest, x509_certificates(ctx, "ide.vsix"), x509_certificates(ctx, "timestamp")
    )
    outcome.details = result.details
    if result.unreadable:
        outcome.gaps.append(str(result.reason))
        return outcome
    if not result.signature_valid:
        outcome.problems.append(f"the signature over the manifest: {result.reason}")
        return outcome
    outcome.signer = result.signer
    if result.valid:
        outcome.anchor = result.anchor
    else:
        outcome.untrusted = result.reason
    try:
        expected = base64.b64decode(package["digests"]["sha256"], validate=True).hex()
    except (KeyError, TypeError, binascii.Error):
        expected = None
    size = package.get("size")
    if (isinstance(size, int) and size != view.size) or (expected and view.sha256 != expected):
        outcome.problems.append("the package does not match the manifest its signature covers")
    whole = expected is not None  # matched (or a problem above): every byte is what was signed
    if not whole:
        outcome.gaps.append(
            "the manifest gives no SHA-256 for the package: only the entries it lists are signed"
        )
    covered: set[str] = set()
    with view.open() as stream, zipfile.ZipFile(stream) as archive:
        all_names = archive.namelist()
        names = set(all_names)
        for key, entry in entries.items():
            try:
                name = base64.b64decode(key, validate=True).decode("utf-8")
                digest = base64.b64decode(entry["digests"]["sha256"], validate=True)
            except (binascii.Error, UnicodeDecodeError, KeyError, TypeError):
                outcome.gaps.append("a manifest entry could not be read")
                continue
            if name not in names:
                outcome.problems.append(f"{name} is listed in the manifest but missing")
                continue
            h = hashlib.sha256()
            with archive.open(name) as member:
                bounded = capped(member, _ENTRY_LIMIT)
                while chunk := bounded.read(1 << 20):
                    h.update(chunk)
            if h.digest() != digest:
                outcome.problems.append(f"{name} does not match its signed digest")
            else:
                covered.add(name)
    if not whole:
        seen: set[str] = set()
        for name in all_names:
            twice = name in seen
            seen.add(name)
            if not name.endswith("/") and (twice or name not in covered):
                outcome.uncovered.append(name)
    return outcome


def record(view: ArtifactView, ctx: Context, tool: ToolRef) -> tuple[Verification, ...]:
    subject = Subject.of_artifact(view.ref)
    try:
        outcome = verify_vsix(view, ctx)
    except (*ARCHIVE_ERRORS, KeyError) as exc:
        outcome = Outcome(gaps=[f"the extension could not be read: {exc}"[:300]])
    for gap in outcome.gaps:
        ctx.recorder.not_assessed(
            ("package.signature.invalid", "package.signature.untrusted"),
            subject,
            tool=tool,
            reason=gap[:300],
        )
    if outcome.missing:
        ctx.recorder.fail(
            "package.signature.missing",
            subject,
            tool=tool,
            detail={"format": "vsix", "what": outcome.missing},
        )
        return ()
    if outcome.problems:
        ctx.recorder.fail(
            "package.signature.invalid",
            subject,
            tool=tool,
            detail={"format": "vsix", "problems": outcome.problems[:20], "signer": outcome.signer},
        )
        return ()
    if outcome.signer is None:
        return ()
    ctx.recorder.passed("package.signature.invalid")
    record_time_gaps(ctx, subject, tool, outcome.details)
    if outcome.uncovered:  # content the signature does not cover is not signed content
        ctx.recorder.fail(
            "package.signature.missing",
            subject,
            tool=tool,
            detail={
                "format": "vsix",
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
            detail={"format": "vsix", "signer": outcome.signer, "reason": outcome.untrusted},
        )
        return ()
    ctx.recorder.passed("package.signature.untrusted")
    if outcome.uncovered:
        return ()
    return (
        Verification(
            "vsix-signature",
            TrustLevel.SIGNATURE,
            Result.PASS,
            signer=outcome.signer,
            anchor=outcome.anchor,
        ),
    )
