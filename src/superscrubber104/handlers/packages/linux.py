"""RPM and Debian package files, and RPM databases.

* **RPM files**: identity, licence, vendor, scriptlets; the header's SHA-256 and the payload digest
  are checked (a mismatch means the package was altered, and is final); the vendor's OpenPGP header
  signature is verified against the keys the policy pins for ``package.rpm``. A verified signature
  is recorded as a ``signature``-level verification on the file.
* **Debian files**: identity, dependencies and maintainer scripts from the control archive. A
  ``.deb`` carries no signature of its own: its authenticity comes from the repository's signed
  ``Release`` and ``Packages`` (doc 27), checked by the mirror assembler.
* **RPM databases** (``rpmdb.sqlite``) inside images and root filesystems: every installed package,
  read from memory, read-only, for the SBOM and vulnerability matching. rpm keeps the database in
  WAL mode, which an in-memory copy cannot open; the copy is switched to rollback mode (header
  bytes 18 and 19), which changes nothing it holds. A write-ahead log beside it
  (``rpmdb.sqlite-wal``) that is not empty holds transactions not yet copied into the database:
  then both are copied into a private temporary folder and SQLite applies the log there.
"""

import itertools
import re
import sqlite3
import tempfile
from collections.abc import Sequence
from pathlib import Path
from urllib.parse import quote

from superscrubber104 import __version__
from superscrubber104.archive import ARCHIVE_ERRORS
from superscrubber104.core.interfaces import ArtifactView, Context, Detection, Inspection
from superscrubber104.core.model import (
    Artifact,
    ArtifactRef,
    Component,
    ComponentType,
    LicenseRef,
    Subject,
    ToolRef,
    Verification,
)
from superscrubber104.formats import openpgp
from superscrubber104.formats.deb import DebError, deb_vercmp, read_deb
from superscrubber104.formats.rpm import (
    Package,
    RPMError,
    compare_evr,
    identity,
    read_header_blob,
    read_package,
)
from superscrubber104.handlers.common import TooLarge, full_path, name_of, read_bytes, unreadable
from superscrubber104.trust import signature_verification, verify_gpg

TOOL = ToolRef("superscrubber104.linux-packages", __version__)
_DEB_NAME = re.compile(
    r"^(?P<name>[a-z0-9][a-z0-9.+-]*)_(?P<version>[^_]+)_(?P<arch>[a-z0-9-]+)\.deb$"
)
RPMDB_LIMIT = 256 << 20


def rpm_purl(name: str, evr: str, arch: str, vendor: str | None, epoch: int | None) -> str:
    namespace = re.sub(r"[^a-z0-9]+", "", (vendor or "rpm").lower().split()[0]) or "rpm"
    qualifiers = [f"arch={arch}"] if arch else []
    if epoch:
        qualifiers.append(f"epoch={epoch}")
    version = evr.split(":", 1)[-1]
    return f"pkg:rpm/{namespace}/{quote(name)}@{quote(version, safe='')}" + (
        "?" + "&".join(qualifiers) if qualifiers else ""
    )


def deb_purl(name: str, version: str, arch: str, vendor: str = "debian") -> str:
    return f"pkg:deb/{vendor}/{quote(name)}@{quote(version, safe='')}" + (
        f"?arch={arch}" if arch else ""
    )


_RPM_RULES = (
    "package.digest-mismatch",
    "package.signature.invalid",
    "package.signature.untrusted",
    "package.signature.missing",
)


def _rpm_signature(
    view: ArtifactView, package: Package, ctx: Context
) -> tuple[openpgp.Result | None, str | None, bool]:
    """(result, anchor, whether the verified signature covers the payload too).

    A header signature covers the payload only through the payload digest the header records,
    and only if that digest was checked. Signatures over header and payload together (older
    packages) are verified over both. ``None``: the package is not signed at all.
    """
    if not package.header_signatures and not package.package_signatures:
        return None, None, False
    best: tuple[openpgp.Result, str | None, bool] = (
        openpgp.Result(False, reason="no readable signature"),
        None,
        False,
    )

    def consider(result: openpgp.Result, anchor: str | None, whole: bool) -> bool:
        nonlocal best
        better = (result.valid, whole, result.key is not None) > (
            best[0].valid,
            best[2],
            best[0].key is not None,
        )
        if better:
            best = (result, anchor, whole)
        return result.valid and whole

    for blob, whole in (
        *((b, package.payload_checked) for b in package.header_signatures),
        *((b, True) for b in package.package_signatures),
    ):
        try:
            signatures = openpgp.load_signatures(blob)
        except openpgp.OpenPGPError as exc:
            consider(openpgp.Result(False, reason=f"unreadable signature: {exc}"), None, False)
            continue
        if signatures.unread:
            unreadable(
                ctx, view, TOOL, ("package.signature.",), openpgp.unread_reason(signatures.unread)
            )
        for signature in signatures:
            if blob in package.header_signatures:
                result, anchor = verify_gpg(ctx, "package.rpm", signature, [package.header])
            else:
                with view.open() as stream:
                    stream.seek(package.payload_offset)
                    payload = iter(lambda s=stream: s.read(1 << 20), b"")  # type: ignore[misc]
                    chunks = itertools.chain([package.header], payload)
                    result, anchor = verify_gpg(ctx, "package.rpm", signature, chunks)
            if consider(result, anchor, whole):
                return best
    return best


def _rpm(view: ArtifactView, ctx: Context) -> Inspection:
    subject = Subject.of_artifact(view.ref)
    try:
        with view.open() as stream:
            package = read_package(stream)
    except (RPMError, OSError, ValueError, IndexError) as exc:
        # Unreadable is not the same as altered: nothing could be checked, and that is said.
        ctx.recorder.not_assessed(
            _RPM_RULES, subject, tool=TOOL, reason=f"the package could not be read: {exc}"
        )
        return Inspection(kind="package.rpm", metadata={"rpm": {"error": str(exc)[:300]}})
    if package.problems:
        ctx.recorder.fail(
            "package.digest-mismatch", subject, tool=TOOL, detail={"problems": package.problems}
        )
    elif package.header_sha256 or package.payload_checked:
        ctx.recorder.passed("package.digest-mismatch")
    verifications: dict[ArtifactRef, tuple[Verification, ...]] = {}
    result, anchor, whole = _rpm_signature(view, package, ctx)
    signer = result.signature.issuer if result and result.signature else None
    if result is None:
        ctx.recorder.fail("package.signature.missing", subject, tool=TOOL, detail={"format": "rpm"})
    else:
        ctx.recorder.passed("package.signature.missing")
        if result.valid:
            ctx.recorder.passed("package.signature.invalid")
            ctx.recorder.passed("package.signature.untrusted")
            if whole and not package.problems:
                verifications[view.ref] = (signature_verification(result, anchor),)
            elif not whole:
                ctx.recorder.not_assessed(
                    ("package.digest-mismatch",),
                    subject,
                    tool=TOOL,
                    reason="the header is signed, but it records no payload digest that could be "
                    "checked: the signature does not cover the payload",
                )
        elif result.key is not None:
            ctx.recorder.fail(
                "package.signature.invalid",
                subject,
                tool=TOOL,
                detail={"reason": result.reason, "key": result.key.fingerprint},
            )
        else:
            ctx.recorder.fail(
                "package.signature.untrusted",
                subject,
                tool=TOOL,
                detail={"reason": result.reason, "issuer": signer},
            )
    if package.scriptlets:
        ctx.recorder.fail(
            "package.maintainer-scripts", subject, tool=TOOL, detail={"scripts": package.scriptlets}
        )
    purl = rpm_purl(package.name, package.evr, package.arch, package.vendor, package.epoch)
    component = Component(
        bom_ref=f"{purl}#{view.sha256 or full_path(view.ref)}"[:300],
        type=ComponentType.LIBRARY,
        name=package.name,
        version=package.evr,
        purl=purl,
        licenses=(LicenseRef(name=package.licence),) if package.licence else (),
        supplier=package.vendor,
        hashes={"sha256": view.sha256} if view.sha256 else {},
        evidence=(view.ref,),
    )
    summary = {
        "name": package.name,
        "evr": package.evr,
        "arch": package.arch,
        "vendor": package.vendor,
        "sourceRpm": package.source_rpm,
        "scriptlets": package.scriptlets,
        "signedBy": signer,
        "signatureCoversPayload": whole if result is not None else None,
    }
    return Inspection(
        kind="package.rpm",
        metadata={"rpm": summary},
        components=(component,),
        verifications=verifications,
    )


def _deb(view: ArtifactView, ctx: Context) -> Inspection:
    note = None
    try:
        with view.open() as stream:
            package = read_deb(stream)
        name, version, arch = package.name, package.version, package.arch
        fields: dict[str, str] = {
            k: package.fields[k]
            for k in ("Depends", "Pre-Depends", "Provides", "Source")
            if k in package.fields
        }
        scripts: list[str] | None = package.scripts
    except (DebError, OSError, ValueError) as exc:
        match = _DEB_NAME.match(name_of(view.ref))
        name, version, arch = (
            (match["name"], match["version"].replace("%3a", ":"), match["arch"])
            if match
            else ("", "", "")
        )
        fields, scripts, note = {}, None, str(exc)
    if scripts is None:
        ctx.recorder.not_assessed(
            ("package.maintainer-scripts",),
            Subject.of_artifact(view.ref),
            tool=TOOL,
            reason=f"control archive not read: {note}",
        )
    vendor = "ubuntu" if "ubuntu" in version.lower() else "debian"
    purl = deb_purl(name, version, arch, vendor) if name else None
    components: tuple[Component, ...] = ()
    if purl:
        components = (
            Component(
                bom_ref=f"{purl}#{view.sha256 or full_path(view.ref)}"[:300],
                type=ComponentType.LIBRARY,
                name=name,
                version=version,
                purl=purl,
                hashes={"sha256": view.sha256} if view.sha256 else {},
                evidence=(view.ref,),
            ),
        )
    if scripts:
        ctx.recorder.fail(
            "package.maintainer-scripts",
            Subject.of_artifact(view.ref),
            tool=TOOL,
            detail={"scripts": scripts},
        )
    summary: dict[str, object] = {
        "name": name,
        "version": version,
        "arch": arch,
        "scripts": scripts,
        **fields,
    }
    if note:
        summary["note"] = note
    return Inspection(kind="package.deb", metadata={"deb": summary}, components=components)


def rpmdb_query(con: sqlite3.Connection) -> list[tuple[bytes]]:
    """Every package header blob, read-only, untrusted schema off; closes the connection."""
    try:
        con.execute("PRAGMA trusted_schema = OFF")
        con.execute("PRAGMA query_only = ON")
        return con.execute("SELECT blob FROM Packages").fetchall()
    finally:
        con.close()


def rpmdb_blobs(data: bytes, wal: bytes | None) -> list[tuple[bytes]]:
    """Every package header blob of an ``rpmdb.sqlite``, with the write-ahead log beside it
    applied when it holds anything. Raises ``sqlite3.DatabaseError`` for what SQLite refuses."""
    if wal:  # transactions not yet copied in: SQLite applies them, in a folder of our own
        with tempfile.TemporaryDirectory(prefix="superscrubber104-rpmdb-") as folder:
            Path(folder, "rpmdb.sqlite").write_bytes(data)
            Path(folder, "rpmdb.sqlite-wal").write_bytes(wal)
            return rpmdb_query(sqlite3.connect(Path(folder, "rpmdb.sqlite")))
    if len(data) > 19 and data[18] == 2 and data[19] == 2:  # WAL mode: read as rollback
        data = data[:18] + b"\x01\x01" + data[20:]
    con = sqlite3.connect(":memory:")
    con.deserialize(data)
    return rpmdb_query(con)


def _rpmdb(view: ArtifactView, ctx: Context) -> Inspection:
    subject = Subject.of_artifact(view.ref)
    try:
        data = read_bytes(view, RPMDB_LIMIT)
        beside = view.nearby("rpmdb.sqlite-wal")
        wal = read_bytes(beside, RPMDB_LIMIT) if beside is not None and beside.size else None
        rows = rpmdb_blobs(data, wal)
    except (TooLarge, sqlite3.DatabaseError, OSError, ValueError, *ARCHIVE_ERRORS) as exc:
        ctx.recorder.not_assessed(
            ("inventory.artifact.unclassified",),
            subject,
            tool=TOOL,
            reason=f"the RPM database could not be read; its packages are not in the SBOM: {exc}",
        )
        return Inspection(kind="os.rpmdb", metadata={"osPackages": {"parsed": False}})
    components = []
    unreadable = 0
    for (blob,) in rows:
        try:
            tags = read_header_blob(bytes(blob))
        except (RPMError, ValueError, IndexError):
            unreadable += 1
            continue
        name, vr, arch, epoch = identity(tags)
        if not name or name == "gpg-pubkey":
            continue
        vendor = tags.get(1011)
        evr = f"{epoch}:{vr}" if epoch else vr
        purl = rpm_purl(name, evr, arch, vendor if isinstance(vendor, str) else None, epoch)
        components.append(
            Component(
                bom_ref=f"{purl}#{full_path(view.ref)}"[:300],
                type=ComponentType.LIBRARY,
                name=name,
                version=evr,
                purl=purl,
                evidence=(view.ref,),
            )
        )
    return Inspection(
        kind="os.rpmdb",
        metadata={"osPackages": {"packages": len(components), "unreadable": unreadable}},
        components=tuple(components),
    )


def _kind(view: ArtifactView) -> str | None:
    name = name_of(view.ref).lower()
    head = view.head(8)
    if name.endswith(".rpm") and head.startswith(b"\xed\xab\xee\xdb"):
        return "package.rpm"
    if name.endswith(".deb") and head.startswith(b"!<arch>\n"):
        return "package.deb"
    if full_path(view.ref).endswith("rpm/rpmdb.sqlite") and view.head(16).startswith(
        b"SQLite format 3"
    ):
        return "os.rpmdb"
    return None


class LinuxPackageHandler:
    name = "linux-packages"
    version = "1"
    kinds = frozenset({"package.rpm", "package.deb", "os.rpmdb"})

    def detect(self, artifact: ArtifactView) -> Detection | None:
        kind = _kind(artifact)
        return Detection(kind, 85) if kind else None

    def inspect(self, artifact: ArtifactView, ctx: Context) -> Inspection:
        kind = _kind(artifact)
        if kind == "package.rpm":
            return _rpm(artifact, ctx)
        if kind == "package.deb":
            return _deb(artifact, ctx)
        return _rpmdb(artifact, ctx)


def check_superseded(artifacts: Sequence[Artifact], ctx: Context) -> None:
    """Older versions of an OS package the delivery also holds a newer version of."""
    versions: dict[tuple[str, str, str], list[tuple[str, Artifact]]] = {}
    for artifact in artifacts:
        for family, key in (("rpm", "evr"), ("deb", "version")):
            meta = artifact.metadata.get(family)
            if isinstance(meta, dict) and meta.get("name") and meta.get(key):
                group = (family, str(meta["name"]), str(meta.get("arch") or ""))
                versions.setdefault(group, []).append((str(meta[key]), artifact))
    if not versions:
        return
    superseded = 0
    for (family, name, _arch), held in sorted(versions.items()):
        compare = compare_evr if family == "rpm" else deb_vercmp
        newest = held[0][0]
        for version, _ in held[1:]:
            if compare(version, newest) > 0:
                newest = version
        for version, artifact in held:
            if compare(version, newest) < 0:
                superseded += 1
                ctx.recorder.fail(
                    "package.superseded",
                    Subject.of_artifact(artifact.ref),
                    tool=TOOL,
                    detail={"package": name, "version": version, "newer": newest},
                )
    if not superseded:
        ctx.recorder.passed("package.superseded")
