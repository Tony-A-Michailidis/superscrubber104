"""Java: jars and poms in Maven or Gradle layouts, sidecar checksums, Gradle lockfiles and
dependency verification metadata.

* ``.jar``/``.war``/``.aar`` and ``.pom`` files: identity from ``META-INF/maven/**/pom.properties``,
  the pom itself, or the repository layout (``<group path>/<artifact>/<version>/<file>`` for
  Maven, ``files-2.1/<group>/<artifact>/<version>/<sha1>/<file>`` for Gradle's cache). In a Gradle
  cache the directory name is the file's sha1, and is checked.
* Sidecar checksums (``.sha512``/``.sha256``/``.sha1``/``.md5``) and detached ``.asc`` signatures
  published with Maven artifacts are checked by the upstream handler (doc 27), like those of any
  other file.
* ``gradle.lockfile`` (versions) and ``gradle/verification-metadata.xml`` (versions and hashes per
  file) are lockfiles: each entry must be satisfiable from the delivery, with a matching hash where
  one is recorded.

Jar signatures (``META-INF/*.SF``) are recorded, not verified (doc 29). ``pom.xml`` dependency
lists are not resolved: without a lockfile, versions come from parents, BOMs and ranges, which
would take a Maven resolver to decide.
"""

import re
import xml.etree.ElementTree as ET
import zipfile
from dataclasses import dataclass
from urllib.parse import quote

from superscrubber104 import __version__
from superscrubber104.core.interfaces import ArtifactView, Context, Detection, Inspection
from superscrubber104.core.model import Subject, ToolRef, UnitClaim, UnitKind
from superscrubber104.handlers.common import TooLarge, full_path, name_of, read_bytes, read_text
from superscrubber104.handlers.packages import jarsign
from superscrubber104.handlers.packages.locked import (
    component,
    digest_hex,
    distribution_claim,
    lockfile_claim,
    requirement,
)

TOOL = ToolRef("superscrubber104.jvm", __version__)
KIND = UnitKind.JVM_ENVIRONMENT
_ARCHIVES = (".jar", ".war", ".aar", ".ear")
_LOCK_LINE = re.compile(r"^(?P<group>[^:#\s]+):(?P<artifact>[^:\s]+):(?P<version>[^=\s]+)=")
_SHA1_DIR = re.compile(r"^[0-9a-f]{40}$")
_POM_LIMIT = 4 << 20
_PROPERTIES_LIMIT = 64 << 10


@dataclass(frozen=True, slots=True)
class Coordinates:
    group: str
    artifact: str
    version: str


def maven_purl(c: Coordinates) -> str:
    return f"pkg:maven/{quote(c.group)}/{quote(c.artifact)}@{quote(c.version, safe='')}"


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def pom_coordinates(data: bytes) -> Coordinates | None:
    try:
        root = ET.fromstring(data)  # noqa: S314 - see the import
    except ET.ParseError:
        return None
    values: dict[str, str] = {}
    parent: dict[str, str] = {}
    for child in root:
        name = _local(child.tag)
        if name in ("groupId", "artifactId", "version"):
            values[name] = (child.text or "").strip()
        elif name == "parent":
            parent = {_local(p.tag): (p.text or "").strip() for p in child}
    group = values.get("groupId") or parent.get("groupId")
    version = values.get("version") or parent.get("version")
    artifact = values.get("artifactId")
    if group and artifact and version and "${" not in group + version:
        return Coordinates(group, artifact, version)
    return None


def _gradle_cache(path: str) -> tuple[Coordinates, str] | None:
    """Coordinates and the sha1 a Gradle cache path records
    (``files-2.1/<group>/<artifact>/<version>/<sha1>/<file>``)."""
    parts = path.split("/")
    if "files-2.1" in parts:
        at = len(parts) - 1 - parts[::-1].index("files-2.1")
        rest = parts[at + 1 :]
        if len(rest) == 5 and _SHA1_DIR.match(rest[3]):
            return Coordinates(rest[0], rest[1], rest[2]), rest[3]
    return None


def _maven_layout_pom(path: str) -> str | None:
    """The pom's file name when ``path`` ends ``<artifact>/<version>/<artifact>-<version>…``.

    The group cannot be read from the path (where does the repository root end?); the pom has it.
    """
    parts = path.split("/")
    if len(parts) >= 3 and parts[-1].startswith(f"{parts[-3]}-{parts[-2]}"):
        return f"{parts[-3]}-{parts[-2]}.pom"
    return None


def _properties(text: str) -> dict[str, str]:
    """A Java .properties file, as far as pom.properties uses the format."""
    out = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(("#", "!")):
            continue
        at = min((i for i in (line.find("="), line.find(":")) if i > 0), default=0)
        if at:
            out[line[:at].strip()] = line[at + 1 :].strip()
    return out


@dataclass(frozen=True)
class _JarIdentity:
    coordinates: Coordinates | None  # the jar's own identity, when exactly one is recorded
    signed: bool
    problem: str | None  # why its identity is unknown: a recorded gap, never left silent
    embedded: tuple[Coordinates, ...] = ()  # every library recorded inside it (shaded jars)


def _jar_identity(view: ArtifactView) -> _JarIdentity:
    """The jar's identity from its pom.properties, and every identity recorded inside it."""
    found: list[Coordinates] = []
    unreadable: list[str] = []
    try:
        with view.open() as stream, zipfile.ZipFile(stream) as archive:
            names = archive.namelist()
            signed = any(re.fullmatch(r"META-INF/[^/]+\.SF", n, re.IGNORECASE) for n in names)
            poms = [
                n
                for n in names
                if n.startswith("META-INF/maven/") and n.endswith("/pom.properties")
            ]
            for pom in poms:
                if archive.getinfo(pom).file_size > _PROPERTIES_LIMIT:
                    unreadable.append(f"{pom} is larger than {_PROPERTIES_LIMIT} bytes")
                    continue
                props = _properties(archive.read(pom).decode("utf-8", "replace"))
                if props.get("groupId") and props.get("artifactId") and props.get("version"):
                    found.append(
                        Coordinates(props["groupId"], props["artifactId"], props["version"])
                    )
                else:
                    unreadable.append(f"{pom} lacks groupId, artifactId or version")
    except (zipfile.BadZipFile, OSError, KeyError, RuntimeError, NotImplementedError) as exc:
        return _JarIdentity(None, False, f"the jar could not be read: {exc}"[:300])
    embedded = tuple(sorted(set(found), key=lambda c: (c.group, c.artifact, c.version)))
    if len(poms) == 1 and len(found) == 1:
        return _JarIdentity(found[0], signed, None, embedded)
    if not poms:
        problem = "the jar records no pom.properties"
    elif len(poms) > 1:
        # a shaded jar: everything merged into it is listed, but its own identity is unknown
        problem = (
            f"the jar records {len(poms)} pom.properties (shaded); its own identity is unknown"
        )
    else:
        problem = "; ".join(unreadable)
    if unreadable and len(poms) > 1:
        problem += "; " + "; ".join(unreadable)
    return _JarIdentity(None, signed, problem[:300], embedded)


def _kind(view: ArtifactView) -> str | None:
    name = name_of(view.ref).lower()
    if name == "gradle.lockfile" or (
        name.endswith(".lockfile") and "gradle/dependency-locks" in full_path(view.ref)
    ):
        return "gradle.lockfile"
    if name == "verification-metadata.xml":
        return "gradle.verification-metadata"
    if name.endswith(_ARCHIVES) and view.head(4) == b"PK\x03\x04":
        return "java.archive"
    if name.endswith(".pom") and b"<project" in view.head(4096):
        return "maven.pom"
    return None


class JvmHandler:
    name = "jvm"
    version = "1"
    kinds = frozenset(
        {"java.archive", "maven.pom", "gradle.lockfile", "gradle.verification-metadata"}
    )

    def detect(self, artifact: ArtifactView) -> Detection | None:
        kind = _kind(artifact)
        return Detection(kind, 85) if kind else None

    def inspect(self, artifact: ArtifactView, ctx: Context) -> Inspection:
        kind = _kind(artifact)
        if kind == "gradle.lockfile":
            return self._gradle_lockfile(artifact)
        if kind == "gradle.verification-metadata":
            return self._verification_metadata(artifact)
        return self._artifact(artifact, ctx, kind or "java.archive")

    # --- lockfiles ------------------------------------------------------------------------------

    def _gradle_lockfile(self, view: ArtifactView) -> Inspection:
        requirements = []
        for line in read_text(view, 16 << 20).splitlines():
            if match := _LOCK_LINE.match(line.strip()):
                requirements.append(
                    requirement(f"{match['group']}:{match['artifact']}", match["version"])
                )
        claim = lockfile_claim(view, KIND, "maven", "gradle.lockfile", requirements)
        return Inspection(
            kind="gradle.lockfile",
            metadata={"gradleLock": {"entries": len(requirements)}},
            claims=(claim,),
        )

    def _verification_metadata(self, view: ArtifactView) -> Inspection:
        try:
            root = ET.fromstring(read_bytes(view, 64 << 20))  # noqa: S314 - see the import
        except (ET.ParseError, TooLarge) as exc:
            return Inspection(
                kind="gradle.verification-metadata",
                metadata={"gradleVerification": {"error": str(exc)[:300]}},
            )
        requirements = []
        for element in root.iter():
            if _local(element.tag) != "component":
                continue
            group, module, version = (
                element.get("group"),
                element.get("name"),
                element.get("version"),
            )
            for item in element:
                if _local(item.tag) != "artifact" or not item.get("name"):
                    continue
                hashes = [
                    f"{_local(h.tag)}:{h.get('value', '').lower()}"
                    for h in item.iter()
                    if _local(h.tag) in ("sha256", "sha512", "sha1", "md5") and h.get("value")
                ]
                requirements.append(
                    requirement(f"{group}:{module}:{item.get('name')}", str(version), hashes)
                )
        claim = lockfile_claim(view, KIND, "maven", "verification-metadata.xml", requirements)
        summary = {"artifacts": len(requirements)}
        return Inspection(
            kind="gradle.verification-metadata",
            metadata={"gradleVerification": summary},
            claims=(claim,),
        )

    # --- jars and poms --------------------------------------------------------------------------

    def _artifact(self, view: ArtifactView, ctx: Context, kind: str) -> Inspection:
        coordinates, signed, error = None, False, None
        embedded: tuple[Coordinates, ...] = ()
        if kind == "java.archive":
            identity = _jar_identity(view)
            coordinates, signed, error = identity.coordinates, identity.signed, identity.problem
            embedded = identity.embedded
        else:
            try:
                coordinates = pom_coordinates(read_bytes(view, _POM_LIMIT))
                if coordinates is None:
                    error = "the pom does not give groupId, artifactId and version"
            except TooLarge as exc:
                error = str(exc)
        path = full_path(view.ref)
        cached = _gradle_cache(path)
        if cached is not None:  # the Gradle cache names the directory after the file's sha1
            coordinates = coordinates or cached[0]
            actual = digest_hex(view, "sha1")
            if actual != cached[1]:
                ctx.recorder.fail(
                    "package.checksum-mismatch",
                    Subject.of_artifact(view.ref),
                    tool=TOOL,
                    detail={
                        "recordedIn": "gradle cache path",
                        "algorithm": "sha1",
                        "recorded": cached[1],
                        "actual": actual,
                    },
                )
            else:
                ctx.recorder.passed("package.checksum-mismatch")
        if coordinates is None and kind == "java.archive" and (pom := _maven_layout_pom(path)):
            sibling = view.resolve(pom)  # a jar without pom.properties, beside its pom
            if sibling is None:
                error = f"{error}; no pom beside it" if error else "no pom beside it"
            elif sibling.size > _POM_LIMIT:
                error = f"{error}; the pom beside it is larger than {_POM_LIMIT} bytes"
            else:
                coordinates = pom_coordinates(read_bytes(sibling, _POM_LIMIT))
                if coordinates is not None:
                    error = None
        # a signed jar: its signature, signature file, manifest and entries, against the pins
        checked = jarsign.record(view, ctx, TOOL) if kind == "java.archive" and signed else ()
        verified = {view.ref: checked} if checked else {}
        metadata = {
            "group": coordinates.group if coordinates else None,
            "artifact": coordinates.artifact if coordinates else None,
            "version": coordinates.version if coordinates else None,
            "signedJar": signed if kind == "java.archive" else None,
            "error": error,
        }
        # every library recorded inside the jar is a component, so it is checked for known
        # vulnerabilities too (a shaded jar hides its dependencies otherwise)
        inner = tuple(
            component(view, c.artifact, c.version, maven_purl(c))
            for c in embedded
            if c != coordinates
        )
        if coordinates is None:
            if kind == "java.archive":
                # named later by its SHA-1, from a pinned Maven index (scanners/maven_index.py),
                # or recorded there as not assessed: never an unknown left silent
                metadata["sha1"] = digest_hex(view, "sha1")
            else:
                ctx.recorder.not_assessed(
                    ("vuln.component.known",),
                    Subject.of_artifact(view.ref),
                    tool=TOOL,
                    reason=f"its Maven identity is unknown: {error or 'not recorded'}"[:300],
                )
            return Inspection(
                kind=kind, metadata={"maven": metadata}, components=inner, verifications=verified
            )
        purl = maven_purl(coordinates)
        components = (
            (component(view, coordinates.artifact, coordinates.version, purl), *inner)
            if kind == "java.archive"
            else ()
        )
        bom_ref = components[0].bom_ref if components else None
        hashes = [f"sha256:{view.sha256}"] if view.sha256 else []
        key = f"{coordinates.group}:{coordinates.artifact}"
        file_key = f"{key}:{name_of(view.ref)}"
        claims: tuple[UnitClaim, ...] = (
            distribution_claim(view, KIND, "maven", key, coordinates.version, hashes, bom_ref),
            distribution_claim(view, KIND, "maven", file_key, coordinates.version, hashes, bom_ref),
        )
        return Inspection(
            kind=kind,
            metadata={"maven": metadata},
            components=components,
            claims=claims,
            verifications=verified,
        )
