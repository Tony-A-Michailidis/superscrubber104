"""A Maven index by SHA-1: who a jar is when it does not say. A data feed, not a scanner.

Most jars name themselves in ``META-INF/maven/**/pom.properties``. Some do not: built with Ant,
Gradle or sbt, repackaged, or shaded (several ``pom.properties``, none of them the jar's own).
Maven Central publishes a SHA-1 for every file it holds, and Trivy's Java database
(``trivy-java.db``, the file ``trivy image --download-java-db-only`` fetches) is an index of
them: group, artifact and version by SHA-1. Pinned like any database, it names those jars
offline, by content: a renamed or repackaged copy of the same bytes is still found, and a
modified one is not.

The index runs before every other plugin. Each jar it names becomes a component of the analysis
(``superscrubber104:identified-by: sha1``), so the SBOM lists it, Trivy scans it and the OSV copy
matches it. A jar it cannot name, or any jar when it is not configured, is recorded as not
assessed for ``vuln.component.known`` and ``vuln.component.advisory``, with the reason.

The database is copied into the plugin's private working directory, checked against its pins as
it is copied, and read from the copy (SQLite, read-only, through Python's standard library).
"""

import json
import re
import sqlite3
from collections.abc import Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import quote

from superscrubber104.core.interfaces import Context
from superscrubber104.core.model import Analysis, ArtifactRef, Component, ComponentType, Subject
from superscrubber104.core.policy import PluginPolicy
from superscrubber104.hashing import hash_stream
from superscrubber104.scanners.base import TOOL, DataInfo, Ready, ScanError, Target

DATABASE = "trivy-java.db"
METADATA = "metadata.json"
RULES = ("vuln.component.known", "vuln.component.advisory")
_SHA1 = re.compile(r"^[0-9a-f]{40}$")
_PART = re.compile(r"^[A-Za-z0-9][\w.+~-]{0,199}$", re.ASCII)


def _parse_time(value: object) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00")[:32])
    except ValueError:
        # Go writes nanoseconds; Python reads at most microseconds
        match = re.match(r"^(.*\.\d{6})\d*(Z|[+-]\d\d:\d\d)$", value)
        if match is None:
            return None
        return _parse_time(match.group(1) + match.group(2))
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


@dataclass(frozen=True, slots=True)
class Unnamed:
    """A jar with no Maven identity of its own."""

    ref: ArtifactRef
    sha1: str
    sha256: str | None
    problem: str


def unnamed_jars(analysis: Analysis) -> list[Unnamed]:
    """Every jar the JVM handler could not name, with the SHA-1 it recorded."""
    found = []
    for artifact in analysis.artifacts:
        maven = artifact.metadata.get("maven")
        if not isinstance(maven, dict) or maven.get("group"):
            continue
        sha1 = maven.get("sha1")
        if isinstance(sha1, str) and _SHA1.match(sha1):
            problem = maven.get("error")
            found.append(
                Unnamed(
                    artifact.ref,
                    sha1,
                    artifact.hashes.get("sha256"),
                    problem if isinstance(problem, str) else "not recorded",
                )
            )
    return found


def _maven_purl(group: str, artifact: str, version: str) -> str:
    return f"pkg:maven/{quote(group)}/{quote(artifact)}@{quote(version, safe='')}"


class MavenIndex:
    name = "maven-index"
    capability = "maven-identity"
    rules: tuple[str, ...] = ()
    binary_names: tuple[str, ...] = ()  # data only
    enriches = True  # runs before the other plugins, and adds to the analysis

    def version(self, ready: Ready) -> str | None:
        return None

    def data(self, policy: PluginPolicy) -> DataInfo:
        folder = policy.database or policy.path
        if folder is None:
            return DataInfo(
                problem="plugins.maven-index.database (the folder holding trivy-java.db) is not set"
            )
        if not (folder / DATABASE).is_file() or not (folder / METADATA).is_file():
            return DataInfo(problem=f"no {DATABASE} and {METADATA} in {folder}")
        try:
            meta: Any = json.loads((folder / METADATA).read_bytes()[: 1 << 20])
        except (OSError, ValueError) as exc:
            return DataInfo(problem=f"unreadable {folder / METADATA}: {exc}")
        meta = meta if isinstance(meta, dict) else {}
        built = _parse_time(meta.get("UpdatedAt"))
        version = f"schema {meta.get('Version')}" + (f", {built:%Y-%m-%d}" if built else "")
        return DataInfo(version=version, built_at=built, files=(DATABASE, METADATA))

    def scan(
        self, ready: Ready, targets: Sequence[Target], analysis: Analysis, ctx: Context
    ) -> None:
        """Nothing: the index adds to the analysis before the plugins run (``identify``)."""

    def _copy(self, ready: Ready) -> Path:
        """The database, copied into the private working directory and checked as it is."""
        folder = ready.policy.database or ready.policy.path
        assert folder is not None  # noqa: S101 - checked by data()
        destination = ready.workdir / DATABASE
        with (folder / DATABASE).open("rb") as stream, destination.open("wb") as sink:
            copied = hash_stream(stream, sink=sink)
        expected = ready.policy.files.get(DATABASE)
        if expected is not None and copied.sha256 != expected:
            raise ScanError(f"{DATABASE} changed while it was copied for this run")
        return destination

    def lookup(self, ready: Ready, sha1s: list[str]) -> dict[str, tuple[str, str, str] | str]:
        """Each SHA-1's (group, artifact, version), or why it has none."""
        path = self._copy(ready)
        found: dict[str, tuple[str, str, str] | str] = {}
        try:
            db = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro&immutable=1", uri=True)
        except sqlite3.Error as exc:
            raise ScanError(f"{DATABASE} cannot be opened: {exc}") from exc
        try:
            for sha1 in sorted(set(sha1s)):
                rows = db.execute(
                    "SELECT a.group_id, a.artifact_id, i.version FROM indices i "
                    "JOIN artifacts a ON a.id = i.artifact_id WHERE i.sha1 = ? LIMIT 3",
                    (bytes.fromhex(sha1),),
                ).fetchall()
                usable = {
                    (str(g), str(a), str(v))
                    for g, a, v in rows
                    if all(isinstance(x, str) and _PART.match(x) for x in (g, a, v))
                }
                if len(usable) == 1:
                    found[sha1] = usable.pop()
                elif usable:
                    found[sha1] = "the index gives it more than one identity"
                elif rows:
                    found[sha1] = "the index gives it an identity that cannot be used"
                else:
                    found[sha1] = "its SHA-1 is not in the pinned Maven index"
        except sqlite3.Error as exc:
            raise ScanError(f"{DATABASE} cannot be read: {exc}") from exc
        finally:
            db.close()
        return found


def identify(
    analysis: Analysis,
    ctx: Context,
    ready: Ready | None,
    index: MavenIndex,
    why_not: str,
) -> Analysis:
    """The analysis with a component for every jar the index names; the rest recorded as not
    assessed. ``ready`` is None when the index is not configured or failed its pre-flight."""
    jars = unnamed_jars(analysis)
    if not jars:
        return analysis
    found: dict[str, tuple[str, str, str] | str] = {}
    tool = ready.tool if ready is not None else None
    if ready is not None:
        try:
            found = index.lookup(ready, [j.sha1 for j in jars])
        except ScanError as exc:
            why_not = f"the Maven index could not be read: {exc}"
    components: dict[str, Component] = {c.bom_ref: c for c in analysis.components}
    for jar in jars:
        answer = found.get(jar.sha1, why_not)
        if isinstance(answer, str):
            ctx.recorder.not_assessed(
                RULES,
                Subject.of_artifact(jar.ref),
                tool=tool or TOOL,
                reason=f"its Maven identity is unknown: {jar.problem}; {answer}"[:300],
            )
            continue
        group, artifact, version = answer
        purl = _maven_purl(group, artifact, version)
        bom_ref = f"{purl}#{jar.sha256 or jar.ref.display}"[:300]
        existing = components.get(bom_ref)
        if existing is not None:
            evidence = tuple(sorted({*existing.evidence, jar.ref}))
            components[bom_ref] = replace(existing, evidence=evidence)
            continue
        components[bom_ref] = Component(
            bom_ref=bom_ref,
            type=ComponentType.LIBRARY,
            name=artifact,
            version=version,
            purl=purl,
            hashes={"sha256": jar.sha256} if jar.sha256 else {},
            evidence=(jar.ref,),
            properties={
                "superscrubber104:identified-by": "sha1",
                "superscrubber104:sha1": jar.sha1,
            },
        )
    return replace(analysis, components=tuple(sorted(components.values(), key=lambda c: c.bom_ref)))
