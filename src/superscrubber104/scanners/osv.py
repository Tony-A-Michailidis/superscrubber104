"""A local OSV copy, matched offline: a data feed, not a scanner.

The site pins osv.dev's per-ecosystem exports (``PyPI/all.zip``, ``npm/all.zip``, ...) under
``plugins.osv.database``, each file by SHA-256, and dates the copy from its newest record.
superscrubber104 matches against it itself (``feeds/osv_match.py``): no scanner binary, no
network. Two kinds of package are matched:

* every delivered package with a purl in an OSV ecosystem (the SBOM's components), and
* every package a lockfile or requirements file declares (the environment units' ``declared``),
  whether or not a distribution crossed: what the high side will install.

This is the offline source for the known-vulnerability lookup SkillSpector would make against
OSV.dev (its SC4), for every package in the delivery, and a second source beside Trivy.

What cannot be matched is a recorded gap, per package: no exact version, an ecosystem the copy
does not hold, a distribution release the package does not name, or an advisory the version
cannot be placed against.
"""

from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path

from superscrubber104.core.interfaces import Context
from superscrubber104.core.model import Analysis, Severity, Subject
from superscrubber104.core.policy import PluginPolicy
from superscrubber104.feeds.osv_match import (
    Copy,
    CopyError,
    Entry,
    affects,
    files_of,
    in_scope,
    kind_of,
    package_of,
    read_copy,
)
from superscrubber104.scanners.base import DataInfo, Ready, ScanError, Target
from superscrubber104.scanners.kev import KevFeed

RULE = "vuln.component.advisory"
_SEVERITY = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "none": Severity.LOW,
    "unknown": Severity.HIGH,  # nothing to go on: the stricter reading
}


@dataclass(frozen=True, slots=True)
class _Place:
    """A package where it occurs: delivered (a component) or declared (by a lockfile)."""

    purl: str
    subject: Subject
    how: str  # "delivered" or "declared"
    also_in: tuple[str, ...] = ()


def _places(analysis: Analysis) -> Iterator[_Place]:
    for component in analysis.components:
        if not in_scope(component.purl):
            continue
        assert component.purl is not None  # noqa: S101 - in_scope checked it
        label = f"{component.name}@{component.version}" if component.version else component.name
        if component.evidence:
            subject = Subject.of_artifact(component.evidence[0], locator=label)
        else:
            subject = Subject.of_component(component.bom_ref)
        also = tuple(r.display for r in component.evidence[1:20])
        yield _Place(component.purl, subject, "delivered", also)
    for unit in analysis.units:
        declared = unit.attributes.get("declared")
        for purl in declared if isinstance(declared, list) else []:
            if isinstance(purl, str) and in_scope(purl):
                package = package_of(purl)
                label = f"{package.name}@{package.version}" if package.version else package.name
                yield _Place(purl, Subject.of_artifact(unit.root, locator=label), "declared")


def has_packages(analysis: Analysis) -> bool:
    return next(_places(analysis), None) is not None


class OsvCopy:
    name = "osv"
    capability = "advisories"
    rules: tuple[str, ...] = (RULE,)
    binary_names: tuple[str, ...] = ()  # data only

    def __init__(self, kev: KevFeed | None = None) -> None:
        self.kev = kev or KevFeed()
        self._copy: tuple[Path, Copy] | None = None

    def version(self, ready: Ready) -> str | None:
        return None

    def _load(self, policy: PluginPolicy) -> Copy:
        directory = policy.database or policy.path
        if directory is None:
            raise ScanError("plugins.osv.database (the folder of OSV exports) is not set")
        if self._copy is not None and self._copy[0] == directory:
            return self._copy[1]
        try:
            copy = read_copy(directory)
        except CopyError as exc:
            raise ScanError(str(exc)) from exc
        self._copy = (directory, copy)
        return copy

    def data(self, policy: PluginPolicy) -> DataInfo:
        try:
            copy = self._load(policy)
        except ScanError as exc:
            return DataInfo(problem=str(exc))
        directory = policy.database or policy.path
        assert directory is not None  # noqa: S101 - _load checked it
        ecosystems = sorted(copy.covered)
        return DataInfo(
            version=f"{copy.records} advisories ({', '.join(ecosystems)})"[:300],
            built_at=copy.built_at,
            files=tuple(files_of(directory)),
        )

    def scan(
        self, ready: Ready, targets: Sequence[Target], analysis: Analysis, ctx: Context
    ) -> None:
        copy = self._load(ready.policy)
        # What was indexed must be what the pre-flight checked against the pins.
        for relative, expected in ready.policy.files.items():
            if copy.sha256.get(relative) != expected:
                raise ScanError(f"{relative} changed after its pin was checked")
        clean = sum(self._match(place, copy, ready, ctx) for place in _places(analysis))
        if clean:
            ctx.recorder.passed(RULE, clean)

    def _gap(self, place: _Place, ctx: Context, ready: Ready, reason: str) -> None:
        ctx.recorder.not_assessed((RULE,), place.subject, tool=ready.tool, reason=reason)

    def _match(self, place: _Place, copy: Copy, ready: Ready, ctx: Context) -> int:
        """Records what the copy says about one package; 1 when it is clean."""
        package = package_of(place.purl)
        if package.ecosystem is None:
            self._gap(place, ctx, ready, package.why_not or "no OSV ecosystem")
            return 0
        if not package.version:
            self._gap(place, ctx, ready, "no exact version: advisories cannot be matched")
            return 0
        if not copy.has(package.ecosystem):
            reason = f"the pinned OSV copy holds no {package.ecosystem} advisories"
            self._gap(place, ctx, ready, reason)
            return 0
        matched, unknown = 0, []
        for entry in copy.lookup(package.ecosystem, package.name):
            hit, fixed = affects(entry, package.version)
            if hit is None:
                unknown.append(entry.id)
            elif hit:
                matched += 1
                self._finding(place, package.name, package.version, entry, fixed, ctx, ready)
        if unknown:
            kind = kind_of(package.ecosystem) or "unknown"
            self._gap(
                place,
                ctx,
                ready,
                f"version {package.version} cannot be placed ({kind} ordering, or only commit "
                f"ranges) against {', '.join(sorted(set(unknown))[:20])}",
            )
        return 0 if matched or unknown else 1

    def _finding(
        self,
        place: _Place,
        name: str,
        version: str,
        entry: Entry,
        fixed: list[str],
        ctx: Context,
        ready: Ready,
    ) -> None:
        malicious = entry.id.startswith("MAL-")
        ctx.recorder.fail(
            RULE,
            place.subject,
            tool=ready.tool,
            detail={
                "id": entry.id,
                "aliases": list(entry.aliases[:20]),
                "package": name,
                "ecosystem": entry.ecosystem,
                "version": version,
                "fixedVersions": fixed[:20] or None,
                "severity": entry.severity,
                "cvss": entry.cvss,
                "score": entry.score,
                "summary": entry.summary or None,
                "url": entry.url,
                "purl": place.purl,
                "alsoIn": list(place.also_in) or None,
            },
            attributes={
                "id": entry.id,
                "severity": entry.severity,
                "package": name,
                "ecosystem": entry.ecosystem.split(":", 1)[0],
                "fixed": "true" if fixed else "false",
                "malicious": "true" if malicious else "false",
                "how": place.how,
                "kev": self.kev.mark(entry.id, *entry.aliases),
                "scanner": self.name,
            },
            severity=_SEVERITY.get(entry.severity, Severity.HIGH),
            discriminator=f"{entry.id}|{place.purl}|{place.subject.display}",
        )
