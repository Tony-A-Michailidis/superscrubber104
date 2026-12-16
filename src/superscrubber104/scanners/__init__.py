"""Optional external scanners (malware, vulnerabilities) and the feeds they use.

superscrubber104 works with no scanner at all. A scanner runs only when the policy configures it
under ``plugins``; whatever is not configured, or cannot be trusted, is recorded as *not assessed*
for the whole delivery so that the gap is visible in the evidence, never silent. See
``docs/scanners.md`` for setting them up.
"""

import dataclasses
import tempfile
from collections.abc import Callable, Iterable, Mapping, Sequence
from pathlib import Path

from superscrubber104.core.interfaces import Context
from superscrubber104.core.model import Analysis, PluginStatus, Subject
from superscrubber104.core.policy import PluginPolicy
from superscrubber104.scanners.authenticode import Authenticode, has_windows_packages
from superscrubber104.scanners.base import (
    TOOL,
    Preflight,
    ScanError,
    Scanner,
    Target,
    plugin_subject,
)
from superscrubber104.scanners.clamav import ClamAV
from superscrubber104.scanners.kev import KevFeed
from superscrubber104.scanners.maven_index import DATABASE, METADATA, MavenIndex, identify
from superscrubber104.scanners.osv import OsvCopy, has_packages
from superscrubber104.scanners.qemu_img import QemuImg, has_disk_images
from superscrubber104.scanners.sast import Bandit, Semgrep, has_source
from superscrubber104.scanners.skillspector import SkillSpector, has_skills
from superscrubber104.scanners.trivy import Trivy
from superscrubber104.walker import FileView

__all__ = ["Target", "default_scanners", "identify_components", "run_scanners", "targets"]

# What each capability checks, when it applies, and how to fill the gap when nothing provides it.
CAPABILITIES: dict[str, tuple[tuple[str, ...], Callable[[Analysis], bool], str]] = {
    "malware": (
        ("malware.detected",),
        lambda _: True,
        "no malware scanner is configured (plugins.clamav)",
    ),
    "vulnerabilities": (
        ("vuln.component.known",),
        lambda _: True,
        "no vulnerability scanner is configured (plugins.trivy)",
    ),
    "advisories": (
        ("vuln.component.advisory",),
        has_packages,
        "no local OSV copy is configured (plugins.osv): delivered packages were not matched "
        "against OSV advisories, malicious-package reports included",
    ),
    "sast": (
        ("sast.finding",),
        has_source,
        "no static analysis scanner is configured (plugins.semgrep or plugins.bandit)",
    ),
    "agent-skills": (
        ("skill.finding",),
        has_skills,
        "no agent-skill scanner is configured (plugins.skillspector)",
    ),
    "authenticode": (
        (
            "authenticode.signature.invalid",
            "authenticode.signature.untrusted",
            "authenticode.signature.missing",
        ),
        has_windows_packages,
        "no Authenticode verifier is configured (plugins.osslsigncode)",
    ),
    "vm-images": (
        ("vm.image.check",),
        has_disk_images,
        "qemu-img is not configured (plugins.qemu-img); disk headers were read by superscrubber104 "
        "only",
    ),
}


def targets(files: Iterable[FileView]) -> list[Target]:
    """Top-level files on disk, in the form scanners take.

    Locations are made absolute: a scanner runs in its own private working directory, where a
    path relative to the operator's directory (``inspect delivery``) would name nothing.
    """
    return [Target(f.ref, f.location.absolute(), f.size) for f in files]


def default_scanners() -> tuple[Scanner, ...]:
    """In run order: the Maven index first (it adds to the analysis, before the rest run), then
    the KEV feed, so vulnerability findings can be marked."""
    kev = KevFeed()
    return (
        MavenIndex(),
        kev,
        ClamAV(),
        Trivy(kev),
        OsvCopy(kev),
        Semgrep(),
        Bandit(),
        SkillSpector(),
        QemuImg(),
        Authenticode(),
    )


def announce_scanners(ctx: Context, scanners: Sequence[Scanner] | None = None) -> None:
    """Tell whoever watches the run, at its start, which scanners will run once the delivery is
    analysed ("waiting") and which the policy leaves out ("not-configured"). Progress only."""
    configured = _with_index(ctx.policy.plugins)
    for scanner in tuple(scanners) if scanners is not None else default_scanners():
        state = "waiting" if scanner.name in configured else "not-configured"
        ctx.progress.emit("scanner", name=scanner.name, state=state)


FROM_TRIVY = "from plugins.trivy's pinned java-db"


def index_from_trivy(plugins: Mapping[str, PluginPolicy]) -> PluginPolicy | None:
    """The Maven index Trivy's policy already pins, when the policy has no ``maven-index`` of
    its own: Trivy's Java database is that index, and the site pinned both of its files. None
    when Trivy is not configured with a database, or does not pin the Java database."""
    trivy = plugins.get("trivy")
    if trivy is None or trivy.database is None:
        return None
    pins = {name: trivy.files.get(f"java-db/{name}") for name in (DATABASE, METADATA)}
    if not all(pins.values()):
        return None
    return PluginPolicy(
        database=trivy.database / "java-db",
        files={name: pin for name, pin in pins.items() if pin},
        max_db_age=trivy.max_db_age,
    )


def _with_index(plugins: Mapping[str, PluginPolicy]) -> Mapping[str, PluginPolicy]:
    """The configured plugins, with the Maven index Trivy's pins give when none is configured."""
    if "maven-index" in plugins or (derived := index_from_trivy(plugins)) is None:
        return plugins
    return {**plugins, "maven-index": derived}


def identify_components(
    ctx: Context,
    analysis: Analysis,
    scanners: Sequence[Scanner] | None = None,
    *,
    run: bool = True,
) -> tuple[Analysis, tuple[PluginStatus, ...]]:
    """The analysis with the components the Maven index names (jars with no Maven identity of
    their own), and the index's status. Run before ``run_scanners``, which then leaves the index
    out. With no ``maven-index`` section, the Java database ``plugins.trivy`` pins is the index
    (``index_from_trivy``). Jars it cannot name are recorded as not assessed, configured or not,
    and with ``run`` false (plugins off) every such jar is."""
    scanners = tuple(scanners) if scanners is not None else default_scanners()
    index = next((s for s in scanners if isinstance(s, MavenIndex)), MavenIndex())
    policy = ctx.policy.plugins.get(index.name)
    derived = policy is None and (policy := index_from_trivy(ctx.policy.plugins)) is not None
    if not run:
        return identify(analysis, ctx, None, index, "plugins were not run"), ()
    if policy is None:
        why = "no Maven index is configured (plugins.maven-index)"
        return identify(analysis, ctx, None, index, why), ()
    progress = ctx.progress
    with tempfile.TemporaryDirectory(prefix="superscrubber104-index-") as scratch:
        workdir = Path(scratch) / index.name
        workdir.mkdir()
        progress.emit("scanner", name=index.name, state="preflight")
        status, ready = Preflight(index, policy, ctx, workdir).run()
        if derived:  # say where it came from: the policy has no maven-index section
            source = f"{status.data_version}, {FROM_TRIVY}" if status.data_version else FROM_TRIVY
            status = dataclasses.replace(status, data_version=source)
        why = f"{index.name} is configured but failed its pre-flight (see plugin.*)"
        progress.emit("scanner", name=index.name, state="running" if ready else "failed")
        analysis = identify(analysis, ctx, ready, index, why)
        if ready is not None:
            progress.emit("scanner", name=index.name, state="done")
    return analysis, (status,)


def run_scanners(
    ctx: Context,
    targets: Sequence[Target],
    analysis: Analysis,
    scanners: Sequence[Scanner] | None = None,
    *,
    preflight_only: bool = False,
) -> tuple[PluginStatus, ...]:
    """Run every configured scanner over the delivery's top-level files.

    With ``preflight_only`` nothing is scanned: each scanner is found, hashed, version-checked
    and its database dated, which is what ``superscrubber104 plugins check`` reports.
    """
    scanners = tuple(scanners) if scanners is not None else default_scanners()
    configured = _with_index(ctx.policy.plugins) if preflight_only else ctx.policy.plugins
    known = {s.name for s in scanners}
    statuses: list[PluginStatus] = []
    for name in sorted(set(configured) - known):
        reason = "superscrubber104 has no plugin of this name"
        statuses.append(PluginStatus(name, present=False, reason=reason))
        if configured[name].required:
            ctx.recorder.fail(
                "plugin.required.missing",
                plugin_subject(name),
                tool=TOOL,
                detail={"reason": reason},
            )
    ran: set[str] = set()
    failed: dict[str, list[str]] = {}  # capability -> why each configured scanner did not run
    progress = ctx.progress
    if not preflight_only:
        progress.emit("phase", name="scanners", total=len(scanners))
    with tempfile.TemporaryDirectory(prefix="superscrubber104-scan-") as scratch:
        for scanner in scanners:
            if getattr(scanner, "enriches", False) and not preflight_only:
                continue  # it ran before the analysis was final (identify_components)
            policy = configured.get(scanner.name)
            if policy is None:
                if not preflight_only:
                    progress.emit("scanner", name=scanner.name, state="not-configured")
                continue
            workdir = Path(scratch) / scanner.name
            workdir.mkdir()
            if not preflight_only:
                progress.emit("scanner", name=scanner.name, state="preflight")
            status, ready = Preflight(scanner, policy, ctx, workdir).run()
            statuses.append(status)
            if preflight_only:
                continue
            if ready is None:
                why = f"{scanner.name} is configured but failed its pre-flight (see plugin.*)"
                failed.setdefault(scanner.capability, []).append(why)
                progress.emit("scanner", name=scanner.name, state="failed", reason=status.reason)
                continue
            progress.emit("scanner", name=scanner.name, state="running")
            try:
                scanner.scan(ready, targets, analysis, ctx)
            except Exception as exc:
                subject = plugin_subject(scanner.name)
                error = str(exc) if isinstance(exc, ScanError) else f"{type(exc).__name__}: {exc}"
                ctx.recorder.error("plugin.scan.error", subject, tool=ready.tool, error=error)
                why = f"{scanner.name} is configured but failed (see plugin.scan.error)"
                failed.setdefault(scanner.capability, []).append(why)
                progress.emit("scanner", name=scanner.name, state="failed", reason="scan error")
                continue
            progress.emit("scanner", name=scanner.name, state="done")
            ran.add(scanner.capability)
    for capability, (rules, applies, reason) in CAPABILITIES.items():
        if capability not in ran and not preflight_only and applies(analysis):
            why = "; ".join(failed.get(capability, [])) or reason
            ctx.recorder.not_assessed(rules, Subject.bundle(), tool=TOOL, reason=why)
    return tuple(sorted(statuses, key=lambda s: s.name))
