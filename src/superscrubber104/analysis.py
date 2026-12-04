"""Closing an analysis: assemble units from claims, attach what was verified, check trust."""

from collections import defaultdict
from collections.abc import Sequence
from dataclasses import replace

from superscrubber104.analyzer import RUNTIME, Analyzer
from superscrubber104.checks.evals import check_evals
from superscrubber104.checks.offline import check_offline
from superscrubber104.checks.provenance import check_upstream_trust
from superscrubber104.checks.renamed import check_renamed_packages
from superscrubber104.core.interfaces import UnitAssembler
from superscrubber104.core.model import (
    Analysis,
    ArtifactRef,
    Component,
    Subject,
    ToolRef,
    Unit,
    Verification,
)
from superscrubber104.handlers.ide import check_extension_dependencies
from superscrubber104.handlers.packages.linux import check_superseded
from superscrubber104.units.knowledge_base import link_knowledge_bases
from superscrubber104.units.repo_mirror import check_mirror_content
from superscrubber104.units.runtime_profile import link_runtime_profiles


def finish(analyzer: Analyzer, assemblers: Sequence[UnitAssembler]) -> Analysis:
    ctx = analyzer.ctx
    units: list[Unit] = []
    components: list[Component] = list(analyzer.components)
    verified: dict[ArtifactRef, list[Verification]] = defaultdict(list)
    working = [
        (a, claims)
        for a in assemblers
        if (claims := [c for c in analyzer.claims if c.kind is a.kind])
    ]
    steps = len(working) + len(_CHECKS)
    for index, (assembler, claims) in enumerate(working, 1):
        ctx.progress.emit(
            "step",
            phase="units",
            index=index,
            total=steps,
            label=f"Assembling {assembler.kind.value.replace('-', ' ')} units "
            f"from {len(claims)} files",
        )
        try:
            for assembly in assembler.assemble(claims, ctx):
                units.append(assembly.unit)
                components.extend(assembly.components)
                for ref, verifications in assembly.verifications.items():
                    verified[ref].extend(verifications)
        except Exception as exc:  # an assembler bug must not lose the rest of the evidence
            ctx.recorder.error(
                "inventory.handler.error",
                Subject.bundle(),
                tool=ToolRef(assembler.name, assembler.version),
                error=f"{type(exc).__name__}: {exc}",
            )
    for ref, checks in analyzer.verifications.items():
        verified[ref].extend(checks)
    artifacts = [
        replace(a, verifications=(*a.verifications, *verified[a.ref])) if a.ref in verified else a
        for a in analyzer.artifacts
    ]
    step = iter(range(len(working) + 1, steps + 1))

    def say(label: str) -> None:
        ctx.progress.emit("step", phase="units", index=next(step), total=steps, label=label)

    say(_CHECKS[0])
    units = link_knowledge_bases(units, ctx)
    say(_CHECKS[1])
    check_offline(analyzer.artifacts, units, ctx)
    say(_CHECKS[2])
    check_evals(analyzer.artifacts, units, ctx)
    say(_CHECKS[3])
    units = link_runtime_profiles(units, analyzer.artifacts, components, ctx)
    say(_CHECKS[4])
    check_mirror_content(analyzer.artifacts, units, ctx)
    say(_CHECKS[5])
    check_extension_dependencies(analyzer.artifacts, ctx)
    say(_CHECKS[6])
    check_superseded(analyzer.artifacts, ctx)
    say(_CHECKS[7])
    check_renamed_packages(analyzer.artifacts, ctx)
    say(_CHECKS[8])
    check_upstream_trust(artifacts, ctx)
    return Analysis.create(RUNTIME, artifacts, units, components)


# The checks across the whole delivery, in the order finish() runs them, as progress names them.
_CHECKS = (
    "Linking knowledge bases to their embedding models",
    "Checking offline readiness across the delivery",
    "Checking evaluation references",
    "Matching units to runtime profiles",
    "Checking package mirror contents",
    "Checking IDE extension dependencies",
    "Checking for superseded OS packages",
    "Checking for renamed packages",
    "Checking upstream signatures and checksums",
)
