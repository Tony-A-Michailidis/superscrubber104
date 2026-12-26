"""Closing an analysis: assemble units from claims and attach what was verified."""

from collections import defaultdict
from collections.abc import Sequence
from dataclasses import replace

from superscrubber104.analyzer import RUNTIME, Analyzer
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
    return Analysis.create(RUNTIME, artifacts, units, components)


# Checks across the whole delivery, run after every unit is assembled (none in this edition).
_CHECKS: tuple[str, ...] = ()
