"""``superscrubber104 model inspect``: the model package record and findings for paths, without
packing.

Runs the same handlers, assemblers and checks as pack, in place: nothing is copied and nothing is
signed. Useful on the packing side before a transfer, and on the receiving side on content that
arrived some other way.
"""

import tempfile
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from superscrubber104.analysis import finish
from superscrubber104.analyzer import TOOL, Analyzer
from superscrubber104.checks.transfer import check_policy
from superscrubber104.core.interfaces import Handler
from superscrubber104.core.model import (
    Analysis,
    ArtifactRef,
    Assessment,
    EntryType,
    PluginStatus,
    Stage,
    Subject,
)
from superscrubber104.core.policy import Policy
from superscrubber104.core.progress import (
    NO_PROGRESS,
    Progress,
    Steps,
    byte_meter,
    watching,
)
from superscrubber104.handlers import default_handlers
from superscrubber104.hashing import hash_stream
from superscrubber104.scanners import (
    announce_scanners,
    identify_components,
    run_scanners,
    targets,
)
from superscrubber104.session import Session, utc_now
from superscrubber104.units import default_assemblers
from superscrubber104.walker import FileView, measure, plan_inputs, scan


@dataclass(frozen=True, slots=True)
class InspectResult:
    analysis: Analysis
    assessment: Assessment


def inspect_paths(
    inputs: Sequence[Path],
    *,
    policy: Policy,
    now: datetime | None = None,
    handlers: Sequence[Handler] | None = None,
    run_plugins: bool = True,
    corpora: Sequence[str] = (),
    stage: Stage = Stage.INSPECT,
    progress: Progress = NO_PROGRESS,
) -> InspectResult:
    now = now or utc_now()
    planned = plan_inputs(inputs)
    session = Session.start(policy, now, tuple(corpora), progress)
    ctx = session.ctx
    files: dict[str, FileView] = {}
    with tempfile.TemporaryDirectory(prefix="superscrubber104-") as scratch:
        analyzer = Analyzer(ctx, handlers or default_handlers(), Path(scratch))
        if run_plugins:
            announce_scanners(ctx)
        total_files, total_bytes = measure(planned) if watching(progress) else (None, None)
        progress.emit("phase", name="read", total=total_files, bytes=total_bytes)
        read_bytes = 0
        for prefix, location in planned:
            for source in scan(prefix, location):
                if not source.safe:
                    ref = ArtifactRef(source.path, unsafe=True)
                    ctx.recorder.fail("path.name.unsafe", Subject.of_artifact(ref), tool=TOOL)
                    analyzer.record(ref, source.entry_type)
                    continue
                ref = ArtifactRef(source.path)
                if source.entry_type is EntryType.FILE:
                    try:
                        size = source.location.stat().st_size
                    except OSError:
                        size = 0
                    progress.emit(
                        "file",
                        phase="read",
                        index=len(files) + 1,
                        total=total_files,
                        path=source.path,
                        size=size,
                        doneBytes=read_bytes,
                    )
                    with source.location.open("rb") as stream:
                        digest = hash_stream(
                            stream,
                            on_bytes=byte_meter(progress, "read", source.path, size, read_bytes),
                        )
                    read_bytes += digest.size
                    files[source.path] = FileView(
                        ref, source.location, digest.size, digest.sha256, files.get
                    )
                else:
                    analyzer.record(ref, source.entry_type, source.link_target)
        progress.emit(
            "phase", name="analyse", total=len(files), bytes=sum(v.size for v in files.values())
        )
        analysed = 0
        for index, view in enumerate(files.values(), 1):
            progress.emit(
                "file",
                phase="analyse",
                index=index,
                total=len(files),
                path=view.ref.path,
                size=view.size,
                doneBytes=analysed,
            )
            analyzer.analyze(view)
            analysed += view.size
        progress.emit("phase", name="units")
        analysis = finish(analyzer, default_assemblers())
    plugins: tuple[PluginStatus, ...] = ()
    analysis, identified = identify_components(ctx, analysis, run=run_plugins)
    if run_plugins:
        scanned = run_scanners(ctx, targets(files.values()), analysis)
        plugins = tuple(sorted(identified + scanned, key=lambda s: s.name))
    progress.emit("phase", name="checks")
    Steps(progress, "checks", 1)("Checking the policy")
    check_policy(ctx)
    progress.emit("phase", name="assess")
    Steps(progress, "assess", 1)("Deciding every finding under the policy")
    assessment = session.finish(
        stage,
        manifest_digest=None,
        content_hashes={path: view.sha256 for path, view in files.items() if view.sha256},
        plugins=plugins,
    )
    return InspectResult(analysis, assessment)
