"""``superscrubber104 pack``: inventory, inspect and sign a delivery into a bundle."""

import os
import tempfile
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from superscrubber104 import bundle as layout
from superscrubber104.analysis import finish
from superscrubber104.analyzer import TOOL, Analyzer
from superscrubber104.checks.inventory import check_paths, check_request
from superscrubber104.checks.transfer import check_policy
from superscrubber104.core import chainlog
from superscrubber104.core.canonical import canonical_bytes, sha256_digest
from superscrubber104.core.errors import ConfigError
from superscrubber104.core.interfaces import Handler
from superscrubber104.core.model import (
    ArtifactRef,
    Assessment,
    BundleDescriptor,
    Entry,
    EntryType,
    Manifest,
    Provenance,
    Stage,
    Subject,
    Verdict,
)
from superscrubber104.core.policy import Policy
from superscrubber104.core.progress import (
    NO_PROGRESS,
    Progress,
    Steps,
    byte_meter,
    watching,
)
from superscrubber104.core.request import TransferRequest, load_request
from superscrubber104.core.signing import Signer, sign_envelope
from superscrubber104.handlers import default_handlers
from superscrubber104.hashing import CHUNK_SIZE, FileDigest, hash_stream
from superscrubber104.session import Session, utc_now
from superscrubber104.walker import FileView, Source, measure, plan_inputs, scan


@dataclass(frozen=True, slots=True)
class PackResult:
    bundle: Path
    assessment: Assessment
    manifest_digest: str
    signed: bool  # False when blocking findings stopped the bundle from being signed


def _store(
    source: Source,
    target: Path,
    chunk_size: int,
    link: bool,
    meter: Callable[[int], None] | None = None,
) -> tuple[FileDigest, Path]:
    """Put one file in the payload. Returns its digest and where analysis reads it."""
    if link:
        try:
            os.link(source.location, target)
        except OSError:
            pass  # another filesystem, or links not allowed: copy instead
        else:
            with target.open("rb") as stream:
                return hash_stream(stream, chunk_size=chunk_size, on_bytes=meter), target
    with source.location.open("rb") as stream, target.open("xb") as sink:
        digest = hash_stream(stream, sink=sink, chunk_size=chunk_size, on_bytes=meter)
        return digest, target


def _size(location: Path) -> int:
    try:
        return location.stat().st_size
    except OSError:
        return 0


def _prepare_output(output: Path, inputs: Sequence[Path]) -> None:
    if output.exists() and (not output.is_dir() or any(output.iterdir())):
        raise ConfigError(f"output must be a new or empty directory: {output}")
    resolved = output.resolve()
    for path in inputs:
        source = path.resolve()
        if resolved == source or source in resolved.parents:
            raise ConfigError(f"output {output} is inside input {path}; it would pack itself")
    output.mkdir(parents=True, exist_ok=True)


def pack(
    inputs: Sequence[Path],
    output: Path,
    *,
    signer: Signer,
    policy: Policy,
    request_path: Path | None = None,
    handlers: Sequence[Handler] | None = None,
    now: datetime | None = None,
    bundle_id: str | None = None,
    chunk_size: int = CHUNK_SIZE,
    link: bool = False,
    progress: Progress = NO_PROGRESS,
) -> PackResult:
    """Build a bundle from ``inputs`` in ``output``.

    The bundle is signed unless it is refused outright (a failure nothing can override, such
    as a file name that cannot be stored). Everything is still written then, so the findings
    can be reviewed, but there is no statement and nothing to transfer. A bundle with policy
    blockers is signed: whether to override them is for approvers and the receiving side.

    ``link`` hard-links files into the payload instead of copying them, when the filesystem
    allows.
    """
    now = now or utc_now()
    request: TransferRequest | None = load_request(request_path) if request_path else None
    planned = plan_inputs(inputs)
    _prepare_output(output, inputs)
    session = Session.start(policy, now, request.corpora if request else (), progress)
    ctx, recorder = session.ctx, session.ctx.recorder

    payload = output / layout.PAYLOAD
    payload.mkdir()
    entries: list[Entry] = []
    files: dict[str, FileView] = {}

    with tempfile.TemporaryDirectory(prefix="superscrubber104-") as scratch:
        analyzer = Analyzer(ctx, handlers or default_handlers(), Path(scratch))

        total_files, total_bytes = measure(planned) if watching(progress) else (None, None)
        progress.emit("phase", name="read", total=total_files, bytes=total_bytes)
        read_bytes = 0
        for prefix, location in planned:
            for source in scan(prefix, location):
                if not source.safe:
                    ref = ArtifactRef(source.path, unsafe=True)
                    recorder.fail("path.name.unsafe", Subject.of_artifact(ref), tool=TOOL)
                    analyzer.record(ref, source.entry_type)
                    continue
                recorder.passed("path.name.unsafe")
                ref = ArtifactRef(source.path)
                target = payload / source.path
                if source.entry_type is EntryType.FILE:
                    size = _size(source.location)
                    progress.emit(
                        "file",
                        phase="read",
                        index=len(files) + 1,
                        total=total_files,
                        path=source.path,
                        size=size,
                        doneBytes=read_bytes,
                    )
                    meter = byte_meter(progress, "read", source.path, size, read_bytes)
                    content, location = _store(source, target, chunk_size, link, meter)
                    read_bytes += content.size
                    entries.append(
                        Entry(
                            path=source.path,
                            entry_type=EntryType.FILE,
                            size=content.size,
                            hashes={"sha256": content.sha256},
                            chunks=content.chunks,
                        )
                    )
                    files[source.path] = FileView(
                        ref, location, content.size, content.sha256, files.get
                    )
                    continue
                if source.entry_type is EntryType.DIRECTORY:
                    target.mkdir()
                entries.append(
                    Entry(source.path, source.entry_type, link_target=source.link_target)
                )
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
        analysis = finish(analyzer, ())

    progress.emit("phase", name="checks")
    step = Steps(progress, "checks", 5)
    step("Checking file names and paths")
    check_paths(entries, ctx)
    step("Checking the delivery against the transfer request")
    check_request(request, entries, ctx)
    step("Checking the policy")
    check_policy(ctx)

    step("Writing the manifest")
    manifest = Manifest.create(entries, chunk_size=chunk_size)
    subjects = {layout.MANIFEST: layout.write(output / layout.MANIFEST, manifest)}
    manifest_digest = sha256_digest(subjects[layout.MANIFEST])

    step("Writing the analysis")
    subjects[layout.ANALYSIS] = layout.write(output / layout.ANALYSIS, analysis)

    progress.emit("phase", name="assess")
    decide = Steps(progress, "assess", 2)
    decide("Deciding every finding under the policy")
    assessment = session.finish(
        Stage.PACK,
        manifest_digest=manifest_digest,
        content_hashes={e.path: e.hashes["sha256"] for e in entries if e.sha256},
    )
    subjects[layout.ASSESSMENT] = layout.write(output / layout.ASSESSMENT, assessment)

    if request_path is not None:
        subjects[layout.REQUEST] = request_path.read_bytes()
        (output / layout.REQUEST).write_bytes(subjects[layout.REQUEST])

    layout.write(output / layout.DESCRIPTOR, BundleDescriptor())
    signed = assessment.summary.verdict is not Verdict.REFUSED
    decide("Signing the bundle" if signed else "Refused: writing the bundle without a signature")
    if signed:
        provenance = Provenance(
            bundle_id=bundle_id or uuid.uuid4().hex,
            created_at=now,
            tool=TOOL,
            policy_digest=policy.digest,
            source=request.source if request else None,
            destination=request.destination if request else None,
            stream=request.stream if request else "default",
            profile=request.profile.value if request else "routine",
            request_id=request.id if request else None,
        )
        statement = layout.build_statement(
            {name: sha256_digest(data).removeprefix("sha256:") for name, data in subjects.items()},
            provenance,
        )
        envelope = canonical_bytes(
            sign_envelope(layout.STATEMENT_PAYLOAD_TYPE, statement, signer).to_data()
        )
        (output / layout.STATEMENT).write_bytes(envelope)
        chainlog.append(
            output / layout.CUSTODY,
            layout.EVENT_PACKED,
            {
                "bundleId": provenance.bundle_id,
                "manifestDigest": manifest_digest,
                "statementDigest": sha256_digest(envelope),
            },
            now=now,
            signer=signer,
        )
    return PackResult(output, assessment, manifest_digest, signed)
