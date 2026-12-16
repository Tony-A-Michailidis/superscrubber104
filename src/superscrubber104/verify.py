"""``superscrubber104 verify``: check a bundle on the receiving side.

Nothing is believed because the packing side said so. The signature is checked against keys
pinned in *this* side's policy, every byte is re-hashed, the content is re-inspected with this
side's tool and limits, and decisions are made with this side's policy. The packer's analysis and
assessment are covered by the signature but are never read as input.
"""

import json
import shutil
import tempfile
from collections.abc import Callable, Collection, Sequence
from dataclasses import dataclass, replace
from datetime import datetime
from pathlib import Path

from superscrubber104 import bundle as layout
from superscrubber104 import volumes
from superscrubber104.analysis import finish
from superscrubber104.analyzer import TOOL, Analyzer
from superscrubber104.approvals import count_approvals
from superscrubber104.checks.inventory import check_paths, check_request
from superscrubber104.checks.mirrors import check_rollback, mirror_snapshots
from superscrubber104.checks.transfer import check_policy, check_transfer
from superscrubber104.checks.units import check_request_units
from superscrubber104.core import chainlog
from superscrubber104.core.canonical import canonical_bytes, sha256_digest
from superscrubber104.core.errors import ConfigError, Superscrubber104Error
from superscrubber104.core.interfaces import Context, Handler
from superscrubber104.core.model import (
    Analysis,
    ApprovalRecord,
    ArtifactRef,
    Assessment,
    Decision,
    Entry,
    EntryType,
    Finding,
    Manifest,
    PluginStatus,
    Provenance,
    Receipt,
    Stage,
    Subject,
)
from superscrubber104.core.policy import KeyRole, Policy
from superscrubber104.core.progress import NO_PROGRESS, Progress, Steps, byte_meter
from superscrubber104.core.request import TransferRequest, parse_request
from superscrubber104.core.serde import from_data
from superscrubber104.core.signing import Envelope, Signer, VerifyKey, sign_envelope
from superscrubber104.handlers import default_handlers
from superscrubber104.hashing import CHUNK_SIZE, hash_stream
from superscrubber104.ledger import Ledger, check_ledger_signer, receipt_keys
from superscrubber104.scanners import (
    announce_scanners,
    identify_components,
    run_scanners,
    targets,
)
from superscrubber104.session import Session, utc_now
from superscrubber104.units import default_assemblers
from superscrubber104.volumes import VolumeIndex
from superscrubber104.walker import FileView, Source, scan

# The most chunks one file may be split into. The chunk size is the packer's, so it is trusted for
# nothing: a manifest that splits a file finer than this is malformed, and a file on disk that has
# grown past it is hashed in whole-sized chunks. Real bundles use 64 MiB chunks (4 TiB per file).
MAX_CHUNKS = 1 << 16

_CONTENT_RULES = (
    "integrity.hash.mismatch",
    "integrity.entry.missing",
    "integrity.entry.unexpected",
)


def _size_on_disk(location: Path) -> int:
    try:
        return location.stat().st_size
    except OSError:
        return 0


@dataclass(frozen=True, slots=True)
class Verified:
    """What ``verify(use=...)`` hands over: the trusted manifest, the re-derived analysis and
    assessment, and every payload file as it was re-hashed (``FileView.location`` on disk)."""

    manifest: Manifest
    manifest_digest: str | None
    analysis: Analysis
    assessment: Assessment
    files: dict[str, FileView]
    bundle_id: str | None


@dataclass(frozen=True, slots=True)
class VerifyResult:
    assessment: Assessment
    provenance: Provenance | None
    receipt: Receipt | None
    outputs: tuple[Path, ...] = ()
    analysis: Analysis | None = None


class _Verifier:
    def __init__(
        self, bundle: Path, policy: Policy, pubkey: VerifyKey | None, ctx: Context
    ) -> None:
        self.bundle = bundle
        self.policy = policy
        self.pubkey = pubkey
        self.ctx = ctx
        self.recorder = ctx.recorder
        self.subject = Subject.bundle()
        self.subjects: dict[str, str] = {}
        self.provenance: Provenance | None = None
        self.statement_digest: str | None = None
        self.manifest: Manifest | None = None
        self.manifest_digest: str | None = None
        self.request: TransferRequest | None = None
        self.request_bytes: bytes | None = None  # exactly the bytes checked against the statement
        self.files: dict[str, FileView] = {}
        self.packers: list[str] = []  # trusted keys that signed the statement
        self.custody_check: chainlog.ChainCheck | None = None
        self.plugins: tuple[PluginStatus, ...] = ()
        self.analysis: Analysis | None = None  # this side's own analysis, for reports
        self.volume_index: VolumeIndex | None = None
        self.volume_dirs: tuple[Path, ...] = ()
        self.bases: tuple[Path, ...] = ()  # accepted earlier bundles a delta draws on
        self._base_sources: list[dict[str, Source]] | None = None
        self.scratch = Path(tempfile.mkdtemp(prefix="superscrubber104-verify-"))

    # --- trust ----------------------------------------------------------------------------------

    def resolve(self, key_id: str) -> VerifyKey | None:
        """A key this side knows: pinned in policy, or the command-line key if nothing is pinned."""
        signer = self.policy.signer(key_id)
        if signer is not None:
            return signer.load()
        if self.pubkey is not None and self.pubkey.key_id == key_id:
            return self.pubkey
        return None

    def _malformed(self, what: str, error: object = None) -> None:
        detail = {"file": what} | ({"error": str(error)} if error else {})
        self.recorder.fail(
            "integrity.bundle.malformed", self.subject, tool=TOOL, detail=detail, discriminator=what
        )

    def statement(self) -> None:
        """Check the signature, then read what was signed."""
        rules = ("integrity.signature.invalid", "integrity.signature.untrusted-key")
        path = self.bundle / layout.STATEMENT
        try:
            raw = path.read_bytes()
            envelope = Envelope.from_data(json.loads(raw))
            if envelope.payload_type != layout.STATEMENT_PAYLOAD_TYPE:
                raise ConfigError(f"unexpected payload type {envelope.payload_type!r}")
            subjects, provenance = layout.parse_statement(envelope.payload)
        except (OSError, ValueError, Superscrubber104Error) as exc:
            self._malformed(layout.STATEMENT, exc)
            self.recorder.not_assessed(
                rules, self.subject, tool=TOOL, reason="the signed statement could not be read"
            )
            return
        self.statement_digest = sha256_digest(raw)

        today = self.ctx.now.date()
        good, bad = envelope.verified_by(self.resolve)
        if bad:
            self.recorder.fail(
                "integrity.signature.invalid", self.subject, tool=TOOL, detail={"keyIds": [*bad]}
            )
        else:
            self.recorder.passed("integrity.signature.invalid")

        trusted, reasons = [], {}
        for key_id in good:
            signer = self.policy.signer(key_id)
            if signer is None:  # the command-line key
                trusted.append(key_id)
                self.recorder.fail(
                    "trust.signer.unpinned", self.subject, tool=TOOL, detail={"keyId": key_id}
                )
            elif problem := signer.problem(KeyRole.PACK, today, provenance.source):
                reasons[key_id] = problem
            else:
                trusted.append(key_id)
        if trusted:
            self.packers = trusted
            self.recorder.passed("integrity.signature.untrusted-key")
            # Only a statement signed by a trusted key says anything about the bundle.
            self.subjects, self.provenance = subjects, provenance
        else:
            self.recorder.fail(
                "integrity.signature.untrusted-key",
                self.subject,
                tool=TOOL,
                detail={
                    "signedBy": [s.key_id for s in envelope.signatures],
                    "reasons": dict(reasons) or "no signature from a key this side knows",
                },
            )

    def control_files(self) -> None:
        """Compare each signed file with the statement, and load the manifest and request."""
        contents: dict[str, bytes] = {}
        for name, expected in sorted(self.subjects.items()):
            if name not in layout.SIGNED_FILES:
                self._malformed(name, "statement names a file that is not part of a bundle")
                continue
            try:
                data = (self.bundle / name).read_bytes()
            except OSError as exc:
                self._malformed(name, exc)
                continue
            if sha256_digest(data) == f"sha256:{expected}":
                contents[name] = data
                self.recorder.passed("integrity.statement.subject-mismatch")
            else:
                self.recorder.fail(
                    "integrity.statement.subject-mismatch",
                    self.subject,
                    tool=TOOL,
                    detail={"file": name},
                    discriminator=name,
                )

        for item in sorted(self.bundle.iterdir()):
            uncovered = bool(self.subjects) and item.name in layout.SIGNED_FILES
            if item.name not in layout.BUNDLE_FILES or (
                uncovered and item.name not in self.subjects
            ):
                self.recorder.fail(
                    "integrity.entry.unexpected",
                    self.subject,
                    tool=TOOL,
                    detail={"file": item.name, "where": "bundle root"},
                    discriminator=item.name,
                )

        if layout.MANIFEST in contents:
            try:
                self.manifest = from_data(Manifest, json.loads(contents[layout.MANIFEST]))
                self.manifest_digest = sha256_digest(contents[layout.MANIFEST])
            except (ValueError, Superscrubber104Error) as exc:
                self._malformed(layout.MANIFEST, exc)
            if self.manifest is not None:
                limit = self.manifest.chunk_size * MAX_CHUNKS
                if fine := next((e for e in self.manifest.entries if e.size > limit), None):
                    self.manifest = None
                    self._malformed(
                        layout.MANIFEST,
                        f"chunk size {limit // MAX_CHUNKS} splits {fine.path!r} into more than "
                        f"{MAX_CHUNKS} chunks",
                    )
        elif self.subjects and layout.MANIFEST not in self.subjects:
            self._malformed(layout.MANIFEST, "the statement does not cover a manifest")
        if layout.VOLUMES in contents:
            try:
                self.volume_index = volumes.load_index(contents[layout.VOLUMES])
            except (ValueError, TypeError) as exc:
                self._malformed(layout.VOLUMES, exc)
        if layout.REQUEST in contents:
            try:
                self.request = parse_request(contents[layout.REQUEST], layout.REQUEST)
                self.request_bytes = contents[layout.REQUEST]
            except Superscrubber104Error as exc:
                self._malformed(layout.REQUEST, exc)

    # --- content --------------------------------------------------------------------------------

    def payload(self) -> None:
        """Re-hash the payload and compare it, in both directions, with the manifest."""
        if self.manifest is None:
            self.recorder.not_assessed(
                _CONTENT_RULES, self.subject, tool=TOOL, reason="there is no trusted manifest"
            )
            return
        recorder, root = self.recorder, self.bundle / layout.PAYLOAD
        resolved: volumes.Resolved | None = None
        if self.volume_index is not None:
            resolved = volumes.resolve(
                self.bundle, self.volume_index, self.volume_dirs, self.scratch
            )
            found: dict[str, Source] = dict(resolved.sources)
        else:
            found = {s.path: s for s in scan("", root)} if root.is_dir() else {}
        matched = 0
        progress = self.ctx.progress
        stored = [e for e in self.manifest.entries if e.entry_type is EntryType.FILE]
        announce_scanners(self.ctx)
        progress.emit("phase", name="read", total=len(stored), bytes=sum(e.size for e in stored))
        read = read_bytes = 0

        for entry in self.manifest.entries:
            subject = Subject.of_path(entry.path)
            if entry.entry_type is EntryType.FILE:
                read += 1
                progress.emit(
                    "file",
                    phase="read",
                    index=read,
                    total=len(stored),
                    path=entry.path,
                    size=entry.size,
                    doneBytes=read_bytes,
                )
                read_bytes += entry.size
            if entry.carried:
                source = self._from_base(entry)
                if source is None:
                    continue
            elif entry.entry_type is EntryType.DIRECTORY and resolved is not None:
                matched += 1  # volumes hold files; directories are implied by them
                continue
            elif entry.entry_type not in (EntryType.FILE, EntryType.DIRECTORY):
                continue  # links and special files are recorded but never stored
            else:
                source = found.pop(entry.path, None)
            if source is None or source.entry_type is not entry.entry_type:
                detail: dict[str, object] = {"expected": entry.entry_type.value}
                if resolved is not None and resolved.missing_volumes:
                    detail["missingVolumes"] = resolved.missing_volumes
                recorder.fail("integrity.entry.missing", subject, tool=TOOL, detail=detail)
                continue
            recorder.passed("integrity.entry.missing")
            matched += 1
            if entry.entry_type is EntryType.DIRECTORY:
                continue
            meter = byte_meter(progress, "read", entry.path, entry.size, read_bytes - entry.size)
            # A file that has grown past what the manifest records cannot match it; it is not
            # split into more chunks than the recorded size allows.
            chunk_size = self.manifest.chunk_size
            if _size_on_disk(source.location) > chunk_size * MAX_CHUNKS:
                chunk_size = max(chunk_size, CHUNK_SIZE)
            with source.location.open("rb") as stream:
                actual = hash_stream(stream, chunk_size=chunk_size, on_bytes=meter)
            self.files[entry.path] = FileView(
                ArtifactRef(entry.path), source.location, actual.size, actual.sha256, self.files.get
            )
            if actual.sha256 == entry.sha256 and actual.size == entry.size:
                recorder.passed("integrity.hash.mismatch")
                continue
            damaged = [
                index
                for index, expected in enumerate(entry.chunks)
                if chunk_size != self.manifest.chunk_size
                or index >= len(actual.chunks)
                or actual.chunks[index] != expected
            ]
            recorder.fail(
                "integrity.hash.mismatch",
                subject,
                tool=TOOL,
                detail={
                    "expectedSha256": entry.sha256,
                    "actualSha256": actual.sha256,
                    "expectedSize": entry.size,
                    "actualSize": actual.size,
                    "damagedChunks": [*damaged],
                    "chunkSize": self.manifest.chunk_size,
                    **(
                        {"damagedPieces": resolved.damaged[entry.path]}
                        if resolved is not None and entry.path in resolved.damaged
                        else {}
                    ),
                },
            )

        leftovers = resolved.unexpected if resolved is not None else []
        # Left over: on disk (or in the volume index) but not in the manifest.
        for path, source in [*sorted(found.items()), *((s.path, s) for s in leftovers)]:
            ref = ArtifactRef(path, unsafe=not source.safe)
            recorder.fail(
                "integrity.entry.unexpected",
                Subject.of_artifact(ref),
                tool=TOOL,
                detail={"type": source.entry_type.value},
            )
            if source.safe and source.entry_type is EntryType.FILE:
                with source.location.open("rb") as stream:
                    actual = hash_stream(stream)
                self.files[path] = FileView(
                    ref, source.location, actual.size, actual.sha256, self.files.get
                )
        recorder.passed("integrity.entry.unexpected", matched)

    def _from_base(self, entry: Entry) -> Source | None:
        """A carried entry's content, from the accepted base bundles given with ``--base``."""
        subject = Subject.of_path(entry.path)
        if not self.bases:
            self.recorder.not_assessed(
                ("integrity.hash.mismatch",),
                subject,
                tool=TOOL,
                reason="carried from the base snapshot; give the accepted base bundle with --base",
            )
            return None
        if self._base_sources is None:
            self._base_sources = [self._sources_of(base) for base in self.bases]
        for sources in self._base_sources:
            if entry.path in sources:
                return sources[entry.path]
        return None  # reported as missing: no base holds it

    def _sources_of(self, bundle: Path) -> dict[str, Source]:
        if (bundle / layout.VOLUMES).is_file():
            index = volumes.load_index((bundle / layout.VOLUMES).read_bytes())
            return volumes.resolve(bundle, index, (), self.scratch).sources
        root = bundle / layout.PAYLOAD
        return {s.path: s for s in scan("", root)} if root.is_dir() else {}

    def inspect(self, handlers: Sequence[Handler]) -> None:
        """Re-run inspection on everything present, with this side's handlers and limits."""
        # The request (verified with the statement) says which folders are knowledge-base corpora.
        corpora = self.request.corpora if self.request else ()
        with tempfile.TemporaryDirectory(prefix="superscrubber104-") as scratch:
            analyzer = Analyzer(replace(self.ctx, corpora=corpora), handlers, Path(scratch))
            files, progress = self.files, self.ctx.progress
            progress.emit(
                "phase", name="analyse", total=len(files), bytes=sum(v.size for v in files.values())
            )
            for index, view in enumerate(files.values(), 1):
                progress.emit(
                    "file",
                    phase="analyse",
                    index=index,
                    total=len(files),
                    path=view.ref.path,
                    size=view.size,
                )
                analyzer.analyze(view)
            progress.emit("phase", name="units")
            analysis = finish(analyzer, default_assemblers())
        analysis, identified = identify_components(self.ctx, analysis)
        self.analysis = analysis
        scanned = run_scanners(self.ctx, targets(self.files.values()), analysis)
        self.plugins = tuple(sorted(identified + scanned, key=lambda s: s.name))
        if self.manifest is not None:
            check_paths(self.manifest.entries, self.ctx)
            check_request(self.request, self.manifest.entries, self.ctx)
            check_request_units(self.request, analysis.units, self.ctx)

    # --- history --------------------------------------------------------------------------------

    def custody(self) -> None:
        if self.provenance is None:
            self.recorder.not_assessed(
                ("integrity.custody.broken",),
                self.subject,
                tool=TOOL,
                reason="there is no trusted statement to anchor the custody log to",
            )
            return
        # Anyone handling the bundle may append to this log, so an event from an unknown
        # signer is not damage: it simply carries no weight. Damage is a broken chain, a
        # signature that does not verify, or a first event that is not the packer's.
        try:
            events = chainlog.read(self.bundle / layout.CUSTODY)
            self.custody_check = chainlog.verify(events, self.resolve)
            problems = list(self.custody_check.broken)
        except Superscrubber104Error as exc:
            events, problems = [], [str(exc)]
        first = events[0] if events else None
        if first is None:
            problems.append("the custody log is missing or empty")
        elif (
            first.type != layout.EVENT_PACKED
            or first.actor not in self.packers
            or self.custody_check is None
            or first not in self.custody_check.verified
            or first.data.get("manifestDigest") != self.manifest_digest
            or first.data.get("statementDigest") != self.statement_digest
            or first.data.get("bundleId") != self.provenance.bundle_id
        ):
            problems.append("the first event is not the 'packed' event for this bundle")
        if problems:
            self.custody_check = None  # approvals in a damaged log are not counted
            self.recorder.fail(
                "integrity.custody.broken",
                self.subject,
                tool=TOOL,
                detail={"problems": [*problems]},
            )
        else:
            self.recorder.passed("integrity.custody.broken")

    def approvals(
        self, findings: Sequence[Finding], decisions: Sequence[Decision]
    ) -> tuple[set[str], tuple[ApprovalRecord, ...]]:
        if self.custody_check is None:
            return set(), ()
        return count_approvals(
            self.custody_check,
            policy=self.policy,
            manifest_digest=self.manifest_digest,
            packers=self.packers,
            findings=findings,
            decisions=decisions,
            today=self.ctx.now.date(),
        )

    def history(self, ledger: Ledger | None, accepted: Collection[str]) -> None:
        if ledger is not None:
            signed = bool(self.policy.signers_with_role(KeyRole.RECEIPT))
            problems = ledger.load(receipt_keys(self.policy), require_signed=signed)
            if problems:
                self.recorder.fail(
                    "integrity.ledger.broken",
                    self.subject,
                    tool=TOOL,
                    detail={"problems": [*problems]},
                )
            else:
                self.recorder.passed("integrity.ledger.broken")
        check_policy(self.ctx)
        if self.provenance is not None:
            base = self.manifest.base if self.manifest else None
            check_transfer(self.provenance, base, ledger, self.ctx, self.statement_digest, accepted)
        if self.analysis is not None:
            check_rollback(self.analysis.units, ledger, self.ctx)


def verify(
    bundle: Path,
    *,
    policy: Policy,
    pubkey: VerifyKey | None = None,
    state: Path | None = None,
    receipt_signer: Signer | None = None,
    out: Path | None = None,
    handlers: Sequence[Handler] | None = None,
    now: datetime | None = None,
    volume_dirs: Sequence[Path] = (),
    bases: Sequence[Path] = (),
    use: Callable[[Verified], None] | None = None,
    progress: Progress = NO_PROGRESS,
    accepted: Collection[str] = (),
) -> VerifyResult:
    """Verify ``bundle`` against ``policy``.

    ``volume_dirs`` are media holding the volumes of a multi-volume bundle (by default they are
    looked for under the bundle). ``bases`` are accepted earlier bundles that a delta bundle's
    carried files come from; each carried file is re-hashed there against this manifest.

    ``state`` is this side's state directory; with it, the import is checked against, and then
    recorded in, the ledger. ``out`` receives the assessment and receipt (default: under ``state``).

    ``use`` is called with the verified content while it is still on disk (split files of a
    multi-volume bundle are reassembled only for the duration of the call): that is how
    ``superscrubber104 stage`` copies exactly what was just verified.

    ``accepted`` is for that re-verification only: the statement digests this side's verified
    ledger records as accepted for the bundle. Without ``state``, the replay checks of exactly
    such a statement are taken as made at its acceptance instead of not assessed.
    """
    if not (bundle / layout.DESCRIPTOR).is_file():
        raise ConfigError(f"not a superscrubber104 bundle (no {layout.DESCRIPTOR}): {bundle}")
    if pubkey is not None and policy.signers_with_role(KeyRole.PACK):
        raise ConfigError("the policy pins its own pack signers; --pubkey cannot add another")
    now = now or utc_now()
    if state is not None:
        check_ledger_signer(policy, receipt_signer, now.date())
    session = Session.start(policy, now, progress=progress)
    ledger = Ledger(state) if state is not None else None

    verifier = _Verifier(bundle, policy, pubkey, session.ctx)
    verifier.volume_dirs, verifier.bases = tuple(volume_dirs), tuple(bases)
    try:
        verifier.statement()
        verifier.control_files()
        verifier.payload()
        verifier.inspect(handlers or default_handlers())
        progress.emit("phase", name="checks")
        step = Steps(progress, "checks", 2)
        step("Checking the chain of custody")
        verifier.custody()
        step("Checking the ledger of earlier imports (replay, order, expiry)")
        verifier.history(ledger, accepted)
        progress.emit("phase", name="assess")
        Steps(progress, "assess", 1)("Deciding every finding under this side's policy")
        assessment = session.finish(
            Stage.VERIFY,
            manifest_digest=verifier.manifest_digest,
            content_hashes={p: view.sha256 for p, view in verifier.files.items() if view.sha256},
            approvals=verifier.approvals,
            plugins=verifier.plugins,
        )
        if use is not None and verifier.manifest is not None and verifier.analysis is not None:
            use(
                Verified(
                    manifest=verifier.manifest,
                    manifest_digest=verifier.manifest_digest,
                    analysis=verifier.analysis,
                    assessment=assessment,
                    files=dict(verifier.files),
                    bundle_id=verifier.provenance.bundle_id if verifier.provenance else None,
                )
            )
    finally:
        shutil.rmtree(verifier.scratch, ignore_errors=True)
    assessment_bytes = layout.encode(assessment)

    receipt: Receipt | None = None
    provenance = verifier.provenance
    if provenance and verifier.manifest_digest and verifier.statement_digest:
        receipt = Receipt(
            bundle_id=provenance.bundle_id,
            manifest_digest=verifier.manifest_digest,
            statement_digest=verifier.statement_digest,
            assessment_digest=sha256_digest(assessment_bytes),
            policy_digest=policy.digest,
            verdict=assessment.summary.verdict,
            verified_at=now,
            bundle_created_at=provenance.created_at,
            enclave=policy.identity.enclave if policy.identity else None,
            source=provenance.source,
            stream=provenance.stream,
            request_id=provenance.request_id,
            verifier_key_id=receipt_signer.key_id if receipt_signer else None,
            snapshots=mirror_snapshots(verifier.analysis.units) if verifier.analysis else {},
        )

    outputs: list[Path] = []
    if out is None and state is not None and receipt is not None:
        out = state / "imports" / f"{now:%Y%m%dT%H%M%SZ}-{receipt.bundle_id[:12]}"
    if out is not None:
        out.mkdir(parents=True, exist_ok=True)
        outputs.append(out / "assessment.verify.json")
        outputs[-1].write_bytes(assessment_bytes)
        if verifier.analysis is not None:  # re-derived here; what reports on this import read
            outputs.append(out / "analysis.verify.json")
            outputs[-1].write_bytes(layout.encode(verifier.analysis))
        if verifier.request_bytes is not None:  # never read again from the bundle
            outputs.append(out / layout.REQUEST)
            outputs[-1].write_bytes(verifier.request_bytes)
        if receipt is not None:
            payload = layout.encode(receipt)
            if receipt_signer is not None:
                envelope = sign_envelope(layout.RECEIPT_PAYLOAD_TYPE, payload, receipt_signer)
                outputs.append(out / "receipt.dsse.json")
                outputs[-1].write_bytes(canonical_bytes(envelope.to_data()))
            else:
                outputs.append(out / "receipt.json")
                outputs[-1].write_bytes(payload)
    # Last: an import is recorded as seen only once its evidence is on disk.
    if ledger is not None and receipt is not None:
        ledger.append(receipt, now=now, signer=receipt_signer)
    return VerifyResult(assessment, provenance, receipt, tuple(outputs), verifier.analysis)
