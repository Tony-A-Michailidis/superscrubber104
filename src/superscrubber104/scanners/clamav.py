"""ClamAV (``clamscan``): malware and heuristic detections.

superscrubber104 always passes the signature directory from the policy, so the scan uses exactly the
databases that were pinned, never whatever the host's own ``freshclam`` last fetched. The age of
the signatures is read from the CVD/CLD headers, which record when Cisco Talos built them.

ClamAV looks inside archives itself, within limits it cannot go past: it reads no file over
2 GiB - 1 bytes, and scans at most 4000 MiB of what one file unpacks to. Every other limit (the
number of files in an archive, the scan time, the recursion depth) is lifted. What it still cannot
finish is not left there:

* an archive (zip or tar, compressed or not: a container image, a wheel, a PyTorch checkpoint) is
  scanned part by part, each member written to a private folder under an index name and scanned
  on its own, down to three levels; findings are recorded on the member;
* a file over 2 GiB that is not an archive (model weights) is scanned in overlapping slices for
  ClamAV's content signatures, and its whole-file MD5, SHA-1 and SHA-256 are looked up in ClamAV's
  own hash signatures and allow lists, read from the pinned databases. That is recorded as
  ``malware.scan.partial``, saying what was and was not covered, for the policy to weigh.

Anything left (an archive member that cannot be read, a format ClamAV unpacks itself past its
limits) is recorded as not assessed, never as clean.
"""

import gzip
import hashlib
import os
import re
import shutil
import tarfile
from collections.abc import Iterator, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import IO

from superscrubber104.archive import ARCHIVE_ERRORS, capped, iter_members
from superscrubber104.core.interfaces import Context
from superscrubber104.core.model import Analysis, ArtifactRef, EntryType, Subject
from superscrubber104.core.paths import check_member_name
from superscrubber104.core.policy import PluginPolicy
from superscrubber104.core.progress import ScannerSteps
from superscrubber104.scanners.base import DataInfo, Ready, ScanError, Target, files_under

# Every file type clamscan loads from a database directory (signatures, allow lists, YARA).
SIGNATURE_SUFFIXES = frozenset(
    {
        ".cvd", ".cld", ".cud", ".hdb", ".hsb", ".hdu", ".hsu", ".mdb", ".msb", ".mdu", ".msu",
        ".ndb", ".ndu", ".ldb", ".ldu", ".idb", ".cdb", ".cbc", ".pdb", ".gdb", ".wdb", ".ftm",
        ".fp", ".sfp", ".ign", ".ign2", ".info", ".yar", ".yara", ".crb", ".cat", ".pwdb", ".imp",
    }
)  # fmt: skip
MAX_SIZE = (2 << 30) - 1  # the largest file clamscan reads, whatever --max-filesize says
# Every limit at the most ClamAV allows: the two it caps, and the others lifted (0 = no limit).
LIMIT_FLAGS = (
    "--max-filesize=2047M",
    "--max-scansize=4000M",
    "--max-files=0",
    "--max-scantime=0",
    "--max-recursion=64",
    "--alert-exceeds-max=yes",
)
PART_DEPTH = 3  # archive levels scanned part by part
PART_LIMIT = 64 << 30  # bytes written out for one archive's parts
SLICE = 1 << 30
OVERLAP = 64 << 20  # far longer than any content signature
_LINE = re.compile(r"^(?P<path>.+): (?:(?P<signature>\S.*?) )?(?P<status>FOUND|OK|ERROR)$")
_LIMITS = "Heuristics.Limits.Exceeded"
# Whole-file hash signatures: MD5 (.hdb) and SHA-1 or SHA-256 (.hsb), "hash:size:name[:...]";
# allow lists (.fp, .sfp) in the same form clear a match. PUA lists (.hdu, .hsu) are not loaded
# by clamscan by default and are not used here either.
_HASH_LISTS = (".hdb", ".hsb")
_ALLOW_LISTS = (".fp", ".sfp")


def _header(path: Path) -> tuple[str, str, datetime | None] | None:
    """(database, version, build time) from a CVD/CLD header, or None if it has none."""
    with path.open("rb") as stream:
        head = stream.read(512).decode("ascii", "replace")
    if not head.startswith("ClamAV-VDB:"):
        return None
    fields = head.rstrip("\x00 ").split(":")
    if len(fields) < 9:
        return None
    built: datetime | None = None
    try:
        built = datetime.fromtimestamp(int(fields[8].strip()), UTC)
    except (ValueError, OverflowError, OSError):
        built = None
    return path.stem, fields[2], built


def _key(path: str) -> str:
    return os.path.normcase(os.path.normpath(path))


class ClamAV:
    name = "clamav"
    capability = "malware"
    rules: tuple[str, ...] = ("malware.detected",)
    binary_names: tuple[str, ...] = ("clamscan",)

    def version(self, ready: Ready) -> str | None:
        out = ready.run(["--version"]).stdout
        match = re.search(r"ClamAV\s+(\d[\w.]*)", out)
        return match.group(1) if match else None

    def data(self, policy: PluginPolicy) -> DataInfo:
        database = policy.database
        if database is None:
            return DataInfo(
                problem="plugins.clamav.database is not set; superscrubber104 does not use the "
                "host's "
                "default signature directory"
            )
        files = files_under(database, lambda p: p.suffix.lower() in SIGNATURE_SUFFIXES)
        if not files:
            return DataInfo(problem=f"no signature files in {database}")
        headers = [h for f in files if (h := _header(database / f)) is not None]
        version = ", ".join(f"{name} {v}" for name, v, _ in sorted(headers)) or None
        dates = [built for _, _, built in headers if built is not None]
        return DataInfo(version=version, built_at=max(dates) if dates else None, files=files)

    def scan(
        self, ready: Ready, targets: Sequence[Target], analysis: Analysis, ctx: Context
    ) -> None:
        recorder = ctx.recorder
        too_large = [t for t in targets if t.size > MAX_SIZE]
        # An empty file has no content to carry malware. clamscan answers "Empty file" for it,
        # not OK, so it is settled here rather than sent (a real delivery had 158 __init__.py).
        empty = sum(1 for t in targets if t.size == 0)
        scanned = [t for t in targets if 0 < t.size <= MAX_SIZE]
        # A container image unpacks past ClamAV's 4000 MiB limit more often than not; scanning it
        # whole first only finds that out (ten minutes on a 558 MB image). Its layers and files
        # go straight to the part-by-part pass: the same coverage, done once.
        images = {
            a.ref.path
            for a in analysis.artifacts
            if not a.ref.member and "container.image.archive" in a.kinds
        }
        direct = [t for t in scanned if t.ref.path in images]
        scanned = [t for t in scanned if t.ref.path not in images]
        too_large = [*direct, *too_large]
        if not scanned:
            recorder.passed("malware.detected", empty)
            self._unfinished([(t.location, t.ref, None) for t in too_large], ready, ctx)
            return
        listing = ready.workdir / "clamscan-files.txt"
        listing.write_text("".join(f"{t.location}\n" for t in scanned), encoding="utf-8")
        assert ready.policy.database is not None  # noqa: S101 - checked by data()
        sizes = {_key(str(t.location)): t for t in scanned}
        steps = ScannerSteps(ctx.progress, self.name, len(scanned), sum(t.size for t in scanned))
        seen: set[str] = set()
        done_bytes = 0

        def reported(line: str) -> None:
            nonlocal done_bytes
            match = _LINE.match(line.strip())
            if match is None:
                return
            key = _key(match["path"])
            target = sizes.get(key)
            if target is None or key in seen:
                return
            seen.add(key)
            done_bytes += target.size
            steps(len(seen), target.ref.path, done_bytes)

        steps(0, f"scanning {len(scanned)} files", 0)
        completed = ready.run(
            [
                f"--database={ready.policy.database}",
                "--no-summary",
                "--stdout",
                *LIMIT_FLAGS,
                f"--file-list={listing}",
                *ready.policy.args,
            ],
            ok=(0, 1),  # 1: something was found
            on_line=reported,
        )
        results: dict[str, list[tuple[str, str | None]]] = {}
        for line in completed.stdout.splitlines():
            match = _LINE.match(line.strip())
            if match:
                results.setdefault(_key(match["path"]), []).append(
                    (match["status"], match["signature"])
                )
        if not results:
            raise ScanError("clamscan produced no results")
        clean = empty
        unfinished: list[tuple[Path, ArtifactRef, str | None]] = [
            (t.location, t.ref, None) for t in too_large
        ]
        for target in scanned:
            outcome = results.get(_key(str(target.location)))
            verdict = self._record(outcome, target.ref, ready, ctx)
            if verdict == "clean":
                clean += 1
            elif verdict != "detected":
                unfinished.append((target.location, target.ref, verdict))
        recorder.passed("malware.detected", clean)
        self._unfinished(unfinished, ready, ctx)

    # --- one result -----------------------------------------------------------------------------

    def _record(
        self,
        outcome: list[tuple[str, str | None]] | None,
        ref: ArtifactRef,
        ready: Ready,
        ctx: Context,
        detail: dict[str, object] | None = None,
    ) -> str:
        """Record detections; return "clean", "detected", or why ClamAV did not finish."""
        if not outcome:
            return "clamscan did not report on it"
        found = [sig for status, sig in outcome if status == "FOUND" and sig]
        limits = [sig for sig in found if sig.startswith(_LIMITS)]
        detections = [sig for sig in found if not sig.startswith(_LIMITS)]
        for signature in detections:
            ctx.recorder.fail(
                "malware.detected",
                Subject.of_artifact(ref),
                tool=ready.tool,
                detail={"signature": signature, **(detail or {})},
                attributes={"signature": signature, "scanner": self.name},
                discriminator=signature,
            )
        if detections:
            return "detected"
        if limits:
            return f"ClamAV stopped at one of its limits ({limits[0]})"
        if any(status == "ERROR" for status, _ in outcome):
            return "clamscan could not read it"
        return "clean"

    def _clamscan(
        self, files: Sequence[Path], ready: Ready, name: str
    ) -> dict[str, list[tuple[str, str | None]]]:
        listing = ready.workdir / f"clamscan-{name}.txt"
        listing.write_text("".join(f"{f}\n" for f in files), encoding="utf-8")
        completed = ready.run(
            [
                f"--database={ready.policy.database}",
                "--no-summary",
                "--stdout",
                *LIMIT_FLAGS,
                f"--file-list={listing}",
                *ready.policy.args,
            ],
            ok=(0, 1),
        )
        results: dict[str, list[tuple[str, str | None]]] = {}
        for line in completed.stdout.splitlines():
            match = _LINE.match(line.strip())
            if match:
                results.setdefault(_key(match["path"]), []).append(
                    (match["status"], match["signature"])
                )
        return results

    # --- what ClamAV could not finish -----------------------------------------------------------

    def _unfinished(
        self, items: list[tuple[Path, ArtifactRef, str | None]], ready: Ready, ctx: Context
    ) -> None:
        for index, (location, ref, why) in enumerate(items, 1):
            ctx.progress.emit(
                "step",
                scanner=self.name,
                index=index,
                total=len(items),
                label=f"{ref.display}: too large or too deep for one pass, scanning it in parts",
            )
            self._parts(location, ref, why, ready, ctx, depth=0)

    def _parts(
        self,
        location: Path,
        ref: ArtifactRef,
        why: str | None,
        ready: Ready,
        ctx: Context,
        depth: int,
    ) -> None:
        """Scan an archive member by member; a file that is not one, in slices if too large."""
        size = location.stat().st_size
        subject = Subject.of_artifact(ref)
        try:
            archive = depth < PART_DEPTH and _is_archive(location)
        except ARCHIVE_ERRORS:
            archive = False
        if not archive:
            if size > MAX_SIZE:
                self._sliced(location, ref, size, ready, ctx)
            else:
                reason = why or "ClamAV did not finish it"
                if depth >= PART_DEPTH:
                    reason += f"; archives nested deeper than {PART_DEPTH} levels are not split"
                ctx.recorder.not_assessed(self.rules, subject, tool=ready.tool, reason=reason)
            return
        folder = ready.workdir / "parts" / f"{depth}-{abs(hash((str(location), ref.display)))}"
        folder.mkdir(parents=True, exist_ok=True)
        try:
            written = list(self._extract(location, ref, folder, ready, ctx))
            small = [(f, r) for f, r in written if f.stat().st_size <= MAX_SIZE]
            results = self._clamscan([f for f, _ in small], ready, folder.name) if small else {}
            clean = 0
            for path, member_ref in small:
                verdict = self._record(results.get(_key(str(path))), member_ref, ready, ctx)
                if verdict == "clean":
                    clean += 1
                elif verdict != "detected":
                    self._parts(path, member_ref, verdict, ready, ctx, depth + 1)
            ctx.recorder.passed("malware.detected", clean)
            for path, member_ref in written:
                if path.stat().st_size > MAX_SIZE:
                    self._parts(path, member_ref, None, ready, ctx, depth + 1)
        except ARCHIVE_ERRORS as exc:
            ctx.recorder.not_assessed(
                self.rules, subject, tool=ready.tool, reason=f"its parts could not be read: {exc}"
            )
        finally:
            shutil.rmtree(folder, ignore_errors=True)

    def _extract(
        self, location: Path, ref: ArtifactRef, folder: Path, ready: Ready, ctx: Context
    ) -> Iterator[tuple[Path, ArtifactRef]]:
        """Each regular member, written under an index name (never its own), with its ref."""
        budget = PART_LIMIT
        for index, member in enumerate(iter_members(location)):
            if member.entry_type is not EntryType.FILE:
                continue
            name, issue = check_member_name(member.name)
            member_ref = ArtifactRef(ref.path, (*ref.member, name), unsafe=issue is not None)
            if member.open is None:
                ctx.recorder.not_assessed(
                    self.rules,
                    Subject.of_artifact(member_ref),
                    tool=ready.tool,
                    reason="the member cannot be read (encrypted, or no content)",
                )
                continue
            destination = folder / f"{index}.part"
            with member.open() as source, destination.open("wb") as sink:
                bounded = capped(source, budget)
                while block := bounded.read(1 << 20):
                    sink.write(block)
            budget -= destination.stat().st_size
            if destination.stat().st_size == 0:
                destination.unlink()
                continue
            yield destination, member_ref

    def _sliced(
        self, location: Path, ref: ArtifactRef, size: int, ready: Ready, ctx: Context
    ) -> None:
        """A file over ClamAV's 2 GiB ceiling that is not an archive: content signatures over
        overlapping slices, and its whole-file hashes against ClamAV's hash signatures."""
        folder = ready.workdir / "slices"
        folder.mkdir(parents=True, exist_ok=True)
        slices: list[tuple[Path, int]] = []
        digests = {
            "md5": hashlib.md5(usedforsecurity=False),
            "sha1": hashlib.sha1(usedforsecurity=False),
            "sha256": hashlib.sha256(),
        }
        try:
            with location.open("rb") as stream:
                start = 0
                while start < size:
                    stream.seek(start)
                    path = folder / f"{len(slices)}.slice"
                    with path.open("wb") as sink:
                        left = SLICE
                        while left > 0 and (block := stream.read(min(1 << 20, left))):
                            sink.write(block)
                            left -= len(block)
                    slices.append((path, start))
                    if start + SLICE >= size:
                        break
                    start += SLICE - OVERLAP
                stream.seek(0)
                while block := stream.read(1 << 20):
                    for digest in digests.values():
                        digest.update(block)
            results = self._clamscan([p for p, _ in slices], ready, "slices")
            content: list[str] = []
            unfinished: list[str] = []
            for path, offset in slices:
                for status, signature in results.get(_key(str(path)), []):
                    if status == "FOUND" and signature and not signature.startswith(_LIMITS):
                        content.append(signature)
                        ctx.recorder.fail(
                            "malware.detected",
                            Subject.of_artifact(ref),
                            tool=ready.tool,
                            detail={"signature": signature, "method": "slice", "offset": offset},
                            attributes={
                                "signature": signature,
                                "scanner": self.name,
                                "method": "slices",
                            },
                            discriminator=signature,
                        )
                    elif status != "OK":
                        unfinished.append(signature or status)
                if not results.get(_key(str(path))):
                    unfinished.append("no result")
            hashes = {k: d.hexdigest() for k, d in digests.items()}
            assert ready.policy.database is not None  # noqa: S101 - checked by data()
            listed, unread = hash_signatures(ready.policy.database, size, hashes)
            for signature in listed:
                ctx.recorder.fail(
                    "malware.detected",
                    Subject.of_artifact(ref),
                    tool=ready.tool,
                    detail={"signature": signature, "method": "whole-file hash"},
                    attributes={"signature": signature, "scanner": self.name, "method": "hash"},
                    discriminator=signature,
                )
            ctx.recorder.fail(
                "malware.scan.partial",
                Subject.of_artifact(ref),
                tool=ready.tool,
                detail={
                    "size": size,
                    "slices": len(slices),
                    "sliceBytes": SLICE,
                    "overlapBytes": OVERLAP,
                    "checked": [
                        "ClamAV content signatures, over overlapping slices",
                        "ClamAV whole-file hash signatures (MD5, SHA-1, SHA-256) and allow lists",
                    ],
                    "notChecked": [
                        "signatures that need ClamAV to parse the whole file's own format",
                        *(f"hash signatures in {u}" for u in unread),
                    ],
                    "slicesUnfinished": unfinished[:20] or None,
                    "detections": len(content) + len(listed),
                },
                attributes={"scanner": self.name, "method": "slices and hashes"},
            )
        finally:
            shutil.rmtree(folder, ignore_errors=True)


def _is_archive(location: Path) -> bool:
    """Whether the archive reader can open it (zip or tar, compressed or not)."""
    try:
        next(iter(iter_members(location)), None)
    except ValueError as exc:
        if str(exc).startswith("not a zip or tar archive"):
            return False
        raise
    return True


def _lines(stream: IO[bytes]) -> Iterator[str]:
    """The lines of a signature list read from a stream, a megabyte at a time."""
    pending = b""
    while block := stream.read(1 << 20):
        *lines, pending = (pending + block).split(b"\n")
        for line in lines:
            yield line.decode("utf-8", "replace")
    if pending:
        yield pending.decode("utf-8", "replace")


def _databases(directory: Path, problems: list[str]) -> Iterator[tuple[str, Iterator[str]]]:
    """Each hash or allow list in the signature directory: loose files, and those inside CVD and
    CLD containers (a 512-byte header, then a tar, compressed or not). A container that cannot
    be read is named in ``problems``."""
    wanted = (*_HASH_LISTS, *_ALLOW_LISTS)
    for path in sorted(directory.iterdir()):
        suffix = path.suffix.lower()
        if suffix in wanted:
            with path.open("r", encoding="utf-8", errors="replace") as text:
                yield suffix, iter(text)
        elif suffix in (".cvd", ".cld"):
            try:
                with path.open("rb") as raw:
                    raw.seek(512)
                    compressed = raw.read(2) == b"\x1f\x8b"
                    raw.seek(512)
                    # Read as a stream, gzip by its magic bytes: a damaged container raises here,
                    # where tarfile's "r:*" would open it as an empty archive and say nothing.
                    source = gzip.GzipFile(fileobj=raw) if compressed else raw
                    with tarfile.open(fileobj=source, mode="r|") as container:
                        for member in container:
                            inner = Path(member.name).suffix.lower()
                            if not member.isfile() or inner not in wanted:
                                continue
                            extracted = container.extractfile(member)
                            if extracted is not None:
                                yield inner, _lines(extracted)
            except ARCHIVE_ERRORS as exc:
                problems.append(f"{path.name}: {exc}")


def hash_signatures(
    directory: Path, size: int, hashes: dict[str, str]
) -> tuple[list[str], list[str]]:
    """The names of ClamAV's whole-file hash signatures that match a file, less those its allow
    lists clear, and the signature files that could not be read. Only entries for this exact
    size (or any size, ``*``) are compared."""
    by_length = {32: hashes["md5"], 40: hashes["sha1"], 64: hashes["sha256"]}
    wanted = {str(size), "*"}
    found: list[str] = []
    problems: list[str] = []
    allowed = False
    for suffix, lines in _databases(directory, problems):
        for line in lines:
            parts = line.strip().split(":")
            if len(parts) < 3 or parts[1] not in wanted:
                continue
            digest = parts[0].lower()
            if by_length.get(len(digest)) != digest:
                continue
            if suffix in _ALLOW_LISTS:
                allowed = True
            else:
                found.append(parts[2])
    return ([] if allowed else sorted(set(found))), problems
