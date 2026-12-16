"""Static analysis of every source file: Semgrep (many languages) and Bandit (Python).

What is scanned is all source on disk: the delivery's own files, scripts, agent hooks and skills,
MCP servers and clients, model custom code (``modeling_*.py``) and third-party code in
``site-packages``, ``node_modules`` and virtual environments too, whose findings carry
``origin: third-party package`` for the policy to weigh. A tampered library is exactly where a
payload would hide. Source inside archives, at any depth (an image's layers included), is
extracted into the scanner's private working directory and scanned there; what cannot be
extracted is not assessed, with the reason.

Each scanner runs over a folder, not a list of files: every chosen file is linked (or copied)
into a private folder under a numbered name that keeps its own name's characters, so the rules
load once per run instead of once per 200 files (on 1,041 files, 40 seconds instead of 244). A run
holds at most 20,000 files, so even a large delivery stays inside the per-run timeout. Semgrep's
default ignore list (``tests/``, minified files and more) is replaced by an empty one and its file
size limit is lifted, so nothing is skipped by default. So are its time limits: by default it gives
up on a rule after 5 seconds on one file, and on the whole file after three such timeouts, which
left rules unrun and made results vary from run to run. Every rule now runs on every file to the
end; the plugin's own ``timeout`` in the policy still bounds a whole run, and a run cut short is
not assessed. A file a scanner still reports as skipped or failed, or does not report as scanned,
is recorded as not assessed, never counted clean.

Semgrep is given only local rules, from the pinned rules directory, with metrics and the version
check off; it never fetches rules from a registry. Bandit uses its built-in tests.
"""

import json
import os
import posixpath
import re
import shutil
from collections.abc import Sequence
from pathlib import Path
from typing import ClassVar

from superscrubber104.archive import ARCHIVE_ERRORS, Spool, capped, iter_members
from superscrubber104.core.interfaces import Context
from superscrubber104.core.model import Analysis, ArtifactRef, Severity, Subject
from superscrubber104.core.paths import check_member_name
from superscrubber104.core.policy import PluginPolicy
from superscrubber104.core.progress import ScannerSteps
from superscrubber104.handlers.common import (
    TEST_CONTEXT,
    TEST_PATH,
    THIRD_PARTY_ORIGIN,
    third_party,
)
from superscrubber104.scanners.base import DataInfo, Ready, ScanError, Target, files_under

_SOURCE_KINDS = (
    "source.",
    "executable.script",
    "agent.mcp-server",
    "agent.mcp-client",
    "agent.script",
)
_RUN_FILES = 20_000  # files per scanner run: one folder, rules loaded once
_SAFE_NAME = re.compile(r"[^A-Za-z0-9._-]+")


def _is_source(kinds: Sequence[str]) -> bool:
    return any(k.startswith(_SOURCE_KINDS) for k in kinds)


def source_targets(
    analysis: Analysis, targets: Sequence[Target], suffixes: tuple[str, ...] | None = None
) -> list[Target]:
    """Every source file among the top-level files, third-party code included (marked origin)."""
    by_path = {t.ref.path: t for t in targets}
    chosen = []
    for artifact in analysis.artifacts:
        if artifact.ref.member or not _is_source(artifact.kinds):
            continue
        if suffixes and not artifact.ref.path.lower().endswith(suffixes):
            continue
        if (target := by_path.get(artifact.ref.path)) is not None:
            chosen.append(target)
    return chosen


def has_source(analysis: Analysis) -> bool:
    return any(_is_source(a.kinds) for a in analysis.artifacts)


def archived_source(analysis: Analysis) -> list[str]:
    """Top-level archives that hold source code: packages, images and zipped projects."""
    return sorted({a.ref.path for a in analysis.artifacts if a.ref.member and _is_source(a.kinds)})


_MEMBER_LIMIT = 64 << 20  # one source file, extracted for scanning
_NESTED_LIMIT = 64 << 30  # one nested archive (an image layer), written out to reach inside
_SAFE = re.compile(r"[^A-Za-z0-9._-]")


def extract_archived_source(
    analysis: Analysis,
    targets: Sequence[Target],
    workdir: Path,
    suffixes: tuple[str, ...] | None = None,
) -> tuple[list[Target], list[tuple[str, str]]]:
    """Source files inside top-level archives, at any depth, copied into the scanner's private
    working directory so that it can read them, as targets that name their archive member.

    Nested archives (an image's layers, a zip in a zip) are written out once each by a
    ``Spool``. Returns (targets, gaps): every source file that could not be extracted (too large,
    unreadable, encrypted, missing) is a gap, ``(path, reason)``, never left out. Names are made
    safe; members are read through a size cap; nothing is run.
    """
    by_path = {t.ref.path: t for t in targets}
    wanted: dict[tuple[str, tuple[str, ...]], set[str]] = {}
    gaps: list[tuple[str, str]] = []
    for artifact in analysis.artifacts:
        ref = artifact.ref
        if not ref.member or not _is_source(artifact.kinds):
            continue
        if suffixes and not ref.member[-1].lower().endswith(suffixes):
            continue
        wanted.setdefault((ref.path, ref.member[:-1]), set()).add(ref.member[-1])
    spool = Spool(workdir / "spool", _NESTED_LIMIT)
    out: list[Target] = []
    for index, ((path, chain), names) in enumerate(sorted(wanted.items())):
        holder = "!/".join((path, *chain))
        target = by_path.get(path)
        if target is None:
            gaps += [(f"{holder}!/{n}", "the archive is not on disk") for n in sorted(names)]
            continue
        folder = workdir / "archived" / str(index)
        folder.mkdir(parents=True, exist_ok=True)
        found: set[str] = set()
        try:
            for member in iter_members(spool.archive(target.location, chain)):
                name, _ = check_member_name(member.name)
                if name not in names or name in found:
                    continue
                found.add(name)
                if member.open is None:
                    gaps.append((f"{holder}!/{name}", "the member cannot be read (encrypted?)"))
                    continue
                destination = folder / f"{len(found)}-{_SAFE.sub('_', posixpath.basename(name))}"
                try:
                    with member.open() as source, destination.open("wb") as sink:
                        bounded, size = capped(source, _MEMBER_LIMIT), 0
                        while block := bounded.read(1 << 20):
                            sink.write(block)
                            size += len(block)
                except ARCHIVE_ERRORS as exc:
                    destination.unlink(missing_ok=True)
                    gaps.append((f"{holder}!/{name}", f"not extracted for scanning: {exc}"[:300]))
                    continue
                out.append(Target(ArtifactRef(path, (*chain, name)), destination, size))
        except ARCHIVE_ERRORS as exc:
            gaps += [
                (f"{holder}!/{n}", f"the archive could not be read: {exc}"[:300])
                for n in sorted(names - found)
            ]
            continue
        gaps += [(f"{holder}!/{n}", "not found in the archive") for n in sorted(names - found)]
    return out, gaps


def _list(value: object) -> list[object]:
    return value if isinstance(value, list) else []


def _key(path: str) -> str:
    return os.path.normcase(os.path.normpath(path))


def _runs(items: Sequence[Target]) -> list[Sequence[Target]]:
    return [items[i : i + _RUN_FILES] for i in range(0, len(items), _RUN_FILES)]


def _lay_out(run: Sequence[Target], folder: Path) -> dict[str, Target]:
    """Link (or copy) each file of a run into one folder under a numbered, harmless name that
    keeps its own name's characters (and so its extension). Returns where each one went."""
    folder.mkdir(parents=True)
    placed: dict[str, Target] = {}
    for index, target in enumerate(run):
        name = f"{index}-{_SAFE_NAME.sub('_', target.ref.display)[-150:]}"
        destination = folder / name
        try:
            os.link(target.location, destination)
        except OSError:
            shutil.copyfile(target.location, destination)
        placed[_key(str(destination))] = target
    return placed


class _Sast:
    """What Semgrep and Bandit share: targets, batching, mapping results back to artifacts."""

    name = ""
    capability = "sast"
    rules: tuple[str, ...] = ("sast.finding",)
    binary_names: tuple[str, ...] = ()
    suffixes: tuple[str, ...] | None = None

    def command(self, ready: Ready, folder: Path, output: Path) -> list[str]:
        raise NotImplementedError

    def results(self, report: dict[str, object], ready: Ready) -> list[dict[str, object]]:
        raise NotImplementedError

    def scanned(self, report: dict[str, object]) -> set[str] | None:
        """The files the scanner says it scanned, when its report says (None: it does not)."""
        return None

    def scan(
        self, ready: Ready, targets: Sequence[Target], analysis: Analysis, ctx: Context
    ) -> None:
        extracted, gaps = extract_archived_source(analysis, targets, ready.workdir, self.suffixes)
        for path, reason in gaps:  # what could not be extracted is a gap, never left out
            ctx.recorder.not_assessed(
                self.rules, Subject.of_path(path), tool=ready.tool, reason=reason
            )
        chosen = [*source_targets(analysis, targets, self.suffixes), *extracted]
        if not chosen:
            return
        flagged: set[str] = set()
        runs = _runs(chosen)
        steps = ScannerSteps(ctx.progress, self.name, len(runs))
        # An empty ignore file where Semgrep looks for one: its defaults would skip files.
        (ready.workdir / ".semgrepignore").write_text("", encoding="utf-8")
        for number, run in enumerate(runs, 1):
            steps(number, f"run {number} of {len(runs)}: {len(run)} of {len(chosen)} files")
            folder = ready.workdir / f"{self.name}-tree-{number}"
            by_key = _lay_out(run, folder)
            (folder / ".semgrepignore").write_text("", encoding="utf-8")
            output = ready.workdir / f"{self.name}-{number}.json"
            ready.run(self.command(ready, folder, output), ok=(0, 1))
            try:
                report = json.loads(output.read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                raise ScanError(f"unreadable {self.name} report: {exc}") from exc
            if not isinstance(report, dict):
                raise ScanError(f"{self.name} report is not a JSON object")
            scanned = self.scanned(report)
            if scanned is not None:
                for key, given in by_key.items():
                    if key not in scanned:  # skipped, for whatever reason: a gap, not clean
                        flagged.add(given.ref.path)
                        ctx.recorder.not_assessed(
                            self.rules,
                            Subject.of_artifact(given.ref),
                            tool=ready.tool,
                            reason=f"{self.name} did not scan it (skipped)",
                        )
            for result in self.results(report, ready):
                target = by_key.get(_key(str(result["path"])))
                if target is None:  # the scanner names a file it was not given: an error, recorded
                    ctx.recorder.error(
                        "plugin.scan.error",
                        Subject.of_path("."),
                        tool=ready.tool,
                        error=f"{self.name} reported on a file it was not given "
                        f"({Path(str(result['path'])).name})"[:300],
                    )
                    continue
                flagged.add(target.ref.path)
                if result.get("error"):
                    # where the file sits on the operator's machine never reaches the evidence
                    error = str(result["error"])
                    placed = next(k for k, t in by_key.items() if t is target)
                    for form in {
                        str(target.location),
                        Path(target.location).as_posix(),
                        placed,
                        str(result["path"]),
                    }:
                        error = error.replace(form, target.ref.display)
                    ctx.recorder.not_assessed(
                        self.rules,
                        Subject.of_artifact(target.ref),
                        tool=ready.tool,
                        reason=f"{self.name}: {error}"[:300],
                    )
                    continue
                severity = result["severity"]
                assert isinstance(severity, Severity)  # noqa: S101
                ctx.recorder.fail(
                    "sast.finding",
                    Subject.of_artifact(target.ref, locator=f"line {result['line']}"),
                    tool=ready.tool,
                    detail={k: result.get(k) for k in ("rule", "message", "cwe", "confidence")},
                    attributes={
                        "scanner": self.name,
                        "ruleId": str(result["rule"]),
                        "category": str(result.get("category") or "unknown"),
                        "confidence": str(result.get("confidence") or "unknown").lower(),
                        **(
                            {"context": TEST_CONTEXT}
                            if TEST_PATH.search(target.ref.display)
                            else {}
                        ),
                        **({"origin": THIRD_PARTY_ORIGIN} if third_party(target.ref) else {}),
                    },
                    severity=severity,
                    discriminator=f"{self.name}:{result['rule']}:{result['line']}",
                )
            shutil.rmtree(folder, ignore_errors=True)
        ctx.recorder.passed("sast.finding", len({t.ref.path for t in chosen} - flagged))


def _rules_prefix(rules: Path | None) -> str:
    """The prefix Semgrep puts on the ids of rules loaded from ``rules``: its path, dotted.

    ``/home/user/tools/semgrep/rules/python/x.yaml`` gives ids such as
    ``home.user.tools.semgrep.rules.python.lang.x``. Left in, the evidence would carry the
    operator's directory, and the same rule would have another id on every host.
    """
    if rules is None:
        return ""
    parts = (p.strip("/\\:") for p in rules.parts)
    return ".".join(p for p in parts if p) + "."


def _strip(rule: str, prefix: str) -> str:
    return rule[len(prefix) :] if prefix and rule.startswith(prefix) else rule


class Semgrep(_Sast):
    name = "semgrep"
    binary_names: tuple[str, ...] = ("semgrep",)
    _SEVERITY: ClassVar[dict[str, Severity]] = {
        "CRITICAL": Severity.HIGH,
        "ERROR": Severity.HIGH,
        "HIGH": Severity.HIGH,
        "WARNING": Severity.MEDIUM,
        "MEDIUM": Severity.MEDIUM,
        "INFO": Severity.LOW,
        "LOW": Severity.LOW,
    }

    def version(self, ready: Ready) -> str | None:
        # without --disable-version-check, Semgrep looks for a newer release online and, with
        # the sandbox's closed proxy, retries for about 100 s before it answers
        out = ready.run(["--version", "--disable-version-check"]).stdout
        match = re.search(r"\d+\.\d+(?:\.\d+)?", out)
        return match.group(0) if match else None

    def data(self, policy: PluginPolicy) -> DataInfo:
        rules = policy.database
        if rules is None:
            return DataInfo(
                problem="plugins.semgrep.database (a local rules directory) is not set; "
                "superscrubber104 "
                "never lets Semgrep fetch rules from a registry"
            )
        files = files_under(rules, lambda p: p.suffix.lower() in (".yml", ".yaml"))
        if not files:
            return DataInfo(problem=f"no rule files (.yml, .yaml) in {rules}")
        return DataInfo(version=f"{len(files)} rule files", files=files)

    def command(self, ready: Ready, folder: Path, output: Path) -> list[str]:
        return [
            "scan",
            "--config",
            str(ready.policy.database),
            "--json",
            "--output",
            str(output),
            "--metrics=off",
            "--disable-version-check",
            "--quiet",
            "--no-git-ignore",
            "--max-target-bytes",
            "0",
            "--timeout",  # per rule and file: none, so every rule runs to the end
            "0",
            "--timeout-threshold",  # timeouts before a file is skipped: no limit
            "0",
            *ready.policy.args,
            str(folder),
        ]

    def scanned(self, report: dict[str, object]) -> set[str] | None:
        paths = report.get("paths")
        listed = paths.get("scanned") if isinstance(paths, dict) else None
        if not isinstance(listed, list):
            return None
        return {_key(str(p)) for p in listed}

    def results(self, report: dict[str, object], ready: Ready) -> list[dict[str, object]]:
        out: list[dict[str, object]] = []
        prefix = _rules_prefix(ready.policy.database)
        for item in _list(report.get("results")):
            if not isinstance(item, dict):
                continue
            extra = item.get("extra") if isinstance(item.get("extra"), dict) else {}
            assert isinstance(extra, dict)  # noqa: S101
            meta = extra.get("metadata") if isinstance(extra.get("metadata"), dict) else {}
            assert isinstance(meta, dict)  # noqa: S101
            start = item.get("start") if isinstance(item.get("start"), dict) else {}
            assert isinstance(start, dict)  # noqa: S101
            # the scanner's own severity; its confidence is an attribute for the policy
            severity = self._SEVERITY.get(str(extra.get("severity", "")).upper(), Severity.MEDIUM)
            cwe = meta.get("cwe")
            out.append(
                {
                    "path": item.get("path"),
                    "line": start.get("line"),
                    "rule": _strip(str(item.get("check_id") or ""), prefix),
                    "category": meta.get("category"),
                    "message": str(extra.get("message") or "")[:300],
                    "cwe": [str(c) for c in cwe][:5] if isinstance(cwe, list) else cwe,
                    "confidence": meta.get("confidence"),
                    "severity": severity,
                }
            )
        for error in _list(report.get("errors")):
            if isinstance(error, dict) and error.get("path"):
                message = str(error.get("message") or error.get("type") or "error")
                # the operator's rules directory, dotted or as a path, never reaches the evidence
                if prefix:
                    message = message.replace(prefix, "")
                if ready.policy.database is not None:
                    for form in {str(ready.policy.database), ready.policy.database.as_posix()}:
                        message = message.replace(form, "<rules>")
                out.append({"path": error["path"], "error": message[:200]})
        return out


class Bandit(_Sast):
    name = "bandit"
    binary_names: tuple[str, ...] = ("bandit",)
    suffixes: tuple[str, ...] | None = (".py", ".pyw")
    _SEVERITY: ClassVar[dict[str, Severity]] = {
        "HIGH": Severity.HIGH,
        "MEDIUM": Severity.MEDIUM,
        "LOW": Severity.LOW,
    }

    def version(self, ready: Ready) -> str | None:
        match = re.search(r"bandit\s+v?(\d[\w.]*)", ready.run(["--version"]).stdout)
        return match.group(1) if match else None

    def data(self, policy: PluginPolicy) -> DataInfo:
        return DataInfo()  # Bandit's tests are part of the program

    def command(self, ready: Ready, folder: Path, output: Path) -> list[str]:
        return ["-r", "-f", "json", "-q", "-o", str(output), *ready.policy.args, str(folder)]

    def scanned(self, report: dict[str, object]) -> set[str] | None:
        metrics = report.get("metrics")
        if not isinstance(metrics, dict):
            return None
        return {_key(str(name)) for name in metrics if name != "_totals"}

    def results(self, report: dict[str, object], ready: Ready) -> list[dict[str, object]]:
        out: list[dict[str, object]] = []
        for item in _list(report.get("results")):
            if not isinstance(item, dict):
                continue
            # the scanner's own severity; its confidence is an attribute for the policy
            severity = self._SEVERITY.get(str(item.get("issue_severity", "")).upper(), Severity.LOW)
            cwe = item.get("issue_cwe")
            out.append(
                {
                    "path": item.get("filename"),
                    "line": item.get("line_number"),
                    "rule": f"{item.get('test_id')} {item.get('test_name')}",
                    "message": str(item.get("issue_text") or "")[:300],
                    "cwe": f"CWE-{cwe.get('id')}" if isinstance(cwe, dict) else None,
                    "confidence": item.get("issue_confidence"),
                    "severity": severity,
                    "category": "security",  # every Bandit test is a security check
                }
            )
        for error in _list(report.get("errors")):
            if isinstance(error, dict) and error.get("filename"):
                out.append({"path": error["filename"], "error": str(error.get("reason"))[:200]})
        return out
