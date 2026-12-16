"""NVIDIA SkillSpector: a scanner for agent skills and MCP servers, wrapped as a pinned plugin.

SkillSpector (github.com/NVIDIA/SkillSpector, Apache-2.0) looks for prompt injection, data
exfiltration, credential access, excessive agency, tool poisoning and supply-chain risks in a
skill before it is installed. superscrubber104 runs it like any other scanner: pinned, after the
pre-flight, in the network-blocked sandbox, and records its issues as ``skill.finding``.

What is scanned, as directories: every agent skill (a folder with a ``SKILL.md``) and the
package root of every MCP server and MCP client (the nearest folder above the code with a
``package.json`` or ``pyproject.toml``). Each finding says what its folder was scanned as
(attribute ``target``: ``skill``, ``mcp-server`` or ``mcp-client``), so a policy can weigh an
application that calls MCP servers differently from a server or a skill.

Skills, servers and clients inside an archive (a zip, a package, an image layer, at any depth)
are found the same way among the archive's members. Each such folder is copied into the plugin's
private working directory and scanned there, and its findings name the archive members. The copy
never uses a member's name as given: each name must be a safe bundle path, and every part of it
is rebuilt from letters, digits, ``.``, ``_`` and ``-`` (Windows device names prefixed). A member
that cannot be copied (an unsafe or colliding name, a name the archive holds twice, one larger
than the copy limit, an unreadable one) is recorded as not assessed, never left out.

Three rules hold whatever the policy's ``args`` say:

* ``--no-llm`` always. Its default mode sends file contents to a hosted model; nothing leaves the
  enclave, so only its static analysis runs.
* The matched text (``finding``, ``code_snippet``) is never recorded: it can be the secret a rule
  found. A finding carries the rule id, category, pattern, line, confidence and explanation.
* What SkillSpector says it could not finish (its ``analysis_completeness`` ledger) is recorded as
  not assessed for that file. Its known-vulnerability lookup (SC4) needs OSV.dev, which the sandbox
  never reaches; it then uses a small built-in list, and the evidence says so. Trivy is the
  vulnerability scanner.
"""

import json
import posixpath
import re
import shutil
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path, PurePosixPath
from typing import ClassVar

from superscrubber104.archive import ARCHIVE_ERRORS, Spool, capped, iter_members
from superscrubber104.core.interfaces import Context
from superscrubber104.core.model import Analysis, ArtifactRef, EntryType, Severity, Subject
from superscrubber104.core.paths import check_member_name
from superscrubber104.core.policy import PluginPolicy
from superscrubber104.handlers.common import (
    TEST_CONTEXT,
    TEST_PATH,
    THIRD_PARTY_ORIGIN,
    third_party,
)
from superscrubber104.scanners.base import DataInfo, Ready, ScanError, Target, files_under

_PROJECT_FILES = (
    "package.json",
    "pyproject.toml",
    "go.mod",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "Cargo.toml",
)
_SEVERITY = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
    "INFO": Severity.INFO,
}
_TEXT = 300  # explanation and remediation are kept, truncated; the matched text never is
# Issues that say an analysis was incomplete (AE1: "Incomplete referenced artifact analysis")
_INCOMPLETE = frozenset({"AE1"})
_MEMBER_LIMIT = 64 << 20  # one file of a skill or server, copied out of its archive to be scanned
_NESTED_LIMIT = 64 << 30  # one nested archive (an image layer), written out to reach inside
_UNSAFE_CHARS = re.compile(r"[^A-Za-z0-9._-]")
_DEVICES = re.compile(r"(?i)^(con|prn|aux|nul|com[0-9]|lpt[0-9])(\.|$)")


def _is_skill(kinds: Sequence[str]) -> bool:
    return "agent.skill" in kinds


def _is_server(kinds: Sequence[str]) -> bool:
    return "agent.mcp-server" in kinds


def _is_client(kinds: Sequence[str]) -> bool:
    return "agent.mcp-client" in kinds


def _target(kinds: Sequence[str]) -> str | None:
    if _is_skill(kinds):
        return "skill"
    if _is_server(kinds):
        return "mcp-server"
    if _is_client(kinds):
        return "mcp-client"
    return None


# when one folder holds several, it is reported as the most agent-facing of them
_PRECEDENCE = ("skill", "mcp-server", "mcp-client")


def has_skills(analysis: Analysis) -> bool:
    return any(_target(a.kinds) for a in analysis.artifacts)


def _has_csproj(directory: str, paths: set[str]) -> bool:
    """A .NET project root: a .csproj file directly in the directory."""
    prefix = "" if directory == "." else directory + "/"
    return any(
        p.startswith(prefix) and "/" not in p[len(prefix) :] and p.endswith(".csproj")
        for p in paths
    )


def _parent(path: str) -> str:
    return posixpath.dirname(path) or "."


def _inside(path: str, directory: str) -> bool:
    return directory == "." or path == directory or path.startswith(directory + "/")


def skill_roots(analysis: Analysis) -> tuple[list[str], list[str]]:
    """(directories to scan, top-level archives that hold skills), delivery-relative."""
    targets, archived = skill_targets(analysis)
    return sorted(targets), archived


def skill_targets(analysis: Analysis) -> tuple[dict[str, str], list[str]]:
    """({directory to scan: what it is scanned as}, top-level archives that hold skills)."""
    chosen = _choose({a.ref.path: a.kinds for a in analysis.artifacts if not a.ref.member})
    archived = sorted({a.ref.path for a in analysis.artifacts if a.ref.member and _target(a.kinds)})
    return chosen, archived


def archived_targets(
    analysis: Analysis,
) -> dict[tuple[str, tuple[str, ...]], dict[str, str]]:
    """For every archive that holds skills, servers or clients, at any depth:
    {(top-level path, member chain to the archive): {folder inside it: scanned as}}."""
    trees: dict[tuple[str, tuple[str, ...]], dict[str, Sequence[str]]] = {}
    for artifact in analysis.artifacts:
        ref = artifact.ref
        if ref.member and not ref.unsafe and artifact.entry_type is EntryType.FILE:
            trees.setdefault((ref.path, ref.member[:-1]), {})[ref.member[-1]] = artifact.kinds
    return {holder: roots for holder, files in sorted(trees.items()) if (roots := _choose(files))}


def _choose(files: Mapping[str, Sequence[str]]) -> dict[str, str]:
    """{directory to scan: what it is scanned as} for one tree of files (path: kinds)."""
    paths = set(files)
    roots: dict[str, set[str]] = {}
    for path, kinds in files.items():  # installed packages included: what is installed runs
        target = _target(kinds)
        if target == "skill":
            roots.setdefault(_parent(path), set()).add(target)
        elif target is not None:
            directory = _parent(path)
            found = directory
            while True:  # the server's package root, if it has one
                if (
                    any(f"{directory}/{name}" in paths for name in _PROJECT_FILES)
                    or (_has_csproj(directory, paths))
                    or (directory == "." and any(name in paths for name in _PROJECT_FILES))
                ):
                    found = directory
                    break
                if directory == ".":
                    break
                directory = _parent(directory)
            roots.setdefault(found, set()).add(target)
    # a folder inside another one being scanned is covered by it, and so is what it holds
    chosen: dict[str, str] = {}
    for root in sorted(roots):
        if any(o != root and _inside(root, o) for o in roots):
            continue
        held = set().union(*(t for r, t in roots.items() if _inside(r, root)))
        chosen[root] = next(t for t in _PRECEDENCE if t in held)
    return chosen


def _safe_part(part: str) -> str:
    """One part of a member's name, as a harmless file name on any system."""
    safe = _UNSAFE_CHARS.sub("_", part).rstrip(".") or "_"
    return "_" + safe if _DEVICES.match(safe) else safe


def copy_out(
    archive: Path, root: str, names: Sequence[str], folder: Path
) -> tuple[dict[str, str], list[tuple[str, str]]]:
    """Copy the members ``names`` (below ``root`` in ``archive``) into ``folder``, keeping the
    folder structure with every name rebuilt by ``_safe_part``. Returns ({copied path, relative
    to ``folder``: member name}, [(member name, why it was not copied)]). Members are matched by
    the name the analyzer gives them and read through a size cap; nothing is run."""
    wanted = set(names)
    copied: dict[str, str] = {}
    taken: set[str] = set()
    seen: set[str] = set()
    twice: set[str] = set()
    gaps: list[tuple[str, str]] = []
    for member in iter_members(archive):
        name, issue = check_member_name(member.name)
        if name is None or name not in wanted or issue is not None:
            continue
        if name in seen:
            twice.add(name)
            continue
        seen.add(name)
        below = name if root == "." else name[len(root) + 1 :]
        relative = "/".join(_safe_part(part) for part in below.split("/"))
        if relative.lower() in taken:
            gaps.append((name, "its name collides with another's once made safe to copy"))
            continue
        if member.open is None:
            gaps.append((name, "the member cannot be read (encrypted, or not a file)"))
            continue
        destination = folder / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        try:
            with member.open() as source, destination.open("wb") as sink:
                bounded = capped(source, _MEMBER_LIMIT)
                while block := bounded.read(1 << 20):
                    sink.write(block)
        except ARCHIVE_ERRORS as exc:
            destination.unlink(missing_ok=True)
            gaps.append((name, f"not copied out to be scanned: {exc}"[:300]))
            continue
        taken.add(relative.lower())
        copied[relative] = name
    for doubled in sorted(twice):  # which copy is the real one cannot be told: neither is used
        made = next((r for r, n in copied.items() if n == doubled), None)
        if made is not None:
            (folder / made).unlink(missing_ok=True)
            del copied[made]
        gaps.append((doubled, "the archive holds this name more than once"))
    gaps += [(n, "not found in the archive") for n in sorted(wanted - seen)]
    return copied, gaps


def _on_disk(directory: str, targets: Sequence[Target]) -> Path | None:
    """Where the delivery directory ``directory`` is on disk, from any file under it."""
    for target in targets:
        if not _inside(target.ref.path, directory) or target.ref.path == directory:
            continue
        below = PurePosixPath(target.ref.path).relative_to("." if directory == "." else directory)
        location = target.location
        for _ in below.parts:
            location = location.parent
        return location
    return None


def _offline(report: dict[str, object]) -> None:
    """Refuse a report that says a language model took part, whatever the command asked for.

    ``--no-llm`` should make this impossible; the report is checked anyway, because a
    scanner is trusted no further than its own evidence. A model's judgement is neither
    reproducible nor offline, and asking one meant sending the delivery's files away.
    """
    metadata = report.get("metadata")
    if not isinstance(metadata, dict) or metadata.get("llm_requested") is not False:
        raise ScanError("the report does not say the scan ran without a language model")
    usage = metadata.get("inference_usage")
    if usage:  # any record of a model call, even with llm_requested false
        raise ScanError("the report records language-model calls")


def _str(value: object) -> str | None:
    return value if isinstance(value, str) and value else None


class SkillSpector:
    name = "skillspector"
    capability = "agent-skills"
    rules: tuple[str, ...] = ("skill.finding",)
    binary_names: tuple[str, ...] = ("skillspector",)
    _RULE_SUFFIXES: ClassVar[tuple[str, ...]] = (".yar", ".yara")

    def version(self, ready: Ready) -> str | None:
        match = re.search(r"\bv?(\d+\.\d+(?:\.\d+)?)", ready.run(["--version"]).stdout)
        return match.group(1) if match else None

    def data(self, policy: PluginPolicy) -> DataInfo:
        """Its own YARA rules and patterns are part of the program. ``database``, if set, is a
        directory of site YARA rules, every one pinned (``--yara-rules-dir``)."""
        if policy.database is None:
            return DataInfo()
        files = files_under(policy.database, lambda p: p.suffix.lower() in self._RULE_SUFFIXES)
        if not files:
            return DataInfo(problem=f"no YARA rule files (.yar, .yara) in {policy.database}")
        return DataInfo(version=f"{len(files)} site YARA rule files", files=files)

    def command(self, ready: Ready, directory: Path) -> list[str]:
        extra = ["--yara-rules-dir", str(ready.policy.database)] if ready.policy.database else []
        # --no-llm last, after the policy's own arguments: nothing turns the model on
        return ["scan", str(directory), "--format", "json", *extra, *ready.policy.args, "--no-llm"]

    def scan(
        self, ready: Ready, targets: Sequence[Target], analysis: Analysis, ctx: Context
    ) -> None:
        roots, _ = skill_targets(analysis)
        known = {a.ref.path for a in analysis.artifacts if not a.ref.member}
        archived = archived_targets(analysis)
        total = len(roots) + sum(len(r) for r in archived.values())
        runs = failures = 0
        for root, target in roots.items():
            runs += 1
            ctx.progress.emit("step", scanner=self.name, index=runs, total=total, label=root)
            location = _on_disk(root, targets)
            if location is None:
                continue
            scope = {p for p in known if _inside(p, root)}

            def locate(file: object, root: str = root) -> ArtifactRef | None:
                name = _str(file)
                if name is None:
                    return None
                path = posixpath.normpath(name if root == "." else f"{root}/{name}")
                return ArtifactRef(path) if path in known else None

            failures += not self._run(
                ready, ctx, location, Subject.of_path(root), root, target, locate, len(scope)
            )
        failures += self._archived(ready, ctx, targets, analysis, archived, runs, total)
        if total and failures == total:
            raise ScanError("every SkillSpector run failed")

    def _archived(
        self,
        ready: Ready,
        ctx: Context,
        targets: Sequence[Target],
        analysis: Analysis,
        archived: Mapping[tuple[str, tuple[str, ...]], Mapping[str, str]],
        runs: int,
        total: int,
    ) -> int:
        """Scan the skills, servers and clients inside archives, each copied out; returns how
        many runs failed."""
        on_disk = {t.ref.path: t for t in targets}
        files: dict[tuple[str, tuple[str, ...]], list[ArtifactRef]] = {}
        for artifact in analysis.artifacts:
            ref = artifact.ref
            if ref.member and artifact.entry_type is EntryType.FILE:
                files.setdefault((ref.path, ref.member[:-1]), []).append(ref)
        spool = Spool(ready.workdir / "skill-spool", _NESTED_LIMIT)
        failures = 0
        for number, ((path, chain), roots) in enumerate(archived.items()):
            holder = ArtifactRef(path, chain)
            for root, target in roots.items():
                runs += 1
                label = f"{holder.display}!/{root}"
                ctx.progress.emit("step", scanner=self.name, index=runs, total=total, label=label)
                where = ArtifactRef(path, (*chain, root)) if root != "." else holder
                subject = Subject.of_artifact(where)
                below = [r for r in files.get((path, chain), []) if _inside(r.member[-1], root)]
                for ref in (r for r in below if r.unsafe):
                    ctx.recorder.not_assessed(
                        self.rules,
                        Subject.of_artifact(ref),
                        tool=ready.tool,
                        reason="its name is not safe to copy out of the archive to be scanned",
                    )
                names = [r.member[-1] for r in below if not r.unsafe]
                top = on_disk.get(path)
                folder = (
                    ready.workdir
                    / "archived-skills"
                    / str(number)
                    / _safe_part(posixpath.basename(root) if root != "." else "root")
                )
                try:
                    if top is None:
                        raise ValueError("the archive is not on disk")
                    copied, gaps = copy_out(spool.archive(top.location, chain), root, names, folder)
                except ARCHIVE_ERRORS as exc:
                    ctx.recorder.not_assessed(
                        self.rules,
                        subject,
                        tool=ready.tool,
                        reason=f"could not be copied out of its archive to be scanned: {exc}"[:300],
                    )
                    failures += 1
                    continue
                for name, reason in gaps:
                    ctx.recorder.not_assessed(
                        self.rules,
                        Subject.of_artifact(ArtifactRef(path, (*chain, name))),
                        tool=ready.tool,
                        reason=reason,
                    )

                def locate(
                    file: object, copied: Mapping[str, str] = copied, holder: ArtifactRef = holder
                ) -> ArtifactRef | None:
                    name = _str(file)
                    member = copied.get(posixpath.normpath(name)) if name else None
                    return holder.child(member) if member else None

                try:
                    failures += not self._run(
                        ready, ctx, folder, subject, label, target, locate, len(copied)
                    )
                finally:
                    shutil.rmtree(folder.parent, ignore_errors=True)
        return failures

    def _run(
        self,
        ready: Ready,
        ctx: Context,
        location: Path,
        subject: Subject,
        label: str,
        target: str,
        locate: Callable[[object], ArtifactRef | None],
        files: int,
    ) -> bool:
        """One SkillSpector run over one folder; whether it completed."""
        try:
            completed = ready.run(self.command(ready, location), ok=(0, 1))
            report = json.loads(completed.stdout)
            if not isinstance(report, dict):
                raise ScanError("the report is not a JSON object")
            _offline(report)
        except (ScanError, ValueError) as exc:
            ctx.recorder.error(
                "plugin.scan.error", subject, tool=ready.tool, error=f"{label}: {exc}"[:500]
            )
            ctx.recorder.not_assessed(
                self.rules, subject, tool=ready.tool, reason="SkillSpector did not complete"
            )
            return False
        self._record(report, subject, label, target, locate, files, ctx, ready)
        return True

    def _record(
        self,
        report: dict[str, object],
        root_subject: Subject,
        label: str,
        target: str,
        locate: Callable[[object], ArtifactRef | None],
        files: int,
        ctx: Context,
        ready: Ready,
    ) -> None:
        recorder = ctx.recorder
        root_ref = root_subject.artifact or ArtifactRef(label)
        flagged: set[ArtifactRef] = set()
        seen: Counter[str] = Counter()
        issues = report.get("issues")
        for issue in issues if isinstance(issues, list) else []:
            if not isinstance(issue, dict):
                continue
            location = issue.get("location") if isinstance(issue.get("location"), dict) else {}
            assert isinstance(location, dict)  # noqa: S101
            ref = locate(location.get("file"))
            line = (
                location.get("start_line") if isinstance(location.get("start_line"), int) else None
            )
            rule = _str(issue.get("id")) or "unknown"
            if rule in _INCOMPLETE:  # "not proof of malicious evasion", SkillSpector says: a gap
                recorder.not_assessed(
                    self.rules,
                    Subject.of_artifact(ref) if ref else root_subject,
                    tool=ready.tool,
                    reason="SkillSpector did not finish: "
                    + (_str(issue.get("explanation")) or "a referenced artifact")[:_TEXT],
                )
                continue
            # SkillSpector's own severity, as it reported it. Its confidence, and whether the file
            # is a test or example, are recorded for the policy to weigh; neither lowers it here.
            severity = _SEVERITY.get(str(issue.get("severity", "")).upper(), Severity.MEDIUM)
            confidence = issue.get("confidence")
            low_confidence = isinstance(confidence, int | float) and confidence < 0.5
            test_path = ref is not None and bool(TEST_PATH.search(ref.display))
            if ref is not None:
                flagged.add(ref)
                subject = Subject.of_artifact(ref, locator=f"line {line}" if line else None)
            else:  # outside the delivery's files (a virtual member): the folder itself
                subject = root_subject
            key = f"{rule}:{(ref or root_ref).display}:{line}"
            seen[key] += 1
            recorder.fail(
                "skill.finding",
                subject,
                tool=ready.tool,
                detail={
                    "rule": rule,
                    "category": _str(issue.get("category")),
                    "pattern": _str(issue.get("pattern")),
                    "explanation": (_str(issue.get("explanation")) or "")[:_TEXT] or None,
                    "remediation": (_str(issue.get("remediation")) or "")[:_TEXT] or None,
                    "confidence": str(confidence) if confidence is not None else None,
                    "scanned": label,
                    "target": target,
                    "context": TEST_CONTEXT if test_path else None,
                },
                attributes={
                    "scanner": self.name,
                    "ruleId": rule,
                    "category": _str(issue.get("category")) or "unknown",
                    "target": target,
                    **({"confidence": "low"} if low_confidence else {}),
                    **({"context": TEST_CONTEXT} if test_path else {}),
                    **({"origin": THIRD_PARTY_ORIGIN} if third_party(ref or root_ref) else {}),
                },
                severity=severity,
                discriminator=f"{key}:{seen[key]}",
            )
        completeness = report.get("analysis_completeness")
        exceptions = completeness.get("ledger_exceptions") if isinstance(completeness, dict) else []
        for entry in exceptions if isinstance(exceptions, list) else []:
            if not isinstance(entry, dict):
                continue
            ref = locate(entry.get("path"))
            analyzers = " ".join(str(a) for a in entry.get("analyzers") or [])
            if (
                "supply_chain_dependencies" in analyzers
                or entry.get("error_class") == "ConnectError"
            ):
                reason = (
                    "SkillSpector's known-vulnerability lookup (SC4) needs OSV.dev, which the "
                    "sandbox never reaches; only its built-in list was used. The offline "
                    "equivalent is plugins.osv (vuln.component.advisory), which matches every "
                    "delivered package against a pinned OSV copy"
                )
            else:
                message = _str(entry.get("message")) or "analysis did not finish"
                reason = f"SkillSpector did not finish: {message}"[:300]
            recorder.not_assessed(
                self.rules,
                Subject.of_artifact(ref) if ref else root_subject,
                tool=ready.tool,
                reason=reason,
            )
        recorder.passed("skill.finding", max(files - len(flagged), 1))
