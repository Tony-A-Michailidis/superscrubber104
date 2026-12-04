"""Running an external scanner without trusting it.

Before a scanner touches content, superscrubber104 establishes which scanner it is: the binary and
every pinned database file are hashed and compared with the policy, the version is read and compared
with the policy's minimum, and the age of the database is read from the database itself. A
scanner that fails any of this does not run, and the checks it would have made are recorded as
not assessed.

Scanners run as child processes with an argument list (never a shell), no standard input, a
private working directory and a cleaned environment. Proxy variables point at a closed local
port, so a scanner that tries to reach the network fails fast instead of leaving the enclave;
the host should have no route out anyway.
"""

import os
import re
import shutil
import subprocess
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Protocol

from superscrubber104 import __version__
from superscrubber104.core.interfaces import Context
from superscrubber104.core.model import (
    Analysis,
    ArtifactRef,
    PluginStatus,
    Subject,
    SubjectKind,
    ToolRef,
)
from superscrubber104.core.policy import PluginPolicy
from superscrubber104.hashing import hash_file

TOOL = ToolRef("superscrubber104.scanners", __version__)
_OUTPUT_LIMIT = 512 << 20
_CLOSED_PORT = "http://127.0.0.1:9"  # discard port: nothing listens, connections are refused
_KEEP_ENV = ("SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "PATH", "LANG", "LC_ALL", "TZ")


class ScanError(Exception):
    """The scanner ran but did not produce a usable result."""


@dataclass(frozen=True, slots=True)
class Target:
    """A top-level file of the delivery, on disk where the scanner can read it."""

    ref: ArtifactRef
    location: Path
    size: int


@dataclass(frozen=True, slots=True)
class DataInfo:
    """What a scanner's database says about itself."""

    version: str | None = None
    built_at: datetime | None = None
    files: tuple[str, ...] = ()  # files that are part of the database (for pinning checks)
    problem: str | None = None  # the database is missing or unreadable


@dataclass(frozen=True, slots=True)
class Ready:
    """A scanner that passed every pre-flight check."""

    name: str
    binary: Path | None
    policy: PluginPolicy
    status: PluginStatus
    workdir: Path
    tool: ToolRef

    def run(
        self,
        args: Sequence[str],
        *,
        ok: Sequence[int] = (0,),
        stdin: bytes | None = None,
        on_line: Callable[[str], None] | None = None,
    ) -> "Completed":
        """Run the scanner. ``on_line`` is called with each line of its output as it appears
        (for progress only: the result is still read from the whole output)."""
        assert self.binary is not None  # noqa: S101 - data-only plugins never run
        follow = {"on_line": on_line} if on_line is not None else {}
        return run_process(
            [str(self.binary), *args],
            timeout=self.policy.timeout.total_seconds(),
            workdir=self.workdir,
            ok=ok,
            stdin=stdin,
            **follow,
        )


@dataclass(frozen=True, slots=True)
class Completed:
    returncode: int
    stdout: str
    stderr: str


def plugin_subject(name: str) -> Subject:
    return Subject(SubjectKind.POLICY, locator=f"plugins.{name}")


def scrubbed_environment(workdir: Path) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k.upper() in _KEEP_ENV}
    home = str(workdir)
    env.update(
        {
            "HOME": home,
            "USERPROFILE": home,
            "TMP": home,
            "TEMP": home,
            "TMPDIR": home,
            "XDG_CACHE_HOME": home,
            "XDG_CONFIG_HOME": home,
            "HTTP_PROXY": _CLOSED_PORT,
            "HTTPS_PROXY": _CLOSED_PORT,
            "ALL_PROXY": _CLOSED_PORT,
            "http_proxy": _CLOSED_PORT,
            "https_proxy": _CLOSED_PORT,
            "all_proxy": _CLOSED_PORT,
            "NO_PROXY": "",
            "no_proxy": "",
        }
    )
    return env


def _masked(text: str, workdir: Path) -> str:
    """A scanner's own words with the operator's folders masked: the evidence names no machine
    path (the private working directory, then the home directory)."""
    for folder, mask in ((workdir, "<scanner workdir>"), (Path.home(), "~")):
        for form in {str(folder), folder.as_posix(), folder.as_posix().lstrip("/")}:
            if len(form) > 1:
                text = text.replace(form, mask)
    return text


def run_process(
    command: Sequence[str],
    *,
    timeout: float,
    workdir: Path,
    ok: Sequence[int] = (0,),
    stdin: bytes | None = None,
    on_line: Callable[[str], None] | None = None,
) -> Completed:
    """Run one command. Raises ScanError on a timeout or an unexpected exit code.

    With ``on_line``, the output is followed while the command runs and each complete line is
    passed to it as it appears (for progress); the result is the same either way.
    """
    out_path = workdir / f"stdout-{len(list(workdir.glob('stdout-*')))}.txt"
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if sys.platform == "win32" else 0
    try:
        if on_line is None:
            with out_path.open("wb") as out:
                proc = subprocess.run(  # noqa: S603 - argument list, no shell
                    list(command),
                    input=stdin if stdin is not None else b"",
                    stdout=out,
                    stderr=subprocess.PIPE,
                    cwd=workdir,
                    env=scrubbed_environment(workdir),
                    timeout=timeout,
                    check=False,
                    creationflags=flags,
                )
            returncode, stderr_bytes = proc.returncode, proc.stderr
        else:
            returncode, stderr_bytes = _followed(
                command, out_path, workdir, timeout, flags, stdin, on_line
            )
    except subprocess.TimeoutExpired as exc:
        raise ScanError(f"timed out after {int(timeout)}s") from exc
    except OSError as exc:
        raise ScanError(_masked(f"could not start: {exc}", workdir)) from exc
    if out_path.stat().st_size > _OUTPUT_LIMIT:
        raise ScanError("output is larger than superscrubber104 will read")
    stdout = out_path.read_bytes().decode("utf-8", "replace")
    stderr = stderr_bytes[-65536:].decode("utf-8", "replace")
    if returncode not in ok:
        tail = _masked((stderr.strip() or stdout.strip())[-2000:], workdir)[-500:]
        raise ScanError(f"exit code {returncode}: {tail}")
    return Completed(returncode, stdout, stderr)


def _followed(
    command: Sequence[str],
    out_path: Path,
    workdir: Path,
    timeout: float,
    flags: int,
    stdin: bytes | None,
    on_line: Callable[[str], None],
) -> tuple[int, bytes]:
    """Run a command whose output is followed line by line while it runs. Its error output
    goes to a file (a pipe left unread could fill and stall it)."""
    err_path = out_path.with_name(out_path.name.replace("stdout-", "stderr-"))
    started = time.monotonic()
    pending = b""
    with out_path.open("wb") as out, err_path.open("wb") as err:
        proc = subprocess.Popen(  # noqa: S603 - argument list, no shell
            list(command),
            stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,
            stdout=out,
            stderr=err,
            cwd=workdir,
            env=scrubbed_environment(workdir),
            creationflags=flags,
        )
        if stdin is not None and proc.stdin is not None:
            proc.stdin.write(stdin)
            proc.stdin.close()
        with out_path.open("rb") as follow:
            while True:
                finished = proc.poll() is not None
                pending += follow.read(1 << 20)
                *lines, pending = pending.split(b"\n")
                for line in lines:
                    on_line(line.rstrip(b"\r").decode("utf-8", "replace"))
                if finished and not lines:
                    break
                if time.monotonic() - started > timeout:
                    proc.kill()
                    proc.wait()
                    raise subprocess.TimeoutExpired(list(command), timeout)
                if not lines:
                    time.sleep(0.25)
            if pending.rstrip(b"\r"):
                on_line(pending.rstrip(b"\r").decode("utf-8", "replace"))
    return proc.returncode, err_path.read_bytes()


def version_tuple(version: str) -> tuple[int, ...]:
    return tuple(int(p) for p in re.findall(r"\d+", version)[:4])


class Scanner(Protocol):
    """An external tool wrapped as a plugin.

    ``capability`` groups scanners that answer the same question; when no scanner of a
    capability runs, its ``rules`` are recorded as not assessed for the whole delivery.
    """

    name: str
    capability: str
    rules: tuple[str, ...]
    binary_names: tuple[str, ...]  # looked up on PATH when the policy gives no path; () = data

    def version(self, ready: "Ready") -> str | None: ...

    def data(self, policy: PluginPolicy) -> DataInfo: ...

    def scan(
        self, ready: Ready, targets: Sequence[Target], analysis: Analysis, ctx: Context
    ) -> None: ...


@dataclass(slots=True)
class Preflight:
    """Establishes whether a configured scanner may run, recording why not if it may not."""

    scanner: Scanner
    policy: PluginPolicy
    ctx: Context
    workdir: Path
    problems: list[str] = field(default_factory=list)

    def _fail(self, rule: str, detail: Mapping[str, object], discriminator: str = "") -> None:
        self.ctx.recorder.fail(
            rule,
            plugin_subject(self.scanner.name),
            tool=TOOL,
            detail=detail,
            attributes={"plugin": self.scanner.name},
            discriminator=discriminator,
        )

    def binary(self) -> Path | None:
        if self.policy.path is not None:
            return self.policy.path if self.policy.path.is_file() else None
        for name in self.scanner.binary_names:
            found = shutil.which(name)
            if found:
                return Path(found)
        return None

    def run(self) -> tuple[PluginStatus, Ready | None]:
        name, policy, recorder = self.scanner.name, self.policy, self.ctx.recorder
        data_only = not self.scanner.binary_names
        binary = None if data_only else self.binary()
        if not data_only and binary is None:
            names = ", ".join(self.scanner.binary_names)
            where = str(policy.path) if policy.path else f"PATH ({names})"
            return self._absent(f"scanner not found at {where}")

        binary_sha = hash_file(binary).sha256 if binary is not None else None
        unpinned: list[str] = []
        if binary_sha is not None:
            if policy.binary_sha256 is None:
                unpinned.append("binary")
            elif policy.binary_sha256 != binary_sha:
                self._fail(
                    "plugin.integrity.mismatch",
                    {"file": str(binary), "expected": policy.binary_sha256, "actual": binary_sha},
                    discriminator="binary",
                )
                return self._refused(binary_sha, "the scanner binary does not match its pin")

        info = self.scanner.data(policy)
        if info.problem:
            return self._absent(info.problem, binary_sha=binary_sha)
        if not self._data_pins(info, unpinned):
            return self._refused(binary_sha, "the scanner database does not match its pins")

        status = PluginStatus(
            name=name,
            present=True,
            binary_sha256=binary_sha,
            pinned=not unpinned,
            data_version=info.version,
            data_age_seconds=self._age(info),
        )
        ready = Ready(name, binary, policy, status, self.workdir, ToolRef(name, "unknown"))
        version = None
        if binary is not None:
            try:
                version = self.scanner.version(ready)
            except ScanError as exc:
                self._fail("plugin.scan.error", {"step": "version", "error": str(exc)})
                return self._absent(f"could not read the scanner version: {exc}", binary_sha)
        if (
            version
            and policy.min_version
            and version_tuple(version) < version_tuple(policy.min_version)
        ):
            self._fail(
                "plugin.version.unsupported", {"version": version, "minimum": policy.min_version}
            )
            return self._absent(f"version {version} is below {policy.min_version}", binary_sha)
        recorder.passed("plugin.version.unsupported")
        if unpinned:
            self._fail("plugin.unpinned", {"unpinned": unpinned})
        else:
            recorder.passed("plugin.unpinned")
        self._freshness(info, status.data_age_seconds)
        status = PluginStatus(
            name=name,
            present=True,
            version=version,
            binary_sha256=binary_sha,
            pinned=not unpinned,
            data_version=info.version,
            data_age_seconds=status.data_age_seconds,
        )
        extra = {"dbVersion": info.version} if info.version else None
        tool = ToolRef(name, version or "unknown", extra)
        return status, Ready(name, binary, policy, status, self.workdir, tool)

    def _data_pins(self, info: DataInfo, unpinned: list[str]) -> bool:
        policy = self.policy
        if not policy.files:
            if info.files:
                unpinned.append("database")
            return True
        base = policy.database or (policy.path.parent if policy.path else Path())
        bad: list[dict[str, object]] = []
        for relative, expected in sorted(policy.files.items()):
            path = base / relative
            actual = hash_file(path).sha256 if path.is_file() else None
            if actual != expected:
                bad.append({"file": relative, "expected": expected, "actual": actual})
        extra = sorted(set(info.files) - set(policy.files))
        for relative in extra:  # it would be loaded, but nobody pinned it
            bad.append({"file": relative, "expected": None, "actual": "present, not pinned"})
        if bad:
            self._fail("plugin.integrity.mismatch", {"files": bad}, discriminator="data")
            return False
        return True

    def _age(self, info: DataInfo) -> int | None:
        if info.built_at is None:
            return None
        return max(0, int((self.ctx.now - info.built_at).total_seconds()))

    def _freshness(self, info: DataInfo, age: int | None) -> None:
        limit = self.policy.max_db_age
        if limit is None:
            return
        if age is None:
            self.ctx.recorder.not_assessed(
                ("plugin.data.stale",),
                plugin_subject(self.scanner.name),
                tool=TOOL,
                reason="the database does not record when it was built",
            )
        elif age > limit.total_seconds():
            self._fail(
                "plugin.data.stale",
                {
                    "builtAt": info.built_at.isoformat() if info.built_at else None,
                    "ageDays": age // 86400,
                    "maxAgeDays": int(limit.total_seconds()) // 86400,
                    "dataVersion": info.version,
                },
            )
        else:
            self.ctx.recorder.passed("plugin.data.stale")

    def _absent(self, reason: str, binary_sha: str | None = None) -> tuple[PluginStatus, None]:
        if self.policy.required:
            self._fail("plugin.required.missing", {"reason": reason})
        return PluginStatus(
            self.scanner.name, present=False, binary_sha256=binary_sha, reason=reason
        ), None

    def _refused(self, binary_sha: str | None, reason: str) -> tuple[PluginStatus, None]:
        return PluginStatus(
            self.scanner.name, present=True, binary_sha256=binary_sha, pinned=False, reason=reason
        ), None


def files_under(root: Path, accept: Callable[[Path], bool]) -> tuple[str, ...]:
    """Relative POSIX paths of the files under ``root`` that ``accept`` selects."""
    if not root.is_dir():
        return ()
    return tuple(
        sorted(p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file() and accept(p))
    )
