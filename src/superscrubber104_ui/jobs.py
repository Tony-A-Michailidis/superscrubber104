"""Jobs: runs of the superscrubber104 command, started from the interface.

A job is a child process with its own folder under the state directory: ``job.json`` (the
command line, never a passphrase), ``output.txt`` (what the command printed) and
``events.jsonl`` (its progress, for ``pack``, ``verify`` and ``model inspect``). Commands are
argument lists built from fixed parts and the form's values, never a shell string. Positional
values come after ``--``, so a value that starts with a dash is never read as an option.
"""

import json
import os
import re
import secrets
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO, Any

PASSPHRASE_VARIABLE = "SUPERSCRUBBER104_UI_PASSPHRASE"  # noqa: S105 - a variable name
KINDS = ("pack", "verify", "inspect", "approve", "report")
_OUTPUT_TAIL = 64 << 10
_EVIDENCE = "evidence"
_FINDING_ID = re.compile(r"^[0-9a-f]{16}$")
_VOLUME_SIZE = re.compile(r"^\d+(?:\.\d+)?\s*[KMGT]?i?B?$", re.I)
_MAX_TEXT = 4096

Popen = Callable[..., Any]


class JobError(ValueError):
    """A job cannot be started as asked: the reason is shown to the person."""


@dataclass
class Job:
    id: str
    kind: str
    args: list[str]
    folder: Path
    started: float
    assessment: str | None = None  # where the command writes its assessment, if it does
    report: str | None = None  # the rendered report, for report jobs
    passphrase: bool = False  # only whether one was given
    status: str = "running"  # running, finished, cancelled, failed
    exit: int | None = None
    ended: float | None = None
    fields: dict[str, Any] = field(default_factory=dict)  # the form, for "run again"
    process: Any = None

    def record(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "kind": self.kind,
            "args": self.args,
            "started": self.started,
            "ended": self.ended,
            "status": self.status,
            "exit": self.exit,
            "assessment": self.assessment,
            "report": self.report,
            "passphrase": self.passphrase,
            "fields": self.fields,
        }

    def save(self) -> None:
        text = json.dumps(self.record(), indent=2, sort_keys=True)
        (self.folder / "job.json").write_text(text, encoding="utf-8")


# --- form values --------------------------------------------------------------------------------


def _text(fields: Mapping[str, Any], key: str, *, required: bool = False) -> str | None:
    value = fields.get(key)
    if value is None or (isinstance(value, str) and not value.strip()):
        if required:
            raise JobError(f"{key} is required")
        return None
    if not isinstance(value, str):
        raise JobError(f"{key} must be text")
    value = value.strip()
    if "\0" in value or "\n" in value or "\r" in value or len(value) > _MAX_TEXT:
        raise JobError(f"{key} is not a usable value")
    return value


def _lines(fields: Mapping[str, Any], key: str, *, required: bool = False) -> list[str]:
    value = fields.get(key)
    items: list[str] = []
    if isinstance(value, str):
        items = [line.strip() for line in value.splitlines() if line.strip()]
    elif isinstance(value, list):
        items = [str(v).strip() for v in value if str(v).strip()]
    elif value is not None:
        raise JobError(f"{key} must be a list")
    for item in items:
        if "\0" in item or len(item) > _MAX_TEXT:
            raise JobError(f"{key} holds a value that is not usable")
    if required and not items:
        raise JobError(f"{key} is required")
    return items


def _option(args: list[str], name: str, value: str | None) -> None:
    if value is not None:
        args += [name, value]


# --- commands -----------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _Plan:
    args: list[str]
    positional: list[str]
    assessment: str | None = None
    report: str | None = None
    progress: bool = True


def _pack(fields: Mapping[str, Any], folder: Path) -> _Plan:
    out = _text(fields, "out", required=True)
    assert out is not None  # noqa: S101 - required
    args = ["pack", "-o", out, "--key", _text(fields, "key", required=True) or ""]
    _option(args, "--policy", _text(fields, "policy"))
    _option(args, "--request", _text(fields, "request"))
    size = _text(fields, "volumeSize")
    if size is not None and not _VOLUME_SIZE.match(size):
        raise JobError("volume size is like 25GB or 4GiB")
    _option(args, "--volume-size", size)
    if fields.get("link") is True:
        args.append("--link")
    inputs = _lines(fields, "inputs", required=True)
    return _Plan(args, inputs, assessment=str(Path(out) / "assessment.pack.json"))


def _verify(fields: Mapping[str, Any], folder: Path) -> _Plan:
    out = _text(fields, "out") or str(folder / _EVIDENCE)
    args = ["verify", "--out", out]
    for name in ("policy", "pubkey", "state", "key"):
        _option(args, f"--{name}", _text(fields, name))
    for volume in _lines(fields, "volumes"):
        args += ["--volume", volume]
    bundle = _text(fields, "bundle", required=True) or ""
    return _Plan(args, [bundle], assessment=str(Path(out) / "assessment.verify.json"))


def _inspect(fields: Mapping[str, Any], folder: Path) -> _Plan:
    out = _text(fields, "out") or str(folder / _EVIDENCE)
    args = ["model", "inspect", "--out", out]
    _option(args, "--policy", _text(fields, "policy"))
    for corpus in _lines(fields, "corpora"):
        args += ["--corpus", corpus]
    inputs = _lines(fields, "inputs", required=True)
    return _Plan(args, inputs, assessment=str(Path(out) / "assessment.inspect.json"))


def _approve(fields: Mapping[str, Any], folder: Path) -> _Plan:
    findings = _lines(fields, "findings", required=True)
    for finding in findings:
        if not _FINDING_ID.match(finding):
            raise JobError(f"{finding!r} is not a finding id")
    justification = fields.get("justification")
    if not isinstance(justification, str) or not justification.strip():
        raise JobError("a justification is required: it is signed with the approval")
    if "\0" in justification or len(justification) > 4 * _MAX_TEXT:
        raise JobError("the justification is not usable")
    args = ["approve", "--key", _text(fields, "key", required=True) or ""]
    for finding in findings:
        args += ["-f", finding]
    args += ["-j", justification.strip()]
    _option(args, "--assessment", _text(fields, "assessment"))
    bundle = _text(fields, "bundle", required=True) or ""
    return _Plan(args, [bundle], progress=False)


def _report(fields: Mapping[str, Any], folder: Path) -> _Plan:
    report = str(folder / "report.html")
    args = ["report", "-f", "html", "-o", report]
    _option(args, "--policy", _text(fields, "policy"))
    source = _text(fields, "source", required=True) or ""
    return _Plan(args, [source], report=report, progress=False)


_PLANS: dict[str, Callable[[Mapping[str, Any], Path], _Plan]] = {
    "pack": _pack,
    "verify": _verify,
    "inspect": _inspect,
    "approve": _approve,
    "report": _report,
}
_SIGNS = ("pack", "verify", "approve")  # commands that may open a private key


# --- progress -----------------------------------------------------------------------------------


def summarise(events: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """What the screen shows of a run: its phase, the file in hand, each scanner, the outcome."""
    summary: dict[str, Any] = {
        "phase": None,
        "phases": [],
        "file": None,
        "read": 0,
        "scanners": [],
        "step": None,
        "done": None,
        "failed": None,
        "elapsed": 0.0,
        "total": None,
        "bytes": None,
        "bytesDone": 0,
    }
    scanners: dict[str, dict[str, Any]] = {}
    for event in events:
        kind = event.get("event")
        summary["elapsed"] = event.get("elapsed", summary["elapsed"])
        if kind == "phase":
            summary["phase"] = event.get("name")
            summary["phases"].append(event.get("name"))
            if event.get("name") == "analyse":
                summary["total"], summary["bytes"] = event.get("total"), event.get("bytes")
                summary["bytesDone"] = 0
        elif kind == "file":
            summary["file"] = {k: event.get(k) for k in ("phase", "index", "total", "path", "size")}
            if event.get("phase") == "read":
                summary["read"] = event.get("index", summary["read"])
            elif event.get("phase") == "analyse" and isinstance(event.get("size"), int):
                summary["bytesDone"] += event["size"]
        elif kind == "scanner":
            name = str(event.get("name"))
            entry = scanners.setdefault(name, {"name": name, "since": event.get("elapsed")})
            if entry.get("state") != event.get("state"):
                entry["since"] = event.get("elapsed")
            entry["state"] = event.get("state")
            if event.get("reason"):
                entry["reason"] = event.get("reason")
            if event.get("state") in ("done", "failed"):
                entry["took"] = round(
                    float(event.get("elapsed") or 0) - float(entry.get("started") or 0), 1
                )
            if event.get("state") == "running":
                entry["started"] = event.get("elapsed")
        elif kind == "step":
            summary["step"] = {k: event.get(k) for k in ("scanner", "index", "total", "label")}
        elif kind == "done":
            summary["done"] = {"verdict": event.get("verdict"), "exit": event.get("exit")}
        elif kind == "failed":
            summary["failed"] = event.get("error")
    summary["scanners"] = list(scanners.values())
    return summary


def read_events(path: Path) -> list[dict[str, Any]]:
    """The events written so far; a line still being written is left for the next read."""
    if not path.is_file():
        return []
    events: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8", errors="replace") as stream:
        for line in stream:
            if not line.endswith("\n"):
                break
            try:
                value = json.loads(line)
            except ValueError:
                continue
            if isinstance(value, dict):
                events.append(value)
    return events


def _tail(path: Path, limit: int = _OUTPUT_TAIL) -> str:
    if not path.is_file():
        return ""
    with path.open("rb") as stream:
        size = stream.seek(0, os.SEEK_END)
        stream.seek(max(0, size - limit))
        text = stream.read().decode("utf-8", "replace")
    return text if size <= limit else "...\n" + text.split("\n", 1)[-1]


# --- the runner ---------------------------------------------------------------------------------


class Jobs:
    """Starts, follows and cancels jobs; one running job per kind of command."""

    def __init__(
        self,
        state: Path,
        *,
        command: Sequence[str] = (sys.executable, "-m", "superscrubber104"),
        popen: Popen = subprocess.Popen,
    ) -> None:
        self.state = state
        self.command = tuple(command)
        self._popen = popen
        self._lock = threading.Lock()
        self._jobs: dict[str, Job] = {}
        (state / "jobs").mkdir(parents=True, exist_ok=True)
        state.chmod(0o700)
        self._load()

    def _load(self) -> None:
        for record in sorted((self.state / "jobs").glob("*/job.json")):
            try:
                data = json.loads(record.read_text(encoding="utf-8"))
                job = Job(
                    id=str(data["id"]),
                    kind=str(data["kind"]),
                    args=[str(a) for a in data["args"]],
                    folder=record.parent,
                    started=float(data["started"]),
                    assessment=data.get("assessment"),
                    report=data.get("report"),
                    passphrase=bool(data.get("passphrase")),
                    status=str(data.get("status")),
                    exit=data.get("exit"),
                    ended=data.get("ended"),
                    fields=dict(data.get("fields") or {}),
                )
            except (OSError, ValueError, KeyError, TypeError):
                continue
            if job.status == "running":  # the interface stopped while it ran
                job.status = "failed"
            self._jobs[job.id] = job

    def start(self, kind: str, fields: Mapping[str, Any]) -> Job:
        if kind not in _PLANS:
            raise JobError(f"unknown job kind {kind!r}")
        with self._lock:
            if any(j.kind == kind and j.status == "running" for j in self._jobs.values()):
                raise JobError(f"a {kind} job is already running")
            job_id = time.strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(3)
            folder = self.state / "jobs" / job_id
            folder.mkdir()
            plan = _PLANS[kind](fields, folder)
            args = list(plan.args)
            if plan.progress:
                args += ["--progress", str(folder / "events.jsonl")]
            env = dict(os.environ)
            env.pop(PASSPHRASE_VARIABLE, None)
            passphrase = fields.get("passphrase")
            given = isinstance(passphrase, str) and passphrase != ""
            if given and kind in _SIGNS:
                env[PASSPHRASE_VARIABLE] = str(passphrase)
                args += ["--passphrase-env", PASSPHRASE_VARIABLE]
            args += ["--", *plan.positional]
            kept = {k: v for k, v in fields.items() if k != "passphrase"}
            job = Job(
                id=job_id,
                kind=kind,
                args=args,
                folder=folder,
                started=time.time(),
                assessment=plan.assessment,
                report=plan.report,
                passphrase=given,
                fields=kept,
            )
            output: IO[bytes] = (folder / "output.txt").open("wb")
            try:
                job.process = self._popen(
                    [*self.command, *args],
                    stdin=subprocess.DEVNULL,
                    stdout=output,
                    stderr=subprocess.STDOUT,
                    env=env,
                )
            except OSError as exc:
                output.close()
                raise JobError(f"could not start the command: {exc}") from exc
            job.save()
            self._jobs[job_id] = job
        threading.Thread(target=self._wait, args=(job, output), daemon=True).start()
        return job

    def _wait(self, job: Job, output: IO[bytes]) -> None:
        try:
            code = job.process.wait()
        finally:
            output.close()
        with self._lock:
            job.exit = code
            job.ended = time.time()
            if job.status == "running":
                job.status = "finished" if code in (0, 1, 3) else "failed"
            job.process = None
            job.save()

    def cancel(self, job_id: str) -> Job:
        job = self.get(job_id)
        with self._lock:
            if job.status != "running" or job.process is None:
                raise JobError("the job is not running")
            job.status = "cancelled"
            job.process.terminate()
        return job

    def get(self, job_id: str) -> Job:
        job = self._jobs.get(job_id)
        if job is None:
            raise KeyError(job_id)
        return job

    def all(self) -> list[Job]:
        return sorted(self._jobs.values(), key=lambda j: j.started, reverse=True)

    def view(self, job: Job, *, full: bool = True) -> dict[str, Any]:
        """What the page shows of a job; ``full`` adds progress and the output's tail."""
        data = job.record()
        data["command"] = ["superscrubber104", *job.args]
        if job.assessment:
            data["assessmentReady"] = Path(job.assessment).is_file()
        if full:
            data["progress"] = summarise(read_events(job.folder / "events.jsonl"))
            data["output"] = _tail(job.folder / "output.txt")
        return data
