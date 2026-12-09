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
KINDS = ("pack", "verify", "inspect", "approve", "report", "keygen", "policycheck", "whatif")
_KEY_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_ROLES = ("pack", "approve", "receipt")
_WINDOWS_DRIVE = re.compile(r"^(?P<drive>[A-Za-z]):[\\/](?P<rest>.*)$", re.S)
_WSL_SHARE = re.compile(r"^\\\\wsl(?:\.localhost|\$)\\[^\\]+(?P<rest>\\.*)?$", re.I)
_NOT_PATHS = ("justification", "passphrase", "findings", "volumeSize", "name", "holder", "role")
_OUTPUT_TAIL = 64 << 10
_EVIDENCE = "evidence"
_FINDING_ID = re.compile(r"^[0-9a-f]{16}$")
_VOLUME_SIZE = re.compile(r"^\d+(?:\.\d+)?\s*[KMGT]?i?B?$", re.I)
_MAX_TEXT = 4096

Popen = Callable[..., Any]


def under_wsl() -> bool:
    """Whether this runs inside WSL, where the person's Windows paths need translating."""
    if os.environ.get("WSL_DISTRO_NAME"):
        return True
    try:
        return "microsoft" in Path("/proc/version").read_text(encoding="utf-8").lower()
    except OSError:
        return False


def to_local(value: str, wsl: bool) -> str:
    """A Windows path as this machine sees it under WSL: ``C:\\Data\\x`` is ``/mnt/c/Data/x``,
    and ``\\\\wsl.localhost\\<distro>\\home\\you`` is ``/home/you``. Anything else is unchanged."""
    if not wsl:
        return value
    drive = _WINDOWS_DRIVE.match(value)
    if drive:
        rest = drive["rest"].replace("\\", "/")
        return f"/mnt/{drive['drive'].lower()}/{rest}".rstrip("/") or "/"
    share = _WSL_SHARE.match(value)
    if share:
        return (share["rest"] or "\\").replace("\\", "/")
    return value


def convert_paths(
    fields: Mapping[str, Any], wsl: bool
) -> tuple[dict[str, Any], list[dict[str, str]]]:
    """The form with every Windows path translated, and a record of each translation (shown with
    the job, so the person sees exactly what ran)."""
    converted: dict[str, Any] = {}
    notes: list[dict[str, str]] = []

    def one(value: str) -> str:
        local = to_local(value.strip(), wsl) if value.strip() else value
        if local != value.strip() and value.strip():
            notes.append({"from": value.strip(), "to": local})
        return local if value.strip() else value

    for key, value in fields.items():
        if key in _NOT_PATHS:
            converted[key] = value
        elif isinstance(value, str) and "\n" in value:
            converted[key] = "\n".join(one(line) for line in value.splitlines())
        elif isinstance(value, str):
            converted[key] = one(value)
        elif isinstance(value, list):
            converted[key] = [one(v) if isinstance(v, str) else v for v in value]
        else:
            converted[key] = value
    return converted, notes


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
    converted: list[dict[str, str]] = field(default_factory=list)  # Windows paths translated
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
            "converted": self.converted,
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


def _keygen(fields: Mapping[str, Any], folder: Path) -> _Plan:
    out = _text(fields, "out", required=True) or ""
    name = _text(fields, "name", required=True) or ""
    if not _KEY_NAME.match(name):
        raise JobError("the key name is letters, digits, dots, dashes and underscores")
    holder = _text(fields, "holder", required=True) or ""
    role = _text(fields, "role") or "pack"
    if role not in _ROLES:
        raise JobError(f"the role is one of {', '.join(_ROLES)}")
    args = ["keygen", "-o", out, "--name", name, "--holder", holder, "--role", role]
    return _Plan(args, [], progress=False)


def _policycheck(fields: Mapping[str, Any], folder: Path) -> _Plan:
    policy = _text(fields, "policy", required=True) or ""
    return _Plan(["policy", "check"], [policy], progress=False)


WHAT_IF = "what-if.json"  # the preview's result, in the job's folder


def _whatif(fields: Mapping[str, Any], folder: Path) -> _Plan:
    policy = _text(fields, "policy", required=True) or ""
    source = _text(fields, "source", required=True) or ""
    args = ["policy", "what-if", "--policy", policy, "-o", str(folder / WHAT_IF)]
    return _Plan(args, [source], progress=False)


_PLANS: dict[str, Callable[[Mapping[str, Any], Path], _Plan]] = {
    "policycheck": _policycheck,
    "whatif": _whatif,
    "pack": _pack,
    "verify": _verify,
    "inspect": _inspect,
    "approve": _approve,
    "report": _report,
    "keygen": _keygen,
}
_SIGNS = ("pack", "verify", "approve", "keygen")  # commands that may use a passphrase


# --- progress -----------------------------------------------------------------------------------


def summarise(events: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """What the screen shows of a run: its phase and how far through it, the file or step in
    hand, each scanner with its own progress, and the outcome."""
    summary: dict[str, Any] = {
        "phase": None,
        "phases": [],
        "total": None,  # of the current phase: files
        "bytes": None,  # of the current phase: bytes
        "index": 0,  # files of the current phase begun
        "doneBytes": 0,  # bytes of the current phase done
        "file": None,  # the file in hand: phase, index, total, path, size
        "inFile": None,  # how far into a large file: path, done, size
        "activity": None,  # the named step in hand outside the scanners
        "scanners": [],
        "step": None,  # the last scanner step (kept for older pages)
        "done": None,
        "failed": None,
        "elapsed": 0.0,
    }
    scanners: dict[str, dict[str, Any]] = {}
    for event in events:
        kind = event.get("event")
        summary["elapsed"] = event.get("elapsed", summary["elapsed"])
        if kind == "phase":
            summary.update(
                phase=event.get("name"),
                total=event.get("total"),
                bytes=event.get("bytes"),
                index=0,
                doneBytes=0,
                file=None,
                inFile=None,
                activity=None,
            )
            summary["phases"].append(event.get("name"))
        elif kind == "file":
            summary["file"] = {k: event.get(k) for k in ("phase", "index", "total", "path", "size")}
            summary["index"] = event.get("index") or summary["index"]
            if isinstance(event.get("doneBytes"), int):
                summary["doneBytes"] = event["doneBytes"]
            summary["inFile"] = None
        elif kind == "bytes":
            summary["inFile"] = {k: event.get(k) for k in ("path", "done", "size")}
            if isinstance(event.get("doneBytes"), int):
                summary["doneBytes"] = event["doneBytes"]
        elif kind == "scanner":
            name = str(event.get("name"))
            entry = scanners.setdefault(name, {"name": name, "since": event.get("elapsed")})
            if entry.get("state") != event.get("state"):
                entry["since"] = event.get("elapsed")
            entry["state"] = event.get("state")
            if event.get("reason"):
                entry["reason"] = event.get("reason")
            if event.get("state") == "preflight":
                entry["began"] = event.get("elapsed")  # its time counts from its pre-flight
            if event.get("state") == "running":
                entry["started"] = event.get("elapsed")
                entry.setdefault("began", event.get("elapsed"))
            if event.get("state") in ("done", "failed"):
                began = float(entry.get("began") or event.get("elapsed") or 0)
                entry["took"] = round(float(event.get("elapsed") or 0) - began, 1)
        elif kind == "step":
            step = {k: event.get(k) for k in ("index", "total", "label", "doneBytes", "bytes")}
            if event.get("scanner"):
                name = str(event["scanner"])
                scanners.setdefault(name, {"name": name, "since": event.get("elapsed")})
                scanners[name]["step"] = step
                summary["step"] = {"scanner": name, **step}
            else:
                summary["activity"] = {"phase": event.get("phase"), **step}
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
        wsl: bool | None = None,
    ) -> None:
        self.state = state
        self.wsl = under_wsl() if wsl is None else wsl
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
                    converted=list(data.get("converted") or []),
                )
            except (OSError, ValueError, KeyError, TypeError):
                continue
            if job.status == "running":  # the interface stopped while it ran
                job.status = "failed"
            self._jobs[job.id] = job

    def start(self, kind: str, fields: Mapping[str, Any]) -> Job:
        if kind not in _PLANS:
            raise JobError(f"unknown job kind {kind!r}")
        fields, converted = convert_paths(fields, self.wsl)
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
            if plan.positional:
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
                converted=converted,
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
