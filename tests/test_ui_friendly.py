"""The interface's friendlier parts: Windows paths under WSL, keys, the path picker, plain-language
rule help, and progress that never sits silent (large files, named steps, scanner steps).

No socket is opened; jobs run with a stand-in for the child process.
"""

import json
import sys
import time
import warnings
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from superscrubber104.cli import main
from superscrubber104.core import progress as progress_module
from superscrubber104.core.progress import ScannerSteps, byte_meter
from superscrubber104.handlers.offline import _docstrings
from superscrubber104.scanners import base
from superscrubber104_ui.app import App, Request
from superscrubber104_ui.jobs import (
    PASSPHRASE_VARIABLE,
    JobError,
    Jobs,
    read_events,
    summarise,
    to_local,
)
from tests.software_fixtures import write
from tests.test_ui import HOST, PORT, TOKEN, FakePopen


class Recorder:
    def __init__(self) -> None:
        self.events: list[dict[str, Any]] = []

    def emit(self, event: str, **data: object) -> None:
        self.events.append({"event": event, **data})


def _jobs(tmp_path: Path, *, wsl: bool = False) -> tuple[Jobs, FakePopen]:
    popen = FakePopen()
    return Jobs(tmp_path / "state", command=("ss",), popen=popen, wsl=wsl), popen


def _call(app: App, method: str, path: str, body: object | None = None) -> Any:
    headers = {**HOST, "x-session-token": TOKEN, "content-type": "application/json"}
    data = json.dumps(body).encode() if body is not None else b""
    return app.handle(Request(method, path, headers, data))


# --- Windows paths ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("given", "local"),
    [
        ("C:\\Deliveries\\delivery folder\\x", "/mnt/c/Deliveries/delivery folder/x"),
        ("d:/media/bundle", "/mnt/d/media/bundle"),
        ("\\\\wsl.localhost\\AlmaLinux-10\\home\\you\\keys", "/home/you/keys"),
        ("\\\\wsl$\\Ubuntu\\srv", "/srv"),
        ("/home/you", "/home/you"),
        ("relative\\name", "relative\\name"),  # not a drive path: left as it is
    ],
)
def test_windows_paths_are_translated_under_wsl(given: str, local: str) -> None:
    assert to_local(given, True) == local
    assert to_local(given, False) == given  # outside WSL nothing changes


def test_a_job_shows_each_translation(tmp_path: Path) -> None:
    jobs, popen = _jobs(tmp_path, wsl=True)
    job = jobs.start(
        "inspect",
        {"inputs": "C:\\Deliveries\\delivery\nC:\\Deliveries\\models", "policy": "C:\\pol.yaml"},
    )
    argv = popen.calls[0]["argv"]
    assert argv[-2:] == ["/mnt/c/Deliveries/delivery", "/mnt/c/Deliveries/models"]
    assert argv[argv.index("--policy") + 1] == "/mnt/c/pol.yaml"
    assert {"from": "C:\\pol.yaml", "to": "/mnt/c/pol.yaml"} in job.converted
    jobs.start(
        "approve",
        {"bundle": "/b", "key": "k", "findings": ["0" * 16], "justification": "C:\\ is fine"},
    )
    assert popen.calls[1]["argv"][popen.calls[1]["argv"].index("-j") + 1] == "C:\\ is fine"


# --- keys ---------------------------------------------------------------------------------------


def test_a_key_is_generated_by_the_command_with_its_role(tmp_path: Path) -> None:
    jobs, popen = _jobs(tmp_path)
    secret = "pw-" + str(time.time_ns())  # made at run time
    job = jobs.start(
        "keygen",
        {
            "out": "/keys",
            "name": "alice",
            "holder": "alice",
            "role": "approve",
            "passphrase": secret,
        },
    )
    call = popen.calls[0]
    assert call["argv"][1:] == [
        "keygen",
        "-o",
        "/keys",
        "--name",
        "alice",
        "--holder",
        "alice",
        "--role",
        "approve",
        "--passphrase-env",
        PASSPHRASE_VARIABLE,
    ]
    assert call["env"][PASSPHRASE_VARIABLE] == secret
    assert secret not in (job.folder / "job.json").read_text(encoding="utf-8")
    for bad in ({"name": "../x"}, {"role": "admin"}, {"holder": ""}):
        with pytest.raises(JobError):
            jobs.start("keygen", {"out": "/k", "name": "a", "holder": "a", **bad})


def test_keygen_writes_the_policy_snippet_for_the_role(tmp_path: Path) -> None:
    result = CliRunner().invoke(
        main,
        [
            "keygen",
            "-o",
            str(tmp_path),
            "--name",
            "alice",
            "--holder",
            "alice",
            "--role",
            "approve",
        ],
    )
    assert result.exit_code == 0, result.output
    assert "roles: [approve]" in result.output and (tmp_path / "alice.key").is_file()
    again = CliRunner().invoke(main, ["keygen", "-o", str(tmp_path), "--name", "alice"])
    assert again.exit_code != 0  # a key is never overwritten


# --- the picker and the rules -------------------------------------------------------------------


def test_the_picker_lists_names_kinds_and_sizes_only(tmp_path: Path) -> None:
    jobs, _ = _jobs(tmp_path)
    app = App(jobs, TOKEN, PORT)
    root = write(tmp_path / "pick", {"b.txt": "x" * 5, "a/inner.txt": "y"})
    listed = json.loads(_call(app, "POST", "/api/browse", {"path": str(root)}).body)
    assert [(e["name"], e["folder"], e["size"]) for e in listed["entries"]] == [
        ("a", True, None),
        ("b.txt", False, 5),
    ]
    on_file = json.loads(_call(app, "POST", "/api/browse", {"path": str(root / "b.txt")}).body)
    assert on_file["selected"] == "b.txt" and on_file["path"] == str(root)
    assert _call(app, "POST", "/api/browse", {"path": str(root / "missing")}).status == 404
    no_token = app.handle(
        Request("POST", "/api/browse", {**HOST, "content-type": "application/json"}, b"{}")
    )
    assert no_token.status == 403


def test_rules_are_explained_in_plain_language(tmp_path: Path) -> None:
    jobs, _ = _jobs(tmp_path)
    rules = json.loads(_call(App(jobs, TOKEN, PORT), "GET", "/api/rules").body)
    malware = rules["malware.detected"]
    assert malware["rationale"] and malware["title"] and malware["severity"] == "critical"


# --- progress that never sits silent ------------------------------------------------------------


def test_a_large_file_reports_as_it_is_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(progress_module, "BYTES_STEP", 1 << 20)  # one event a block
    size = (3 << 20) + 5
    delivery = write(tmp_path / "d", {"model.bin": b"\0" * size, "small.txt": "x"})
    events_file = tmp_path / "events.jsonl"
    result = CliRunner().invoke(
        main, ["model", "inspect", str(delivery), "--progress", str(events_file)]
    )
    assert result.exit_code in (0, 1), result.output
    events = read_events(events_file)
    pieces = [e for e in events if e["event"] == "bytes"]
    assert [e["done"] for e in pieces] == [1 << 20, 2 << 20, 3 << 20]
    assert all(e["path"] == "model.bin" and e["size"] == size for e in pieces)
    middle = summarise(events[: events.index(pieces[1]) + 1])
    assert middle["inFile"] == {"path": "model.bin", "done": 2 << 20, "size": size}


def test_a_small_file_or_nobody_watching_costs_nothing() -> None:
    watcher = Recorder()
    assert byte_meter(watcher, "read", "x", 10, 0) is None
    assert byte_meter(progress_module.NO_PROGRESS, "read", "x", 1 << 40, 0) is None


def test_scanner_steps_are_throttled_but_the_last_always_shows(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    watcher = Recorder()
    clock = iter([100.0, 100.1, 100.2, 101.5, 101.6])
    steps = ScannerSteps(watcher, "clamav", 5, 500, clock=lambda: next(clock))
    for index in range(1, 6):
        steps(index, f"file{index}", index * 100)
    assert [e["index"] for e in watcher.events] == [1, 4, 5]
    assert watcher.events[-1] == {
        "event": "step",
        "scanner": "clamav",
        "index": 5,
        "total": 5,
        "label": "file5",
        "doneBytes": 500,
        "bytes": 500,
    }


def test_the_runner_hands_over_each_line_as_it_appears(tmp_path: Path) -> None:
    """Python itself stands in for a scanner: three lines, a pause between them."""
    script = "import sys, time\nfor i in range(3):\n    print('line', i, flush=True)\n    time.sleep(0.3)\n"
    seen: list[tuple[str, float]] = []
    started = time.monotonic()
    completed = base.run_process(
        [sys.executable, "-c", script],
        timeout=30,
        workdir=tmp_path,
        on_line=lambda line: seen.append((line, time.monotonic() - started)),
    )
    assert [line for line, _ in seen] == ["line 0", "line 1", "line 2"]
    assert seen[0][1] < seen[-1][1]  # handed over while it ran, not all at the end
    assert completed.stdout.splitlines() == ["line 0", "line 1", "line 2"]


def test_the_parser_never_prints_warnings_about_delivered_code() -> None:
    delivered = 'import re\nPATTERN = "\\d+\\.\\d+"\n'  # an invalid escape, as real code has
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        _docstrings(delivered)
    assert not [w for w in caught if issubclass(w.category, (SyntaxWarning, DeprecationWarning))]
