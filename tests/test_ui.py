"""The local interface (docs/design/36-front-end.md) and the progress events it shows.

No socket is opened here: the interface's requests are plain objects handled by ``app.App``, and
jobs are run with a stand-in for the child process, except one real run of the command line.
"""

import json
import re
import secrets
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from click.testing import CliRunner

from superscrubber104.cli import main
from superscrubber104.scanners import announce_scanners, default_scanners
from superscrubber104_ui.app import App, Request
from superscrubber104_ui.jobs import PASSPHRASE_VARIABLE, JobError, Jobs, read_events, summarise
from superscrubber104_ui.serve import NotLoopback, body_length, check_host
from tests.software_fixtures import write

PORT = 8765
TOKEN = "t" * 43
HOST = {"host": f"127.0.0.1:{PORT}"}
STATIC = Path(__file__).resolve().parents[1] / "src" / "superscrubber104_ui" / "static"


class FakeProcess:
    def __init__(self, code: int = 0) -> None:
        self.code = code
        self.released = threading.Event()
        self.terminated = False

    def wait(self) -> int:
        self.released.wait(5)
        return -15 if self.terminated else self.code

    def terminate(self) -> None:
        self.terminated = True
        self.released.set()


class FakePopen:
    """Records each command line and environment; the process ends when released."""

    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []
        self.processes: list[FakeProcess] = []

    def __call__(self, argv: list[str], **kwargs: Any) -> FakeProcess:
        self.calls.append({"argv": argv, "env": kwargs["env"]})
        process = FakeProcess()
        self.processes.append(process)
        return process


def _jobs(tmp_path: Path) -> tuple[Jobs, FakePopen]:
    popen = FakePopen()
    return Jobs(tmp_path / "state", command=("ss",), popen=popen), popen


def _app(tmp_path: Path) -> tuple[App, FakePopen]:
    jobs, popen = _jobs(tmp_path)
    return App(jobs, TOKEN, PORT), popen


def _get(app: App, path: str, headers: dict[str, str] | None = None) -> Any:
    return app.handle(Request("GET", path, {**HOST, "x-session-token": TOKEN, **(headers or {})}))


def _post(app: App, path: str, body: object, headers: dict[str, str] | None = None) -> Any:
    base = {**HOST, "x-session-token": TOKEN, "content-type": "application/json"}
    return app.handle(Request("POST", path, {**base, **(headers or {})}, json.dumps(body).encode()))


# --- progress events ----------------------------------------------------------------------------


def test_a_run_reports_its_progress(tmp_path: Path) -> None:
    delivery = write(tmp_path / "d", {"app/main.py": "print(1)\n", "README.md": "hello\n"})
    events_file = tmp_path / "events.jsonl"
    result = CliRunner().invoke(
        main, ["model", "inspect", str(delivery), "--progress", str(events_file)]
    )
    assert result.exit_code == 1, result.output  # no scanners: the gaps wait for a reviewer
    events = read_events(events_file)
    assert events[0]["event"] == "start" and events[-1] == {**events[-1], "event": "done"}
    phases = [e["name"] for e in events if e["event"] == "phase"]
    assert phases == ["read", "analyse", "units", "scanners", "checks", "assess"]
    # Every scanner is listed before the first phase, so the screen shows them all from the start.
    first_phase = next(i for i, e in enumerate(events) if e["event"] == "phase")
    announced = [e["name"] for e in events[:first_phase] if e["event"] == "scanner"]
    assert announced == [s.name for s in default_scanners()]
    analysed = [e for e in events if e["event"] == "file" and e["phase"] == "analyse"]
    assert [e["index"] for e in analysed] == [1, 2] and {e["total"] for e in analysed} == {2}
    assert all(not Path(e["path"]).is_absolute() for e in analysed)  # delivery paths only
    # Every phase knows its size before it starts, the read phase too (a walk of names and sizes).
    read = next(e for e in events if e["event"] == "phase" and e["name"] == "read")
    assert (read["total"], read["bytes"]) == (2, len("print(1)\n") + len("hello\n"))
    reads = [e for e in events if e["event"] == "file" and e["phase"] == "read"]
    assert [e["doneBytes"] for e in reads] == [0, reads[0]["size"]]  # reported before each read
    # The units, checks and decide phases name what they are doing.
    labels = [e["label"] for e in events if e["event"] == "step" and not e.get("scanner")]
    assert "Checking offline readiness across the delivery" in labels
    assert "Deciding every finding under the policy" in labels
    summary = summarise(events[: events.index(analysed[-1]) + 1])
    assert (summary["phase"], summary["total"], summary["index"]) == ("analyse", 2, 2)
    assert summarise(events)["done"] == {"verdict": "needs-approval", "exit": 1}


def test_progress_never_changes_the_evidence(tmp_path: Path) -> None:
    delivery = write(tmp_path / "d", {"app/main.py": "print(1)\n"})
    plain = CliRunner().invoke(main, ["model", "inspect", str(delivery), "--json"])
    watched = CliRunner().invoke(
        main,
        ["model", "inspect", str(delivery), "--json", "--progress", str(tmp_path / "e.jsonl")],
    )
    strip = re.compile(r'"(startedAt|finishedAt)": "[^"]*"')
    assert strip.sub("", plain.output) == strip.sub("", watched.output)


def test_scanners_the_policy_configures_wait_from_the_start(tmp_path: Path) -> None:
    events: list[dict[str, object]] = []

    class Seen:
        def emit(self, event: str, **data: object) -> None:
            events.append({"event": event, **data})

    # Only the policy's plugins and the progress are read.
    ctx = SimpleNamespace(
        policy=SimpleNamespace(plugins={"semgrep": {}, "bandit": {}}), progress=Seen()
    )
    announce_scanners(ctx)  # type: ignore[arg-type]
    states = {e["name"]: e["state"] for e in events}
    assert set(states) == {s.name for s in default_scanners()}
    assert {n for n, s in states.items() if s == "waiting"} == {"semgrep", "bandit"}
    waiting = summarise([{**e, "elapsed": 0.0} for e in events])["scanners"]
    assert all("took" not in s and "began" not in s for s in waiting)  # no time until it starts


def test_summary_follows_scanners_and_steps() -> None:
    events = [
        {"event": "phase", "name": "scanners", "elapsed": 10.0},
        {"event": "scanner", "name": "clamav", "state": "preflight", "elapsed": 10.0},
        {"event": "scanner", "name": "clamav", "state": "running", "elapsed": 10.5},
        {"event": "scanner", "name": "clamav", "state": "done", "elapsed": 70.5},
        {"event": "scanner", "name": "skillspector", "state": "running", "elapsed": 71.0},
        {"event": "step", "scanner": "skillspector", "index": 3, "total": 27, "label": "mcp/x"},
        {"event": "scanner", "name": "trivy", "state": "failed", "reason": "no db", "elapsed": 72},
    ]
    summary = summarise(events)
    clamav, skill, trivy = summary["scanners"]
    assert (clamav["state"], clamav["took"]) == ("done", 60.5)  # its pre-flight counts too
    assert skill["state"] == "running" and summary["step"]["index"] == 3
    assert (trivy["state"], trivy["reason"]) == ("failed", "no db")


# --- requests: who may ask ----------------------------------------------------------------------


def test_only_the_loopback_host_is_answered(tmp_path: Path) -> None:
    app, _ = _app(tmp_path)
    rebound = app.handle(Request("GET", "/api/info", {"host": "evil.example:8765"}))
    assert rebound.status == 421
    assert app.handle(Request("GET", "/", {"host": f"localhost:{PORT}"})).status == 200


def test_the_api_needs_the_session_token(tmp_path: Path) -> None:
    app, _ = _app(tmp_path)
    assert app.handle(Request("GET", "/api/info", HOST)).status == 403
    wrong = app.handle(Request("GET", "/api/info", {**HOST, "x-session-token": "x" * 43}))
    assert wrong.status == 403
    assert _get(app, "/api/info").status == 200


def test_a_body_length_is_read_only_if_whole_and_within_the_limit() -> None:
    assert body_length(None) == 0 and body_length("") == 0 and body_length("120") == 120
    assert body_length(str(1 << 20)) == 1 << 20
    for bad in ("-1", "-999999", "12abc", "1e3", str((1 << 20) + 1)):
        assert body_length(bad) is None, bad


def test_a_drive_that_is_gone_does_not_break_the_page(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Under WSL a removed disk stays mounted at /mnt/x, and even is_dir() raises "No such device".
    app, _ = _app(tmp_path)
    app.jobs.wsl = True
    real = Path.is_dir

    def is_dir(self: Path, *args: Any, **kwargs: Any) -> bool:
        if self.as_posix().startswith("/mnt/") or self.name == "gone":
            raise OSError(19, "No such device", str(self))
        return real(self, *args, **kwargs)

    monkeypatch.setattr(Path, "is_dir", is_dir)
    info = _get(app, "/api/info")
    assert info.status == 200
    assert json.loads(info.body)["places"] == [str(Path.home())]
    assert _post(app, "/api/browse", {"path": str(tmp_path / "gone")}).status == 404


def test_changes_must_be_json_from_our_own_origin(tmp_path: Path) -> None:
    app, popen = _app(tmp_path)
    form = {"kind": "inspect", "fields": {"inputs": "/d"}}
    assert _post(app, "/api/jobs", form, {"origin": "https://evil.example"}).status == 403
    assert _post(app, "/api/jobs", form, {"content-type": "text/plain"}).status == 415
    assert not popen.calls
    assert _post(app, "/api/jobs", form, {"origin": f"http://127.0.0.1:{PORT}"}).status == 201


def test_every_answer_carries_the_security_headers(tmp_path: Path) -> None:
    app, _ = _app(tmp_path)
    for response in (_get(app, "/"), _get(app, "/api/info"), _get(app, "/nothing")):
        headers = dict(response.headers)
        policy = headers["Content-Security-Policy"]
        assert "default-src 'none'" in policy and "script-src 'self'" in policy
        assert "unsafe-inline" not in policy and "unsafe-eval" not in policy
        assert headers["X-Content-Type-Options"] == "nosniff"
        assert "Access-Control-Allow-Origin" not in headers


def test_static_files_come_from_a_fixed_table(tmp_path: Path) -> None:
    app, _ = _app(tmp_path)
    assert _get(app, "/app.js").status == 200
    for path in ("/../pyproject.toml", "/static/app.js", "/%2e%2e/jobs.py", "/jobs.py"):
        assert _get(app, path).status == 404


def test_the_page_never_builds_html_from_data() -> None:
    page = (STATIC / "index.html").read_text(encoding="utf-8")
    script = (STATIC / "app.js").read_text(encoding="utf-8")
    assert not re.search(r"<script(?![^>]*\bsrc=)", page)  # no inline script
    assert not re.search(r"\son[a-z]+=", page)  # no inline handlers
    assert " style=" not in page
    for forbidden in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval("):
        assert forbidden not in script
    assert "http://" not in script.replace("http://${", "") and "https://" not in script


def test_the_listener_binds_to_loopback_only() -> None:
    assert check_host("127.0.0.1") == "127.0.0.1"
    for host in ("0.0.0.0", "192.168.1.10", "", "::", "localhost"):  # noqa: S104 - refused
        with pytest.raises(NotLoopback):
            check_host(host)


# --- jobs ---------------------------------------------------------------------------------------


def test_commands_are_argument_lists_with_values_after_the_end_of_options(tmp_path: Path) -> None:
    jobs, popen = _jobs(tmp_path)
    jobs.start(
        "pack",
        {
            "inputs": "--policy=/tmp/evil.yaml\n/data/delivery",
            "out": "/media/bundle",
            "key": "keys/pack.key",
            "volumeSize": "25GB",
            "link": True,
        },
    )
    argv = popen.calls[0]["argv"]
    end = argv.index("--")
    assert argv[end + 1 :] == ["--policy=/tmp/evil.yaml", "/data/delivery"]
    assert "--policy" not in argv[:end] and "--link" in argv[:end]
    assert argv[argv.index("--volume-size") + 1] == "25GB"


def test_a_passphrase_goes_to_the_child_only(tmp_path: Path) -> None:
    jobs, popen = _jobs(tmp_path)
    secret = secrets.token_hex(
        12
    )  # made at run time: no credential-shaped string in the repository
    job = jobs.start("verify", {"bundle": "/media/bundle", "key": "k", "passphrase": secret})
    call = popen.calls[0]
    assert call["env"][PASSPHRASE_VARIABLE] == secret
    assert secret not in " ".join(call["argv"])
    assert "--passphrase-env" in call["argv"]
    record = (job.folder / "job.json").read_text(encoding="utf-8")
    assert secret not in record and json.loads(record)["passphrase"] is True


def test_bad_values_are_refused_before_anything_runs(tmp_path: Path) -> None:
    jobs, popen = _jobs(tmp_path)
    cases: list[tuple[str, dict[str, Any]]] = [
        ("pack", {"inputs": "/d", "out": "/o"}),  # no key
        ("pack", {"inputs": "/d", "out": "/o", "key": "k", "volumeSize": "lots"}),
        ("verify", {"bundle": "/b\0/etc"}),
        ("approve", {"bundle": "/b", "key": "k", "findings": ["x;rm"], "justification": "ok"}),
        ("approve", {"bundle": "/b", "key": "k", "findings": ["0123456789abcdef"]}),
        ("shell", {}),
    ]
    for kind, fields in cases:
        with pytest.raises(JobError):
            jobs.start(kind, fields)
    assert not popen.calls


def test_one_job_of_a_kind_at_a_time_and_cancel(tmp_path: Path) -> None:
    jobs, popen = _jobs(tmp_path)
    job = jobs.start("inspect", {"inputs": "/d"})
    with pytest.raises(JobError, match="already running"):
        jobs.start("inspect", {"inputs": "/e"})
    jobs.cancel(job.id)
    for _ in range(100):
        if jobs.get(job.id).exit is not None:
            break
        time.sleep(0.02)
    assert jobs.get(job.id).status == "cancelled"
    assert popen.processes[0].terminated
    jobs.start("inspect", {"inputs": "/e"})  # free again


def test_approve_passes_each_finding_and_the_signed_justification(tmp_path: Path) -> None:
    jobs, popen = _jobs(tmp_path)
    jobs.start(
        "approve",
        {
            "bundle": "/b",
            "key": "approver.key",
            "findings": ["0123456789abcdef", "fedcba9876543210"],
            "justification": "Reviewed: the endpoint is disabled by the site's config.",
            "assessment": "/b/import/assessment.verify.json",
        },
    )
    argv = popen.calls[0]["argv"]
    assert argv[1] == "approve" and argv.count("-f") == 2
    assert argv[argv.index("-j") + 1].startswith("Reviewed:")
    assert "--progress" not in argv and argv[-2:] == ["--", "/b"]


# --- evidence -----------------------------------------------------------------------------------


def test_an_assessment_is_read_as_data(tmp_path: Path) -> None:
    app, _ = _app(tmp_path)
    delivery = write(tmp_path / "d", {"app/main.py": "print(1)\n"})
    out = tmp_path / "evidence"
    CliRunner().invoke(main, ["model", "inspect", str(delivery), "--out", str(out)])
    by_file = _post(app, "/api/assessment", {"path": str(out / "assessment.inspect.json")})
    assert by_file.status == 200
    opened = json.loads(by_file.body)
    assert opened["head"]["kind"] == "Assessment" and "findings" not in opened["head"]
    assert opened["total"] >= 1 and opened["rules"]
    assert _post(app, "/api/assessment", {"path": str(out)}).status == 200  # its folder
    analysis = _post(app, "/api/assessment", {"path": str(out / "analysis.inspect.json")})
    assert analysis.status == 400  # JSON, but not an assessment
    assert _post(app, "/api/assessment", {"path": str(delivery / "app/main.py")}).status == 404


def test_a_real_job_runs_the_command_and_its_evidence_opens(tmp_path: Path) -> None:
    """One run of the real command line, as the interface starts it."""
    jobs = Jobs(tmp_path / "state")
    app = App(jobs, TOKEN, PORT)
    delivery = write(tmp_path / "d", {"app/main.py": "print(1)\n"})
    job = jobs.start("inspect", {"inputs": str(delivery)})
    for _ in range(600):
        if jobs.get(job.id).status != "running":
            break
        time.sleep(0.1)
    view = jobs.view(jobs.get(job.id))
    # No scanners here: what they would have checked waits for a reviewer.
    assert view["status"] == "finished" and view["exit"] == 1, view["output"]
    assert view["progress"]["done"] == {"verdict": "needs-approval", "exit": 1}
    assert view["assessmentReady"]
    opened = _get(app, f"/api/jobs/{job.id}/assessment")
    assert json.loads(opened.body)["head"]["summary"]["verdict"] == "needs-approval"


def test_a_large_assessment_is_answered_in_parts(tmp_path: Path) -> None:
    """The page never holds the whole assessment: it asks for pages, one finding, or what to decide."""
    app, _ = _app(tmp_path)

    def finding(n: int, rule: str, severity: str, result: str = "fail") -> dict[str, object]:
        return {
            "id": f"{n:016x}",
            "rule": rule,
            "severity": severity,
            "result": result,
            "title": f"title {n}",
            "subject": {"kind": "artifact", "artifact": {"path": f"f{n}.py"}},
        }

    findings = [finding(n, "sast.finding", "medium") for n in range(2500)]
    findings += [
        finding(9000, "integrity.hash.mismatch", "critical"),
        finding(9001, "x.low", "low"),
    ]
    decisions = [
        {"finding": f"{n:016x}", "disposition": "require-approval", "final": False}
        for n in range(2500)
    ]
    decisions += [
        {"finding": f"{9000:016x}", "disposition": "block", "final": True},
        {"finding": f"{9001:016x}", "disposition": "warn", "final": False},
    ]
    path = tmp_path / "assessment.verify.json"
    path.write_text(
        json.dumps(
            {
                "kind": "Assessment",
                "summary": {"verdict": "refused"},
                "findings": findings,
                "decisions": decisions,
            }
        )
    )
    opened = json.loads(_post(app, "/api/assessment", {"path": str(path)}).body)
    assert opened["total"] == 2502 and opened["rules"] == [
        "integrity.hash.mismatch",
        "sast.finding",
        "x.low",
    ]

    first = json.loads(
        _post(app, "/api/assessment/findings", {"path": str(path), "limit": 10}).body
    )
    assert first["matched"] == 2502 and len(first["rows"]) == 10
    assert first["rows"][0]["finding"]["rule"] == "integrity.hash.mismatch"  # block first
    big = json.loads(
        _post(app, "/api/assessment/findings", {"path": str(path), "limit": 99999}).body
    )
    assert len(big["rows"]) == 2000  # one answer is capped; the rest stay reachable
    later = json.loads(
        _post(
            app, "/api/assessment/findings", {"path": str(path), "offset": 2490, "limit": 50}
        ).body
    )
    assert len(later["rows"]) == 12
    searched = json.loads(
        _post(app, "/api/assessment/findings", {"path": str(path), "text": "F2499.PY"}).body
    )
    assert [r["finding"]["id"] for r in searched["rows"]] == [f"{2499:016x}"]
    warned = json.loads(
        _post(app, "/api/assessment/findings", {"path": str(path), "disposition": "warn"}).body
    )
    assert warned["matched"] == 1

    one = json.loads(
        _post(app, "/api/assessment/finding", {"path": str(path), "id": f"{7:016x}"}).body
    )
    assert (
        one["finding"]["title"] == "title 7"
        and one["decision"]["disposition"] == "require-approval"
    )
    assert _post(app, "/api/assessment/finding", {"path": str(path), "id": "nope"}).status == 404

    decide = json.loads(_post(app, "/api/assessment/decide", {"path": str(path)}).body)
    assert len(decide["open"]) == 2500 and decide["final"] == 1
    assert _post(app, "/api/assessment/findings", {"path": str(path), "offset": "x"}).status == 400
    assert _post(app, "/api/assessment/nothing", {"path": str(path)}).status == 404


# --- the policy workbench -----------------------------------------------------------------------


def test_policy_help_is_served(tmp_path: Path) -> None:
    app, _ = _app(tmp_path)
    data = json.loads(_get(app, "/api/policy/help").body)
    assert data["previewed"] == ["defaults", "rules", "waivers"]
    assert "rules[].where" in data["help"] and "plugins.*.binarySha256" in data["help"]


def test_a_policy_is_read_and_saved_beside_it_never_over_it(tmp_path: Path) -> None:
    app, _ = _app(tmp_path)
    folder = tmp_path / "site"
    folder.mkdir()
    original = folder / "policy.yaml"
    original.write_bytes(b"kind: Policy\n")
    opened = json.loads(_post(app, "/api/policy/read", {"path": str(original)}).body)
    assert opened["text"] == "kind: Policy\n"
    edited = folder / "policy-edited.yaml"
    assert Path(opened["saveAs"]) == edited
    # The original, or any file this interface did not write, is never saved over.
    refused = _post(app, "/api/policy/save", {"path": str(original), "text": "x: 1\n"})
    assert refused.status == 400 and "did not write" in json.loads(refused.body)["error"]
    assert original.read_text(encoding="utf-8") == "kind: Policy\n"
    saved = _post(app, "/api/policy/save", {"path": str(edited), "text": "kind: Policy\n# 1\n"})
    assert saved.status == 200 and edited.read_text(encoding="utf-8").endswith("# 1\n")
    # A file it wrote may be saved again, and opening it offers to save over it.
    again = _post(app, "/api/policy/save", {"path": str(edited), "text": "kind: Policy\n# 2\n"})
    assert again.status == 200 and edited.read_text(encoding="utf-8").endswith("# 2\n")
    assert json.loads(_post(app, "/api/policy/read", {"path": str(edited)}).body)["saveAs"] == str(
        edited
    )
    # The next copy of the original takes the next free name.
    (folder / "policy-edited-2.yaml").write_text("theirs\n", encoding="utf-8")
    other = folder / "other.yaml"
    other.write_bytes(b"kind: Policy\n")
    assert (
        Path(json.loads(_post(app, "/api/policy/read", {"path": str(other)}).body)["saveAs"]).name
        == "other-edited.yaml"
    )
    for bad in (
        {"path": str(folder / "p.txt"), "text": "x"},
        {"path": str(folder / "no/p.yaml"), "text": "x"},
        {"path": str(folder / "q.yaml")},
    ):
        assert _post(app, "/api/policy/save", bad).status == 400


def test_policy_jobs_run_the_policy_commands(tmp_path: Path) -> None:
    app, popen = _app(tmp_path)
    checked = _post(
        app, "/api/jobs", {"kind": "policycheck", "fields": {"policy": "/p/edited.yaml"}}
    )
    assert checked.status == 201
    assert popen.calls[-1]["argv"][1:] == ["policy", "check", "--", "/p/edited.yaml"]
    started = _post(
        app, "/api/jobs", {"kind": "whatif", "fields": {"policy": "/p/e.yaml", "source": "/ev"}}
    )
    assert started.status == 201
    job = json.loads(started.body)
    argv = popen.calls[-1]["argv"]
    assert argv[1:5] == ["policy", "what-if", "--policy", "/p/e.yaml"] and argv[-2:] == [
        "--",
        "/ev",
    ]
    assert _get(app, f"/api/jobs/{job['id']}/what-if").status == 404  # no result yet
    (Path(argv[argv.index("-o") + 1])).write_text('{"changed": 0}', encoding="utf-8")
    assert json.loads(_get(app, f"/api/jobs/{job['id']}/what-if").body) == {"changed": 0}
    for process in popen.processes:
        process.released.set()
