"""Scanner plugins: pre-flight trust checks, ClamAV, Trivy and the KEV feed.

The real scanners are not run here. ``FakeTools`` stands in for the process runner and answers
the way clamscan and trivy do, so these tests pin down what superscrubber104 passes to each tool, how it
reads the answers, and everything that happens before a tool is allowed to run.
"""

import hashlib
import json
import os
from collections.abc import Callable, Sequence
from datetime import timedelta
from pathlib import Path

import pytest

from superscrubber104.core.model import Result, Severity, SubjectKind, Verdict
from superscrubber104.scanners import base
from superscrubber104.scanners.base import Completed, ScanError, scrubbed_environment
from superscrubber104.summary import render
from tests.helpers import NOW
from tests.models_helpers import findings_of, inspect
from tests.software_fixtures import docker_archive, tar_bytes, wheel_bytes, wheel_name, write

Runner = Callable[[Sequence[str]], Completed]


class FakeTools:
    """Stands in for ``run_process``; records every command line."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.calls: list[list[str]] = []
        self.handlers: dict[str, Runner] = {}
        monkeypatch.setattr(base, "run_process", self._run)

    def _run(
        self,
        command: Sequence[str],
        *,
        timeout: float,
        workdir: Path,
        ok: Sequence[int] = (0,),
        stdin: bytes | None = None,
        on_line: Callable[[str], None] | None = None,
    ) -> Completed:
        self.calls.append(list(command))
        tool = Path(command[0]).stem
        # A real scanner runs in its private working directory, so the stand-in does too: a
        # relative path that superscrubber104 passes by mistake names nothing here either.
        previous = Path.cwd()
        os.chdir(workdir)
        try:
            result = self.handlers[tool](command[1:])
        finally:
            os.chdir(previous)
        if on_line is not None:  # the output as it would have appeared, line by line
            for line in result.stdout.splitlines():
                on_line(line)
        if result.returncode not in ok:
            raise ScanError(f"exit code {result.returncode}")
        return result

    def commands(self, tool: str) -> list[list[str]]:
        return [c[1:] for c in self.calls if Path(c[0]).stem == tool]


def _binary(directory: Path, name: str) -> tuple[Path, str]:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"{name}.exe"
    path.write_bytes(f"pretend {name} binary".encode())
    return path, hashlib.sha256(path.read_bytes()).hexdigest()


def _cvd(name: str, version: int, built: int) -> bytes:
    header = f"ClamAV-VDB:10 Nov 2026 08-00 +0000:{version}:2000000:90:{'0' * 32}:sig:talos:{built}"
    return header.ljust(512).encode() + b"\x1f\x8b rest of the database"


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _clamav_policy(tools: Path, *, pin: bool = True, extra: str = "") -> str:
    binary, digest = _binary(tools, "clamscan")
    db = tools / "clamav-db"
    db.mkdir(exist_ok=True)
    (db / "daily.cvd").write_bytes(_cvd("daily", 27820, int(NOW.timestamp()) - 86400))
    (db / "main.cvd").write_bytes(_cvd("main", 62, int(NOW.timestamp()) - 86400 * 300))
    pins = (
        f"    binarySha256: {digest}\n"
        f"    files: {{daily.cvd: {_sha(db / 'daily.cvd')}, main.cvd: {_sha(db / 'main.cvd')}}}\n"
        if pin
        else ""
    )
    return (
        "plugins:\n  clamav:\n"
        f"    path: {binary.as_posix()}\n    database: {db.as_posix()}\n" + pins + extra
    )


def _clamscan(found: dict[str, str]) -> Runner:
    """clamscan: one line per file in the --file-list, FOUND for names in ``found``."""

    def run(args: Sequence[str]) -> Completed:
        if args == ["--version"]:
            return Completed(0, "ClamAV 1.4.3/27820/Tue Nov 10 08:00:00 2026\n", "")
        listing = next(a.split("=", 1)[1] for a in args if a.startswith("--file-list="))
        lines, hit = [], False
        for path in Path(listing).read_text(encoding="utf-8").splitlines():
            if not Path(path).is_file():
                return Completed(2, "", f"{path}: No such file or directory\n")
            if Path(path).stat().st_size == 0:  # what clamscan 1.4 really prints
                lines.append(f"{path}: Empty file")
                continue
            signature = next((s for name, s in found.items() if path.endswith(name)), None)
            hit |= signature is not None
            lines.append(f"{path}: {signature} FOUND" if signature else f"{path}: OK")
        return Completed(1 if hit else 0, "\n".join(lines) + "\n", "")

    return run


# --- no scanners --------------------------------------------------------------------------------


def test_without_scanners_the_gap_is_recorded(tmp_path: Path) -> None:
    result = inspect(write(tmp_path / "d", {"a.txt": "hello"}), plugins=True)
    found = findings_of(result)
    for rule in ("malware.detected", "vuln.component.known"):
        [gap] = found[rule]
        assert gap.result is Result.NOT_ASSESSED
        assert gap.subject.kind is SubjectKind.BUNDLE
        assert "plugins." in (gap.not_assessed_reason or "")
    assert result.assessment.plugins == ()


def test_not_assessed_scans_can_be_made_to_block(tmp_path: Path) -> None:
    policy = "rules:\n  - {rule: 'malware.*', notAssessed: block}\n"
    result = inspect(write(tmp_path / "d", {"a.txt": "x"}), policy_yaml=policy, plugins=True)
    assert result.assessment.summary.verdict is Verdict.BLOCKED


def test_a_policy_refusal_is_not_called_an_integrity_failure(tmp_path: Path) -> None:
    policy = "rules:\n  - {rule: 'malware.*', overridable: false, notAssessed: block}\n"
    result = inspect(write(tmp_path / "d", {"a.txt": "x"}), policy_yaml=policy, plugins=True)
    assert result.assessment.summary.verdict is Verdict.REFUSED
    verdict = render(result.assessment).splitlines()[-1]
    assert verdict.startswith("verdict: REFUSED - a block the policy marks 'overridable: false'")
    assert "integrity" not in verdict


# --- ClamAV -------------------------------------------------------------------------------------


def test_clamav_detection_limits_and_evidence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tools = FakeTools(monkeypatch)
    tools.handlers["clamscan"] = _clamscan(
        {
            "dropper.exe": "Win.Trojan.Agent-123",
            "huge.bin": "Heuristics.Limits.Exceeded.MaxFileSize",
        }
    )
    root = write(
        tmp_path / "d",
        {"dropper.exe": b"MZ not really", "huge.bin": b"\0" * 64, "notes/readme.txt": "fine"},
    )
    result = inspect(root, policy_yaml=_clamav_policy(tmp_path / "tools"), plugins=True)
    found = findings_of(result)

    [detection] = [f for f in found["malware.detected"] if f.result is Result.FAIL]
    assert detection.subject.display == "dropper.exe"
    assert detection.attributes["signature"] == "Win.Trojan.Agent-123"
    assert detection.severity is Severity.CRITICAL
    assert detection.tool.name == "clamav" and detection.tool.version == "1.4.3"
    [limit] = [f for f in found["malware.detected"] if f.result is Result.NOT_ASSESSED]
    assert limit.subject.display == "huge.bin"
    assert result.assessment.summary.verdict is Verdict.BLOCKED

    [status] = result.assessment.plugins
    assert (status.name, status.present, status.pinned, status.version) == (
        "clamav",
        True,
        True,
        "1.4.3",
    )
    assert status.data_version == "daily 27820, main 62"
    assert status.data_age_seconds == 86400  # the newest database decides
    [scan] = [c for c in tools.commands("clamscan") if c != ["--version"]]
    assert scan[0] == f"--database={(tmp_path / 'tools' / 'clamav-db').resolve()}"
    assert "--alert-exceeds-max=yes" in scan


def test_relative_inputs_reach_the_scanner(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """``inspect delivery`` from the operator's directory: the scanner, in its own working
    directory, must still find every file (a real trial failed exactly this way)."""
    tools = FakeTools(monkeypatch)
    tools.handlers["clamscan"] = _clamscan({"dropper.exe": "Win.Trojan.Agent-123"})
    policy = _clamav_policy(tmp_path / "tools")
    write(tmp_path / "d", {"dropper.exe": b"MZ not really", "readme.txt": "fine"})
    monkeypatch.chdir(tmp_path)
    found = findings_of(inspect(Path("d"), policy_yaml=policy, plugins=True))
    assert "plugin.scan.error" not in found
    [detection] = found["malware.detected"]
    assert detection.result is Result.FAIL and detection.subject.display == "dropper.exe"
    [scan] = [c for c in tools.commands("clamscan") if c != ["--version"]]
    listing = next(a.split("=", 1)[1] for a in scan if a.startswith("--file-list="))
    assert listing  # the list itself lives in the scanner's working directory


def test_empty_files_are_clean_not_unscanned(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tools = FakeTools(monkeypatch)
    tools.handlers["clamscan"] = _clamscan({})
    policy = _clamav_policy(tmp_path / "tools")
    root = write(tmp_path / "d", {"pkg/__init__.py": "", "pkg/main.py": "print(1)\n"})
    result = inspect(root, policy_yaml=policy, plugins=True)
    assert "malware.detected" not in findings_of(result)
    [scan] = [c for c in tools.commands("clamscan") if c != ["--version"]]
    listing = next(a.split("=", 1)[1] for a in scan if a.startswith("--file-list="))
    assert listing.endswith("clamscan-files.txt")
    [coverage] = [c for c in result.assessment.coverage if c.rule == "malware.detected"]
    assert coverage.passed == 2  # the empty file counts as clean


def test_only_empty_files_never_reach_clamscan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tools = FakeTools(monkeypatch)
    tools.handlers["clamscan"] = _clamscan({})
    policy = _clamav_policy(tmp_path / "tools")
    result = inspect(write(tmp_path / "d", {"__init__.py": ""}), policy_yaml=policy, plugins=True)
    assert "malware.detected" not in findings_of(result)
    assert [c for c in tools.commands("clamscan") if c != ["--version"]] == []


def test_a_failed_scanner_is_named_in_the_gap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tools = FakeTools(monkeypatch)
    tools.handlers["clamscan"] = lambda args: (
        Completed(0, "ClamAV 1.4.3/27820/Tue Nov 10 08:00:00 2026\n", "")
        if args == ["--version"]
        else Completed(2, "", "something went wrong\n")
    )
    policy = _clamav_policy(tmp_path / "tools")
    found = findings_of(
        inspect(write(tmp_path / "d", {"a.txt": "x"}), policy_yaml=policy, plugins=True)
    )
    [error] = found["plugin.scan.error"]
    assert error.result is Result.ERROR
    [gap] = found["malware.detected"]
    assert gap.result is Result.NOT_ASSESSED
    assert gap.not_assessed_reason == "clamav is configured but failed (see plugin.scan.error)"


def test_tampered_scanner_never_runs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    tools = FakeTools(monkeypatch)
    policy = _clamav_policy(tmp_path / "tools")
    (tmp_path / "tools" / "clamscan.exe").write_bytes(b"something else entirely")
    result = inspect(write(tmp_path / "d", {"a.txt": "x"}), policy_yaml=policy, plugins=True)
    found = findings_of(result)
    [mismatch] = found["plugin.integrity.mismatch"]
    assert mismatch.subject.display == "policy#plugins.clamav"
    assert result.assessment.summary.verdict is Verdict.REFUSED  # final: nothing overrides it
    assert "an integrity or authenticity check failed" in render(result.assessment)
    assert tools.calls == []
    [gap] = found["malware.detected"]
    assert gap.result is Result.NOT_ASSESSED
    assert (
        gap.not_assessed_reason == "clamav is configured but failed its pre-flight (see plugin.*)"
    )


def test_unpinned_signature_file_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tools = FakeTools(monkeypatch)
    policy = _clamav_policy(tmp_path / "tools")
    (tmp_path / "tools" / "clamav-db" / "allow-everything.ign2").write_text("Win.Trojan.Agent-123")
    found = findings_of(
        inspect(write(tmp_path / "d", {"a": "x"}), policy_yaml=policy, plugins=True)
    )
    [mismatch] = found["plugin.integrity.mismatch"]
    assert mismatch.detail["files"][0]["file"] == "allow-everything.ign2"
    assert tools.calls == []


def test_unpinned_stale_old_and_missing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    tools = FakeTools(monkeypatch)
    tools.handlers["clamscan"] = _clamscan({})
    extra = "    maxDbAge: 12h\n"
    policy = _clamav_policy(tmp_path / "tools", pin=False, extra=extra)
    found = findings_of(
        inspect(write(tmp_path / "d", {"a": "x"}), policy_yaml=policy, plugins=True)
    )
    assert found["plugin.unpinned"][0].detail["unpinned"] == ["binary", "database"]
    assert found["plugin.data.stale"][0].detail["ageDays"] == 1
    assert "malware.detected" not in found  # it still ran, and the file was clean

    old = _clamav_policy(tmp_path / "tools2", extra="    minVersion: '1.5'\n")
    found = findings_of(inspect(write(tmp_path / "e", {"a": "x"}), policy_yaml=old, plugins=True))
    assert found["plugin.version.unsupported"][0].detail == {"version": "1.4.3", "minimum": "1.5"}
    assert found["malware.detected"][0].result is Result.NOT_ASSESSED

    missing = "plugins:\n  clamav: {path: /nowhere/clamscan, database: /nowhere, required: true}\n"
    result = inspect(write(tmp_path / "f", {"a": "x"}), policy_yaml=missing, plugins=True)
    assert "plugin.required.missing" in findings_of(result)
    assert result.assessment.plugins[0].present is False


def test_scanner_environment_has_no_way_out(tmp_path: Path) -> None:
    env = scrubbed_environment(tmp_path)
    assert env["HTTPS_PROXY"] == env["https_proxy"] == "http://127.0.0.1:9"
    assert env["NO_PROXY"] == ""
    assert env["HOME"] == env["USERPROFILE"] == str(tmp_path)
    assert not any(k.startswith("TRIVY_") for k in env)


# --- Trivy and KEV ------------------------------------------------------------------------------


def _vuln(
    vid: str, package: str, version: str, severity: str, **extra: object
) -> dict[str, object]:
    return {
        "VulnerabilityID": vid,
        "PkgName": package,
        "InstalledVersion": version,
        "FixedVersion": extra.pop("fixed", ""),
        "Severity": severity,
        "Title": f"{package} problem",
        **extra,
    }


def _trivy(fail_images: bool = False) -> Runner:
    def run(args: Sequence[str]) -> Completed:
        if args == ["--version"]:
            return Completed(0, "Version: 0.76.1\n", "")
        output = Path(args[args.index("--output") + 1])
        if args[0] == "image":
            if fail_images:
                return Completed(1, "", "FATAL image scan error")
            # real Trivy 0.76 names an archive's target by the path it was given
            given = Path(args[args.index("--input") + 1]).as_posix().lstrip("/")
            results = [
                {
                    "Target": f"{given} (debian 12.7)",
                    "Class": "os-pkgs",
                    "Type": "debian",
                    "Vulnerabilities": [
                        _vuln("CVE-2024-0001", "openssl", "3.0.14-1", "CRITICAL", fixed="3.0.15-1")
                    ],
                }
            ]
        elif args[0] == "sbom":
            sbom = json.loads(Path(args[1]).read_text(encoding="utf-8"))
            [tiny] = [c for c in sbom["components"] if c["name"] == "tinylib"]
            vuln = _vuln("GHSA-xxxx-yyyy-zzzz", "tinylib", "1.0.0", "MEDIUM")
            vuln["PkgIdentifier"] = {"PURL": tiny["purl"], "BOMRef": tiny["bom-ref"]}
            vuln["VendorIDs"] = ["CVE-2025-1111"]
            results = [{"Target": "delivery", "Type": "pip", "Vulnerabilities": [vuln]}]
        else:  # rootfs
            results = [{"Target": "rootfs", "Type": "debian", "Vulnerabilities": []}]
        output.write_text(json.dumps({"SchemaVersion": 2, "Results": results}), "utf-8")
        return Completed(0, "", "")

    return run


def _trivy_policy(tools: Path, *, kev: bool = True) -> str:
    binary, digest = _binary(tools, "trivy")
    cache = tools / "trivy-cache"
    (cache / "db").mkdir(parents=True)
    (cache / "db" / "trivy.db").write_bytes(b"bolt database")
    updated = (NOW - timedelta(days=2)).isoformat().replace("+00:00", "Z")
    (cache / "db" / "metadata.json").write_text(json.dumps({"Version": 2, "UpdatedAt": updated}))
    text = (
        "plugins:\n  trivy:\n"
        f"    path: {binary.as_posix()}\n    database: {cache.as_posix()}\n"
        f"    binarySha256: {digest}\n"
        f"    files: {{db/trivy.db: {_sha(cache / 'db' / 'trivy.db')}, "
        f"db/metadata.json: {_sha(cache / 'db' / 'metadata.json')}}}\n"
    )
    if kev:
        catalogue = tools / "known_exploited_vulnerabilities.json"
        released = (NOW - timedelta(hours=5)).isoformat().replace("+00:00", "Z")
        catalogue.write_text(
            json.dumps(
                {
                    "catalogVersion": "2026.11.10",
                    "dateReleased": released,
                    "vulnerabilities": [{"cveID": "CVE-2025-1111"}, {"cveID": "CVE-2023-9999"}],
                }
            )
        )
        text += (
            f"  kev:\n    path: {catalogue.as_posix()}\n    maxDbAge: 2d\n"
            f"    files: {{known_exploited_vulnerabilities.json: {_sha(catalogue)}}}\n"
        )
    return text


def _delivery(root: Path) -> Path:
    return write(
        root,
        {
            "images/app.tar": docker_archive(),
            f"wheels/{wheel_name()}": wheel_bytes(),
            "rootfs/etc/os-release": 'ID=debian\nVERSION_ID="12"\n',
            "rootfs/usr/bin/tool": "#!/bin/sh\n",
        },
    )


def test_trivy_scans_images_rootfs_and_packages(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tools = FakeTools(monkeypatch)
    tools.handlers["trivy"] = _trivy()
    policy = _trivy_policy(tmp_path / "tools")
    result = inspect(_delivery(tmp_path / "d"), policy_yaml=policy, plugins=True)
    found = findings_of(result)
    vulns = {f.attributes["id"]: f for f in found["vuln.component.known"]}

    image = vulns["CVE-2024-0001"]
    assert image.subject.display == "images/app.tar#openssl@3.0.14-1"
    assert image.severity is Severity.CRITICAL
    assert (image.attributes["fixed"], image.attributes["kev"]) == ("true", "false")
    # the operator's on-disk location never reaches the evidence or the finding's identity
    assert image.detail["target"] == "images/app.tar (debian 12.7)"
    assert tmp_path.name not in json.dumps(image.detail)

    package = vulns["GHSA-xxxx-yyyy-zzzz"]
    assert package.subject.artifact is not None
    assert package.subject.artifact.path == f"wheels/{wheel_name()}"
    assert package.attributes["kev"] == "true"  # through its CVE alias
    assert package.severity is Severity.MEDIUM

    runs = {c[0]: c for c in tools.commands("trivy") if c != ["--version"]}
    assert set(runs) == {"image", "rootfs", "sbom"}
    for command in runs.values():
        for flag in ("--skip-db-update", "--skip-java-db-update", "--offline-scan"):
            assert flag in command
    assert runs["rootfs"][1].endswith("rootfs")
    names = {s.name: s for s in result.assessment.plugins}
    assert names["trivy"].version == "0.76.1" and names["trivy"].data_age_seconds == 2 * 86400
    assert names["kev"].data_version == "2026.11.10"


def test_policy_can_block_on_kev_only(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    tools = FakeTools(monkeypatch)
    tools.handlers["trivy"] = _trivy()
    policy = _trivy_policy(tmp_path / "tools") + (
        "rules:\n"
        "  - {rule: vuln.component.known, where: {kev: 'true'}, disposition: block}\n"
        "  - {rule: vuln.component.known, disposition: warn}\n"
    )
    result = inspect(_delivery(tmp_path / "d"), policy_yaml=policy, plugins=True)
    blocked = {d.finding for d in result.assessment.decisions if d.disposition.value == "block"}
    kev = [
        f.id for f in findings_of(result)["vuln.component.known"] if f.attributes["kev"] == "true"
    ]
    assert blocked == set(kev) and len(kev) == 1


def test_without_kev_findings_say_unknown(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    tools = FakeTools(monkeypatch)
    tools.handlers["trivy"] = _trivy()
    policy = _trivy_policy(tmp_path / "tools", kev=False)
    found = findings_of(inspect(_delivery(tmp_path / "d"), policy_yaml=policy, plugins=True))
    assert {f.attributes["kev"] for f in found["vuln.component.known"]} == {"unknown"}


def test_nothing_to_scan_is_not_a_clean_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """MCP servers delivered without their packages: Trivy has nothing to read. That is a gap,
    not zero vulnerabilities (a real run read as clean)."""
    tools = FakeTools(monkeypatch)
    tools.handlers["trivy"] = _trivy()
    policy = _trivy_policy(tmp_path / "tools")
    root = write(tmp_path / "d", {"server/requirements.txt": "httpx==0.28.1\n", "a.txt": "x"})
    found = findings_of(inspect(root, policy_yaml=policy, plugins=True))
    [gap] = found["vuln.component.known"]
    assert gap.result is Result.NOT_ASSESSED and gap.subject.display == "bundle"
    assert "no container image, root filesystem or package" in str(gap.not_assessed_reason)
    assert [c for c in tools.commands("trivy") if c != ["--version"]] == []


def test_a_failed_image_scan_is_not_a_clean_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tools = FakeTools(monkeypatch)
    tools.handlers["trivy"] = _trivy(fail_images=True)
    policy = _trivy_policy(tmp_path / "tools")
    found = findings_of(inspect(_delivery(tmp_path / "d"), policy_yaml=policy, plugins=True))
    [error] = found["plugin.scan.error"]
    assert error.result is Result.ERROR and error.subject.display == "images/app.tar"
    gaps = [f for f in found["vuln.component.known"] if f.result is Result.NOT_ASSESSED]
    assert [g.subject.display for g in gaps] == ["images/app.tar"]
    assert any(f.result is Result.FAIL for f in found["vuln.component.known"])  # SBOM still ran


def test_trivy_without_a_database_does_not_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tools = FakeTools(monkeypatch)
    binary, _ = _binary(tmp_path / "tools", "trivy")
    policy = f"plugins:\n  trivy: {{path: {binary.as_posix()}, required: true}}\n"
    result = inspect(write(tmp_path / "d", {"a": "x"}), policy_yaml=policy, plugins=True)
    found = findings_of(result)
    assert "database" in found["plugin.required.missing"][0].detail["reason"]
    assert tools.calls == []


def test_plugins_check_command(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from click.testing import CliRunner

    from superscrubber104.cli import main

    tools = FakeTools(monkeypatch)
    tools.handlers["clamscan"] = _clamscan({})
    policy = tmp_path / "policy.yaml"
    policy.write_text(
        "apiVersion: superscrubber104/v1alpha1\nkind: Policy\nmetadata: {name: site, version: '1'}\n"
        + _clamav_policy(tmp_path / "tools"),
        encoding="utf-8",
    )
    result = CliRunner().invoke(main, ["plugins", "check", "--policy", str(policy)])
    assert result.exit_code == 0, result.output
    assert "clamav   ready" in result.output
    assert "1.4.3" in result.output and "daily 27820" in result.output
    assert [c for c in tools.commands("clamscan")] == [["--version"]]  # nothing was scanned


def test_example_policy_configures_every_plugin() -> None:
    from superscrubber104.core.policy import load_policy

    policy = load_policy(Path(__file__).parent.parent / "examples" / "policy.yaml")
    assert set(policy.plugins) == {
        "clamav",
        "trivy",
        "kev",
        "maven-index",
        "semgrep",
        "bandit",
        "skillspector",
    }
    assert set(policy.runtimes) == {"llama-cpp"} and len(policy.compatibility) == 1
    assert policy.plugins["clamav"].database is not None


# --- static analysis ----------------------------------------------------------------------------


def _walk(folder: str, suffixes: tuple[str, ...]) -> list[str]:
    """The files a scanner given a folder would read: every file under it with a suffix."""
    return [
        str(f) for f in sorted(Path(folder).rglob("*")) if f.is_file() and f.name.endswith(suffixes)
    ]


SEMGREP_READ: list[str] = []  # every file the Semgrep stand-in read, by its name in the run


def _semgrep(args: Sequence[str]) -> Completed:
    if args == ["--version", "--disable-version-check"]:
        return Completed(0, "1.86.0\n", "")
    assert "--max-target-bytes" in args and "--no-git-ignore" in args  # nothing skipped by default
    # no time limit per rule and file, and no file skipped after timeouts: every rule runs to the end
    for option in ("--timeout", "--timeout-threshold"):
        assert args[args.index(option) + 1] == "0", option
    files = _walk(args[-1], (".py", ".ts"))
    SEMGREP_READ.extend(files)
    skipped = [f for f in files if "skipme" in f]  # what a real Semgrep might still skip
    files = [f for f in files if f not in skipped]
    # Semgrep prefixes each rule id with the rules directory it was loaded from, dotted.
    config = Path(args[args.index("--config") + 1]).as_posix()
    prefix = config.lstrip("/").replace(":", "").replace("/", ".") + "."
    results = [
        {
            "check_id": prefix + "python.lang.security.audit.subprocess-shell-true",
            "path": f,
            "start": {"line": 3},
            "extra": {
                "severity": "ERROR",
                "message": "shell=True",
                "metadata": {"cwe": ["CWE-78"], "category": "security"},
            },
        }
        for f in files
        if f.endswith("main.py")
    ]
    # a report naming a file the scanner was not given (beside one it was)
    results += (
        [
            {**results[0], "path": str(Path(f).parent.parent / "elsewhere" / "ghost.py")}
            for f in files
            if f.endswith("main.py") and "ghost" in f
        ]
        if results
        else []
    )
    # a rule that times out on a file: Semgrep names it with the rules directory, dotted
    errors = [
        {"path": f, "message": f"Timeout when running {prefix}python.slow-rule on {f}"}
        for f in files
        if f.endswith("slow.py")
    ]
    output = Path(args[args.index("--output") + 1])
    report = {"results": results, "errors": errors, "paths": {"scanned": files}}
    output.write_text(json.dumps(report), encoding="utf-8")
    return Completed(0, "", "")


def _bandit(args: Sequence[str]) -> Completed:
    if args == ["--version"]:
        return Completed(0, "bandit 1.7.9\n  python version = 3.12\n", "")
    assert args[0] == "-r"  # a folder, recursively
    files = _walk(args[-1], (".py",))
    results = [
        {
            "filename": f,
            "line_number": 1,
            "test_id": "B403",
            "test_name": "blacklist",
            "issue_severity": "LOW",
            "issue_confidence": "LOW",
            "issue_text": "Consider possible security implications of pickle.",
            "issue_cwe": {"id": 502},
        }
        for f in files
    ]
    output = Path(args[args.index("-o") + 1])
    metrics = {f: {"loc": 1} for f in files} | {"_totals": {"loc": len(files)}}
    output.write_text(
        json.dumps({"results": results, "errors": [], "metrics": metrics}), encoding="utf-8"
    )
    return Completed(1 if results else 0, "", "")


def _sast_policy(tools: Path) -> str:
    semgrep, semgrep_sha = _binary(tools, "semgrep")
    bandit, bandit_sha = _binary(tools, "bandit")
    rules = tools / "semgrep-rules"
    rules.mkdir()
    (rules / "python.yaml").write_text("rules: []\n")
    return (
        "plugins:\n"
        f"  semgrep:\n    path: {semgrep.as_posix()}\n    database: {rules.as_posix()}\n"
        f"    binarySha256: {semgrep_sha}\n    files: {{python.yaml: {_sha(rules / 'python.yaml')}}}\n"
        f"  bandit:\n    path: {bandit.as_posix()}\n    binarySha256: {bandit_sha}\n"
    )


def test_static_analysis_of_first_party_code(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import io
    import zipfile

    tools = FakeTools(monkeypatch)
    tools.handlers["semgrep"] = _semgrep
    tools.handlers["bandit"] = _bandit
    zipped = io.BytesIO()
    with zipfile.ZipFile(zipped, "w") as archive:
        archive.writestr("project/run.py", "import os\n")
    root = write(
        tmp_path / "d",
        {
            "app/main.py": "import pickle\nimport subprocess\nsubprocess.run(cmd, shell=True)\n",
            "web/app.ts": "export const x = 1;\n",
            "venv/lib/python3.12/site-packages/lib/mod.py": "import pickle\n",
            "old/project.zip": zipped.getvalue(),
        },
    )
    result = inspect(root, policy_yaml=_sast_policy(tmp_path / "tools"), plugins=True)
    found = [f for f in findings_of(result)["sast.finding"]]
    fails = {
        (f.subject.display, f.attributes["scanner"]): f for f in found if f.result is Result.FAIL
    }
    assert set(fails) == {
        ("app/main.py#line 3", "semgrep"),
        ("app/main.py#line 1", "bandit"),
        ("venv/lib/python3.12/site-packages/lib/mod.py#line 1", "bandit"),  # installed: scanned
        ("old/project.zip!/project/run.py#line 1", "bandit"),  # inside an archive: scanned
    }
    installed = fails[("venv/lib/python3.12/site-packages/lib/mod.py#line 1", "bandit")]
    assert installed.attributes["origin"] == "third-party package"
    assert "origin" not in fails[("app/main.py#line 1", "bandit")].attributes
    semgrep = fails[("app/main.py#line 3", "semgrep")]
    assert semgrep.severity is Severity.HIGH
    # portable rule ids: never the operator's directory, the same on every host
    assert semgrep.attributes["ruleId"] == "python.lang.security.audit.subprocess-shell-true"
    assert semgrep.attributes["category"] == "security"
    assert fails[("app/main.py#line 1", "bandit")].attributes["category"] == "security"
    bandit = fails[("app/main.py#line 1", "bandit")]
    assert bandit.severity is Severity.LOW  # Bandit's own severity, not lowered for confidence
    assert bandit.attributes["confidence"] == "low"
    assert fails[("app/main.py#line 1", "bandit")].detail["cwe"] == "CWE-502"
    gaps = {f.subject.display for f in found if f.result is Result.NOT_ASSESSED}
    assert gaps == set()  # source inside the zip was extracted and scanned, not left a gap
    scanned = [a for c in tools.commands("semgrep") if c[0] == "scan" for a in c]
    assert any("site-packages" in f for f in SEMGREP_READ)  # third-party code is read too
    assert any(f.endswith("app.ts") for f in SEMGREP_READ) and "--metrics=off" in scanned
    # asked without it, the real Semgrep waits about 100 s on its online version check
    assert ["--version", "--disable-version-check"] in tools.commands("semgrep")
    assert ["--version"] not in tools.commands("semgrep")


def test_sast_gap_only_when_there_is_source(tmp_path: Path) -> None:
    found = findings_of(inspect(write(tmp_path / "d", {"a.txt": "x"}), plugins=True))
    assert "sast.finding" not in found
    found = findings_of(inspect(write(tmp_path / "e", {"a.py": "x = 1\n"}), plugins=True))
    assert found["sast.finding"][0].result is Result.NOT_ASSESSED


def test_semgrep_errors_never_carry_the_operators_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Seen on a real run: a timeout's reason named the rules directory under the operator's home."""
    tools = FakeTools(monkeypatch)
    tools.handlers["semgrep"] = _semgrep
    tools.handlers["bandit"] = _bandit
    root = write(tmp_path / "d", {"app/slow.py": "x = 1\n"})
    result = inspect(root, policy_yaml=_sast_policy(tmp_path / "tools"), plugins=True)
    [gap] = [
        f
        for f in findings_of(result)["sast.finding"]
        if f.result is Result.NOT_ASSESSED and f.subject.display == "app/slow.py"
    ]
    reason = str(gap.not_assessed_reason)
    assert "python.slow-rule" in reason
    assert "semgrep-rules" not in reason and tmp_path.name not in reason


def test_scanner_errors_name_no_folder_of_the_operator(tmp_path: Path) -> None:
    """A scanner's error output reaches the evidence: the working directory and the home
    directory in it are masked."""
    import sys

    from superscrubber104.scanners.base import ScanError, run_process

    workdir = tmp_path / "work"
    workdir.mkdir()
    code = (
        "import os, pathlib, sys; "
        "sys.stderr.write(f'cannot read {os.getcwd()}/x and {pathlib.Path.home()}/y'); "
        "sys.exit(2)"
    )
    with pytest.raises(ScanError) as caught:
        run_process([sys.executable, "-c", code], timeout=60, workdir=workdir)
    message = str(caught.value)
    assert "<scanner workdir>" in message
    assert str(Path.home()) not in message and Path.home().as_posix() not in message


def test_source_in_nested_archives_is_scanned(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Archives inside archives, an image's layers included, are written out once each and the
    source in them is scanned and reported on its full member path."""
    import io
    import zipfile

    from tests.software_fixtures import docker_archive

    tools = FakeTools(monkeypatch)
    tools.handlers["semgrep"] = _semgrep
    tools.handlers["bandit"] = _bandit
    deepest = io.BytesIO()
    with zipfile.ZipFile(deepest, "w") as archive:
        archive.writestr("deep/run.py", "import os\n")
    inner = io.BytesIO()
    with zipfile.ZipFile(inner, "w") as archive:
        archive.writestr("deepest.zip", deepest.getvalue())
    outer = io.BytesIO()
    with zipfile.ZipFile(outer, "w") as archive:
        archive.writestr("inner.zip", inner.getvalue())
        archive.writestr("top/run.py", "import os\n")
    image = docker_archive([{"etc/os-release": "ID=debian\n", "app/serve.py": "import os\n"}])
    root = write(tmp_path / "d", {"bundle.zip": outer.getvalue(), "images/app.tar": image})
    result = inspect(root, policy_yaml=_sast_policy(tmp_path / "tools"), plugins=True)
    found = findings_of(result)["sast.finding"]
    scanned = {f.subject.display.split("#")[0] for f in found if f.result is Result.FAIL}
    assert {
        "bundle.zip!/top/run.py",
        "bundle.zip!/inner.zip!/deepest.zip!/deep/run.py",  # three archives deep
    } <= scanned
    assert any(d.startswith("images/app.tar!/") and d.endswith("app/serve.py") for d in scanned)
    assert [f for f in found if f.result is Result.NOT_ASSESSED] == []


def test_trivy_scans_a_root_filesystem_inside_an_archive(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """It was recorded as not assessed. Its package databases are copied out, at fixed paths
    and nothing else, and Trivy scans them as a root filesystem."""
    import io
    import tarfile

    seen: dict[str, list[str]] = {}
    trivy = _trivy()

    def recording(args: Sequence[str]) -> Completed:
        if args and args[0] == "rootfs":
            folder = Path(args[1])
            seen["files"] = sorted(
                p.relative_to(folder).as_posix() for p in folder.rglob("*") if p.is_file()
            )
        return trivy(args)

    tools = FakeTools(monkeypatch)
    tools.handlers["trivy"] = recording
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as archive:
        for name, data in {
            "rootfs/etc/os-release": b'ID=debian\nVERSION_ID="12"\n',
            "rootfs/var/lib/dpkg/status": b"Package: openssl\nStatus: install ok installed\n"
            b"Version: 3.0.14-1\nArchitecture: amd64\n\n",
            "rootfs/usr/bin/tool": b"\x7fELF not extracted",
            "rootfs/home/user/notes.txt": b"not extracted either",
        }.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    root = write(tmp_path / "d", {"system/rootfs.tar": out.getvalue()})
    result = inspect(root, policy_yaml=_trivy_policy(tmp_path / "tools"), plugins=True)
    assert seen["files"] == ["etc/os-release", "var/lib/dpkg/status"]  # only what Trivy reads
    gaps = [
        f
        for f in result.assessment.findings
        if f.rule == "vuln.component.known"
        and f.result is Result.NOT_ASSESSED
        and "root filesystem" in str(f.not_assessed_reason)
    ]
    assert gaps == []


def test_trivy_scans_a_root_filesystem_nested_in_archives(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A rootfs tarball inside a zip: the zip's member is written out, then its package
    databases are copied out and scanned, as one level inside is."""
    import io
    import tarfile
    import zipfile

    seen: dict[str, list[str]] = {}
    trivy = _trivy()

    def recording(args: Sequence[str]) -> Completed:
        if args and args[0] == "rootfs":
            folder = Path(args[1])
            seen["files"] = sorted(
                p.relative_to(folder).as_posix() for p in folder.rglob("*") if p.is_file()
            )
        return trivy(args)

    tools = FakeTools(monkeypatch)
    tools.handlers["trivy"] = recording
    rootfs = io.BytesIO()
    with tarfile.open(fileobj=rootfs, mode="w") as archive:
        for name, data in {
            "etc/os-release": b'ID=debian\nVERSION_ID="12"\n',
            "var/lib/dpkg/status": b"Package: openssl\nStatus: install ok installed\n"
            b"Version: 3.0.14-1\n\n",
        }.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    outer = io.BytesIO()
    with zipfile.ZipFile(outer, "w") as packed:
        packed.writestr("system/rootfs.tar", rootfs.getvalue())
    root = write(tmp_path / "d", {"delivery.zip": outer.getvalue()})
    result = inspect(root, policy_yaml=_trivy_policy(tmp_path / "tools"), plugins=True)
    assert seen["files"] == ["etc/os-release", "var/lib/dpkg/status"]
    gaps = [
        f
        for f in result.assessment.findings
        if f.rule == "vuln.component.known"
        and f.result is Result.NOT_ASSESSED
        and "root filesystem" in str(f.not_assessed_reason)
    ]
    assert gaps == []


def test_clamav_reports_each_file_as_it_goes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Progress follows clamscan's own output: a bar by files and bytes, never a guess."""
    from superscrubber104.model_inspect import inspect_paths
    from tests.models_helpers import make_policy

    tools = FakeTools(monkeypatch)
    tools.handlers["clamscan"] = _clamscan({})
    root = write(tmp_path / "d", {"a.bin": b"x" * 10, "b.bin": b"y" * 30, "empty.txt": ""})
    policy = make_policy(tmp_path / "policy", _clamav_policy(tmp_path / "tools"))
    events: list[dict[str, object]] = []

    class Watcher:
        def emit(self, event: str, **data: object) -> None:
            events.append({"event": event, **data})

    inspect_paths([root], policy=policy, now=NOW, run_plugins=True, progress=Watcher())
    steps = [e for e in events if e["event"] == "step" and e.get("scanner") == "clamav"]
    assert steps[0]["index"] == 0 and steps[0]["total"] == 2  # the empty file is not sent
    assert steps[-1] == {
        "event": "step",
        "scanner": "clamav",
        "index": 2,
        "total": 2,
        "label": "b.bin",
        "doneBytes": 40,
        "bytes": 40,
    }


def _clamscan_limits(limited: tuple[str, ...]) -> Runner:
    """clamscan that stops at a limit on names in ``limited`` and finds EVIL in content."""

    def run(args: Sequence[str]) -> Completed:
        if args == ["--version"]:
            return Completed(0, "ClamAV 1.4.6/28201/Thu Dec  3 08:00:00 2026\n", "")
        listing = next(a.split("=", 1)[1] for a in args if a.startswith("--file-list="))
        lines, hit = [], False
        for path in Path(listing).read_text(encoding="utf-8").splitlines():
            if any(path.endswith(name) for name in limited):
                lines.append(f"{path}: Heuristics.Limits.Exceeded.MaxScanSize FOUND")
                hit = True
            elif b"EVIL" in Path(path).read_bytes():
                lines.append(f"{path}: Test.Evil FOUND")
                hit = True
            else:
                lines.append(f"{path}: OK")
        return Completed(1 if hit else 0, "\n".join(lines) + "\n", "")

    return run


def test_an_archive_clamav_cannot_finish_is_scanned_part_by_part(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A container image past ClamAV's 4000 MiB scan limit: each layer and file is scanned on its
    own, and a detection lands on the member that holds it."""
    tools = FakeTools(monkeypatch)
    tools.handlers["clamscan"] = _clamscan_limits(("image.tar",))
    image = tar_bytes({"layer/app.bin": b"fine bytes", "layer/payload.bin": b"xx EVIL xx"})
    root = write(tmp_path / "d", {"images/image.tar": image})
    result = inspect(root, policy_yaml=_clamav_policy(tmp_path / "tools"), plugins=True)
    found = findings_of(result).get("malware.detected", [])
    [detection] = [f for f in found if f.result is Result.FAIL]
    assert detection.subject.display == "images/image.tar!/layer/payload.bin"
    assert not [f for f in found if f.result is Result.NOT_ASSESSED]  # nothing left unscanned


def test_a_file_over_clamavs_ceiling_is_scanned_in_slices_and_by_hash(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from superscrubber104.scanners import clamav

    monkeypatch.setattr(clamav, "MAX_SIZE", 100)
    monkeypatch.setattr(clamav, "SLICE", 64)
    monkeypatch.setattr(clamav, "OVERLAP", 16)
    tools = FakeTools(monkeypatch)
    tools.handlers["clamscan"] = _clamscan_limits(())
    weights = b"w" * 120 + b"EVIL" + b"w" * 76  # 200 bytes; EVIL sits across a slice boundary
    root = write(tmp_path / "d", {"model.safetensors": weights})
    result = inspect(root, policy_yaml=_clamav_policy(tmp_path / "tools"), plugins=True)
    found = findings_of(result)
    [detection] = [f for f in found["malware.detected"] if f.result is Result.FAIL]
    assert detection.attributes["method"] == "slices"
    [partial] = found["malware.scan.partial"]
    assert partial.detail["slices"] == 4 and partial.detail["detections"] == 1
    # the test's signature files are not real containers: the hash check says what it missed
    assert any("hash signatures in" in item for item in partial.detail["notChecked"]), (
        partial.detail["notChecked"]
    )


def test_whole_file_hashes_are_looked_up_in_clamav_databases(tmp_path: Path) -> None:
    import gzip
    import io
    import tarfile

    from superscrubber104.scanners.clamav import hash_signatures

    content = b"pretend model weights"
    hashes = {
        "md5": hashlib.md5(content, usedforsecurity=False).hexdigest(),
        "sha1": hashlib.sha1(content, usedforsecurity=False).hexdigest(),
        "sha256": hashlib.sha256(content).hexdigest(),
    }
    entries = f"{hashes['sha256']}:{len(content)}:Test.Weights.Bad\n{'0' * 64}:*:Other\n"
    packed = io.BytesIO()
    with tarfile.open(fileobj=packed, mode="w") as archive:
        info = tarfile.TarInfo("daily.hsb")
        info.size = len(entries)
        archive.addfile(info, io.BytesIO(entries.encode()))
    db = tmp_path / "db"
    db.mkdir()
    (db / "daily.cvd").write_bytes(b"ClamAV-VDB:".ljust(512) + gzip.compress(packed.getvalue()))
    (db / "main.hdb").write_text(f"{hashes['md5']}:{len(content)}:Test.Md5.Bad\n")
    assert hash_signatures(db, len(content), hashes) == (["Test.Md5.Bad", "Test.Weights.Bad"], [])
    assert hash_signatures(db, len(content) + 1, hashes)[0] == []  # a size that does not match
    (db / "local.fp").write_text(f"{hashes['md5']}:{len(content)}:Cleared\n")
    assert hash_signatures(db, len(content), hashes)[0] == []  # the allow list clears it


def test_a_file_semgrep_skips_is_a_gap_not_clean(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tools = FakeTools(monkeypatch)
    tools.handlers["semgrep"] = _semgrep
    tools.handlers["bandit"] = _bandit
    root = write(tmp_path / "d", {"app/main.py": "import os\n", "app/skipme.py": "x = 1\n"})
    result = inspect(root, policy_yaml=_sast_policy(tmp_path / "tools"), plugins=True)
    gaps = [
        f
        for f in findings_of(result).get("sast.finding", [])
        if f.result is Result.NOT_ASSESSED and "skipped" in str(f.not_assessed_reason)
    ]
    assert [g.subject.display for g in gaps] == ["app/skipme.py"]
    runs = tools.commands("semgrep")[-1]
    assert Path(runs[-1]).name.startswith("semgrep-tree-")  # one folder, not a list of files


def test_trivy_is_given_a_copy_of_its_pinned_cache(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Trivy writes to its cache as it runs; it gets a checked copy, never the pinned files."""
    tools = FakeTools(monkeypatch)
    tools.handlers["trivy"] = _trivy()
    inspect(_delivery(tmp_path / "d"), policy_yaml=_trivy_policy(tmp_path / "tools"), plugins=True)
    pinned = tmp_path / "tools" / "trivy-cache"
    caches = {c[c.index("--cache-dir") + 1] for c in tools.commands("trivy") if "--cache-dir" in c}
    assert caches and all(Path(c).name == "trivy-cache" and Path(c) != pinned for c in caches)
    assert all(not Path(c).is_relative_to(pinned) for c in caches)


def test_a_container_image_goes_straight_to_its_parts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Scanning an image whole first only finds it past ClamAV's limit: its parts, once."""
    tools = FakeTools(monkeypatch)
    scan = _clamscan_limits(())
    given: list[str] = []

    def recording(args: Sequence[str]) -> Completed:
        listing = next((a.split("=", 1)[1] for a in args if a.startswith("--file-list=")), None)
        if listing:
            given.extend(Path(listing).read_text(encoding="utf-8").splitlines())
        return scan(args)

    tools.handlers["clamscan"] = recording
    root = write(tmp_path / "d", {"images/app.tar": docker_archive()})
    result = inspect(root, policy_yaml=_clamav_policy(tmp_path / "tools"), plugins=True)
    assert given and not any(path.endswith("app.tar") for path in given)
    found = findings_of(result).get("malware.detected", [])
    assert not [f for f in found if f.result is Result.NOT_ASSESSED]
