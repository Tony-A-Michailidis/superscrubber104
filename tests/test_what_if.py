"""``superscrubber104 policy what-if``: an edited policy's decisions on evidence already gathered."""

import json
from datetime import date, timedelta
from pathlib import Path

import pytest
from click.testing import CliRunner

from superscrubber104.approvals import approve
from superscrubber104.cli import main
from superscrubber104.core.model import Disposition, Verdict
from superscrubber104.core.policy import Policy
from superscrubber104.pack import pack
from superscrubber104.verify import verify
from superscrubber104.what_if import what_if
from tests.helpers import NOW, Site, make_delivery, make_site, zip_bytes

TRAVERSAL = "archive.member.path-traversal"  # high -> block, two approvals to override
UNDECLARED = "request.artifact.undeclared"  # medium -> require-approval, one approval
TODAY = (NOW + timedelta(hours=1)).date()
RELAXED = """\
rules:
  - rule: archive.member.path-traversal
    disposition: warn
  - rule: request.artifact.undeclared
    disposition: allow
"""


@pytest.fixture
def site(tmp_path: Path) -> Site:
    return make_site(tmp_path / "site")


@pytest.fixture
def bundle(site: Site, tmp_path: Path) -> Path:
    delivery = make_delivery(tmp_path / "delivery")
    (delivery / "vendor/evil.zip").write_bytes(zip_bytes({"../../etc/cron.d/x": b"* * * * *"}))
    (delivery / "surprise.bin").write_bytes(b"not in the request")
    result = pack(
        [delivery],
        tmp_path / "bundle",
        signer=site.pack_key,
        policy=Policy.default(),
        request_path=site.request,
        now=NOW,
    )
    return result.bundle


def evidence(site: Site, bundle: Path, out: Path) -> Path:
    state = out.with_name(f"{out.name}-state")
    result = verify(
        bundle,
        policy=site.policy(),
        out=out,
        state=state,
        receipt_signer=site.receipt_key,
        now=NOW + timedelta(hours=1),
    )
    assert result.assessment.summary.verdict in (Verdict.BLOCKED, Verdict.PASSED)
    return out


def finding(out: Path, rule: str) -> str:
    data = json.loads((out / "assessment.verify.json").read_text(encoding="utf-8"))
    [found] = [f["id"] for f in data["findings"] if f["rule"] == rule and f["result"] == "fail"]
    return str(found)


def test_the_same_policy_changes_nothing(site: Site, bundle: Path, tmp_path: Path) -> None:
    out = evidence(site, bundle, tmp_path / "out")
    before = sorted(p.name for p in out.iterdir())
    result = what_if(out, site.policy(), today=TODAY)
    assert result.changed == 0 and result.changes == ()
    assert result.after.verdict is result.before.verdict is Verdict.BLOCKED
    assert dict(result.after.dispositions) == dict(result.before.dispositions)
    assert result.content_hashes  # the analysis beside it gives content-pinned waivers their due
    assert sorted(p.name for p in out.iterdir()) == before  # nothing written


def test_a_relaxed_policy_shows_what_it_lets_through(
    site: Site, bundle: Path, tmp_path: Path
) -> None:
    out = evidence(site, bundle, tmp_path / "out")
    result = what_if(out, site.policy(RELAXED), today=TODAY)
    assert result.before.verdict is Verdict.BLOCKED and result.after.verdict is Verdict.PASSED
    moved = {(c.rule, c.before, c.after) for c in result.changes}
    assert (TRAVERSAL, "block (2 approvals)", "warn") in moved
    assert (UNDECLARED, "require-approval (1 approval)", "allow") in moved
    assert result.changed == sum(c.count for c in result.changes)
    assert "trust" in result.sections and "identity" in result.sections  # not previewed


def test_approvals_counted_are_weighed_against_the_new_quorum(
    site: Site, bundle: Path, tmp_path: Path
) -> None:
    first = evidence(site, bundle, tmp_path / "first")
    for who, rules in (("alice", (TRAVERSAL, UNDECLARED)), ("bob", (TRAVERSAL,))):
        approve(
            bundle,
            signer=site.approvers[who],
            findings=[finding(first, rule) for rule in rules],
            justification="Reviewed member by member; extracted only inside the sandbox.",
            now=NOW + timedelta(minutes=30),
        )
    out = evidence(site, bundle, tmp_path / "second")
    same = what_if(out, site.policy(), today=TODAY)
    assert same.before.verdict is same.after.verdict is Verdict.PASSED
    assert same.approvals_counted == 3
    stricter = "rules:\n  - rule: archive.member.path-traversal\n    disposition: block\n    approvals: 3\n"
    result = what_if(out, site.policy(stricter), today=TODAY)
    # Still a block, but it now takes three approvals: the two given no longer suffice.
    moved = {(c.rule, c.before, c.after) for c in result.changes}
    assert moved == {(TRAVERSAL, "block (2 approvals)", "block (3 approvals)")}
    assert result.after.verdict is Verdict.BLOCKED


def test_a_block_made_final_is_a_change(site: Site, bundle: Path, tmp_path: Path) -> None:
    out = evidence(site, bundle, tmp_path / "out")
    final = "rules:\n  - rule: archive.member.path-traversal\n    disposition: block\n    overridable: false\n"
    result = what_if(out, site.policy(final), today=TODAY)
    assert {(c.before, c.after) for c in result.changes} == {
        ("block (2 approvals)", "block (final)")
    }
    assert result.after.verdict is Verdict.REFUSED


def test_a_final_finding_stays_final(site: Site, bundle: Path, tmp_path: Path) -> None:
    (bundle / "payload" / "README.md").write_bytes(b"altered in transit")
    out = tmp_path / "out"
    verify(bundle, policy=site.policy(), out=out, now=NOW + timedelta(hours=1))
    lenient = "defaults:\n  severity: {critical: allow, high: allow, medium: allow, low: allow, info: allow}\n"
    result = what_if(out, site.policy(lenient), today=TODAY)
    assert result.after.verdict is Verdict.REFUSED
    assert result.after.dispositions[Disposition.BLOCK] >= 1


def test_the_commands(site: Site, bundle: Path, tmp_path: Path) -> None:
    out = evidence(site, bundle, tmp_path / "out")
    site.policy(RELAXED)
    [relaxed] = [p for p in site.root.glob("policy-*.yaml") if "path-traversal" in p.read_text()]
    runner = CliRunner()
    checked = runner.invoke(main, ["policy", "check", str(relaxed)])
    assert checked.exit_code == 0, checked.output
    assert "The policy loads." in checked.output
    shown = runner.invoke(main, ["policy", "what-if", str(out), "--policy", str(relaxed)])
    assert shown.exit_code == 0, shown.output
    assert "A preview, not evidence" in shown.output and TRAVERSAL in shown.output
    data = json.loads(
        runner.invoke(
            main, ["policy", "what-if", str(out), "--policy", str(relaxed), "--json"]
        ).output
    )
    assert (data["before"]["verdict"], data["after"]["verdict"]) == ("blocked", "passed")
    assert data["previewed"] == ["defaults", "rules", "waivers"]
    written = tmp_path / "what-if.json"
    args = ["policy", "what-if", str(out), "--policy", str(relaxed), "-o", str(written)]
    assert runner.invoke(main, args).exit_code == 0
    assert json.loads(written.read_text(encoding="utf-8")) == data
    bad = tmp_path / "bad.yaml"
    bad.write_text("apiVersion: superscrubber104/v1alpha1\nkind: Policy\nmetadata: {name: x}\n")
    assert runner.invoke(main, ["policy", "check", str(bad)]).exit_code == 2
    assert date.fromisoformat(data["today"])
