"""Reports: the report model, the control matrix and every output format."""

import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from superscrubber104.cli import main
from superscrubber104.core.controls import ControlCatalog
from superscrubber104.pack import pack
from superscrubber104.report import FORMATS, build_report, load_source, render
from superscrubber104.report.markdown import cell
from superscrubber104.verify import verify
from tests.helpers import NOW, make_delivery, make_site


@pytest.fixture(scope="module")
def imported(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path]:
    """A packed bundle and the directory superscrubber104 verify wrote for it."""
    tmp = tmp_path_factory.mktemp("report")
    site = make_site(tmp / "site")
    delivery = make_delivery(tmp / "delivery")
    (delivery / "images").mkdir()
    (delivery / "images" / "app.tar").write_bytes(b"not in the request")  # needs approval
    packed = pack(
        [delivery],
        tmp / "bundle",
        signer=site.pack_key,
        policy=site.policy(),
        request_path=site.request,
        now=NOW,
    )
    verify(packed.bundle, policy=site.policy(), now=NOW, out=tmp / "imported")
    return packed.bundle, tmp / "imported"


def test_sources_and_formats(imported: tuple[Path, Path]) -> None:
    bundle, verified = imported
    packed, mine = load_source(bundle), load_source(verified)
    assert packed.context.origin.startswith("bundle (packing side")
    assert mine.context.origin == "this side's verification"
    assert mine.context.receipt is not None and mine.analysis is not None
    for source in (packed, mine):
        for fmt in FORMATS:
            assert render(source, fmt) == render(source, fmt)  # deterministic
    markdown = render(mine, "md")
    assert "**Verdict: NEEDS APPROVAL" in markdown
    # each row says which policy entry set its action: a default here, not a site rule
    assert (
        "| NEEDS APPROVAL | default: severity medium | request.artifact.undeclared "
        "| images/app.tar |" in markdown
    )
    report = json.loads(render(mine, "json"))
    assert report["kind"] == "Report" and report["verdict"] == "needs-approval"


def test_control_matrix(imported: tuple[Path, Path]) -> None:
    report = build_report(load_source(imported[1]))
    controls = {c.id: c for c in report.controls}
    assert set(controls) >= {c.id for c in ControlCatalog.builtin()}
    assert controls["CM-8"].status == "findings"  # the undeclared file needs approval
    assert controls["SI-7"].passed > 0 and "integrity.hash.mismatch" in controls["SI-7"].rules
    assert not any(c.status == "satisfied" for c in report.controls)


def test_markdown_cells_are_escaped() -> None:
    assert cell("a|b`c") == "a\\|b\\`c"


def test_report_command(tmp_path: Path, imported: tuple[Path, Path]) -> None:
    out = tmp_path / "report.md"
    result = CliRunner().invoke(main, ["report", str(imported[0]), "-o", str(out)])
    assert result.exit_code == 0, result.output
    assert "Verdict" in out.read_text(encoding="utf-8")
    result = CliRunner().invoke(main, ["report", str(imported[1]), "-f", "json"])
    assert result.exit_code == 0, result.output
    assert json.loads(result.output)["kind"] == "Report"
    result = CliRunner().invoke(main, ["report", str(tmp_path)])
    assert result.exit_code == 2 and "no bundle" in result.output


def test_the_decided_by_label_tells_a_site_rule_from_a_default() -> None:
    from superscrubber104.report.model import FindingRow, decided_by_label

    def label(matched: str) -> str:
        return decided_by_label(FindingRow(None, "WARN", decided_by=matched))  # type: ignore[arg-type]

    assert label("rules[0]") == "site policy rules[0]"
    assert label("waivers[2]") == "site policy waivers[2]"
    assert label("defaults.severity.low") == "default: severity low"
    assert label("defaults.notAssessed") == "default: notAssessed"
    assert label("final") == "final: no policy can change it"


def test_every_control_a_rule_evidences_has_a_description() -> None:
    from superscrubber104.catalog import ALL
    from superscrubber104.report.evidence import PROVIDED

    controls = {control for rule in ALL for control in rule.controls}
    assert sorted(controls - set(PROVIDED)) == []
