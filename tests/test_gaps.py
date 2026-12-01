"""Zero trust: nothing a check is asked about is skipped without a recorded gap.

Each case was found in the audit of 2026-11-29 to 2026-12-01: a size limit, a format it could not
read, or a scanner's answer that matched nothing, which used to leave no trace in the evidence.
"""

from pathlib import Path

import pytest

from superscrubber104.core.model import Result
from tests.model_fixtures import ollama_store
from tests.models_helpers import findings_of, inspect
from tests.software_fixtures import write
from tests.test_scanners import FakeTools, _bandit, _sast_policy, _semgrep


def _gaps(result, prefix: str) -> list:  # type: ignore[no-untyped-def,type-arg]
    return [
        f
        for f in result.assessment.findings
        if f.result is Result.NOT_ASSESSED and f.rule.startswith(prefix)
    ]


def test_ollama_params_that_cannot_be_read_are_a_gap(tmp_path: Path) -> None:
    result = inspect(ollama_store(tmp_path / "m", params="{not json"))
    gaps = _gaps(result, "model.package.")
    assert gaps and "params unreadable" in str(gaps[0].not_assessed_reason)


def test_an_ollama_store_is_known_by_its_content_wherever_it_sits(tmp_path: Path) -> None:
    """OLLAMA_MODELS can point anywhere: a store under a folder without 'ollama' in its path."""
    broken = '{"schemaVersion": 1, "mediaType": "application/vnd.ollama.image.model"}'
    result = inspect(write(tmp_path / "d", {"models/manifests/reg/ns/x/latest": broken}))
    gaps = _gaps(result, "model.")
    assert gaps and "version 2" in str(gaps[0].not_assessed_reason)


def test_a_licence_file_of_any_size_is_identified_and_the_rest_is_a_gap(tmp_path: Path) -> None:
    mit = (
        "MIT License\n\nPermission is hereby granted, free of charge, to any person obtaining a "
        'copy of this software and associated documentation files (the "Software"), to deal in '
        "the Software without restriction\n"
    )
    files = {"models/m/LICENSE": mit + "\n" * (5 << 20), "models/m/config.json": "{}"}
    result = inspect(write(tmp_path / "d", files))
    gaps = [g for g in _gaps(result, "licence.") if g.subject.display == "models/m/LICENSE"]
    assert gaps and "only the first" in str(gaps[0].not_assessed_reason)


def test_a_dataset_card_past_its_read_limit_is_a_gap(tmp_path: Path) -> None:
    card = "---\nlicense: mit\ntask_categories: [text-classification]\n---\n" + "x" * (5 << 20)
    result = inspect(write(tmp_path / "d", {"data/ds/README.md": card}))
    gaps = [g for g in _gaps(result, "dataset.") if g.subject.display == "data/ds/README.md"]
    assert gaps and "first 4 MiB" in str(gaps[0].not_assessed_reason)


def test_a_scanner_reporting_on_a_file_it_was_not_given_is_an_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tools = FakeTools(monkeypatch)
    tools.handlers["semgrep"] = _semgrep
    tools.handlers["bandit"] = _bandit
    code = "import subprocess\nx = 1\nsubprocess.run(cmd, shell=True)\n"
    root = write(tmp_path / "d", {"ghost/main.py": code})
    result = inspect(root, policy_yaml=_sast_policy(tmp_path / "tools"), plugins=True)
    errors = [str(f.detail) for f in findings_of(result).get("plugin.scan.error", [])]
    assert any("not given" in e and "ghost.py" in e for e in errors)


def test_a_built_in_dataset_loader_reading_a_url_is_a_download(tmp_path: Path) -> None:
    """load_dataset("json") reads local files, but data_files can be a URL."""
    code = (
        "from datasets import load_dataset\n"
        'local = load_dataset("json", data_files="data/train.jsonl")\n'
        'remote = load_dataset("csv", data_files="https://example.org/train.csv")\n'
    )
    found = findings_of(inspect(write(tmp_path / "d", {"app/load.py": code})))
    downloads = [
        f
        for f in found.get("offline.download.runtime", [])
        if f.attributes.get("what") == "a built-in dataset loader reads from a URL"
    ]
    assert [f.subject.display for f in downloads] == ["app/load.py#line 3"]
