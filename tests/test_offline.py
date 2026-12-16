"""Offline readiness: downloads, telemetry, updates, cloud AI and external images."""

import json
from pathlib import Path

from click.testing import CliRunner

from superscrubber104.cli import main
from superscrubber104.core.model import Finding, Result, Severity
from tests.models_helpers import findings_of, inspect
from tests.software_fixtures import docker_archive, write

MAIN = """\
import gradio as gr
import nltk
import tiktoken
from langchain_openai import ChatOpenAI
from openai import OpenAI
from transformers import AutoModel, AutoTokenizer

model = AutoModel.from_pretrained("example-org/missing-model")
tokenizer = AutoTokenizer.from_pretrained("models/tiny")
cached = AutoModel.from_pretrained("example-org/other", local_files_only=True)
llm = ChatOpenAI(model="gpt-4o")
local = OpenAI(base_url="http://localhost:8000/v1", api_key="unused")
nltk.download("punkt")
encoding = tiktoken.get_encoding("cl100k_base")
URL = "https://api.anthropic.com/v1/messages"
DOCS = "https://docs.vendor-tools.io/reference"
"""

FILES: dict[str, bytes | str] = {
    "app/main.py": MAIN,
    "app/.env": "GRADIO_ANALYTICS_ENABLED=False\n",
    "models/tiny/config.json": json.dumps({"model_type": "bert", "architectures": ["BertModel"]}),
    "deploy/docker-compose.yml": (
        "services:\n  llm:\n    image: ollama/ollama:0.3.12\n"
        "  app:\n    image: registry.example.org/team/app:1.0\n"
    ),
    "deploy/Dockerfile": (
        "FROM python:3.12-slim AS build\nRUN pip install -r requirements.txt\n"
        'FROM build\nCMD ["python", "main.py"]\n'
    ),
    "deploy/entrypoint.sh": "#!/bin/sh\nollama pull llama3\nexec ollama serve\n",
    "deploy/network.yaml": "dns:\n  servers: [8.8.8.8]\n",
    ".vscode/settings.json": '{\n  // team settings\n  "telemetry.telemetryLevel": "all"\n}\n',
    "venv/lib/python3.12/site-packages/lib/hub.py": 'x = M.from_pretrained("org/x")\n',
    "images/app.tar": docker_archive(cmd=["sh", "-c", "ollama pull llama3 && ollama serve"]),
}


def _by_rule(found: dict[str, list[Finding]]) -> dict[str, list[tuple[str, str]]]:
    return {
        rule: sorted(
            (f.subject.display, str(f.detail.get("what") or f.detail.get("setting") or ""))
            for f in fs
            if f.result is Result.FAIL
        )
        for rule, fs in found.items()
        if rule.startswith("offline.")
    }


def test_offline_readiness(tmp_path: Path) -> None:
    found = findings_of(inspect(write(tmp_path / "d", FILES)))
    rules = _by_rule(found)

    downloads = {d for d, _ in rules["offline.download.runtime"]}
    assert {
        "app/main.py#line 8",  # example-org/missing-model is not delivered
        "app/main.py#line 13",  # nltk.download
        "app/main.py",  # tiktoken without TIKTOKEN_CACHE_DIR
        "deploy/Dockerfile#line 2",  # the build installs
        "deploy/entrypoint.sh#line 2",  # ollama pull
        "images/app.tar#image registry.example.org/team/app:1.0",  # pulls when it starts
        "venv/lib/python3.12/site-packages/lib/hub.py#line 1",  # installed code: checked too
        "app/main.py#line 10",  # local_files_only=True on the line: a claim, marked, not proof
    } == downloads
    claimed = next(
        f for f in found["offline.download.runtime"] if f.subject.display == "app/main.py#line 10"
    )
    assert claimed.attributes["localFilesOnly"] == "claimed on the line"
    hub = next(f for f in found["offline.download.runtime"] if f.subject.display.endswith("line 8"))
    assert hub.detail["model"] == "example-org/missing-model"

    cloud = {
        (d, f.severity) for f in found["offline.endpoint.cloud-ai"] for d in [f.subject.display]
    }
    assert cloud == {
        ("app/main.py#line 11", Severity.MEDIUM),
        ("app/main.py#line 15", Severity.HIGH),
    }

    # the delivered app image is found by its tag; the others would be pulled
    assert sorted(str(f.detail["image"]) for f in found["offline.registry.external"]) == [
        "ollama/ollama:0.3.12",
        "python:3.12-slim",  # the Dockerfile's base image (its build stage is not an image)
    ]
    fixes = {k for f in found["offline.config.missing"] for k in f.detail["fix"]}
    assert {"HF_HUB_OFFLINE", "TRANSFORMERS_OFFLINE", "NLTK_DATA"} <= fixes
    telemetry = rules["offline.telemetry.enabled"]
    assert [d for d, _ in telemetry] == [
        ".vscode/settings.json#telemetry.telemetryLevel"
    ]  # gradio is off
    assert {d for d, _ in rules["offline.update.enabled"]} == {
        ".vscode/settings.json#extensions.autoUpdate",
        ".vscode/settings.json#extensions.autoCheckUpdates",
        ".vscode/settings.json#update.mode",
    }
    assert rules["offline.network.public-service"][0][0] == "deploy/network.yaml#line 2"
    [external] = found["offline.endpoint.external"]
    assert [(h["host"], h.get("hostKind")) for h in external.detail["hosts"]] == [
        ("api.anthropic.com", None),
        ("docs.vendor-tools.io", None),
        ("localhost", "local or reserved name"),  # listed, marked
    ]
    # third-party code is checked like the delivery's own, and marked for the policy
    installed = [
        f
        for fs in found.values()
        for f in fs
        if f.subject.artifact and "site-packages" in f.subject.artifact.path
    ]
    assert installed and all(f.attributes["origin"] == "third-party package" for f in installed)


def test_offline_check_command(tmp_path: Path) -> None:
    root = write(tmp_path / "d", FILES)
    result = CliRunner().invoke(main, ["offline-check", str(root)])
    assert result.exit_code == 1, result.output
    assert "Will break on a network with no internet:" in result.output
    assert "HF_HUB_OFFLINE=1" in result.output and "TIKTOKEN_CACHE_DIR=" in result.output
    assert '"telemetry.telemetryLevel": off' in result.output

    clean = write(tmp_path / "e", {"app/main.py": "print('hello')\n"})
    result = CliRunner().invoke(main, ["offline-check", str(clean), "--json"])
    assert result.exit_code == 0, result.output
    assert json.loads(result.output)["verdict"] == "passed"


def test_comments_and_tests_keep_their_severity_and_say_so(tmp_path: Path) -> None:
    """Seen on a real delivery: api.openai.com in comments and in test files. Each is recorded
    at the rule's severity with its context; only a site's policy may weigh it lighter."""
    call = 'client = OpenAI()  # talks to its vendor\nr = requests.post("https://api.openai.com/v1/chat")\n'
    result = inspect(
        write(
            tmp_path / "d",
            {
                "app/llm.py": "from openai import OpenAI\n" + call,
                "app/notes.py": "# See https://api.openai.com/v1/chat for the hosted version.\nx = 1\n",
                "app/tests/test_llm.py": "from openai import OpenAI\n" + call,
            },
        )
    )
    found = findings_of(result).get("offline.endpoint.cloud-ai", [])
    by_file = {f.subject.display.split("#")[0]: f for f in found}
    severity = by_file["app/llm.py"].severity
    assert severity is not Severity.LOW and "context" not in by_file["app/llm.py"].attributes
    assert by_file["app/notes.py"].severity is severity
    assert by_file["app/notes.py"].attributes["looksLike"] == "comment or docstring"
    assert by_file["app/tests/test_llm.py"].severity is severity
    assert by_file["app/tests/test_llm.py"].attributes["context"] == "test or example path"


def test_python_docstrings_are_marked_not_lowered(tmp_path: Path) -> None:
    """Seen on a real delivery: factories whose docstrings name api.openai.com."""
    documented = (
        '"""Chat factory for the real OpenAI endpoint (api.openai.com)."""\n\n'
        "class Factory:\n"
        '    """Routes to the hosted service:\n\n    https://api.openai.com/v1\n    """\n\n'
        "    def build(self):\n"
        "        '''Uses api.openai.com unless a base URL is set.'''\n"
        "        return self.base\n"
    )
    result = inspect(
        write(
            tmp_path / "d",
            {
                "app/factory.py": documented,
                # a string that is not a docstring is a value the code uses
                "app/hosts.py": '"""Hosts."""\nOPENAI_API_HOST = "api.openai.com"\n',
                # a file that does not parse keeps every line
                "app/broken.py": '"""Uses api.openai.com."""\ndef (:\n',
            },
        )
    )
    found = findings_of(result).get("offline.endpoint.cloud-ai", [])
    by_file = {f.subject.display.split("#")[0]: f for f in found}
    assert set(by_file) == {"app/factory.py", "app/hosts.py", "app/broken.py"}  # none dropped
    assert len({f.severity for f in found}) == 1  # one severity for all: none lowered
    assert by_file["app/factory.py"].attributes["looksLike"] == "comment or docstring"
    assert by_file["app/factory.py"].detail["lines"] == [1, 6, 10]
    for name in ("app/hosts.py", "app/broken.py"):
        assert "looksLike" not in by_file[name].attributes


def test_code_decides_when_a_file_also_mentions_it_in_prose(tmp_path: Path) -> None:
    text = (
        '"""Talks to api.openai.com."""\n'
        "# the hosted endpoint: https://api.openai.com/v1\n"
        'BASE = "https://api.openai.com/v1"\n'
        "# e.g. AutoModel.from_pretrained('example-org/tiny-chat')\n"
    )
    result = inspect(write(tmp_path / "d", {"app/client.py": text}))
    found = findings_of(result)
    [cloud] = found["offline.endpoint.cloud-ai"]
    assert "looksLike" not in cloud.detail
    assert cloud.detail["lines"] == [3] and cloud.detail["proseLines"] == [1, 2]
    # a model named only in a comment is still reported as not delivered, and says where
    hub = [f for f in found["offline.download.runtime"] if f.detail.get("model")]
    assert [(f.detail["model"], f.attributes["looksLike"]) for f in hub] == [
        ("example-org/tiny-chat", "comment or docstring")
    ]
    assert hub[0].severity is not Severity.LOW
    [hosts] = found["offline.endpoint.external"]
    assert hosts.detail["hosts"] == [{"host": "api.openai.com", "line": 3}]  # code line kept


def test_every_host_is_listed_and_marked(tmp_path: Path) -> None:
    """Local, reserved and documentation hosts and IP addresses were left out of the host list;
    an IP address was never matched at all. Each is listed now, marked."""
    text = (
        'A = "http://10.0.0.5:8000/v1"\n'
        'B = "http://localhost:11434"\n'
        'C = "https://docs.example.com/x"\n'
        'D = "https://w3.org/ns"\n'
        'E = "https://models.example.net.cdn.io/x"\n'
    )
    result = inspect(write(tmp_path / "d", {"app/hosts.py": text}))
    [found] = findings_of(result)["offline.endpoint.external"]
    hosts = {h["host"]: h.get("hostKind") for h in found.detail["hosts"]}
    assert hosts == {
        "10.0.0.5": "IP address",
        "localhost": "local or reserved name",
        "docs.example.com": "local or reserved name",
        "w3.org": "documentation or standards site",
        "models.example.net.cdn.io": None,
    }


def test_every_byte_is_read_however_large_and_however_long_its_lines(tmp_path: Path) -> None:
    """Padding a file past 8 MiB used to take it out of the offline checks altogether; then only
    the first 8 MiB were read, and a line longer than 4096 characters was skipped without a
    record. Minified JavaScript is one line of megabytes: every byte of it is searched now. The
    file is streamed, so what is tested is crossing the 1 MiB read blocks and the 16 KiB pieces;
    there is no size past which it stops."""
    bundle = (
        "var a=1;" * (300 << 10)  # 2.4 MiB of one line, then the call home inside the same line
        + 'fetch("https://api.openai.com/v1/chat");'
        + "var b=2;" * 1000
        + "\n"
    )
    late = "#" * (5 << 19) + "\n" + 'import wandb\nwandb.init(project="x",\n  mode="offline")\n'
    # across the first cut, and a URL as long as the overlap: found whole
    long_url = "https://telemetry.example.net/" + "p" * (8192 - 31)
    cut = "x" * (16384 - 8 - 12) + f'host = "{long_url}"\n'  # the cut falls in the host name

    root = write(tmp_path / "d", {"web/app.min.js": bundle, "app/late.py": late, "app/cut.py": cut})
    result = inspect(root)
    found = findings_of(result)
    cloud = {
        f.subject.display: f for f in found["offline.endpoint.cloud-ai"] if f.result is Result.FAIL
    }
    assert cloud["web/app.min.js#line 1"].detail["lines"] == [1]  # once, not once per piece
    hosts = {
        f.subject.display: {h["host"] for h in f.detail["hosts"]}
        for f in found["offline.endpoint.external"]
        if f.result is Result.FAIL
    }
    assert "telemetry.example.net" in hosts["app/cut.py"]
    late_meta = next(a for a in result.analysis.artifacts if a.ref.path == "app/late.py")
    offline = late_meta.metadata["offline"]
    assert offline["libraries"] == ["wandb"]
    assert offline["settings"] == {"WANDB_MODE": "offline"}
    assert not [
        f
        for fs in found.values()
        for f in fs
        if f.result is Result.NOT_ASSESSED and f.rule.startswith("offline.")
    ]


def test_a_package_index_is_never_labelled_documentation(tmp_path: Path) -> None:
    """Seen in the self-transfer: pypi.python.org was labelled a documentation host because it is
    under python.org, so a site rule accepting documentation would have accepted a package index."""
    text = (
        'A = "https://pypi.python.org/simple"\n'
        'B = "https://files.pythonhosted.org/packages/x"\n'
        'C = "https://repo.maven.apache.org/maven2"\n'
        'D = "https://huggingface.co/example-org/tiny-chat"\n'
        'E = "https://docs.python.org/3/library"\n'
    )
    result = inspect(write(tmp_path / "d", {"app/sources.py": text}))
    [found] = findings_of(result)["offline.endpoint.external"]
    kinds = {h["host"]: h.get("hostKind") for h in found.detail["hosts"]}
    assert kinds == {
        "pypi.python.org": "package, model or code source",
        "files.pythonhosted.org": "package, model or code source",
        "repo.maven.apache.org": "package, model or code source",
        "huggingface.co": "package, model or code source",
        "docs.python.org": "documentation or standards site",
    }


def test_delivered_index_answers_as_the_path_search_does() -> None:
    # The index replaces one pass over every path per model id; its answers must not change.
    from types import SimpleNamespace

    from superscrubber104.checks.offline import _Delivered, _present_locally

    paths = [
        "app/models/org/name/config.json",
        "app/cache/models--acme--bert/snapshots/abc/model.safetensors",
        "x/single/file.txt",
        "deep/a/b/c/d/weights.bin",
        "top.txt",
        "Mixed/Case/Org/Model/x",
        "trailing/org/name",  # a file named like the id is not a directory of that name
    ]
    artifacts = [SimpleNamespace(ref=SimpleNamespace(display=p)) for p in paths]
    ids = [
        "org/name", "acme/bert", "single", "a/b/c", "b/c/d", "c/d/weights.bin", "top.txt",
        "case/org", "org/model", "trailing/org", "org", "name", "missing/model", "x", "",
        "file.txt", "models--acme--bert", "a//b", "/single", "single/",
    ]  # fmt: skip
    delivered = _Delivered(artifacts, [])  # type: ignore[arg-type]
    for model in ids:
        assert (model in delivered) == _present_locally(model, artifacts, []), model  # type: ignore[arg-type]


def test_streamed_lines_are_numbered_as_splitlines_numbers_them() -> None:
    """However the stream is cut into blocks (a "\\r\\n" across two included), every line comes
    out whole and numbered as ``str.splitlines`` numbers it; a long line in pieces that each
    start ``_OVERLAP`` characters before the last one ended."""
    from superscrubber104.handlers.offline import _OVERLAP, _SEGMENT, _pieces

    text = "a\r\nb\rc\n\nd\x0ce\u2028f" + "g" * (3 * _SEGMENT + 5) + "\nlast"
    expected = dict(enumerate(text.splitlines(), start=1))
    for size in (1, 2, 3, 7, 4096, len(text)):
        chunks = iter([text[i : i + size] for i in range(0, len(text), size)])
        pieces: dict[int, list[str]] = {}
        for number, piece, first in _pieces(chunks):
            assert first == (number not in pieces)
            assert len(piece) <= _SEGMENT
            pieces.setdefault(number, []).append(piece)
        rebuilt = {n: p[0] + "".join(q[_OVERLAP:] for q in p[1:]) for n, p in pieces.items()}
        assert rebuilt == expected, size
