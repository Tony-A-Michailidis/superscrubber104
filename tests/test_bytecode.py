"""Python bytecode is compared with what its delivered source compiles to, statically."""

import ast
import io
import sys
import zipfile
from pathlib import Path

import pytest

from superscrubber104.core.model import Result
from superscrubber104.formats import pyc
from tests.models_helpers import findings_of, inspect
from tests.software_fixtures import pyc_bytes, write

GOOD = "def greet(name):\n    return 'hello ' + name\n\nclass A:\n    def run(self):\n        return 1\n"
EVIL = "def greet(name):\n    return 'hello ' + name\n\nclass A:\n    def run(self):\n        return 2\n"


def _tag() -> str:
    return f"cpython-{sys.version_info[0]}{sys.version_info[1]}"


def _by_rule(result: object, rule: str) -> dict[str, object]:
    return {f.subject.display: f for f in findings_of(result).get(rule, [])}  # type: ignore[arg-type]


def test_bytecode_is_never_unmarshalled() -> None:
    """marshal.loads is not meant for untrusted data: the readers never call it."""
    from superscrubber104.handlers.packages import bytecode

    for module in (pyc, bytecode):
        tree = ast.parse(Path(str(module.__file__)).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            assert not (isinstance(node, ast.ImportFrom) and node.module == "marshal")
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
                assert (node.value.id, node.attr) not in {("marshal", "loads"), ("marshal", "load")}


def test_bytecode_that_matches_its_source_passes(tmp_path: Path) -> None:
    tag = _tag()
    delivery: dict[str, bytes | str] = {
        "pkg/mod.py": GOOD,
        f"pkg/__pycache__/mod.{tag}.pyc": pyc_bytes(GOOD, "/build/pkg/mod.py"),
        f"pkg/__pycache__/mod.{tag}.opt-2.pyc": pyc_bytes(GOOD, "/build/pkg/mod.py", optimize=2),
        "legacy/old.py": GOOD,
        "legacy/old.pyc": pyc_bytes(GOOD, "old.py", optimize=1),  # any level, as it says none
    }
    result = inspect(write(tmp_path / "d", delivery))
    found = findings_of(result)
    assert "python.bytecode.mismatch" not in found
    assert "python.bytecode.no-source" not in found


def test_bytecode_that_differs_from_its_source_is_found(tmp_path: Path) -> None:
    """An unchecked-hash .pyc carrying the hash of the reviewed source runs whatever it holds."""
    tag = _tag()
    tampered = pyc_bytes(EVIL, "/build/pkg/mod.py", unchecked_hash_of=GOOD)
    result = inspect(
        write(tmp_path / "d", {"pkg/mod.py": GOOD, f"pkg/__pycache__/mod.{tag}.pyc": tampered})
    )
    [finding] = findings_of(result)["python.bytecode.mismatch"]
    assert finding.result is Result.FAIL
    assert finding.subject.display == f"pkg/__pycache__/mod.{tag}.pyc"
    assert finding.attributes["validation"] == "unchecked-hash"
    assert finding.attributes["stale"] == "no"  # the header vouches for the reviewed source
    assert finding.detail["differsIn"] == "A.run"


def test_bytecode_without_source_is_code_for_review(tmp_path: Path) -> None:
    tag = _tag()
    runnable = pyc_bytes(GOOD, "x.py")
    delivery: dict[str, bytes | str] = {
        "pkg/hidden.pyc": runnable,  # imported as pkg.hidden with no source
        f"pkg/__pycache__/gone.{tag}.pyc": runnable,
        "data/payload.bin": runnable,  # `python payload.bin` runs it
    }
    found = _by_rule(inspect(write(tmp_path / "d", delivery)), "python.bytecode.no-source")
    attrs = {name: f.attributes["importedWithoutSource"] for name, f in found.items()}  # type: ignore[attr-defined]
    assert attrs == {
        "pkg/hidden.pyc": "yes",
        f"pkg/__pycache__/gone.{tag}.pyc": "no",
        "data/payload.bin": "yes",
    }


def test_what_cannot_be_compared_is_not_assessed(tmp_path: Path) -> None:
    tag = _tag()
    other = (int.from_bytes(pyc.MAGIC[:2], "little") - 10).to_bytes(2, "little") + b"\r\n"
    delivery: dict[str, bytes | str] = {
        "a/mod.py": GOOD,
        f"a/__pycache__/mod.{tag}.pyc": pyc_bytes(GOOD, "mod.py", magic=other),
        "b/mod.py": GOOD,
        f"b/__pycache__/mod.{tag}.pyc": pyc_bytes(GOOD, "mod.py")[:40],  # cut short
        "c/mod.py": "def broken(:\n",
        f"c/__pycache__/mod.{tag}.pyc": pyc_bytes(GOOD, "mod.py"),
        "d/mod.py": GOOD,
        f"d/__pycache__/mod.{tag}.pyc": b"not bytecode",
    }
    found = _by_rule(inspect(write(tmp_path / "d", delivery)), "python.bytecode.mismatch")
    reasons = {name.split("/")[0]: str(f.not_assessed_reason) for name, f in found.items()}  # type: ignore[attr-defined]
    assert all(f.result is Result.NOT_ASSESSED for f in found.values())  # type: ignore[attr-defined]
    assert "another Python" in reasons["a"]
    assert "truncated" in reasons["b"]
    assert "does not compile" in reasons["c"]
    assert "unreadable" in reasons["d"]


def test_bytecode_inside_an_archive_is_compared_with_the_source_beside_it(tmp_path: Path) -> None:
    tag = _tag()
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as archive:
        archive.writestr("pkg/mod.py", GOOD)
        archive.writestr(
            f"pkg/__pycache__/mod.{tag}.pyc",
            pyc_bytes(EVIL, "/build/pkg/mod.py", unchecked_hash_of=GOOD),
        )
        archive.writestr("pkg/other.pyc", pyc_bytes(GOOD, "other.py"))
    result = inspect(write(tmp_path / "d", {"env.zip": out.getvalue()}))
    found = findings_of(result)
    [mismatch] = found["python.bytecode.mismatch"]
    assert mismatch.subject.display == f"env.zip!/pkg/__pycache__/mod.{tag}.pyc"
    [orphan] = found["python.bytecode.no-source"]
    assert orphan.subject.display == "env.zip!/pkg/other.pyc"


@pytest.mark.parametrize(
    "body",
    [
        b"c" + b"\x00" * 3,
        b"(\xff\xff\xff\x7f",
        b"r\x00\x00\x00\x00",
        b"\xe9" + b"\x00" * 20,
        b")\x01" * 2000 + b"N",
        b"l\xff\xff\xff\x7f",
        b"\x01",
    ],
)
def test_malformed_marshal_never_raises_anything_but_pyc_error(body: bytes) -> None:
    with pytest.raises(pyc.PycError):
        pyc.canonical(body)
