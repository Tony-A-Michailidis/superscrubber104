"""The Maven index (``plugins.maven-index``): jars with no Maven identity of their own named by
their SHA-1 from a pinned copy of Trivy's Java database, offline. The database here is synthetic,
in the real file's schema; the lookup was also run on the real ``trivy-java.db`` (17 million
files), where it named 20 of 22 such jars in a public database image.
"""

import hashlib
import io
import json
import sqlite3
import zipfile
from datetime import timedelta
from pathlib import Path

from superscrubber104.core.model import Result
from tests.helpers import NOW
from tests.models_helpers import findings_of, inspect
from tests.software_fixtures import write

RULES = ("vuln.component.known", "vuln.component.advisory")


def _jar(body: bytes, *, shaded: bool = False) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as archive:
        archive.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n")
        archive.writestr("a/B.class", body)
        if shaded:
            for group, name in (("org.inner", "one"), ("org.inner", "two")):
                archive.writestr(
                    f"META-INF/maven/{group}/{name}/pom.properties",
                    f"groupId={group}\nartifactId={name}\nversion=1.0\n",
                )
    return out.getvalue()


def _index(folder: Path, rows: list[tuple[str, str, str, bytes]]) -> str:
    """A Java database in Trivy's schema, and the policy that pins it."""
    folder.mkdir(parents=True)
    db = sqlite3.connect(folder / "trivy-java.db")
    db.executescript(
        "CREATE TABLE artifacts(id INTEGER PRIMARY KEY, group_id TEXT, artifact_id TEXT);"
        "CREATE TABLE indices(artifact_id INTEGER, version TEXT, sha1 BLOB, archive_type TEXT);"
        "CREATE UNIQUE INDEX indices_sha1_idx ON indices(sha1);"
    )
    for number, (group, artifact, version, sha1) in enumerate(rows, 1):
        db.execute("INSERT INTO artifacts VALUES (?, ?, ?)", (number, group, artifact))
        db.execute("INSERT INTO indices VALUES (?, ?, ?, 'jar')", (number, version, sha1))
    db.commit()
    db.close()
    updated = (NOW - timedelta(days=1)).isoformat().replace("+00:00", "Z")
    (folder / "metadata.json").write_text(json.dumps({"Version": 1, "UpdatedAt": updated}))
    pins = ", ".join(
        f"{name}: {hashlib.sha256((folder / name).read_bytes()).hexdigest()}"
        for name in ("trivy-java.db", "metadata.json")
    )
    return (
        f"plugins:\n  maven-index:\n    database: {folder.as_posix()}\n"
        f"    maxDbAge: 7d\n    files: {{{pins}}}\n"
    )


def _gaps(result: object) -> dict[str, set[str]]:
    found: dict[str, set[str]] = {}
    for rule in RULES:
        for f in findings_of(result).get(rule, []):  # type: ignore[arg-type]
            if f.result is Result.NOT_ASSESSED and f.subject.artifact is not None:
                found.setdefault(f.subject.display, set()).add(str(f.not_assessed_reason))
    return found


def test_a_jar_with_no_identity_is_named_by_its_sha1(tmp_path: Path) -> None:
    known, shaded, unknown = _jar(b"known"), _jar(b"fat", shaded=True), _jar(b"unknown")
    renamed = known  # the same bytes under another name, inside an archive: the same library
    outer = io.BytesIO()
    with zipfile.ZipFile(outer, "w") as archive:
        archive.writestr("app/lib/renamed.jar", renamed)
    policy = _index(
        tmp_path / "index",
        [
            ("org.example", "known_2.13", "1.2.3", hashlib.sha1(known).digest()),  # noqa: S324
            ("org.example", "fat", "2.0", hashlib.sha1(shaded).digest()),  # noqa: S324
        ],
    )
    root = write(
        tmp_path / "d",
        {
            "lib/known-1.2.3.jar": known,
            "lib/fat.jar": shaded,
            "lib/unknown.jar": unknown,
            "bundle.zip": outer.getvalue(),
        },
    )
    result = inspect(root, policy_yaml=policy, plugins=True)
    components = {c.purl: c for c in result.analysis.components}
    named = components["pkg:maven/org.example/known_2.13@1.2.3"]
    assert named.properties["superscrubber104:identified-by"] == "sha1"
    assert {r.display for r in named.evidence} == {
        "lib/known-1.2.3.jar",
        "bundle.zip!/app/lib/renamed.jar",
    }
    assert "pkg:maven/org.example/fat@2.0" in components  # a shaded jar's own identity
    assert "pkg:maven/org.inner/one@1.0" in components  # and what was merged into it
    gaps = _gaps(result)
    assert set(gaps) == {"lib/unknown.jar"}
    assert any("not in the pinned Maven index" in g for g in gaps["lib/unknown.jar"])
    [status] = [s for s in result.assessment.plugins if s.name == "maven-index"]
    assert status.present and status.pinned and status.data_age_seconds == 86400


def test_without_an_index_every_unnamed_jar_is_a_gap(tmp_path: Path) -> None:
    root = write(tmp_path / "d", {"lib/a.jar": _jar(b"a")})
    gaps = _gaps(inspect(root, plugins=True))
    assert gaps == {"lib/a.jar": {
        "its Maven identity is unknown: the jar records no pom.properties; no Maven index is "
        "configured (plugins.maven-index)"
    }}  # fmt: skip
    gaps = _gaps(inspect(root))
    assert "plugins were not run" in next(iter(gaps["lib/a.jar"]))


def test_an_index_that_does_not_match_its_pin_names_nothing(tmp_path: Path) -> None:
    jar = _jar(b"a")
    policy = _index(tmp_path / "index", [("org.example", "a", "1.0", hashlib.sha1(jar).digest())])  # noqa: S324
    with sqlite3.connect(tmp_path / "index" / "trivy-java.db") as db:
        db.execute("UPDATE artifacts SET group_id = 'org.attacker'")
    result = inspect(write(tmp_path / "d", {"lib/a.jar": jar}), policy_yaml=policy, plugins=True)
    assert not [c for c in result.analysis.components if c.purl and "attacker" in c.purl]
    assert any("failed its pre-flight" in g for g in _gaps(result)["lib/a.jar"])
    mismatch = findings_of(result)["plugin.integrity.mismatch"]
    assert [f.result for f in mismatch] == [Result.FAIL]


def test_an_identity_that_cannot_be_used_is_not_used(tmp_path: Path) -> None:
    """The database is pinned, but its text still becomes a purl: anything that is not a plain
    Maven name is refused, never quoted into one."""
    odd, damaged = _jar(b"odd"), _jar(b"damaged")
    rows = [("../../etc", "x\nz", "1.0", hashlib.sha1(odd).digest())]  # noqa: S324
    policy = _index(tmp_path / "index", rows)
    root = write(tmp_path / "d", {"lib/odd.jar": odd})
    result = inspect(root, policy_yaml=policy, plugins=True)
    assert not [c for c in result.analysis.components if c.purl and "etc" in c.purl]
    assert any("cannot be used" in g for g in _gaps(result)["lib/odd.jar"])

    garbage = tmp_path / "garbage"
    garbage.mkdir()
    (garbage / "trivy-java.db").write_bytes(b"not a database" * 100)
    (garbage / "metadata.json").write_text("{}")
    pins = ", ".join(
        f"{n}: {hashlib.sha256((garbage / n).read_bytes()).hexdigest()}"
        for n in ("trivy-java.db", "metadata.json")
    )
    policy = (
        f"plugins:\n  maven-index:\n    database: {garbage.as_posix()}\n    files: {{{pins}}}\n"
    )
    result = inspect(
        write(tmp_path / "e", {"lib/d.jar": damaged}), policy_yaml=policy, plugins=True
    )
    assert any("could not be read" in g for g in _gaps(result)["lib/d.jar"])


def test_trivys_pinned_java_database_is_the_default_index(tmp_path: Path) -> None:
    """With no maven-index section, the Java database plugins.trivy pins is the index: the site
    pinned it already, and asking for it twice only adds a step to forget."""
    jar = _jar(b"a")
    cache = tmp_path / "trivy-cache"
    explicit = _index(cache / "java-db", [("org.example", "a", "1.0", hashlib.sha1(jar).digest())])  # noqa: S324
    pins = explicit.split("files: {", 1)[1].rstrip("}\n")
    java_pins = ", ".join(f"java-db/{pin.strip()}" for pin in pins.split(","))

    def trivy_policy(files: str) -> str:
        return (
            f"plugins:\n  trivy:\n    path: {(tmp_path / 'no-trivy').as_posix()}\n"
            f"    database: {cache.as_posix()}\n    maxDbAge: 7d\n    files: {{{files}}}\n"
        )

    trivy = trivy_policy(java_pins)
    root = write(tmp_path / "d", {"lib/a.jar": jar})
    result = inspect(root, policy_yaml=trivy, plugins=True)
    assert "pkg:maven/org.example/a@1.0" in {c.purl for c in result.analysis.components}
    [status] = [s for s in result.assessment.plugins if s.name == "maven-index"]
    assert status.pinned and "from plugins.trivy's pinned java-db" in str(status.data_version)
    assert not _gaps(result)

    # Trivy without the Java database pinned: no index, and the jar is a gap that says so
    only_db = trivy_policy(f"db/trivy.db: '{'0' * 64}'")
    result = inspect(root, policy_yaml=only_db, plugins=True)
    assert any("no Maven index is configured" in g for g in _gaps(result)["lib/a.jar"])
