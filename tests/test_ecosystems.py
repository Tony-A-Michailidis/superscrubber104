"""Java, Go, Rust and .NET: lockfiles resolved against the delivery, hashes, sidecar checksums and
build hooks. Packages are built here; the readers were also checked against real files (a Go
module from proxy.golang.org against sum.golang.org, a crate against the crates.io index, a nupkg
against nuget.org's catalog hash, a Maven Central jar against its .sha1)."""

import base64
import gzip
import hashlib
import io
import json
import tarfile
import zipfile
from collections.abc import Mapping
from pathlib import Path

import pytest

from superscrubber104.core.model import Result, TrustLevel, Verdict
from superscrubber104.formats.golang import hash1, mod_hash, zip_hash
from superscrubber104.handlers.packages.nuget import normalize_version
from tests.models_helpers import artifact, findings_of, inspect
from tests.software_fixtures import write


def _zip(files: Mapping[str, bytes]) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as archive:
        for name, data in files.items():
            archive.writestr(zipfile.ZipInfo(name, (2020, 1, 1, 0, 0, 0)), data)
    return out.getvalue()


def _tgz(files: Mapping[str, bytes]) -> bytes:
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as archive:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return gzip.compress(out.getvalue(), mtime=0)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _unit(result, kind: str):  # type: ignore[no-untyped-def]
    [unit] = [u for u in result.analysis.units if u.kind.value == kind]
    return unit


def _failing(result, rule: str) -> list[str]:  # type: ignore[no-untyped-def]
    return sorted(
        f.subject.display for f in findings_of(result).get(rule, []) if f.result is Result.FAIL
    )


# --- Go -----------------------------------------------------------------------------------------


def test_go_hash1_is_dirhash() -> None:
    files = {"m@v1.0.0/go.mod": b"module m\n", "m@v1.0.0/a.go": b"package m\n"}
    lines = "".join(f"{_sha256(files[n])}  {n}\n" for n in sorted(files))
    expected = "h1:" + base64.b64encode(hashlib.sha256(lines.encode()).digest()).decode()
    assert zip_hash(io.BytesIO(_zip(files))) == expected
    assert hash1([(n, _sha256(d)) for n, d in files.items()]) == expected
    assert mod_hash(b"module m\n") == hash1([("go.mod", _sha256(b"module m\n"))])


def _module(path: str, version: str, body: bytes = b"package m\n") -> tuple[bytes, bytes]:
    mod = f"module {path}\n".encode()
    return _zip({f"{path}@{version}/go.mod": mod, f"{path}@{version}/m.go": body}), mod


def test_go_sum_against_module_cache(tmp_path: Path) -> None:
    good_zip, good_mod = _module("example.com/Good", "v1.0.0")
    bad_zip, _ = _module("example.com/bad", "v1.2.0")
    tampered, _ = _module("example.com/bad", "v1.2.0", b"package m // changed\n")
    go_sum = "\n".join(
        [
            f"example.com/Good v1.0.0 {zip_hash(io.BytesIO(good_zip))}",
            f"example.com/Good v1.0.0/go.mod {mod_hash(good_mod)}",
            f"example.com/bad v1.2.0 {zip_hash(io.BytesIO(bad_zip))}",
            "example.com/absent v0.1.0 h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        ]
    )
    cache = "gopath/pkg/mod/cache/download"
    files: dict[str, bytes | str] = {
        "app/go.sum": go_sum,
        f"{cache}/example.com/!good/@v/v1.0.0.zip": good_zip,
        f"{cache}/example.com/!good/@v/v1.0.0.mod": good_mod,
        f"{cache}/example.com/!good/@v/v1.0.0.ziphash": "h1:not-the-hash=",
        f"{cache}/example.com/bad/@v/v1.2.0.zip": tampered,
    }
    result = inspect(write(tmp_path / "d", files))
    unit = _unit(result, "go-environment")
    assert (unit.attributes["requirements"], unit.attributes["hashChecked"]) == (4, 2)
    assert unit.attributes["unresolvable"] == ["example.com/absent@v0.1.0"]
    assert _failing(result, "environment.lock.hash-mismatch") == [
        f"{cache}/example.com/bad/@v/v1.2.0.zip"
    ]
    assert _failing(result, "package.checksum-mismatch") == [
        f"{cache}/example.com/!good/@v/v1.0.0.zip"
    ]
    purls = {c.purl for c in result.analysis.components}
    assert "pkg:golang/example.com/Good@v1.0.0" in purls
    assert result.assessment.summary.verdict is Verdict.REFUSED


def test_go_vendor_mode(tmp_path: Path) -> None:
    files: dict[str, bytes | str] = {
        "app/go.sum": "example.com/dep v1.0.0 h1:x=\nexample.com/other v2.0.0 h1:y=\n",
        "app/vendor/modules.txt": "# example.com/dep v1.0.0\n## explicit\nexample.com/dep\n"
        "# example.com/local v0.0.0 => ./local\n",
        "app/vendor/example.com/dep/dep.go": "package dep\n",
        "app/local/go.mod": "module example.com/local\n",  # the local replacement, delivered
    }
    result = inspect(write(tmp_path / "d", files))
    unit = _unit(result, "go-environment")
    assert (unit.attributes["requirements"], unit.attributes["vendored"]) == (1, 1)
    assert "environment.lock.unresolvable" not in findings_of(result)

    # the same delivery without the local directory: a module nobody delivered
    del files["app/local/go.mod"]
    missing = inspect(write(tmp_path / "e", files))
    [finding] = findings_of(missing)["environment.lock.unresolvable"]
    assert finding.detail["replacedBy"] == "./local"


def test_go_checks_inside_an_archive(tmp_path: Path) -> None:
    """The .ziphash and vendor/modules.txt are read from the same archive as the file they go
    with; a .ziphash that cannot be one is a gap, never ignored."""
    good_zip, _ = _module("example.com/good", "v1.0.0")
    at = "gopath/pkg/mod/cache/download/example.com/good/@v/v1.0.0"
    delivery = {
        "cache.zip": _zip({f"{at}.zip": good_zip, f"{at}.ziphash": b"h1:not-the-hash="}),
        "big.zip": _zip({f"{at}.zip": good_zip, f"{at}.ziphash": b"h1:" + b"A" * 5000}),
        "app.zip": _zip(
            {
                "app/go.sum": b"example.com/dep v1.0.0 h1:x=\n",
                "app/vendor/modules.txt": b"# example.com/dep v1.0.0\n## explicit\n"
                b"example.com/dep\n# example.com/local v0.0.0 => ./local\n"
                b"# example.com/far v0.0.0 => ../../far\n",
            }
        ),
    }
    result = inspect(write(tmp_path / "d", delivery))
    found = findings_of(result)
    assert _failing(result, "package.checksum-mismatch") == [f"cache.zip!/{at}.zip"]
    [big] = [f for f in found["package.checksum-mismatch"] if f.result is Result.NOT_ASSESSED]
    assert big.subject.display == f"big.zip!/{at}.zip"
    assert "could not be read" in str(big.not_assessed_reason)
    vendored = [u for u in result.analysis.units if u.kind.value == "go-environment"]
    assert any(u.attributes.get("vendored") == 1 for u in vendored)  # modules.txt beside it
    by_module = {f.subject.locator: f for f in found["environment.lock.unresolvable"]}
    assert by_module["replace example.com/local"].result is Result.FAIL  # not in the archive
    assert by_module["replace example.com/far"].result is Result.NOT_ASSESSED  # outside it


# --- Rust ---------------------------------------------------------------------------------------


def _crate(name: str, version: str, *, build: bool = False) -> bytes:
    root = f"{name}-{version}"
    files: dict[str, bytes] = {
        f"{root}/Cargo.toml": f'[package]\nname = "{name}"\nversion = "{version}"\n'
        'license = "MIT OR Apache-2.0"\n'.encode(),
        f"{root}/src/lib.rs": b"pub fn f() {}\n",
    }
    if build:
        files[f"{root}/build.rs"] = b"fn main() {}\n"
    return _tgz(files)


def test_cargo_vendored_crates_inside_an_archive(tmp_path: Path) -> None:
    """A vendored crate's checksum record is compared with the files beside it in the same
    archive: it was not recognised there at all."""
    lib = b"pub fn v() {}\n"
    record = {"files": {"src/lib.rs": _sha256(b"original"), "build.rs": _sha256(b"x")}}
    honest = {"files": {"src/lib.rs": _sha256(lib)}}
    toml = '[package]\nname = "vend"\nversion = "3.0.0"\n'
    archive = _zip(
        {
            "vendor/vend/Cargo.toml": toml.encode(),
            "vendor/vend/src/lib.rs": lib,
            "vendor/vend/.cargo-checksum.json": json.dumps(record).encode(),
            "vendor/fine/Cargo.toml": toml.replace("vend", "fine").encode(),
            "vendor/fine/src/lib.rs": lib,
            "vendor/fine/.cargo-checksum.json": json.dumps(honest).encode(),
        }
    )
    result = inspect(write(tmp_path / "d", {"src.zip": archive}))
    [vendored] = findings_of(result)["package.checksum-mismatch"]
    assert vendored.subject.display == "src.zip!/vendor/vend/.cargo-checksum.json"
    assert (vendored.detail["modified"], vendored.detail["missing"]) == (
        ["src/lib.rs"],
        ["build.rs"],
    )
    assert any(c.purl == "pkg:cargo/fine@3.0.0" for c in result.analysis.components)


def test_cargo_lock_crates_and_vendored(tmp_path: Path) -> None:
    good, built = _crate("good", "1.0.0"), _crate("built", "0.2.0", build=True)
    lock = "\n".join(
        [
            "version = 3",
            "[[package]]",
            'name = "app"',
            'version = "0.1.0"',
            "[[package]]",
            'name = "good"',
            'version = "1.0.0"',
            'source = "registry+https://github.com/rust-lang/crates.io-index"',
            f'checksum = "{_sha256(good)}"',
            "[[package]]",
            'name = "built"',
            'version = "0.2.0"',
            'source = "registry+https://github.com/rust-lang/crates.io-index"',
            f'checksum = "{_sha256(b"the published crate")}"',
            "[[package]]",
            'name = "vend"',
            'version = "3.0.0"',
            'source = "registry+https://github.com/rust-lang/crates.io-index"',
            f'checksum = "{"ab" * 32}"',
            "[[package]]",
            'name = "gone"',
            'version = "9.9.9"',
            'source = "git+https://git.example.org/gone#abc"',
        ]
    )
    lib = b"pub fn v() {}\n"
    checksum = {
        "files": {"src/lib.rs": _sha256(b"original"), "build.rs": _sha256(b"x")},
        "package": "ab" * 32,
    }
    files: dict[str, bytes | str] = {
        "app/Cargo.lock": lock,
        "registry/good-1.0.0.crate": good,
        "registry/built-0.2.0.crate": built,
        "app/vendor/vend/Cargo.toml": '[package]\nname = "vend"\nversion = "3.0.0"\n',
        "app/vendor/vend/src/lib.rs": lib,
        "app/vendor/vend/.cargo-checksum.json": json.dumps(checksum),
    }
    result = inspect(write(tmp_path / "d", files))
    unit = _unit(result, "rust-environment")
    assert unit.attributes["requirements"] == 4  # the path package "app" is not a download
    assert unit.attributes["unresolvable"] == ["gone@9.9.9"]
    assert _failing(result, "environment.lock.hash-mismatch") == ["registry/built-0.2.0.crate"]
    [vendored] = findings_of(result)["package.checksum-mismatch"]
    assert (vendored.detail["modified"], vendored.detail["missing"]) == (
        ["src/lib.rs"],
        ["build.rs"],
    )
    hooks = {
        f.subject.display: f.detail["hooks"] for f in findings_of(result)["package.build-hooks"]
    }
    assert hooks == {
        "registry/built-0.2.0.crate": ["build-script"],
        "app/vendor/vend/.cargo-checksum.json": ["build-script"],
    }
    [good_part] = [c for c in result.analysis.components if c.purl == "pkg:cargo/good@1.0.0"]
    assert good_part.licenses[0].expression == "MIT OR Apache-2.0"


# --- .NET ---------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "normal"),
    [
        ("1.0", "1.0.0"),
        ("01.02.03", "1.2.3"),
        ("1.2.3.0", "1.2.3"),
        ("1.2.3.4", "1.2.3.4"),
        ("2.0.0-beta.1+sha", "2.0.0-beta.1"),
    ],
)
def test_nuget_version_normalisation(raw: str, normal: str) -> None:
    assert normalize_version(raw) == normal


def _nupkg(package_id: str, version: str, *, hooks: bool = False) -> bytes:
    nuspec = (
        '<?xml version="1.0"?><package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd">'
        f"<metadata><id>{package_id}</id><version>{version}</version><authors>Example</authors>"
        '<license type="expression">MIT</license></metadata></package>'
    )
    files = {f"{package_id}.nuspec": nuspec.encode(), "lib/net8.0/x.dll": b"MZ"}
    if hooks:
        files["build/x.targets"] = b"<Project/>"
        files["tools/install.ps1"] = b"Write-Host hi"
    return _zip(files)


def test_nuget_lockfile_packages_and_sidecar(tmp_path: Path) -> None:
    good = _nupkg("Example.Good", "1.0")
    hooked = _nupkg("Example.Hooked", "2.1.0", hooks=True)

    def content_hash(data: bytes) -> str:
        return base64.b64encode(hashlib.sha512(data).digest()).decode()

    lock = {
        "version": 1,
        "dependencies": {
            "net8.0": {
                "Example.Good": {
                    "type": "Direct",
                    "resolved": "1.0.0",
                    "contentHash": content_hash(good),
                },
                "Example.Hooked": {
                    "type": "Transitive",
                    "resolved": "2.1.0",
                    "contentHash": content_hash(b"other"),
                },
                "Example.Missing": {
                    "type": "Transitive",
                    "resolved": "3.0.0",
                    "contentHash": content_hash(b"m"),
                },
                "MyLib": {"type": "Project"},
            }
        },
    }
    files: dict[str, bytes | str] = {
        "src/packages.lock.json": json.dumps(lock),
        "feed/example.good/1.0.0/example.good.1.0.0.nupkg": good,
        "feed/example.good/1.0.0/example.good.1.0.0.nupkg.sha512": content_hash(b"tampered"),
        "feed/example.hooked.2.1.0.nupkg": hooked,
    }
    result = inspect(write(tmp_path / "d", files))
    unit = _unit(result, "dotnet-environment")
    assert (unit.attributes["requirements"], unit.attributes["hashChecked"]) == (3, 1)
    assert unit.attributes["unresolvable"] == ["example.missing@3.0.0"]
    assert _failing(result, "environment.lock.hash-mismatch") == ["feed/example.hooked.2.1.0.nupkg"]
    assert _failing(result, "package.checksum-mismatch") == [
        "feed/example.good/1.0.0/example.good.1.0.0.nupkg"
    ]
    [hooks] = findings_of(result)["package.build-hooks"]
    assert hooks.detail["hooks"] == ["msbuild", "powershell"]
    [part] = [c for c in result.analysis.components if c.name == "Example.Good"]
    assert (part.purl, part.licenses[0].expression) == ("pkg:nuget/Example.Good@1.0.0", "MIT")


# --- Java ---------------------------------------------------------------------------------------


def _jar(group: str, name: str, version: str) -> bytes:
    props = f"groupId={group}\nartifactId={name}\nversion={version}\n".encode()
    return _zip(
        {
            "META-INF/MANIFEST.MF": b"Manifest-Version: 1.0\n",
            f"META-INF/maven/{group}/{name}/pom.properties": props,
        }
    )


def test_maven_and_gradle(tmp_path: Path) -> None:
    lib = _jar("org.example", "lib", "1.0.0")
    util = _jar("org.example", "util", "2.0.0")
    other = _jar("org.example", "other", "3.0.0")
    pom = b"<project><modelVersion>4.0.0</modelVersion><groupId>org.example</groupId><artifactId>lib</artifactId><version>1.0.0</version></project>"
    verification = (
        '<?xml version="1.0"?><verification-metadata xmlns="https://schema.gradle.org/dependency-verification">'
        "<components>"
        '<component group="org.example" name="lib" version="1.0.0">'
        f'<artifact name="lib-1.0.0.jar"><sha256 value="{_sha256(lib)}"/></artifact>'
        f'<artifact name="lib-1.0.0.pom"><sha256 value="{_sha256(pom)}"/></artifact></component>'
        '<component group="org.example" name="util" version="2.0.0">'
        f'<artifact name="util-2.0.0.jar"><sha256 value="{_sha256(b"published util")}"/></artifact></component>'
        "</components></verification-metadata>"
    )
    m2 = "m2/repository/org/example"
    gradle = "gradle-home/caches/modules-2/files-2.1/org.example"
    files: dict[str, bytes | str] = {
        "app/gradle.lockfile": "org.example:lib:1.0.0=runtimeClasspath\norg.example:util:2.0.0=runtimeClasspath\n"
        "org.example:absent:9.0=runtimeClasspath\nempty=\n",
        "app/gradle/verification-metadata.xml": verification,
        f"{m2}/lib/1.0.0/lib-1.0.0.jar": lib,
        f"{m2}/lib/1.0.0/lib-1.0.0.jar.sha1": hashlib.sha1(lib).hexdigest(),  # noqa: S324
        f"{m2}/lib/1.0.0/lib-1.0.0.pom": pom,
        f"{m2}/lib/1.0.0/lib-1.0.0.pom.sha256": _sha256(b"not the pom"),
        f"{gradle}/util/2.0.0/{hashlib.sha1(util).hexdigest()}/util-2.0.0.jar": util,  # noqa: S324
        f"{gradle}/other/3.0.0/{'0' * 40}/other-3.0.0.jar": other,
    }
    result = inspect(write(tmp_path / "d", files))
    units = {
        u.attributes["lockfile"]: u.attributes
        for u in result.analysis.units
        if u.kind.value == "jvm-environment"
    }
    assert units["gradle.lockfile"]["unresolvable"] == ["org.example:absent@9.0"]
    assert units["verification-metadata.xml"]["hashChecked"] == 2
    assert _failing(result, "environment.lock.hash-mismatch") == [
        f"{gradle}/util/2.0.0/{hashlib.sha1(util).hexdigest()}/util-2.0.0.jar"  # noqa: S324
    ]
    # The Gradle cache names each directory after the file's sha1.
    assert _failing(result, "package.checksum-mismatch") == [
        f"{gradle}/other/3.0.0/{'0' * 40}/other-3.0.0.jar"
    ]
    # Maven's sidecar checksums are publishers' checksum lists like any other (doc 27).
    assert _failing(result, "upstream.checksum-mismatch") == [f"{m2}/lib/1.0.0/lib-1.0.0.pom"]
    [check] = artifact(result, f"{m2}/lib/1.0.0/lib-1.0.0.jar").verifications
    assert (check.type, check.level, check.anchor) == (
        "checksum-list",
        TrustLevel.CHECKSUM,
        "lib-1.0.0.jar.sha1",
    )
    assert "pkg:maven/org.example/lib@1.0.0" in {c.purl for c in result.analysis.components}


def test_jar_without_pom_properties_is_identified_by_its_pom(tmp_path: Path) -> None:
    bare = _zip({"META-INF/MANIFEST.MF": b"Manifest-Version: 1.0\n", "a/B.class": b"\xca\xfe"})
    pom = (
        b"<project><parent><groupId>org.example</groupId><version>4.2</version></parent>"
        b"<artifactId>bare</artifactId></project>"
    )
    files: dict[str, bytes | str] = {
        "repo/org/example/bare/4.2/bare-4.2.jar": bare,
        "repo/org/example/bare/4.2/bare-4.2.pom": pom,
        "app/gradle.lockfile": "org.example:bare:4.2=runtimeClasspath\n",
    }
    result = inspect(write(tmp_path / "d", files))
    meta = artifact(result, "repo/org/example/bare/4.2/bare-4.2.jar").metadata["maven"]
    assert (meta["group"], meta["artifact"], meta["version"]) == ("org.example", "bare", "4.2")
    assert _unit(result, "jvm-environment").attributes["unresolvable"] == []


def test_nuget_licence_file_is_not_an_spdx_expression(tmp_path: Path) -> None:
    nuspec = (
        '<?xml version="1.0"?><package><metadata><id>Filed</id><version>1.0.0</version>'
        '<license type="file">LICENSE.txt</license></metadata></package>'
    )
    package = _zip({"Filed.nuspec": nuspec.encode(), "LICENSE.txt": b"terms"})
    result = inspect(write(tmp_path / "d", {"feed/filed.1.0.0.nupkg": package}))
    [part] = [c for c in result.analysis.components if c.name == "Filed"]
    assert part.licenses == ()


def test_lockfiles_inside_archives_still_form_units(tmp_path: Path) -> None:
    module_zip, _ = _module("example.com/dep", "v1.0.0")
    source = _zip(
        {"app/go.sum": f"example.com/dep v1.0.0 {zip_hash(io.BytesIO(module_zip))}\n".encode()}
    )
    files: dict[str, bytes | str] = {
        "source.zip": source,
        "gopath/pkg/mod/cache/download/example.com/dep/@v/v1.0.0.zip": module_zip,
    }
    result = inspect(write(tmp_path / "d", files))
    unit = _unit(result, "go-environment")
    assert unit.root.display == "source.zip!/app/go.sum"
    assert (unit.attributes["resolved"], unit.attributes["hashChecked"]) == (1, 1)


def test_a_jar_whose_identity_is_unknown_is_a_gap_and_shaded_libraries_are_listed(
    tmp_path: Path,
) -> None:
    """No identity means no vulnerability match: that is a recorded gap, never an unknown left
    silent. A shaded jar's merged libraries are components, so they are checked too."""
    manifest = {"META-INF/MANIFEST.MF": b"Manifest-Version: 1.0\n"}

    def props(group: str, name: str, version: str) -> dict[str, bytes]:
        body = f"groupId={group}\nartifactId={name}\nversion={version}\n".encode()
        return {f"META-INF/maven/{group}/{name}/pom.properties": body}

    files: dict[str, bytes | str] = {
        "lib/bare.jar": _zip({**manifest, "a/B.class": b"\xca\xfe"}),
        "lib/fat.jar": _zip(
            {**manifest, **props("org.example", "a", "1.0"), **props("org.other", "b", "2.0")}
        ),
        "lib/padded.jar": _zip(
            {**manifest, "META-INF/maven/x/y/pom.properties": b"groupId=x\n" + b"#" * (70 << 10)}
        ),
    }
    result = inspect(write(tmp_path / "d", files))
    gaps = {
        f.subject.display: str(f.not_assessed_reason)
        for f in result.assessment.findings
        if f.rule == "vuln.component.known" and f.result is Result.NOT_ASSESSED
    }
    assert set(gaps) == set(files)
    assert "no pom.properties" in gaps["lib/bare.jar"]
    assert "shaded" in gaps["lib/fat.jar"]
    assert "larger than" in gaps["lib/padded.jar"]
    purls = {c.purl for c in result.analysis.components}
    assert {"pkg:maven/org.example/a@1.0", "pkg:maven/org.other/b@2.0"} <= purls
