"""The local OSV copy: version ordering per ecosystem, the OSV range rules, and the ``osv`` plugin
matching delivered packages offline. Synthetic exports in osv.dev's layout
(``<Ecosystem>/all.zip``, one record per member); the reader was also run on the real PyPI and
npm exports from osv.dev.
"""

import hashlib
import io
import json
import zipfile
from datetime import timedelta
from pathlib import Path

import pytest

from superscrubber104.core.model import Result, Severity
from superscrubber104.feeds.osv_match import (
    Entry,
    affects,
    cvss3_score,
    package_of,
    range_affects,
)
from superscrubber104.feeds.specifiers import SpecifierError
from superscrubber104.feeds.specifiers import parse as parse_specifier
from superscrubber104.feeds.versions import Unorderable, compare
from tests.helpers import NOW
from tests.models_helpers import findings_of, inspect
from tests.software_fixtures import package_lock, wheel_bytes, wheel_name, write

# --- version ordering ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("kind", "lower", "higher"),
    [
        ("pep440", "1.0.dev1", "1.0a1"),
        ("pep440", "1.0a1", "1.0b2"),
        ("pep440", "1.0rc1", "1.0"),
        ("pep440", "1.0", "1.0.post1"),
        ("pep440", "1.0", "1.0+local.1"),
        ("pep440", "1.9", "1.10"),
        ("pep440", "2.0", "1!0.1"),
        ("semver", "1.0.0-alpha", "1.0.0-alpha.1"),
        ("semver", "1.0.0-alpha.beta", "1.0.0-beta"),
        ("semver", "1.0.0-beta.11", "1.0.0-rc.1"),
        ("semver", "1.0.0-rc.1", "1.0.0"),
        ("semver", "v1.2.3", "1.10.0"),
        ("semver", "0.0.0-20240101000000-abcdef123456", "0.0.1"),  # a Go pseudo-version
        ("semver", "4.0.0.0", "4.0.0.1"),  # NuGet's fourth part
        ("maven", "1.0-alpha-1", "1.0-beta"),
        ("maven", "1.0-rc1", "1.0"),
        ("maven", "1.0-SNAPSHOT", "1.0"),
        ("maven", "1.0", "1.0-sp1"),
        ("maven", "1.0", "1.0.1"),
        ("rubygems", "1.0.0.pre", "1.0.0"),
        ("rubygems", "1.9", "1.10"),
        ("rpm", "1.0-1.el9", "1.0-2.el9"),
        ("rpm", "2.0-1", "1:1.0-1"),
        ("dpkg", "1.0~rc1-1", "1.0-1"),
    ],
)
def test_versions_are_ordered_by_each_ecosystem(kind: str, lower: str, higher: str) -> None:
    assert compare(kind, lower, higher) == -1
    assert compare(kind, higher, lower) == 1


@pytest.mark.parametrize(
    ("kind", "a", "b"),
    [("pep440", "1.0", "1.0.0"), ("maven", "1.0", "1.0.0"), ("semver", "1.0.0+build", "1.0.0")],
)
def test_equal_versions(kind: str, a: str, b: str) -> None:
    assert compare(kind, a, b) == 0


@pytest.mark.parametrize(("kind", "value"), [("pep440", "not a version"), ("semver", "x.y")])
def test_a_version_that_cannot_be_ordered_raises(kind: str, value: str) -> None:
    with pytest.raises(Unorderable):
        compare(kind, value, "1.0")


def test_a_malformed_tail_is_ordered_by_its_release() -> None:
    """torch's PYSEC records write a build as ``last_affected: 2.6.0-cu124``, which is not PEP
    440; epoch and release order first, so it still orders against another release."""
    assert compare("pep440", "2.13.0+cpu", "2.6.0-cu124") == 1
    assert compare("pep440", "2.5.1", "2.6.0-cu124") == -1
    assert compare("pep440", "1!0.1", "2.6.0-cu124") == 1
    with pytest.raises(Unorderable):
        compare("pep440", "2.6.0", "2.6.0-cu124")  # the same release: the tail decides
    with pytest.raises(Unorderable):
        compare("pep440", "garbage", "2.6.0-cu124")
    last = (("ECOSYSTEM", (("introduced", "0"), ("last_affected", "2.6.0-cu124"))),)
    entry = Entry("PYSEC-X", (), "", "high", None, None, None, "PyPI", (), last)
    assert affects(entry, "2.13.0+cpu")[0] is False
    assert affects(entry, "2.5.0+cpu")[0] is True
    assert affects(entry, "2.6.0+cpu")[0] is None  # cannot tell, never "not affected"


def test_cvss3_base_scores() -> None:
    assert cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    assert cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N") == 6.1
    assert cvss3_score("CVSS:3.0/AV:L/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N") == 0.0
    assert cvss3_score("CVSS:4.0/AV:N/AC:L") is None


def _entry(ranges: tuple = (), versions: tuple = (), ecosystem: str = "PyPI") -> Entry:  # type: ignore[type-arg]
    return Entry("X-1", (), "", "high", None, None, None, ecosystem, versions, ranges)


def test_osv_range_rules() -> None:
    two_windows = (
        (
            "ECOSYSTEM",
            (("introduced", "0"), ("fixed", "1.2"), ("introduced", "2.0"), ("fixed", "2.1")),
        ),
    )
    assert affects(_entry(two_windows), "1.1")[0] is True
    assert affects(_entry(two_windows), "1.5")[0] is False
    assert affects(_entry(two_windows), "2.0.3")[0] is True
    assert affects(_entry(two_windows), "2.1")[0] is False
    last = (("ECOSYSTEM", (("introduced", "1.0"), ("last_affected", "1.4"))),)
    assert affects(_entry(last), "1.4")[0] is True
    assert affects(_entry(last), "1.4.1")[0] is False
    assert affects(_entry(versions=("1.0.0",)), "1.0")[0] is True  # PEP 440 equal
    git_only = (("GIT", (("introduced", "abc"), ("fixed", "def"))),)
    assert affects(_entry(git_only), "1.0")[0] is None  # cannot tell, never "not affected"
    assert affects(_entry(two_windows), "garbage")[0] is None
    # A listed version that cannot be ordered does not undo what the ranges decide (seen on
    # ipython 9.10, whose advisories list historic versions PEP 440 cannot read).
    listed_odd = ("rel-0.8.4", "0.9")
    assert affects(_entry(two_windows, versions=listed_odd), "1.5")[0] is False
    assert affects(_entry(versions=listed_odd), "1.5")[0] is None  # the list alone cannot say


@pytest.mark.parametrize(
    ("specifier", "inside", "outside"),
    [
        ("", ("0.1", "99"), ()),
        (">=2.0,<3", ("2.0", "2.9.9"), ("1.9", "3.0")),
        (">2.0, <=3", ("2.0.1", "3.0"), ("2.0", "3.0.1")),
        ("~=1.4.2", ("1.4.2", "1.4.9"), ("1.4.1", "1.5.0")),
        ("~=1.4", ("1.4", "1.9"), ("1.3", "2.0")),
        ("==2.*", ("2.0", "2.9", "2.0rc1"), ("1.9", "3.0")),
        (">=1,!=1.5", ("1.4", "1.6"), ("1.5", "0.9")),
        ("!=1.*", ("1.2",), ()),  # never taken out: wider, never narrower
    ],
)
def test_specifiers_are_ranges(
    specifier: str, inside: tuple[str, ...], outside: tuple[str, ...]
) -> None:
    allowed = parse_specifier(specifier)
    assert all(allowed.contains(v) for v in inside)
    assert not any(allowed.contains(v) for v in outside)


@pytest.mark.parametrize("specifier", ["~=1", ">=", "latest", "<<2"])
def test_a_specifier_that_cannot_be_read_raises(specifier: str) -> None:
    with pytest.raises(SpecifierError):
        parse_specifier(specifier)


def test_advisories_are_matched_against_a_range() -> None:
    window = (("ECOSYSTEM", (("introduced", "1.0"), ("fixed", "1.2"))),)
    last = (("ECOSYSTEM", (("introduced", "0"), ("last_affected", "0.9"))),)
    hit, fixed, avoidable = range_affects(_entry(window), parse_specifier(">=1.1"))
    assert (hit, fixed, avoidable) == (True, ["1.2"], True)  # 1.2 is allowed: avoidable
    assert range_affects(_entry(window), parse_specifier("<1.1"))[0] is True
    assert range_affects(_entry(window), parse_specifier(">=1.2"))[0] is False
    assert range_affects(_entry(window), parse_specifier("<1.0"))[0] is False
    assert range_affects(_entry(window), parse_specifier(">=1.1,<1.2"))[2] is False
    assert range_affects(_entry(last), parse_specifier(">=0.9"))[0] is True
    assert range_affects(_entry(last), parse_specifier(">0.9"))[0] is False
    assert range_affects(_entry(versions=("1.5",)), parse_specifier(">=1,!=1.5"))[0] is False
    assert range_affects(_entry(versions=("1.5",)), parse_specifier(""))[0] is True
    point = (("ECOSYSTEM", (("introduced", "1.5"), ("last_affected", "1.5"))),)
    assert range_affects(_entry(point), parse_specifier("!=1.5"))[0] is False
    git_only = (("GIT", (("introduced", "abc"), ("fixed", "def"))),)
    assert range_affects(_entry(git_only), parse_specifier(""))[0] is None
    odd = (("ECOSYSTEM", (("introduced", "0"), ("fixed", "garbage"))),)
    assert range_affects(_entry(odd), parse_specifier(">=2"))[0] is None
    assert range_affects(_entry(window, ecosystem="npm"), parse_specifier(""))[0] is None


def test_purls_name_their_osv_package() -> None:
    assert package_of("pkg:npm/%40scope/pkg@1.0.0").name == "@scope/pkg"
    maven = package_of("pkg:maven/org.example/lib@2.0")
    assert (maven.ecosystem, maven.name) == ("Maven", "org.example:lib")
    assert package_of("pkg:golang/github.com/a/b@v1.2.3").name == "github.com/a/b"
    rpm = package_of("pkg:rpm/almalinux/openssl@3.0.7-27.el9?arch=x86_64&epoch=1")
    assert (rpm.ecosystem, rpm.version) == ("AlmaLinux:9", "1:3.0.7-27.el9")
    unknown = package_of("pkg:rpm/fedora/openssl@3.0.7-27.fc40")
    assert unknown.ecosystem is None and "not known" in str(unknown.why_not)
    assert package_of("pkg:deb/debian/curl@7.88.1-10+deb12u5").ecosystem == "Debian:12"


# --- the plugin ---------------------------------------------------------------------------------


def _record(ident: str, ecosystem: str, name: str, **extra: object) -> dict[str, object]:
    modified = (NOW - timedelta(days=1)).isoformat().replace("+00:00", "Z")
    affected = {"package": {"ecosystem": ecosystem, "name": name}}
    affected.update(extra.pop("affected", {}))
    return {"id": ident, "modified": modified, "affected": [affected], **extra}


def _export(records: list[dict[str, object]]) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as archive:
        for record in records:
            archive.writestr(f"{record['id']}.json", json.dumps(record))
    return out.getvalue()


PYPI = [
    _record(
        "PYSEC-2026-1",
        "PyPI",
        "TinyLib",
        aliases=["CVE-2026-0001"],
        severity=[{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
        affected={
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.0.1"}]}]
        },
    ),
    _record(
        "PYSEC-2026-2",
        "PyPI",
        "tinylib",
        affected={"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "2.0"}]}]},
    ),
    _record(
        "GHSA-0000-0000-0001",
        "PyPI",
        "tinylib",
        withdrawn="2026-01-01T00:00:00Z",
        affected={"versions": ["1.0.0"]},
    ),
    _record(
        "OSV-2026-3",
        "PyPI",
        "tinylib",
        affected={"ranges": [{"type": "GIT", "repo": "x", "events": [{"introduced": "a"}]}]},
    ),
]
NPM = [_record("MAL-2026-7", "npm", "left-pad", affected={"versions": ["1.3.0"]})]


def _copy(root: Path) -> str:
    files = {"PyPI/all.zip": _export(PYPI), "npm/all.zip": _export(NPM)}
    write(root, files)
    pins = ", ".join(f"{k}: {hashlib.sha256(v).hexdigest()}" for k, v in files.items())
    return f"plugins:\n  osv:\n    database: {root.as_posix()}\n    maxDbAge: 7d\n    files: {{{pins}}}\n"


def _delivery(root: Path) -> Path:
    lock = package_lock(
        {
            "node_modules/left-pad": {
                "version": "1.3.0",
                "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz",
                "integrity": "sha512-" + "A" * 86 + "==",
            }
        }
    )
    cargo = (
        '[[package]]\nname = "serde"\nversion = "1.0.200"\n'
        'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
        f'checksum = "{"0" * 64}"\n'
    )
    return write(
        root,
        {
            f"wheels/{wheel_name()}": wheel_bytes(),
            "web/package-lock.json": lock,
            "rs/Cargo.lock": cargo,
        },
    )


def test_packages_are_matched_against_the_local_copy(tmp_path: Path) -> None:
    policy = _copy(tmp_path / "osv")
    result = inspect(_delivery(tmp_path / "d"), policy_yaml=policy, plugins=True)
    found = findings_of(result).get("vuln.component.advisory", [])
    fails = {f.attributes["id"]: f for f in found if f.result is Result.FAIL}
    assert set(fails) == {"PYSEC-2026-1", "MAL-2026-7"}  # not the withdrawn one, not 2.0+

    python = fails["PYSEC-2026-1"]
    assert python.severity is Severity.CRITICAL and python.detail["score"] == "9.8"
    assert python.detail["fixedVersions"] == ["1.0.1"] and python.attributes["fixed"] == "true"
    assert python.subject.artifact is not None
    assert python.subject.artifact.path == f"wheels/{wheel_name()}"

    malicious = fails["MAL-2026-7"]  # declared by the lockfile; no tarball crossed
    assert malicious.severity is Severity.CRITICAL
    assert (malicious.attributes["malicious"], malicious.attributes["how"]) == ("true", "declared")
    assert malicious.subject.display == "web#left-pad@1.3.0"

    gaps = [str(f.not_assessed_reason) for f in found if f.result is Result.NOT_ASSESSED]
    assert any("OSV-2026-3" in g for g in gaps)  # commit ranges only: cannot tell
    assert any("no crates.io advisories" in g for g in gaps)  # not in the copy: a gap
    [status] = [s for s in result.assessment.plugins if s.name == "osv"]
    assert status.present and status.pinned and status.data_age_seconds == 86400


def test_a_requirement_with_no_exact_version_is_matched_against_its_range(
    tmp_path: Path,
) -> None:
    """``TinyLib>=0.5`` can install 0.9 (PYSEC-2026-1, fixed in 1.0.1, which is allowed too) and
    2.x (PYSEC-2026-2, never fixed); ``tinylib>=1.0.1,<2`` neither. Both are findings marked
    ``version: range``, never a gap that hides them."""
    policy = _copy(tmp_path / "osv")
    root = write(
        tmp_path / "d",
        {
            "a/requirements.txt": "TinyLib>=0.5  # wide\n",
            "b/requirements.txt": "tinylib>=1.0.1,<2\n",
            "c/requirements.txt": "tinylib @@ nonsense\nTinyLib ~= 1\n",
        },
    )
    result = inspect(root, policy_yaml=policy, plugins=True)
    found = findings_of(result).get("vuln.component.advisory", [])
    wide = {
        f.attributes["id"]: f
        for f in found
        if f.result is Result.FAIL and f.subject.display.startswith("a/")
    }
    assert set(wide) == {"PYSEC-2026-1", "PYSEC-2026-2"}
    one, two = wide["PYSEC-2026-1"], wide["PYSEC-2026-2"]
    assert one.attributes["version"] == "range" and one.detail["allowed"] == ">=0.5"
    assert one.detail["version"] is None and one.attributes["fixedAllowed"] == "true"
    assert two.attributes["fixedAllowed"] == "false"
    assert not [f for f in found if f.result is Result.FAIL and f.subject.display.startswith("b/")]
    gaps = {
        f.subject.display: str(f.not_assessed_reason)
        for f in found
        if f.result is Result.NOT_ASSESSED
    }
    assert (
        "OSV-2026-3" in gaps["a/requirements.txt#tinylib"]
    )  # commit ranges only: still cannot tell
    assert "~= needs two release parts" in gaps["c/requirements.txt#tinylib"]


def test_an_ecosystem_is_covered_only_by_its_own_export(tmp_path: Path) -> None:
    """A PyPI record that also lists an npm package does not make the copy hold npm: matching
    npm packages against it would miss every advisory not cross-listed."""
    cross = _record("GHSA-1111-2222-3333", "PyPI", "other", affected={"versions": ["1"]})
    npm = {"package": {"ecosystem": "npm", "name": "left-pad"}, "versions": ["1.3.0"]}
    cross["affected"] = [*cross["affected"], npm]  # type: ignore[misc]
    write(tmp_path / "osv", {"PyPI/all.zip": _export([*PYPI, cross])})
    policy = f"plugins:\n  osv:\n    database: {(tmp_path / 'osv').as_posix()}\n"
    found = findings_of(inspect(_delivery(tmp_path / "d"), policy_yaml=policy, plugins=True))
    advisory = found.get("vuln.component.advisory", [])
    gaps = [str(f.not_assessed_reason) for f in advisory if f.result is Result.NOT_ASSESSED]
    assert any("holds no npm advisories" in g for g in gaps)
    assert "GHSA-1111-2222-3333" not in {f.attributes.get("id") for f in advisory}


def test_a_root_filesystem_names_the_release_of_its_packages(tmp_path: Path) -> None:
    """dpkg versions rarely name their Debian release (``8.0-1``); the root filesystem's
    os-release does. Seen on python:3.12-slim, whose 246 packages were all recorded gaps."""
    record = _record(
        "DEBIAN-CVE-2026-1",
        "Debian:13",
        "curl",
        affected={
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "8.1-1"}]}]
        },
    )
    files = {"Debian/all.zip": _export([record])}
    write(tmp_path / "osv", files)
    policy = f"plugins:\n  osv:\n    database: {(tmp_path / 'osv').as_posix()}\n"
    status = "Package: curl\nStatus: install ok installed\nArchitecture: amd64\nVersion: 8.0-1\n"
    delivery = write(
        tmp_path / "d",
        {
            "rootfs/etc/os-release": 'ID=debian\nVERSION_ID="13"\n',
            "rootfs/var/lib/dpkg/status": status,
            "other/var/lib/dpkg/status": status,  # no os-release around it: still a gap
        },
    )
    found = findings_of(inspect(delivery, policy_yaml=policy, plugins=True))
    advisory = found.get("vuln.component.advisory", [])
    [hit] = [f for f in advisory if f.result is Result.FAIL]
    assert hit.subject.artifact is not None and hit.subject.artifact.path.startswith("rootfs/")
    assert hit.detail["ecosystem"] == "Debian:13"
    gaps = [f for f in advisory if f.result is Result.NOT_ASSESSED]
    assert [g.subject.artifact.path for g in gaps if g.subject.artifact] == [
        "other/var/lib/dpkg/status"
    ]


def test_without_a_copy_the_gap_is_recorded(tmp_path: Path) -> None:
    result = inspect(_delivery(tmp_path / "d"), plugins=True)
    gaps = [
        f
        for f in findings_of(result).get("vuln.component.advisory", [])
        if f.result is Result.NOT_ASSESSED
    ]
    assert gaps and "plugins.osv" in str(gaps[0].not_assessed_reason)


def test_an_altered_copy_is_refused(tmp_path: Path) -> None:
    policy = _copy(tmp_path / "osv")
    (tmp_path / "osv" / "npm" / "all.zip").write_bytes(_export([]))
    result = inspect(_delivery(tmp_path / "d"), policy_yaml=policy, plugins=True)
    found = findings_of(result)
    assert "plugin.integrity.mismatch" in found
    assert not [f for f in found.get("vuln.component.advisory", []) if f.result is Result.FAIL]


@pytest.mark.parametrize("cut", [1, 22, 64, 200, -30, -1])
def test_a_damaged_export_is_refused_never_raised(tmp_path: Path, cut: int) -> None:
    from superscrubber104.feeds.osv_match import CopyError, read_copy

    export = _export([*PYPI, {"id": "X", "affected": 5}])
    for index, data in enumerate(
        (export[:cut], bytes(b ^ 0x5A for b in export[:cut]) + export[cut:])
    ):
        write(tmp_path / str(index) / "PyPI", {"all.zip": data})
        with pytest.raises(CopyError):
            read_copy(tmp_path / str(index))
    write(tmp_path / "deep" / "PyPI", {"all.zip": _zip_of({"D.json": "[" * 100_000})})
    with pytest.raises(CopyError):
        read_copy(tmp_path / "deep")


def _zip_of(members: dict[str, str]) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, text in members.items():
            archive.writestr(name, text)
    return out.getvalue()


def test_an_unreadable_record_makes_the_copy_unusable(tmp_path: Path) -> None:
    """A partial copy silently misses advisories: one bad member, and nothing is matched."""
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as archive:
        archive.writestr("GOOD.json", json.dumps(NPM[0]))
        archive.writestr("BAD.json", "{not json")
    write(tmp_path / "osv", {"npm/all.zip": out.getvalue()})
    policy = f"plugins:\n  osv:\n    database: {(tmp_path / 'osv').as_posix()}\n"
    result = inspect(_delivery(tmp_path / "d"), policy_yaml=policy, plugins=True)
    [status] = [s for s in result.assessment.plugins if s.name == "osv"]
    assert not status.present and "not valid JSON" in str(status.reason)
