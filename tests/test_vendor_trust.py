"""Vendor trust: OpenPGP, RPM and Debian packages, RPM databases, checksum lists, detached
signatures. Keys and packages are generated in ``tests/vendor_fixtures.py``."""

import hashlib
from pathlib import Path

import pytest

from superscrubber104.core.model import Result, TrustLevel, Verdict
from superscrubber104.formats import openpgp
from superscrubber104.formats.deb import deb_vercmp
from superscrubber104.formats.rpm import compare_evr, rpm_vercmp
from tests.models_helpers import artifact, findings_of, inspect
from tests.software_fixtures import write
from tests.vendor_fixtures import (
    PGPKey,
    RPMSpec,
    deb_bytes,
    rpm_bytes,
    rpmdb_bytes,
    rpmdb_wal_bytes,
)

RSA = PGPKey("rsa")
ED = PGPKey()


def _policy(tmp: Path, *anchors: tuple[str, PGPKey, str]) -> str:
    """anchors: (name, key, scope glob)."""
    tmp.mkdir(parents=True, exist_ok=True)
    lines = ["trust:", "  upstream:"]
    for name, key, scope in anchors:
        data = key.public()
        path = tmp / f"{name}.asc"
        path.write_bytes(data)
        lines += [
            f"    - name: {name}",
            "      type: gpg",
            f"      file: {path.as_posix()}",
            f'      sha256: "{hashlib.sha256(data).hexdigest()}"',
            f'      scope: ["{scope}"]',
        ]
    return "\n".join(lines) + "\n"


# --- OpenPGP ------------------------------------------------------------------------------------


@pytest.mark.parametrize("key", [RSA, ED], ids=["rsa", "ed25519"])
def test_openpgp_detached_and_clearsigned(key: PGPKey) -> None:
    [public] = openpgp.load_keys(key.public())
    assert public.fingerprint == key.fingerprint.hex().upper()
    data = b"some release\n"
    assert openpgp.verify_detached(key.detached(data), data, [public]).valid
    assert openpgp.verify_detached(key.detached(data, armored=False), data, [public]).valid
    tampered = openpgp.verify_detached(key.detached(data), data + b"x", [public])
    assert not tampered.valid and tampered.key is public
    stranger = openpgp.load_keys(PGPKey().public())
    assert openpgp.verify_detached(key.detached(data), data, stranger).key is None

    text = "Origin: Example\n-dash line\ntrailing space   \nlast"
    result, signed = openpgp.verify_clearsigned(key.clearsign(text), [public])
    assert result.valid, result.reason
    assert signed.decode().splitlines()[1] == "-dash line"


def test_openpgp_refuses_weak_hashes() -> None:
    [public] = openpgp.load_keys(ED.public())
    result = openpgp.verify_detached(ED.detached(b"x", hash_algo=2), b"x", [public])
    assert not result.valid and "SHA-1" in result.reason


# --- RPM ----------------------------------------------------------------------------------------


def test_signed_rpm_verified_with_pinned_key(tmp_path: Path) -> None:
    root = write(tmp_path / "d", {"Packages/tinytool.rpm": rpm_bytes(RSA_SPEC, RSA)})
    result = inspect(root, policy_yaml=_policy(tmp_path / "k", ("vendor", RSA, "package.rpm")))
    found = findings_of(result)
    for rule in ("package.digest-mismatch", "package.signature.invalid",
                 "package.signature.untrusted", "package.signature.missing"):  # fmt: skip
        assert rule not in found, found.get(rule)
    [scripts] = found["package.maintainer-scripts"]
    assert scripts.detail["scripts"] == ["postin"]
    package = artifact(result, "Packages/tinytool.rpm")
    [check] = package.verifications
    assert (check.level, check.anchor, check.result) == (
        TrustLevel.SIGNATURE,
        "vendor",
        Result.PASS,
    )
    rpm = package.metadata["rpm"]
    assert (rpm["name"], rpm["evr"], rpm["vendor"]) == ("tinytool", "1:1.2-3.el9", "Example Linux")
    [component] = [c for c in result.analysis.components if c.name == "tinytool"]
    assert component.purl == "pkg:rpm/example/tinytool@1.2-3.el9?arch=x86_64&epoch=1"
    assert component.licenses[0].name == "MIT"


RSA_SPEC = RPMSpec(epoch=1)


def test_rpm_tampering_is_final(tmp_path: Path) -> None:
    good = rpm_bytes(RPMSpec(), RSA)
    header_edit = good.replace(b"Example Linux", b"Example Linus")
    files = {
        "payload.rpm": rpm_bytes(RPMSpec(), RSA, payload=b"something else"),
        "header.rpm": header_edit,
    }
    policy = _policy(tmp_path / "k", ("vendor", RSA, "package.rpm"))
    result = inspect(write(tmp_path / "d", files), policy_yaml=policy)
    found = findings_of(result)
    mismatched = {f.subject.display: f for f in found["package.digest-mismatch"]}
    assert "payload" in str(mismatched["payload.rpm"].detail)
    assert "header" in str(mismatched["header.rpm"].detail)
    [invalid] = found["package.signature.invalid"]
    assert invalid.subject.display == "header.rpm"
    assert result.assessment.summary.verdict is Verdict.REFUSED


def test_rpm_unsigned_untrusted_and_out_of_scope(tmp_path: Path) -> None:
    files = {"unsigned.rpm": rpm_bytes(RPMSpec(), None), "other.rpm": rpm_bytes(RPMSpec(), ED)}
    # The ED key is pinned, but only for apt repositories: it may not vouch for an RPM.
    policy = _policy(tmp_path / "k", ("vendor", RSA, "package.rpm"), ("archive", ED, "repo.apt"))
    result = inspect(write(tmp_path / "d", files), policy_yaml=policy)
    found = findings_of(result)
    [missing] = found["package.signature.missing"]
    assert missing.subject.display == "unsigned.rpm"
    [untrusted] = found["package.signature.untrusted"]
    assert untrusted.subject.display == "other.rpm"
    assert "package.signature.invalid" not in found
    assert not artifact(result, "other.rpm").verifications


def test_rpm_database_lists_installed_packages(tmp_path: Path) -> None:
    db = rpmdb_bytes([RPMSpec(), RPMSpec(name="bash", version="5.1.8", release="9.el9")], tmp_path)
    result = inspect(write(tmp_path / "d", {"rootfs/var/lib/rpm/rpmdb.sqlite": db}))
    rpmdb = artifact(result, "rootfs/var/lib/rpm/rpmdb.sqlite")
    assert rpmdb.kind == "os.rpmdb"
    assert rpmdb.metadata["osPackages"] == {"packages": 2, "unreadable": 0}
    purls = sorted(c.purl or "" for c in result.analysis.components)
    assert purls == [
        "pkg:rpm/example/bash@5.1.8-9.el9?arch=x86_64",
        "pkg:rpm/example/tinytool@1.2-3.el9?arch=x86_64",
    ]


def test_an_rpm_database_in_wal_mode_is_read_with_its_log(tmp_path: Path) -> None:
    """rpm keeps rpmdb.sqlite in WAL mode, which an in-memory copy cannot open: seen on a real
    image (minio's, AlmaLinux-based), whose 20 packages were "not assessed". A log that still
    holds transactions is applied, at the top level and inside an image's archive alike."""
    import io
    import tarfile

    db, wal = rpmdb_wal_bytes(
        [RPMSpec()], [RPMSpec(name="bash", version="5.1.8", release="9.el9")], tmp_path
    )
    assert db[18:20] == b"\x02\x02" and wal  # WAL mode, and the log holds bash
    layer = io.BytesIO()
    with tarfile.open(fileobj=layer, mode="w") as archive:
        for name, data in (("var/lib/rpm/rpmdb.sqlite", db), ("var/lib/rpm/rpmdb.sqlite-wal", wal)):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    files: dict[str, bytes | str] = {
        "empty/var/lib/rpm/rpmdb.sqlite": db,  # checkpointed: the log is empty
        "empty/var/lib/rpm/rpmdb.sqlite-wal": b"",
        "logged/var/lib/rpm/rpmdb.sqlite": db,
        "logged/var/lib/rpm/rpmdb.sqlite-wal": wal,
        "layer.tar": layer.getvalue(),
    }
    result = inspect(write(tmp_path / "d", files))
    expected = {"empty/": 1, "logged/": 2, "layer.tar!/": 2}
    for prefix, count in expected.items():
        path = f"{prefix}var/lib/rpm/rpmdb.sqlite"
        found = next(a for a in result.analysis.artifacts if a.ref.display == path)
        assert found.metadata["osPackages"] == {"packages": count, "unreadable": 0}, path
    assert not [
        f
        for fs in findings_of(result).values()
        for f in fs
        if f.result is Result.NOT_ASSESSED and "RPM database" in str(f.not_assessed_reason)
    ]


# --- Debian -------------------------------------------------------------------------------------


def test_deb_identity_and_maintainer_scripts(tmp_path: Path) -> None:
    files = {
        "pool/hello_2.10-3_amd64.deb": deb_bytes(),
        "pool/quiet_1.0_all.deb": deb_bytes("quiet", "1.0", "all", scripts={}),
        "pool/broken_0.1-1_amd64.deb": deb_bytes(control=False),
    }
    result = inspect(write(tmp_path / "d", files))
    found = findings_of(result)
    [scripts] = [f for f in found["package.maintainer-scripts"] if f.result is Result.FAIL]
    assert scripts.subject.display == "pool/hello_2.10-3_amd64.deb"
    assert scripts.detail["scripts"] == ["postinst"]
    deb = artifact(result, "pool/hello_2.10-3_amd64.deb").metadata["deb"]
    assert deb["Depends"] == "libc6 (>= 2.34)"
    # Unreadable control archive: identity from the file name, scripts not assessed.
    broken = artifact(result, "pool/broken_0.1-1_amd64.deb").metadata["deb"]
    assert (broken["name"], broken["version"]) == ("broken", "0.1-1")
    not_assessed = [
        f
        for f in result.assessment.findings
        if f.rule == "package.maintainer-scripts" and f.result is Result.NOT_ASSESSED
    ]
    assert [f.subject.display for f in not_assessed] == ["pool/broken_0.1-1_amd64.deb"]
    purls = sorted(c.purl or "" for c in result.analysis.components)
    assert "pkg:deb/debian/hello@2.10-3?arch=amd64" in purls
    assert "pkg:deb/debian/broken@0.1-1?arch=amd64" in purls


# --- checksum lists and detached signatures -----------------------------------------------------


def test_signed_checksum_list(tmp_path: Path) -> None:
    iso = b"an installer image"
    driver = b"a driver"
    sums = (
        f"{hashlib.sha256(iso).hexdigest()}  installer.iso\n"
        f"{hashlib.sha256(b'not the driver').hexdigest()} *driver.run\n"
        f"{hashlib.sha256(b'absent').hexdigest()}  not-shipped.iso\n"
    ).encode()
    files = {
        "media/installer.iso": iso,
        "media/driver.run": driver,
        "media/SHA256SUMS": sums,
        "media/SHA256SUMS.gpg": ED.detached(sums, armored=False),
    }
    policy = _policy(tmp_path / "k", ("publisher", ED, "file.*"))
    result = inspect(write(tmp_path / "d", files), policy_yaml=policy)
    found = findings_of(result)
    [mismatch] = found["upstream.checksum-mismatch"]
    assert mismatch.subject.display == "media/driver.run"
    assert mismatch.detail["list"] == "SHA256SUMS"
    assert result.assessment.summary.verdict is Verdict.REFUSED
    [check] = artifact(result, "media/installer.iso").verifications
    assert (check.level, check.anchor) == (TrustLevel.SIGNATURE, "publisher")
    summary = artifact(result, "media/SHA256SUMS").metadata["checksumList"]
    assert summary == {"listed": 3, "checked": 2, "signed": True, "signaturePresent": True}
    assert artifact(result, "media/SHA256SUMS.gpg").kind != "upstream.signature"


def test_clearsigned_bsd_list_and_unpinned_signer(tmp_path: Path) -> None:
    image = b"a cloud image"
    text = f"# Example-Cloud\nSHA256 (cloud.qcow2) = {hashlib.sha256(image).hexdigest()}\n"
    files = {"a/cloud.qcow2": image, "a/Example-CHECKSUM": ED.clearsign(text)}
    files |= {"b/cloud.qcow2": image, "b/Example-CHECKSUM": RSA.clearsign(text)}
    policy = _policy(tmp_path / "k", ("publisher", ED, "file.checksums"))
    result = inspect(write(tmp_path / "d", files), policy_yaml=policy)
    [signed] = artifact(result, "a/cloud.qcow2").verifications
    assert signed.level is TrustLevel.SIGNATURE
    # Signed by a key nobody pinned: the list still counts as a checksum that travelled along.
    [listed] = artifact(result, "b/cloud.qcow2").verifications
    assert (listed.level, listed.anchor) == (TrustLevel.CHECKSUM, "Example-CHECKSUM")
    [untrusted] = findings_of(result)["upstream.signature.untrusted"]
    assert untrusted.subject.display == "b/Example-CHECKSUM"


def test_detached_signatures(tmp_path: Path) -> None:
    tool = b"#!/bin/sh\necho tool\n"
    files = {
        "good/tool.sh": tool,
        "good/tool.sh.asc": ED.detached(tool),
        "bad/tool.sh": tool + b"rm -rf /\n",
        "bad/tool.sh.asc": ED.detached(tool),
        "stranger/tool.sh": tool,
        "stranger/tool.sh.sig": RSA.detached(tool, armored=False),
    }
    policy = _policy(tmp_path / "k", ("publisher", ED, "file.signed"))
    result = inspect(write(tmp_path / "d", files), policy_yaml=policy)
    [check] = artifact(result, "good/tool.sh").verifications
    assert (check.level, check.anchor) == (TrustLevel.SIGNATURE, "publisher")
    found = findings_of(result)
    [invalid] = found["upstream.signature.invalid"]
    assert invalid.subject.display == "bad/tool.sh.asc"
    [untrusted] = found["upstream.signature.untrusted"]
    assert untrusted.subject.display == "stranger/tool.sh.sig"
    assert result.assessment.summary.verdict is Verdict.REFUSED


# --- version ordering ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("a", "b", "expected"),
    [
        ("1.0", "1.0", 0),
        ("1.0", "1.0.1", -1),
        ("1.0~rc1", "1.0", -1),
        ("1.0a", "1.0", 1),
        ("1.10", "1.9", 1),
        ("2.0^20240101", "2.0", 1),
        ("1.01", "1.1", 0),
    ],
)
def test_rpm_vercmp(a: str, b: str, expected: int) -> None:
    assert rpm_vercmp(a, b) == expected
    assert rpm_vercmp(b, a) == -expected


def test_compare_evr_epoch_wins() -> None:
    assert compare_evr("1:1.0-1", "2.0-1") == 1
    assert compare_evr("1.0-2.el9", "1.0-10.el9") == -1


@pytest.mark.parametrize(
    ("a", "b", "expected"),
    [
        ("1.0", "1.0", 0),
        ("1.0~rc1", "1.0", -1),
        ("1.0-1ubuntu1", "1.0-1", 1),
        ("1:0.9", "2.0", 1),
        ("2.10-3build1", "2.10-3", 1),
        ("1.0+dfsg-1", "1.0-1", 1),
    ],
)
def test_deb_vercmp(a: str, b: str, expected: int) -> None:
    assert deb_vercmp(a, b) == expected
    assert deb_vercmp(b, a) == -expected


# --- what a signature covers, and what cannot be read -------------------------------------------


def _not_assessed(result, rule: str) -> dict[str, str]:  # type: ignore[no-untyped-def]
    return {
        f.subject.display: f.not_assessed_reason or ""
        for f in result.assessment.findings
        if f.rule == rule and f.result is Result.NOT_ASSESSED
    }


def test_rpm_header_signature_alone_does_not_cover_the_payload(tmp_path: Path) -> None:
    """Older packages record no payload digest in the header: a header signature then says
    nothing about the payload, and must not earn the file signature-level trust."""
    old = RPMSpec(name="old", payload_digest=False)
    files: dict[str, bytes | str] = {
        "header-only.rpm": rpm_bytes(old, RSA),
        "both.rpm": rpm_bytes(old, RSA, package_signature=True),
        "legacy.rpm": rpm_bytes(old, RSA, header_tag=None, package_signature=True),
        "swapped.rpm": rpm_bytes(old, RSA, header_tag=None, package_signature=True, payload=b"x"),
        "eddsa.rpm": rpm_bytes(RPMSpec(name="modern"), ED, header_tag=267),
    }
    policy = _policy(tmp_path / "k", ("vendor", RSA, "package.rpm"), ("other", ED, "package.rpm"))
    result = inspect(write(tmp_path / "d", files), policy_yaml=policy)
    assert not artifact(result, "header-only.rpm").verifications
    assert (
        "does not cover the payload"
        in _not_assessed(result, "package.digest-mismatch")["header-only.rpm"]
    )
    assert artifact(result, "header-only.rpm").metadata["rpm"]["signatureCoversPayload"] is False
    for name in ("both.rpm", "legacy.rpm"):  # the signature over header and payload covers it
        [check] = artifact(result, name).verifications
        assert (check.level, check.anchor) == (TrustLevel.SIGNATURE, "vendor")
    [invalid] = findings_of(result)["package.signature.invalid"]
    assert invalid.subject.display == "swapped.rpm"
    [eddsa] = artifact(result, "eddsa.rpm").verifications  # tag 267: ECDSA and EdDSA signatures
    assert eddsa.anchor == "other"
    assert "package.signature.missing" not in findings_of(result)


def test_unreadable_rpm_is_not_assessed_rather_than_refused(tmp_path: Path) -> None:
    damaged = rpm_bytes(RPMSpec(), RSA)[:150]
    result = inspect(write(tmp_path / "d", {"cut.rpm": damaged}))
    assert "could not be read" in _not_assessed(result, "package.digest-mismatch")["cut.rpm"]
    failed = [
        f
        for f in result.assessment.findings
        if f.result is Result.FAIL and f.rule.startswith("package.")
    ]
    assert not failed
    assert result.assessment.summary.verdict is not Verdict.REFUSED


def test_sidecar_checksums_for_any_file(tmp_path: Path) -> None:
    image, tool = b"an image", b"a tool"
    files: dict[str, bytes | str] = {
        "a/disk.img": image,
        "a/disk.img.sha256": hashlib.sha256(image).hexdigest() + "\n",  # a hash alone
        "a/tool.bin": tool,
        "a/tool.bin.sha1": f"{hashlib.sha1(b'other').hexdigest()}  tool.bin\n",  # noqa: S324
        "b/old.iso": image,
        "b/old.iso.md5": hashlib.md5(image).hexdigest(),  # noqa: S324
        "b/MD5SUMS": f"{hashlib.md5(b'not it').hexdigest()}  old.iso\n",  # noqa: S324
        "c/notes.sha256": "these are just notes about sha256\n",
    }
    result = inspect(write(tmp_path / "d", files))
    [check] = artifact(result, "a/disk.img").verifications
    assert (check.type, check.level, check.anchor) == (
        "checksum-list",
        TrustLevel.CHECKSUM,
        "disk.img.sha256",
    )
    mismatches = sorted(
        (f.subject.display, f.detail["list"])
        for f in findings_of(result)["upstream.checksum-mismatch"]
    )
    assert mismatches == [("a/tool.bin", "tool.bin.sha1"), ("b/old.iso", "MD5SUMS")]
    # MD5 can show a difference; a match earns nothing.
    assert not artifact(result, "b/old.iso").verifications
    assert artifact(result, "c/notes.sha256").kind != "upstream.checksum-list"


def test_unreadable_and_multiple_signatures(tmp_path: Path) -> None:
    sums = f"{hashlib.sha256(b'data').hexdigest()}  data.bin\n".encode()
    files: dict[str, bytes | str] = {
        # two signatures, the pinned key's second: the publisher rotated keys
        "two/data.bin": b"data",
        "two/SHA256SUMS": sums,
        "two/SHA256SUMS.asc": RSA.detached(sums) + ED.detached(sums),
        # a signature file that is damaged: said, not passed over
        "cut/data.bin": b"data",
        "cut/SHA256SUMS": sums,
        "cut/SHA256SUMS.gpg": ED.detached(sums, armored=False)[:20],
        "cut/tool.sh": b"tool",
        "cut/tool.sh.asc": ED.detached(b"tool").replace(b"END PGP", b"END XXX"),
    }
    policy = _policy(tmp_path / "k", ("publisher", ED, "file.*"))
    result = inspect(write(tmp_path / "d", files), policy_yaml=policy)
    [check] = artifact(result, "two/data.bin").verifications
    assert (check.level, check.anchor) == (TrustLevel.SIGNATURE, "publisher")
    untrusted = {
        f.subject.display: f.detail["reason"]
        for f in findings_of(result)["upstream.signature.untrusted"]
    }
    assert "cannot be read" in untrusted["cut/SHA256SUMS"]
    [listed] = artifact(result, "cut/data.bin").verifications
    assert (
        listed.level is TrustLevel.CHECKSUM
    )  # the list still matched; its signature did not count
    assert "upstream.signature.invalid" not in findings_of(result)


def _packed(files: dict[str, bytes], how: str) -> tuple[str, bytes]:
    """``files`` in an archive: a tar, a tar.gz, a zip, or a zip inside a tar."""
    import gzip
    import io
    import zipfile

    from tests.zarf_fixtures import tar

    def zipped(members: dict[str, bytes]) -> bytes:
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w") as archive:
            for name, data in members.items():
                archive.writestr(name, data)
        return out.getvalue()

    if how == "tar":
        return "drop.tar", tar(files)
    if how == "tar.gz":
        return "drop.tar.gz", gzip.compress(tar(files), mtime=0)
    if how == "zip":
        return "drop.zip", zipped(files)
    return "drop.tar", tar({"inner/drop.zip": zipped(files)})


def _by_suffix(result: object, suffix: str) -> object:
    analysis = result.analysis  # type: ignore[attr-defined]
    [found] = [a for a in analysis.artifacts if a.ref.display.endswith(suffix)]
    return found


@pytest.mark.parametrize("how", ["tar", "tar.gz", "zip", "zip-in-tar"])
def test_lists_and_signatures_inside_archives_are_checked(tmp_path: Path, how: str) -> None:
    iso, driver, tool = b"an installer image", b"a driver", b"#!/bin/sh\necho tool\n"
    sums = (
        f"{hashlib.sha256(iso).hexdigest()}  installer.iso\n"
        f"{hashlib.sha256(b'not the driver').hexdigest()} *driver.run\n"
        f"{hashlib.sha256(b'absent').hexdigest()}  not-shipped.iso\n"
        f"{hashlib.sha256(b'outside').hexdigest()}  ../outside.bin\n"
    ).encode()
    files = {
        "media/installer.iso": iso,
        "media/driver.run": driver,
        "media/SHA256SUMS": sums,
        "media/SHA256SUMS.gpg": ED.detached(sums, armored=False),
        "tools/tool.sh": tool,
        "tools/tool.sh.asc": ED.detached(tool),
        "tools/bad.sh": tool + b"rm -rf /\n",
        "tools/bad.sh.asc": ED.detached(tool),
    }
    name, data = _packed(files, how)
    policy = _policy(tmp_path / "k", ("publisher", ED, "file.*"))
    result = inspect(
        write(tmp_path / "d", {name: data, "outside.bin": b"outside"}), policy_yaml=policy
    )
    found = findings_of(result)
    [mismatch] = found["upstream.checksum-mismatch"]
    assert mismatch.result is Result.FAIL
    assert mismatch.subject.display.endswith("!/media/driver.run")
    [invalid] = found["upstream.signature.invalid"]
    assert invalid.subject.display.endswith("!/tools/bad.sh.asc")
    assert result.assessment.summary.verdict is Verdict.REFUSED
    [check] = _by_suffix(result, "!/media/installer.iso").verifications  # type: ignore[attr-defined]
    assert (check.level, check.anchor) == (TrustLevel.SIGNATURE, "publisher")
    [signed] = _by_suffix(result, "!/tools/tool.sh").verifications  # type: ignore[attr-defined]
    assert signed.level is TrustLevel.SIGNATURE
    summary = _by_suffix(result, "!/media/SHA256SUMS").metadata["checksumList"]  # type: ignore[attr-defined]
    # Nothing outside the archive is reached: the list's ../outside.bin is not looked up.
    assert summary == {"listed": 4, "checked": 2, "signed": True, "signaturePresent": True}
    assert artifact(result, "outside.bin").verifications == ()


def test_a_member_named_twice_cannot_be_compared(tmp_path: Path) -> None:
    import io
    import tarfile

    good = b"good"
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as archive:
        entries = [
            ("SHA256SUMS", f"{hashlib.sha256(good).hexdigest()}  a.bin\n".encode()),
            ("a.bin", good),
            ("a.bin", b"evil"),  # the copy extraction would keep
        ]
        for member, data in entries:
            info = tarfile.TarInfo(member)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    found = findings_of(inspect(write(tmp_path / "d", {"drop.tar": out.getvalue()})))
    # Extraction keeps the last copy, the walk names the first plainly: neither is "the" file.
    [gap] = found["upstream.checksum-mismatch"]
    assert gap.result is Result.NOT_ASSESSED and "more than once" in str(gap.not_assessed_reason)
    assert found["archive.member.duplicate"]  # and the duplicate itself is reported


def test_binaries_named_like_checksum_lists_are_not_lists(tmp_path: Path) -> None:
    elf = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 56
    result = inspect(write(tmp_path / "d", {"usr/bin/sha256sum": elf, "usr/bin/md5sum": elf}))
    for path in ("usr/bin/sha256sum", "usr/bin/md5sum"):
        assert "upstream.checksum-list" not in artifact(result, path).kinds
    assert not _not_assessed(result, "upstream.checksum-mismatch")


def test_older_version_of_a_package_in_the_same_delivery(tmp_path: Path) -> None:
    files: dict[str, bytes | str] = {
        "p/tool-1.0.rpm": rpm_bytes(RPMSpec(name="tool", version="1.0", release="1.el9")),
        "p/tool-1.10.rpm": rpm_bytes(RPMSpec(name="tool", version="1.10", release="1.el9")),
        "p/tool-1.9.rpm": rpm_bytes(RPMSpec(name="tool", version="1.9", release="1.el9")),
        "p/tool-arm.rpm": rpm_bytes(
            RPMSpec(name="tool", version="1.0", release="1.el9", arch="aarch64")
        ),
        "p/hello_2.10-3_amd64.deb": deb_bytes("hello", "2.10-3"),
        "p/hello_2.9-1_amd64.deb": deb_bytes("hello", "2.9-1"),
    }
    result = inspect(write(tmp_path / "d", files))
    superseded = {
        f.subject.display: f.detail["newer"] for f in findings_of(result)["package.superseded"]
    }
    assert superseded == {
        "p/tool-1.0.rpm": "1.10-1.el9",  # 1.10 is newer than 1.9: versions, not strings
        "p/tool-1.9.rpm": "1.10-1.el9",
        "p/hello_2.9-1_amd64.deb": "2.10-3",
    }  # the aarch64 build is another package, not an older one


def test_a_signature_that_cannot_be_read_beside_a_good_one_is_a_gap(tmp_path: Path) -> None:
    """A version 6 signature beside a readable version 4 one was skipped without a word: the
    readable one still decides, and the unread one is recorded as not assessed."""
    from tests.vendor_fixtures import armor, packet

    tool = b"#!/bin/sh\necho tool\n"
    readable = ED.sign(tool)
    unread = packet(2, bytes([6, 0, 22, 8]) + b"\0" * 40)  # a version this reader does not know
    files = {"pub/tool.sh": tool, "pub/tool.sh.asc": armor("SIGNATURE", readable + unread)}
    policy = _policy(tmp_path / "k", ("publisher", ED, "file.signed"))
    result = inspect(write(tmp_path / "d", files), policy_yaml=policy)
    [check] = artifact(result, "pub/tool.sh").verifications
    assert check.level is TrustLevel.SIGNATURE  # the readable signature still verifies
    gaps = [
        f
        for f in result.assessment.findings
        if f.rule.startswith("upstream.signature.")
        and f.result.value == "not-assessed"
        and f.subject.display == "pub/tool.sh.asc"
    ]
    assert gaps and "could not be read" in str(gaps[0].not_assessed_reason)


def test_a_pinned_file_swapped_after_the_policy_is_read_changes_nothing(tmp_path: Path) -> None:
    # The policy checked these files against their pins; the run must use exactly those bytes,
    # not whatever is on disk later (a key file swapped for another vendor's, an allowlist grown).
    from types import SimpleNamespace

    from cryptography.hazmat.primitives.serialization import Encoding

    from superscrubber104.checks.allowlists import _entries
    from superscrubber104.model_inspect import inspect_paths
    from superscrubber104.trust import x509_certificates
    from tests.cms_fixtures import certificate
    from tests.helpers import NOW
    from tests.models_helpers import make_policy

    _, cert = certificate("Example Publisher CA")
    pem = cert.public_bytes(Encoding.PEM)
    keys = tmp_path / "k"
    yaml = _policy(keys, ("publisher", ED, "file.signed"))
    (keys / "ca.pem").write_bytes(pem)
    allow = b"tinylib==1.0.0\n"
    (keys / "allow.txt").write_bytes(allow)
    yaml += (
        f"    - name: ca\n      type: x509\n      file: {(keys / 'ca.pem').as_posix()}\n"
        f'      sha256: "{hashlib.sha256(pem).hexdigest()}"\n      scope: ["package.jar"]\n'
        "allowlists:\n  python:\n    mode: enforce\n"
        f"    file: {(keys / 'allow.txt').as_posix()}\n"
        f'    sha256: "{hashlib.sha256(allow).hexdigest()}"\n'
    )
    policy = make_policy(tmp_path / "p", yaml)
    (keys / "publisher.asc").write_bytes(RSA.public())
    (keys / "ca.pem").unlink()
    (keys / "allow.txt").write_bytes(b"tinylib==1.0.0\nanything\n")

    ctx = SimpleNamespace(policy=policy, now=NOW)
    assert [c for _, c in x509_certificates(ctx, "package.jar")] == [cert]  # type: ignore[arg-type]
    assert _entries(ctx, "python") == (["tinylib==1.0.0"], policy.allowlists["python"].mode)  # type: ignore[arg-type]

    tool = b"#!/bin/sh\necho tool\n"
    files = {
        "pinned/tool.sh": tool,
        "pinned/tool.sh.asc": ED.detached(tool),
        "swapped/tool.sh": tool,
        "swapped/tool.sh.asc": RSA.detached(tool),
    }
    result = inspect_paths(
        [write(tmp_path / "d", files)], policy=policy, now=NOW, run_plugins=False
    )
    [check] = artifact(result, "pinned/tool.sh").verifications
    assert check.anchor == "publisher"
    [untrusted] = findings_of(result)["upstream.signature.untrusted"]
    assert untrusted.subject.display == "swapped/tool.sh.asc"
