"""RFC 3161 timestamps and PKCS #9 countersignatures in CMS, and VS Code Marketplace signatures.

The readers were checked on real files too: a nuget.org package (Humanizer.Core 2.14.1) whose
author signature carries a DigiCert timestamp and a NuGet.org repository countersignature (both
verify), and a Marketplace extension (redhat.vscode-yaml 1.15.0) signed by Microsoft, whose
signer sent its signed attributes unsorted (the reader re-sorts them, as DER requires).
"""

import base64
import hashlib
import io
import json
import zipfile
from datetime import UTC, datetime
from pathlib import Path

from cryptography.hazmat.primitives import serialization

from superscrubber104.core.model import Result, TrustLevel
from superscrubber104.formats import cms
from tests.cms_fixtures import (
    COUNTERSIGNATURE,
    TIMESTAMP,
    certificate,
    countersignature,
    sign,
    timestamp_token,
    with_unsigned,
)
from tests.models_helpers import artifact, findings_of, inspect
from tests.software_fixtures import write

AUTHOR = certificate("Author")
TSA = certificate("Time Stamping Authority")
REPOSITORY = certificate("Repository")
WHEN = datetime(2026, 6, 1, tzinfo=UTC)


def _author_signed(content: bytes, *, stamp: bool = True, counter: bool = False) -> bytes:
    signed = sign(content, AUTHOR, detached=False)
    signature = cms.parse(signed).signers[0].signature
    attributes = []
    if stamp:
        attributes.append((TIMESTAMP, timestamp_token(signature, TSA, WHEN)))
    if counter:
        attributes.append((COUNTERSIGNATURE, countersignature(signature, REPOSITORY)))
    extra = [REPOSITORY[1]] if counter else []
    return with_unsigned(signed, attributes, extra)


def test_a_trusted_timestamp_gives_the_time_validity_is_checked_at() -> None:
    data = _author_signed(b"content")
    result = cms.verify(data, None, [("author", AUTHOR[1])], [("tsa", TSA[1])])
    assert result.valid
    assert result.details["timestamp"]["time"] == WHEN.isoformat()
    assert "validity" not in result.details


def test_an_untrusted_timestamp_is_reported_not_used() -> None:
    data = _author_signed(b"content")
    _, other = certificate("Other TSA")
    result = cms.verify(data, None, [("author", AUTHOR[1])], [("other", other)])
    assert result.valid  # the signature itself holds
    assert "timestamp" not in result.details
    assert "not reach a pinned" in result.details["timestampProblem"]


def test_a_timestamp_over_another_signature_does_not_count() -> None:
    signed = sign(b"content", AUTHOR, detached=False)
    stray = timestamp_token(b"some other signature value", TSA, WHEN)
    data = with_unsigned(signed, [(TIMESTAMP, stray)], [])
    result = cms.verify(data, None, [("author", AUTHOR[1])], [("tsa", TSA[1])])
    assert "not over this signature" in result.details["timestampProblem"]


def test_a_countersignature_is_verified_over_the_signature_it_countersigns() -> None:
    data = _author_signed(b"content", counter=True)
    [counter] = cms.countersignatures(data, [("repository", REPOSITORY[1])])
    assert counter.valid and counter.anchor == "repository"
    [unpinned] = cms.countersignatures(data, [])
    assert unpinned.signature_valid and not unpinned.valid


# --- NuGet: the repository countersignature ------------------------------------------------------


def _package(counter: bool) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_STORED) as package:
        package.writestr(
            "Example.Lib.nuspec",
            '<?xml version="1.0"?><package><metadata><id>Example.Lib</id>'
            "<version>1.0.0</version></metadata></package>",
        )
    unsigned = out.getvalue()
    digest = base64.b64encode(hashlib.sha256(unsigned).digest()).decode()
    content = f"Version:1\n\n2.16.840.1.101.3.4.2.1-Hash:{digest}\n\n".encode()
    buffer = io.BytesIO(unsigned)
    with zipfile.ZipFile(buffer, "a", zipfile.ZIP_STORED) as package:
        package.writestr(".signature.p7s", _author_signed(content, counter=counter))
    return buffer.getvalue()


def _pins(tmp: Path, pins: dict[str, object]) -> str:
    tmp.mkdir(parents=True, exist_ok=True)
    lines = ["trust:", "  upstream:"]
    for index, (scope, cert) in enumerate(pins.items()):
        pem = cert.public_bytes(serialization.Encoding.PEM)  # type: ignore[attr-defined]
        (tmp / f"{index}.pem").write_bytes(pem)
        lines += [
            f"    - name: {scope}",
            "      type: x509",
            f"      file: {(tmp / f'{index}.pem').as_posix()}",
            f'      sha256: "{hashlib.sha256(pem).hexdigest()}"',
            f'      scope: ["{scope}"]',
        ]
    return "\n".join(lines) + "\n"


def test_nuget_repository_countersignature_and_timestamp(tmp_path: Path) -> None:
    pins = {
        "package.nuget": AUTHOR[1],
        "package.nuget.repository": REPOSITORY[1],
        "timestamp": TSA[1],
    }
    files = {"pkgs/example.lib.1.0.0.nupkg": _package(counter=True)}
    result = inspect(write(tmp_path / "d", files), policy_yaml=_pins(tmp_path / "k", pins))
    kinds = {v.type for v in artifact(result, "pkgs/example.lib.1.0.0.nupkg").verifications}
    assert {"nuget-signature", "nuget-repository-signature"} <= kinds
    assert not [
        f
        for f in result.assessment.findings
        if f.rule.startswith("package.signature") and f.result is not Result.PASS
    ]


def test_no_repository_pin_is_a_gap_not_a_pass(tmp_path: Path) -> None:
    pins = {"package.nuget": AUTHOR[1], "timestamp": TSA[1]}
    files = {"pkgs/example.lib.1.0.0.nupkg": _package(counter=True)}
    result = inspect(write(tmp_path / "d", files), policy_yaml=_pins(tmp_path / "k", pins))
    gaps = [
        str(f.not_assessed_reason)
        for f in result.assessment.findings
        if f.rule == "package.signature.untrusted" and f.result is Result.NOT_ASSESSED
    ]
    assert any("package.nuget.repository" in g for g in gaps)


def test_no_trusted_time_is_a_recorded_gap(tmp_path: Path) -> None:
    pins = {"package.nuget": AUTHOR[1]}  # no timestamp authority pinned
    files = {"pkgs/example.lib.1.0.0.nupkg": _package(counter=False)}
    result = inspect(write(tmp_path / "d", files), policy_yaml=_pins(tmp_path / "k", pins))
    gaps = [
        str(f.not_assessed_reason)
        for f in result.assessment.findings
        if f.rule == "package.signature.untrusted" and f.result is Result.NOT_ASSESSED
    ]
    assert any("timestamp was not verified" in g for g in gaps)


# --- VS Code Marketplace signatures -------------------------------------------------------------


def _vsix_and_sigzip(
    *,
    alter: bool = False,
    drop: tuple[str, ...] = (),
    unlisted: dict[str, bytes] | None = None,
    package_as: object = None,
) -> tuple[bytes, bytes]:
    """A .vsix and its .sigzip. ``drop``: package fields the manifest leaves out (``size``,
    ``digests``); ``unlisted``: entries in the package the manifest does not list;
    ``package_as``: a malformed ``package`` value for the manifest."""
    out = io.BytesIO()
    entries = {"extension.vsixmanifest": b"<PackageManifest/>", "extension/package.json": b"{}"}
    with zipfile.ZipFile(out, "w") as vsix:
        for name, data in {**entries, **(unlisted or {})}.items():
            vsix.writestr(name, data)
    package = out.getvalue()
    fields = {
        "size": len(package),
        "digests": {"sha256": base64.b64encode(hashlib.sha256(package).digest()).decode()},
    }
    manifest = json.dumps(
        {
            "package": {k: v for k, v in fields.items() if k not in drop}
            if package_as is None
            else package_as,
            "entries": {
                base64.b64encode(n.encode()).decode(): {
                    "size": len(d),
                    "digests": {"sha256": base64.b64encode(hashlib.sha256(d).digest()).decode()},
                }
                for n, d in entries.items()
            },
        }
    ).encode()
    sig = io.BytesIO()
    with zipfile.ZipFile(sig, "w") as sigzip:
        sigzip.writestr(".signature.manifest", manifest)
        sigzip.writestr(".signature.p7s", sign(manifest, AUTHOR, detached=True))
    if alter:
        changed = io.BytesIO()
        with zipfile.ZipFile(io.BytesIO(package)) as a, zipfile.ZipFile(changed, "w") as b:
            for info in a.infolist():
                data = a.read(info)
                b.writestr(info, data + b" " if info.filename.endswith(".json") else data)
        package = changed.getvalue()
    return package, sig.getvalue()


def test_a_marketplace_signature_verifies(tmp_path: Path) -> None:
    vsix, sigzip = _vsix_and_sigzip()
    files = {"ext/pub.ext-1.0.0.vsix": vsix, "ext/pub.ext-1.0.0.sigzip": sigzip}
    result = inspect(
        write(tmp_path / "d", files), policy_yaml=_pins(tmp_path / "k", {"ide.vsix": AUTHOR[1]})
    )
    [check] = artifact(result, "ext/pub.ext-1.0.0.vsix").verifications
    assert (check.type, check.level) == ("vsix-signature", TrustLevel.SIGNATURE)


def test_an_altered_extension_and_a_missing_signature(tmp_path: Path) -> None:
    vsix, sigzip = _vsix_and_sigzip(alter=True)
    files = {
        "a/pub.ext-1.0.0.vsix": vsix,
        "a/pub.ext-1.0.0.sigzip": sigzip,
        "b/pub.other-1.0.0.vsix": _vsix_and_sigzip()[0],  # no .sigzip beside it
    }
    found = findings_of(
        inspect(
            write(tmp_path / "d", files), policy_yaml=_pins(tmp_path / "k", {"ide.vsix": AUTHOR[1]})
        )
    )
    [invalid] = found["package.signature.invalid"]
    assert invalid.subject.display == "a/pub.ext-1.0.0.vsix"
    [missing] = found["package.signature.missing"]
    assert missing.subject.display == "b/pub.other-1.0.0.vsix"


def test_extensions_inside_an_archive_are_verified_with_the_sigzip_beside_them(
    tmp_path: Path,
) -> None:
    good, good_sig = _vsix_and_sigzip()
    altered, altered_sig = _vsix_and_sigzip(alter=True)
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as bundle:
        bundle.writestr("ext/pub.ext-1.0.0.vsix", good)
        bundle.writestr("ext/pub.ext-1.0.0.sigzip", good_sig)
        bundle.writestr("bad/pub.ext-1.0.0.vsix", altered)
        bundle.writestr("bad/pub.ext-1.0.0.sigzip", altered_sig)
        bundle.writestr("none/pub.other-1.0.0.vsix", good)
    result = inspect(
        write(tmp_path / "d", {"extensions.zip": out.getvalue()}),
        policy_yaml=_pins(tmp_path / "k", {"ide.vsix": AUTHOR[1]}),
    )
    [check] = artifact(result, "extensions.zip!/ext/pub.ext-1.0.0.vsix").verifications
    assert (check.type, check.level) == ("vsix-signature", TrustLevel.SIGNATURE)
    found = findings_of(result)
    [invalid] = found["package.signature.invalid"]
    assert invalid.subject.display == "extensions.zip!/bad/pub.ext-1.0.0.vsix"
    [missing] = found["package.signature.missing"]
    assert missing.subject.display == "extensions.zip!/none/pub.other-1.0.0.vsix"


def _vsix_signature(result) -> dict[str, list]:  # type: ignore[no-untyped-def,type-arg]
    return {k: v for k, v in findings_of(result).items() if k.startswith("package.signature")}


def test_without_a_package_digest_only_the_listed_entries_are_signed(tmp_path: Path) -> None:
    pins = _pins(tmp_path / "k", {"ide.vsix": AUTHOR[1]})
    vsix, sigzip = _vsix_and_sigzip(drop=("digests",), unlisted={"extension/planted.js": b"x"})
    files = {"a/pub.ext-1.0.0.vsix": vsix, "a/pub.ext-1.0.0.sigzip": sigzip}
    result = inspect(write(tmp_path / "a", files), policy_yaml=pins)
    found = _vsix_signature(result)
    [missing] = found["package.signature.missing"]
    assert missing.detail["entries"] == ["extension/planted.js"]
    assert artifact(result, "a/pub.ext-1.0.0.vsix").verifications == ()

    # every entry listed and matching: signed, with the gap said
    vsix, sigzip = _vsix_and_sigzip(drop=("digests",))
    files = {"b/pub.ext-1.0.0.vsix": vsix, "b/pub.ext-1.0.0.sigzip": sigzip}
    result = inspect(write(tmp_path / "b", files), policy_yaml=pins)
    [check] = artifact(result, "b/pub.ext-1.0.0.vsix").verifications
    assert check.anchor == "ide.vsix"
    [gap] = _vsix_signature(result)["package.signature.invalid"]
    assert gap.result is Result.NOT_ASSESSED and "only the entries it lists" in str(
        gap.not_assessed_reason
    )


def test_a_manifest_without_a_size_or_in_another_form_is_not_tampering(tmp_path: Path) -> None:
    pins = _pins(tmp_path / "k", {"ide.vsix": AUTHOR[1]})
    vsix, sigzip = _vsix_and_sigzip(drop=("size",))
    files = {"a/pub.ext-1.0.0.vsix": vsix, "a/pub.ext-1.0.0.sigzip": sigzip}
    result = inspect(write(tmp_path / "a", files), policy_yaml=pins)
    assert _vsix_signature(result) == {}  # the digest covers every byte; the size adds nothing
    assert artifact(result, "a/pub.ext-1.0.0.vsix").verifications

    vsix, sigzip = _vsix_and_sigzip(package_as=["not", "an", "object"])
    files = {"b/pub.ext-1.0.0.vsix": vsix, "b/pub.ext-1.0.0.sigzip": sigzip}
    result = inspect(write(tmp_path / "b", files), policy_yaml=pins)
    found = _vsix_signature(result)
    assert all(f.result is Result.NOT_ASSESSED for fs in found.values() for f in fs)
    assert "not in the expected form" in str(
        found["package.signature.invalid"][0].not_assessed_reason
    )
