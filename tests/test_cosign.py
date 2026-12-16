"""Cosign image signatures in OCI layouts, verified offline (``formats/cosign.py`` and the
container checks). Signatures are made in the tests with the Zarf fixtures' signers, in the shape
``cosign sign`` writes; the reader was also checked against real signatures (doc 20)."""

import gzip
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from superscrubber104.core.model import Result, TrustLevel, UnitKind
from superscrubber104.formats.cosign import parse_layer
from superscrubber104.formats.sigstore import BundleError
from superscrubber104.model_inspect import InspectResult
from tests.hauler_fixtures import Layout, cosign_layer, haul, haul_bytes
from tests.models_helpers import artifact, findings_of, inspect
from tests.software_fixtures import write
from tests.zarf_fixtures import KeylessSigner, KeySigner, sha, tar

NAME = "haul.tar.gz"
IDENTITY = 'identities: ["https://ci.example.org/release.yml@refs/tags/v*"]\n'
IDENTITY += 'issuers: ["https://token.example.org"]'


def _policy(
    tmp: Path, kind: str, data: bytes, extra: str = "", scope: str = "container.image"
) -> str:
    tmp.mkdir(parents=True, exist_ok=True)
    path = tmp / "anchor"
    path.write_bytes(data)
    lines = [
        "trust:",
        "  upstream:",
        "    - name: publisher",
        f"      type: {kind}",
        f"      file: {path.as_posix()}",
        f'      sha256: "{hashlib.sha256(data).hexdigest()}"',
        f'      scope: ["{scope}"]',
        *([f"      {line}" for line in extra.splitlines()]),
    ]
    return "\n".join(lines) + "\n"


def _run(tmp_path: Path, members: dict[str, bytes], policy: str = "") -> InspectResult:
    root = write(tmp_path / "d", {NAME: haul_bytes(members, "gzip")})
    return inspect(root, policy_yaml=policy)


def _failed(result: InspectResult, rule: str) -> list[dict[str, Any]]:
    return [dict(f.detail) for f in findings_of(result).get(rule, []) if f.result is Result.FAIL]


def _haul_unit(result: InspectResult) -> dict[str, Any]:
    unit = next(u for u in result.analysis.units if u.kind is UnitKind.HAULER_HAUL)
    return dict(unit.attributes)


def _image(result: InspectResult) -> dict[str, Any]:
    unit = next(u for u in result.analysis.units if u.kind is UnitKind.CONTAINER_IMAGE)
    images: Any = unit.attributes["images"]
    (image,) = images
    return dict(image)


def test_key_signed_image_is_verified(tmp_path: Path) -> None:
    signer = KeySigner()
    policy = _policy(tmp_path / "keys", "x509", signer.public_pem)
    result = _run(tmp_path, haul(signer=signer), policy)
    assert not _failed(result, "upstream.signature.invalid")
    assert not _failed(result, "upstream.signature.untrusted")
    assert _image(result)["cosign"]["status"] == "verified"
    assert _haul_unit(result)["signaturesVerified"] == 1
    assert _haul_unit(result)["imagesSigned"] == 1
    # The chart and the file are not covered by an image signature: the haul as a whole is not.
    assert artifact(result, NAME).verifications == ()


def test_a_haul_of_signed_images_only_is_signed_as_a_whole(tmp_path: Path) -> None:
    signer = KeySigner()
    policy = _policy(tmp_path / "keys", "x509", signer.public_pem)
    policy += "  minimum:\n    hauler.haul: signature\n"
    result = _run(tmp_path, haul(signer=signer, extras=False), policy)
    (verification,) = artifact(result, NAME).verifications
    assert verification.type == "cosign" and verification.level is TrustLevel.SIGNATURE
    assert verification.anchor == "publisher"
    assert "trust.upstream.insufficient" not in findings_of(result)


def test_keyless_signature_is_verified_offline(tmp_path: Path) -> None:
    signer = KeylessSigner()
    policy = _policy(tmp_path / "root", "sigstore", signer.trusted_root, IDENTITY)
    result = _run(tmp_path, haul(signer=signer, extras=False), policy)
    assert not _failed(result, "upstream.signature.invalid")
    assert not _failed(result, "upstream.signature.untrusted")
    cosign = _image(result)["cosign"]
    assert cosign["status"] == "verified" and "release.yml" in cosign["signer"]
    assert artifact(result, NAME).verifications[0].level is TrustLevel.SIGNATURE


def test_keyless_signer_the_policy_does_not_accept(tmp_path: Path) -> None:
    signer = KeylessSigner("https://ci.example.org/someone-else.yml@refs/heads/main")
    policy = _policy(tmp_path / "root", "sigstore", signer.trusted_root, IDENTITY)
    result = _run(tmp_path, haul(signer=signer, extras=False), policy)
    (detail,) = _failed(result, "upstream.signature.untrusted")
    assert detail["signatures"][0]["status"] == "untrusted"
    assert not _failed(result, "upstream.signature.invalid")
    assert artifact(result, NAME).verifications == ()


def _forge(members: dict[str, bytes]) -> None:
    """Change the signed payload, keeping the signature annotation."""
    layout = json.loads(members["index.json"])
    sig_manifest = members[f"blobs/sha256/{layout['manifests'][-1]['digest'][7:]}"]
    path = f"blobs/sha256/{json.loads(sig_manifest)['layers'][0]['digest'][7:]}"
    members[path] = members[path].replace(b"model-server", b"model-servex")


def test_changed_payload_is_invalid(tmp_path: Path) -> None:
    signer = KeylessSigner()
    members = haul(signer=signer, extras=False)
    _forge(members)
    policy = _policy(tmp_path / "root", "sigstore", signer.trusted_root, IDENTITY)
    result = _run(tmp_path, members, policy)
    (detail,) = _failed(result, "upstream.signature.invalid")
    assert detail["signatures"][0]["status"] == "invalid"
    assert "container.layer.digest-mismatch" in findings_of(result)  # and the blob is final too


def test_changed_payload_under_a_bare_key_is_not_verified(tmp_path: Path) -> None:
    # A bare key's failed signature cannot tell a changed payload from another key: untrusted,
    # as for every key-signed bundle. The changed blob is still a final digest mismatch.
    signer = KeySigner()
    members = haul(signer=signer, extras=False)
    _forge(members)
    result = _run(tmp_path, members, _policy(tmp_path / "keys", "x509", signer.public_pem))
    (detail,) = _failed(result, "upstream.signature.untrusted")
    assert detail["signatures"][0]["status"] == "untrusted"
    assert "container.layer.digest-mismatch" in findings_of(result)
    assert artifact(result, NAME).verifications == ()


def test_signature_by_another_key_is_untrusted(tmp_path: Path) -> None:
    publisher, attacker = KeySigner(), KeySigner()
    policy = _policy(tmp_path / "keys", "x509", publisher.public_pem)
    result = _run(tmp_path, haul(signer=attacker, extras=False), policy)
    (detail,) = _failed(result, "upstream.signature.untrusted")
    assert detail["signatures"][0]["status"] == "untrusted"
    assert _image(result)["cosign"]["status"] != "verified"


def test_a_key_pinned_for_something_else_does_not_vouch(tmp_path: Path) -> None:
    signer = KeySigner()
    policy = _policy(tmp_path / "keys", "x509", signer.public_pem, scope="zarf.package")
    result = _run(tmp_path, haul(signer=signer, extras=False), policy)
    (detail,) = _failed(result, "upstream.signature.untrusted")
    assert detail["signatures"][0]["status"] == "unverifiable"


def test_a_signature_for_an_image_not_delivered_covers_nothing(tmp_path: Path) -> None:
    signer = KeySigner()
    other = "sha256:" + "ab" * 32
    policy = _policy(tmp_path / "keys", "x509", signer.public_pem)
    result = _run(tmp_path, haul(signer=signer, signs=other, extras=False), policy)
    container: Any = artifact(result, NAME).metadata["container"]
    (record,) = container["signatures"]
    assert record["status"] == "verified" and record["signedPresent"] is False
    assert _image(result)["cosign"]["status"] != "verified"
    assert artifact(result, NAME).verifications == ()


def test_unreadable_signature_is_unverifiable_never_dropped(tmp_path: Path) -> None:
    result = _run(tmp_path, haul())  # a placeholder signature
    (detail,) = _failed(result, "upstream.signature.untrusted")
    assert detail["signatures"][0]["status"] == "unverifiable"
    assert not _failed(result, "upstream.signature.invalid")


def test_a_signed_index_vouches_for_the_manifests_it_lists(tmp_path: Path) -> None:
    signer = KeySigner()
    layout = Layout()
    layer = tar({"app/run.sh": b"#!/bin/sh\necho hi\n"})
    config = json.dumps(
        {
            "architecture": "amd64",
            "os": "linux",
            "config": {"User": "1000"},
            "rootfs": {"type": "layers", "diff_ids": [f"sha256:{sha(layer)}"]},
        }
    ).encode()
    image = layout.add(
        "example/app:1",
        (config, "application/vnd.oci.image.config.v1+json"),
        [(gzip.compress(layer, mtime=0), "application/vnd.oci.image.layer.v1.tar+gzip", {})],
    )
    entry = layout.entries.pop()
    index = json.dumps(
        {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": [
                {k: v for k, v in entry.items() if k != "annotations"}
                | {"platform": {"os": "linux", "architecture": "amd64"}}
            ],
        }
    ).encode()
    layout.entries.append(
        {
            "mediaType": "application/vnd.oci.image.index.v1+json",
            **layout.blob(index),
            "annotations": {"org.opencontainers.image.ref.name": "example/app:1"},
        }
    )
    payload, notes = cosign_layer(f"sha256:{sha(index)}", signer)
    layout.add(
        f"example/app:sha256-{sha(index)}.sig",
        (b"{}", "application/vnd.oci.image.config.v1+json"),
        [(payload, "application/vnd.dev.cosign.simplesigning.v1+json", notes)],
    )
    assert image != sha(index)
    policy = _policy(tmp_path / "keys", "x509", signer.public_pem)
    root = write(tmp_path / "d", {"app.tar": tar(layout.members())})
    result = inspect(root, policy_yaml=policy)
    assert not _failed(result, "upstream.signature.untrusted")
    assert _image(result)["cosign"]["status"] == "verified"
    (verification,) = artifact(result, "app.tar").verifications
    assert verification.type == "cosign"


@pytest.mark.parametrize(
    ("annotations", "payload"),
    [
        ({}, b"{}"),
        ({"dev.cosignproject.cosign/signature": "AAAA"}, b"not json"),
        ({"dev.cosignproject.cosign/signature": "AAAA"}, b"[]"),
        ({"dev.cosignproject.cosign/signature": "AAAA"}, b'{"critical": {"type": 1}}'),
        (
            {"dev.cosignproject.cosign/signature": "AAAA"},
            b'{"critical": {"type": "cosign container image signature", "image": '
            b'{"docker-manifest-digest": "sha256:short"}}}',
        ),
        (
            {"dev.cosignproject.cosign/signature": "!!", "dev.sigstore.cosign/bundle": "{"},
            b'{"critical": {"type": "cosign container image signature", "image": '
            b'{"docker-manifest-digest": "sha256:' + b"0" * 64 + b'"}}}',
        ),
        (
            {
                "dev.cosignproject.cosign/signature": "AAAA",
                "dev.sigstore.cosign/certificate": "-----BEGIN CERTIFICATE-----\nAA\n",
            },
            b'{"critical": {"type": "cosign container image signature", "image": '
            b'{"docker-manifest-digest": "sha256:' + b"0" * 64 + b'"}}}',
        ),
        ({"dev.cosignproject.cosign/signature": "AAAA"}, b"[" * 100_000),
    ],
)
def test_malformed_signatures_are_bundle_errors(
    annotations: dict[str, str], payload: bytes
) -> None:
    with pytest.raises(BundleError):
        parse_layer(annotations, payload)


def test_a_sigstore_bundle_referrer_is_not_assessed_never_dropped(tmp_path: Path) -> None:
    members = haul(signatures=False, extras=False)
    layout = Layout()
    layout.blobs = {k: v for k, v in members.items() if k.startswith("blobs/")}
    layout.entries = json.loads(members["index.json"])["manifests"]
    layout.add(
        "docker.io/example/model-server:sha256-referrer",
        (b"{}", "application/vnd.oci.empty.v1+json"),
        [(b'{"mediaType": "x"}', "application/vnd.dev.sigstore.bundle.v0.3+json", {})],
    )
    result = _run(tmp_path, layout.members())
    (finding,) = findings_of(result)["upstream.signature.untrusted"]
    assert finding.result is Result.NOT_ASSESSED
    assert "Sigstore bundles" in str(finding.not_assessed_reason)
    container: Any = artifact(result, NAME).metadata["container"]
    assert [r["status"] for r in container["signatures"]] == ["not-assessed"]
