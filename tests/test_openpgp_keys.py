"""A pinned OpenPGP key file read as its owner published it: self-signatures, subkey bindings and
back-signatures, revocations, expiry and usage flags (RFC 9580 §10.1, §5.2.3).

The reader was also checked against real vendor keys and what they sign: AlmaLinux 9
(``repomd.xml``), Debian 12, Ubuntu, Docker and HashiCorp (``InRelease``), and Fedora's keys.
"""

import hashlib
from pathlib import Path

import pytest

from superscrubber104.core.model import Verdict
from superscrubber104.formats import openpgp
from tests.models_helpers import artifact, findings_of, inspect
from tests.software_fixtures import write
from tests.vendor_fixtures import CREATED, PGPKey

DATA = b"release bytes\n"
VENDOR, OTHER = PGPKey(), PGPKey("rsa")


def _check(keyfile: bytes, signer: PGPKey) -> openpgp.Result:
    keys = openpgp.load_keys(keyfile)
    [signature] = openpgp.load_signatures(signer.detached(DATA, armored=False))
    return openpgp.verify(signature, [DATA], keys)


def test_a_bound_and_back_signed_subkey_signs_for_its_primary() -> None:
    result = _check(VENDOR.public(subkeys=VENDOR.subkey(OTHER)), OTHER)
    assert result.valid
    assert result.key is not None and result.key.primary == VENDOR.fingerprint.hex().upper()


@pytest.mark.parametrize(
    ("subkey", "reason"),
    [
        ({"bound": False}, "is not bound to key"),
        ({"back_signed": False}, "has no valid back-signature"),
        ({"flags": 0x0C}, "is not issued for signing data"),
    ],
    ids=["appended", "no-back-signature", "encryption-only"],
)
def test_a_subkey_its_owner_never_made_a_signer_vouches_for_nothing(
    subkey: dict[str, object], reason: str
) -> None:
    # A subkey appended to the vendor's key file (keyservers once accepted any): the attacker
    # holds its secret key and signs a release with it.
    result = _check(VENDOR.public(subkeys=VENDOR.subkey(OTHER, **subkey)), OTHER)  # type: ignore[arg-type]
    assert not result.valid
    assert result.key is None  # untrusted: not the vendor's key
    assert reason in (result.reason or "")


def test_a_primary_key_needs_its_self_signature_and_the_signing_flag() -> None:
    result = _check(VENDOR.public(self_signed=False), VENDOR)
    assert not result.valid and "carries no valid self-signature" in (result.reason or "")
    result = _check(VENDOR.public(flags=0x01), VENDOR)  # certify only: signs through subkeys
    assert not result.valid and "is not issued for signing data" in (result.reason or "")
    assert _check(VENDOR.public(flags=None), VENDOR).valid  # no flags: the algorithm decides


@pytest.mark.parametrize(
    ("revocation", "at", "trusted"),
    [
        (2, CREATED + 120, False),  # compromised: nothing it ever signed
        (0, CREATED + 120, False),  # no reason given: treated as compromised
        (1, CREATED + 120, True),  # superseded after the signature: what it signed before holds
        (1, CREATED + 30, False),  # superseded before the signature
        (3, CREATED + 30, False),  # retired before the signature
    ],
    ids=["compromised", "no-reason", "superseded-later", "superseded-before", "retired-before"],
)
def test_a_revoked_key(revocation: int, at: int, trusted: bool) -> None:
    result = _check(VENDOR.public(revoked=revocation, revoked_at=at), VENDOR)
    assert result.valid is trusted
    if not trusted:
        assert result.key is not None  # the vendor's own key: what it signed is not authentic
        assert "was revoked" in (result.reason or "")


def test_a_subkey_of_a_revoked_key_is_revoked_too() -> None:
    keyfile = VENDOR.public(revoked=2, subkeys=VENDOR.subkey(OTHER))
    result = _check(keyfile, OTHER)
    assert not result.valid and "its primary key: compromised" in (result.reason or "")
    result = _check(VENDOR.public(subkeys=VENDOR.subkey(OTHER, revoked=2)), OTHER)
    assert not result.valid and "was revoked (compromised)" in (result.reason or "")


def test_an_expired_key_vouches_only_for_what_it_signed_before() -> None:
    assert _check(VENDOR.public(lifetime=3600), VENDOR).valid
    expired = _check(VENDOR.public(lifetime=30), VENDOR)  # signed at CREATED + 60
    assert not expired.valid and "had expired when the signature was made" in (expired.reason or "")
    subkey = _check(VENDOR.public(subkeys=VENDOR.subkey(OTHER, lifetime=30)), OTHER)
    assert not subkey.valid and "had expired" in (subkey.reason or "")
    primary = _check(VENDOR.public(lifetime=30, subkeys=VENDOR.subkey(OTHER)), OTHER)
    assert not primary.valid and "had expired" in (primary.reason or "")


def test_a_release_signed_by_an_appended_subkey_is_untrusted(tmp_path: Path) -> None:
    keyfile = VENDOR.public(subkeys=VENDOR.subkey(OTHER, bound=False))
    (tmp_path / "vendor.asc").write_bytes(keyfile)
    policy = (
        "trust:\n  upstream:\n    - name: vendor\n      type: gpg\n"
        f"      file: {(tmp_path / 'vendor.asc').as_posix()}\n"
        f'      sha256: "{hashlib.sha256(keyfile).hexdigest()}"\n      scope: ["file.signed"]\n'
    )
    files = {"pub/tool.sh": DATA, "pub/tool.sh.asc": OTHER.detached(DATA)}
    result = inspect(write(tmp_path / "d", files), policy_yaml=policy)
    found = findings_of(result)
    [untrusted] = found["upstream.signature.untrusted"]
    assert "is not bound to key" in untrusted.detail["reason"]
    assert "upstream.signature.invalid" not in found
    assert result.assessment.summary.verdict is not Verdict.PASSED


def test_a_pinned_primary_fingerprint_admits_the_subkeys_it_bound(tmp_path: Path) -> None:
    keyfile = VENDOR.public(subkeys=VENDOR.subkey(OTHER))
    (tmp_path / "vendor.asc").write_bytes(keyfile)
    policy = (
        "trust:\n  upstream:\n    - name: vendor\n      type: gpg\n"
        f"      file: {(tmp_path / 'vendor.asc').as_posix()}\n"
        f'      sha256: "{hashlib.sha256(keyfile).hexdigest()}"\n      scope: ["file.signed"]\n'
        f'      fingerprints: ["{VENDOR.fingerprint.hex().upper()}"]\n'
    )
    files = {"pub/tool.sh": DATA, "pub/tool.sh.asc": OTHER.detached(DATA)}
    result = inspect(write(tmp_path / "d", files), policy_yaml=policy)
    [check] = artifact(result, "pub/tool.sh").verifications
    assert check.anchor == "vendor"
