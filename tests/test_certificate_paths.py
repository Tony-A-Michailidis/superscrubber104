"""Certificate chains: every issuer a CA allowed to issue, the chain issued for its purpose.

Real public chains (Maven Central's Bouncy Castle jar, nuget.org packages, VS Marketplace
signatures and their timestamp authorities) all carry these extensions and still verify.
"""

from datetime import UTC, datetime, timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from superscrubber104.formats import cms

CONTENT = b"package bytes"
CODE = ExtendedKeyUsageOID.CODE_SIGNING
SERVER = ExtendedKeyUsageOID.SERVER_AUTH
STAMP = ExtendedKeyUsageOID.TIME_STAMPING

Pair = tuple[ec.EllipticCurvePrivateKey, x509.Certificate]


def _cert(
    name: str,
    issuer: Pair | None = None,
    *,
    ca: bool | None = None,
    path: int | None = None,
    sign_certs: bool | None = None,
    eku: list[x509.ObjectIdentifier] | None = None,
) -> Pair:
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    start = datetime(2026, 1, 1, tzinfo=UTC)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer[1].subject if issuer else subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(start + timedelta(days=3650))
    )
    if ca is not None:
        builder = builder.add_extension(
            x509.BasicConstraints(ca=ca, path_length=path if ca else None), critical=True
        )
    if sign_certs is not None:
        builder = builder.add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=sign_certs,
                crl_sign=sign_certs, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )  # fmt: skip
    if eku:
        builder = builder.add_extension(x509.ExtendedKeyUsage(eku), critical=False)
    return key, builder.sign(issuer[0] if issuer else key, hashes.SHA256())


def _verify(signer: Pair, *bag: Pair, root: Pair) -> cms.Result:
    builder = pkcs7.PKCS7SignatureBuilder().set_data(CONTENT)
    builder = builder.add_signer(signer[1], signer[0], hashes.SHA256())
    for extra in bag:
        builder = builder.add_certificate(extra[1])
    options = [pkcs7.PKCS7Options.Binary, pkcs7.PKCS7Options.DetachedSignature]
    signed = builder.sign(serialization.Encoding.DER, options)
    return cms.verify(signed, CONTENT, [("root", root[1])])


ROOT = _cert("Pinned Root", ca=True, sign_certs=True)


def test_a_well_formed_code_signing_chain_verifies() -> None:
    ca = _cert("Code Signing CA", ROOT, ca=True, path=0, sign_certs=True, eku=[CODE])
    signer = _cert("Example Publisher", ca, ca=False, sign_certs=False, eku=[CODE])
    result = _verify(signer, ca, root=ROOT)
    assert result.valid and result.anchor == "root"


@pytest.mark.parametrize(
    ("issuer", "reason"),
    [
        (
            {"ca": False, "eku": [SERVER]},
            "CN=Web Server is not a certificate authority, so it cannot issue certificates",
        ),
        ({}, "CN=Web Server is not a certificate authority, so it cannot issue certificates"),
        ({"ca": True, "sign_certs": False}, "CN=Web Server may not sign certificates"),
        ({"ca": True, "eku": [SERVER]}, "CN=Web Server is not issued for code signing"),
    ],
    ids=["end-entity", "no-constraints", "no-cert-sign", "wrong-purpose"],
)
def test_an_issuer_must_be_a_ca_for_code_signing(issuer: dict, reason: str) -> None:  # type: ignore[type-arg]
    server = _cert("Web Server", ROOT, **issuer)
    forged = _cert("Example Publisher", server, eku=[CODE])
    result = _verify(forged, server, root=ROOT)
    assert not result.valid and result.signature_valid
    assert result.reason == reason


def test_a_ca_cannot_issue_beyond_its_path_length() -> None:
    ca = _cert("Issuing CA", ROOT, ca=True, path=0, sign_certs=True)
    sub = _cert("Sub CA", ca, ca=True, sign_certs=True)
    signer = _cert("Example Publisher", sub, eku=[CODE])
    result = _verify(signer, sub, ca, root=ROOT)
    assert not result.valid
    assert result.reason == "the chain below CN=Issuing CA is longer than its path length allows"


def test_a_signer_must_be_issued_for_code_signing() -> None:
    signer = _cert("Example Publisher", ROOT, ca=False, eku=[SERVER])
    result = _verify(signer, root=ROOT)
    assert not result.valid
    assert result.reason == "CN=Example Publisher is not issued for code signing"
    anything = _cert("Example Publisher", ROOT, eku=[ExtendedKeyUsageOID.ANY_EXTENDED_KEY_USAGE])
    assert _verify(anything, root=ROOT).valid


def test_a_timestamp_authority_must_be_issued_for_time_stamping() -> None:
    signer = _cert("Example Publisher", ROOT, eku=[CODE])
    signed = (
        pkcs7.PKCS7SignatureBuilder()
        .set_data(CONTENT)
        .add_signer(signer[1], signer[0], hashes.SHA256())
        .sign(serialization.Encoding.DER, [pkcs7.PKCS7Options.Binary])
    )
    assert not cms.verify(signed, None, [("root", ROOT[1])], purpose=STAMP).valid
    assert cms.verify(signed, None, [("root", ROOT[1])]).valid
