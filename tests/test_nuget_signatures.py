"""NuGet package signatures: the package digest the signature covers, then CMS to a pinned
certificate. Synthetic packages signed here; the digest was also checked on a real package from
nuget.org (Humanizer.Core 2.14.1), where it matches the one its author signed.
"""

import base64
import hashlib
import io
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.x509.oid import NameOID

from superscrubber104.core.model import Result, TrustLevel
from superscrubber104.handlers.packages.nugetsign import package_digest
from tests.models_helpers import artifact, findings_of, inspect
from tests.software_fixtures import write

NUSPEC = (
    '<?xml version="1.0"?><package><metadata><id>Example.Lib</id><version>1.0.0</version>'
    '<authors>Example</authors><license type="expression">MIT</license></metadata></package>'
)


def _cert(name: str) -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate]:
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime(2026, 1, 1, tzinfo=UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=3650))
        .sign(key, hashes.SHA256())
    )
    return key, cert


KEY, PUBLISHER = _cert("Example Publisher")
_, STRANGER = _cert("Someone Else")


def unsigned_package() -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_STORED) as package:
        package.writestr("Example.Lib.nuspec", NUSPEC)
        package.writestr("lib/netstandard2.0/Example.Lib.dll", b"MZ not a real assembly")
    return out.getvalue()


def sign(unsigned: bytes) -> bytes:
    digest = base64.b64encode(hashlib.sha256(unsigned).digest()).decode()
    content = f"Version:1\n\n2.16.840.1.101.3.4.2.1-Hash:{digest}\n\n".encode()
    p7s = (
        pkcs7.PKCS7SignatureBuilder()
        .set_data(content)
        .add_signer(PUBLISHER, KEY, hashes.SHA256())
        .sign(serialization.Encoding.DER, [pkcs7.PKCS7Options.Binary])
    )
    buffer = io.BytesIO(unsigned)
    with zipfile.ZipFile(buffer, "a", zipfile.ZIP_STORED) as package:
        package.writestr(".signature.p7s", p7s)
    return buffer.getvalue()


def _policy(tmp: Path, cert: x509.Certificate) -> str:
    tmp.mkdir(parents=True, exist_ok=True)
    pem = cert.public_bytes(serialization.Encoding.PEM)
    (tmp / "publisher.pem").write_bytes(pem)
    return (
        "trust:\n  upstream:\n    - name: publisher\n      type: x509\n"
        f"      file: {(tmp / 'publisher.pem').as_posix()}\n"
        f'      sha256: "{hashlib.sha256(pem).hexdigest()}"\n      scope: ["package.nuget"]\n'
    )


def _signature_findings(result) -> dict[str, list]:  # type: ignore[no-untyped-def,type-arg]
    return {k: v for k, v in findings_of(result).items() if k.startswith("package.signature")}


def test_the_digest_is_of_the_package_before_it_was_signed(tmp_path: Path) -> None:
    """Independent of the reader: hashing the unsigned bytes gives what it computes."""
    unsigned = unsigned_package()
    path = tmp_path / "example.lib.1.0.0.nupkg"
    path.write_bytes(sign(unsigned))

    class View:  # the two things package_digest reads from an artifact view
        size = path.stat().st_size

        @staticmethod
        def open():  # type: ignore[no-untyped-def]
            return path.open("rb")

    assert package_digest(View, "sha256") == hashlib.sha256(unsigned).digest()  # type: ignore[arg-type]


def test_a_package_signed_by_a_pinned_certificate_verifies(tmp_path: Path) -> None:
    files = {"pkgs/example.lib.1.0.0.nupkg": sign(unsigned_package())}
    result = inspect(write(tmp_path / "d", files), policy_yaml=_policy(tmp_path / "k", PUBLISHER))
    checks = artifact(result, "pkgs/example.lib.1.0.0.nupkg").verifications
    assert ("nuget-signature", TrustLevel.SIGNATURE, "publisher") in [
        (c.type, c.level, c.anchor) for c in checks
    ]
    assert _signature_findings(result) == {}


def test_a_package_signed_by_an_unpinned_certificate_is_untrusted(tmp_path: Path) -> None:
    files = {"pkgs/example.lib.1.0.0.nupkg": sign(unsigned_package())}
    result = inspect(write(tmp_path / "d", files), policy_yaml=_policy(tmp_path / "k", STRANGER))
    assert list(_signature_findings(result)) == ["package.signature.untrusted"]


def test_an_altered_package_is_invalid_even_when_its_content_cannot_be_read(
    tmp_path: Path,
) -> None:
    signed = bytearray(sign(unsigned_package()))
    at = signed.find(b"MZ not a real assembly")
    signed[at] ^= 0x01
    files = {"pkgs/example.lib.1.0.0.nupkg": bytes(signed)}
    result = inspect(write(tmp_path / "d", files), policy_yaml=_policy(tmp_path / "k", PUBLISHER))
    [invalid] = _signature_findings(result)["package.signature.invalid"]
    assert "does not match the digest" in str(invalid.detail["problems"])


def test_a_signature_that_is_not_the_last_entry_is_invalid(tmp_path: Path) -> None:
    signed = sign(unsigned_package())
    buffer = io.BytesIO(signed)
    with zipfile.ZipFile(buffer, "a", zipfile.ZIP_STORED) as package:
        package.writestr("content/added-after.txt", b"appended after signing")
    files = {"pkgs/example.lib.1.0.0.nupkg": buffer.getvalue()}
    result = inspect(write(tmp_path / "d", files), policy_yaml=_policy(tmp_path / "k", PUBLISHER))
    [invalid] = _signature_findings(result)["package.signature.invalid"]
    assert "not the last entry" in str(invalid.detail["problems"])


def test_an_unreadable_signature_is_a_gap(tmp_path: Path) -> None:
    buffer = io.BytesIO(unsigned_package())
    with zipfile.ZipFile(buffer, "a") as package:
        package.writestr(".signature.p7s", b"\x30\x03junk")
    files = {"pkgs/example.lib.1.0.0.nupkg": buffer.getvalue()}
    result = inspect(write(tmp_path / "d", files), policy_yaml=_policy(tmp_path / "k", PUBLISHER))
    assert "package.signature.invalid" not in {
        f.rule for f in result.assessment.findings if f.result is Result.FAIL
    }
    gaps = [
        f
        for f in result.assessment.findings
        if f.rule == "package.signature.invalid" and f.result is Result.NOT_ASSESSED
    ]
    assert gaps
