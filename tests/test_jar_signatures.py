"""Jar signatures: CMS over the signature file, the signature file over the manifest, the manifest
over every entry. Synthetic jars signed here with a generated key and certificate; the reader was
also checked on a real signed jar from Maven Central (Bouncy Castle's provider, DSA, chained to
Oracle's JCE code-signing CA): untouched it verifies, an altered class is invalid, an added class
is reported as not covered.
"""

import base64
import hashlib
import io
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.x509.oid import NameOID

from superscrubber104.core.model import Result, TrustLevel
from superscrubber104.formats import cms
from tests.models_helpers import artifact, findings_of, inspect
from tests.software_fixtures import write

ENTRY = b"\xca\xfe\xba\xbe class bytes"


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


SIGNER_KEY, SIGNER = _cert("Example Publisher")
_, STRANGER = _cert("Someone Else")


def _b64(data: bytes) -> str:
    return base64.b64encode(hashlib.sha256(data).digest()).decode()


def signed_jar(entries: dict[str, bytes], *, extra: dict[str, bytes] | None = None) -> bytes:
    sections = "".join(
        f"Name: {n}\r\nSHA-256-Digest: {_b64(d)}\r\n\r\n" for n, d in entries.items()
    )
    manifest = ("Manifest-Version: 1.0\r\n\r\n" + sections).encode()
    sf = (f"Signature-Version: 1.0\r\nSHA-256-Digest-Manifest: {_b64(manifest)}\r\n\r\n").encode()
    block = (
        pkcs7.PKCS7SignatureBuilder()
        .set_data(sf)
        .add_signer(SIGNER, SIGNER_KEY, hashes.SHA256())
        .sign(
            serialization.Encoding.DER,
            [pkcs7.PKCS7Options.DetachedSignature, pkcs7.PKCS7Options.Binary],
        )
    )
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as jar:
        jar.writestr("META-INF/MANIFEST.MF", manifest)
        jar.writestr("META-INF/PUB.SF", sf)
        jar.writestr("META-INF/PUB.EC", block)
        for name, data in {**entries, **(extra or {})}.items():
            jar.writestr(name, data)
    return out.getvalue()


def _policy(tmp: Path, cert: x509.Certificate) -> str:
    tmp.mkdir(parents=True, exist_ok=True)
    pem = cert.public_bytes(serialization.Encoding.PEM)
    (tmp / "publisher.pem").write_bytes(pem)
    return (
        "trust:\n  upstream:\n    - name: publisher\n      type: x509\n"
        f"      file: {(tmp / 'publisher.pem').as_posix()}\n"
        f'      sha256: "{hashlib.sha256(pem).hexdigest()}"\n      scope: ["package.jar"]\n'
    )


def _signature_findings(result) -> dict[str, list]:  # type: ignore[no-untyped-def,type-arg]
    return {k: v for k, v in findings_of(result).items() if k.startswith("package.signature")}


def test_a_jar_signed_by_a_pinned_certificate_verifies(tmp_path: Path) -> None:
    jar = signed_jar({"com/example/App.class": ENTRY})
    result = inspect(
        write(tmp_path / "d", {"lib/app.jar": jar}), policy_yaml=_policy(tmp_path / "k", SIGNER)
    )
    [check] = artifact(result, "lib/app.jar").verifications
    assert (check.type, check.level, check.anchor) == (
        "jar-signature",
        TrustLevel.SIGNATURE,
        "publisher",
    )
    assert _signature_findings(result) == {}


def test_a_jar_signed_by_an_unpinned_certificate_is_untrusted(tmp_path: Path) -> None:
    jar = signed_jar({"com/example/App.class": ENTRY})
    policy = _policy(tmp_path / "k", STRANGER)
    found = _signature_findings(
        inspect(write(tmp_path / "d", {"lib/app.jar": jar}), policy_yaml=policy)
    )
    assert list(found) == ["package.signature.untrusted"]


def test_an_altered_entry_makes_the_signature_invalid(tmp_path: Path) -> None:
    jar = signed_jar({"com/example/App.class": ENTRY})
    altered = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(jar)) as src, zipfile.ZipFile(altered, "w") as dst:
        for info in src.infolist():
            data = src.read(info)
            dst.writestr(info, data + b"\0" if info.filename.endswith(".class") else data)
    policy = _policy(tmp_path / "k", SIGNER)
    result = inspect(write(tmp_path / "d", {"lib/app.jar": altered.getvalue()}), policy_yaml=policy)
    [invalid] = _signature_findings(result)["package.signature.invalid"]
    assert "does not match its signed digest" in str(invalid.detail["problems"])


def test_an_entry_the_signature_does_not_cover_is_reported(tmp_path: Path) -> None:
    jar = signed_jar({"com/example/App.class": ENTRY}, extra={"com/example/Planted.class": ENTRY})
    policy = _policy(tmp_path / "k", SIGNER)
    result = inspect(write(tmp_path / "d", {"lib/app.jar": jar}), policy_yaml=policy)
    [missing] = _signature_findings(result)["package.signature.missing"]
    assert missing.detail["entries"] == ["com/example/Planted.class"]
    assert artifact(result, "lib/app.jar").verifications == ()  # not all of it is signed


def test_an_unreadable_signature_block_is_a_gap_not_tampering(tmp_path: Path) -> None:
    jar = signed_jar({"com/example/App.class": ENTRY})
    broken = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(jar)) as src, zipfile.ZipFile(broken, "w") as dst:
        for info in src.infolist():
            dst.writestr(info, b"\x30\x03junk" if info.filename.endswith(".EC") else src.read(info))
    policy = _policy(tmp_path / "k", SIGNER)
    result = inspect(write(tmp_path / "d", {"lib/app.jar": broken.getvalue()}), policy_yaml=policy)
    assert "package.signature.invalid" not in {
        f.rule for f in result.assessment.findings if f.result is Result.FAIL
    }
    gaps = [
        f
        for f in result.assessment.findings
        if f.rule == "package.signature.invalid" and f.result is Result.NOT_ASSESSED
    ]
    assert gaps and "unreadable" in str(gaps[0].not_assessed_reason)


@pytest.mark.parametrize(
    "data", [b"", b"\x30", b"\x30\x84\xff\xff\xff\xff", b"\x06\x00", b"\x30\x02\x06\x00"]
)
def test_hostile_der_never_raises(data: bytes) -> None:
    result = cms.verify(data, b"content", [])
    assert not result.valid and result.unreadable


# --- what a signature covers --------------------------------------------------------------------


def _jar(
    sections: dict[str, bytes | None],
    signers: list[tuple[str, object, x509.Certificate, list[str] | None]],
    files: list[tuple[str, bytes]],
) -> bytes:
    """A jar from parts. ``sections``: manifest entries (None: listed without a digest);
    ``signers``: (base name, key, certificate, sections its SF lists, or None for a whole-
    manifest digest); ``files``: the entries, in order (a name may repeat)."""
    manifest = (
        "Manifest-Version: 1.0\r\n\r\n"
        + "".join(
            f"Name: {n}\r\n" + (f"SHA-256-Digest: {_b64(d)}\r\n" if d is not None else "")
            + "X-Note: listed\r\n\r\n"
            for n, d in sections.items()
        )
    ).encode()  # fmt: skip
    raw = {
        n: f"Name: {n}\r\n".encode()
        + (f"SHA-256-Digest: {_b64(d)}\r\n".encode() if d is not None else b"")
        + b"X-Note: listed\r\n\r\n"
        for n, d in sections.items()
    }
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as jar:
        jar.writestr("META-INF/MANIFEST.MF", manifest)
        for base, key, cert, listed in signers:
            if listed is None:
                sf = f"Signature-Version: 1.0\r\nSHA-256-Digest-Manifest: {_b64(manifest)}\r\n\r\n"
            else:
                sf = "Signature-Version: 1.0\r\n\r\n" + "".join(
                    f"Name: {n}\r\nSHA-256-Digest: {_b64(raw[n])}\r\n\r\n" for n in listed
                )
            block = (
                pkcs7.PKCS7SignatureBuilder()
                .set_data(sf.encode())
                .add_signer(cert, key, hashes.SHA256())  # type: ignore[arg-type]
                .sign(
                    serialization.Encoding.DER,
                    [pkcs7.PKCS7Options.DetachedSignature, pkcs7.PKCS7Options.Binary],
                )
            )
            jar.writestr(f"META-INF/{base}.SF", sf)
            jar.writestr(f"META-INF/{base}.EC", block)
        for name, data in files:
            jar.writestr(name, data)
    return out.getvalue()


APP, PLANTED = "com/example/App.class", "com/example/Planted.class"
STRANGER_KEY, STRANGER_CERT = _cert("Someone Else")


@pytest.mark.parametrize(
    ("sections", "signers", "files"),
    [
        # the signature file lists only App's section: Planted is in the manifest, unsigned
        ({APP: ENTRY, PLANTED: ENTRY}, [("PUB", SIGNER_KEY, SIGNER, [APP])], [APP, PLANTED]),
        # listed in the manifest with no digest: nothing vouches for its content
        ({APP: ENTRY, PLANTED: None}, [("PUB", SIGNER_KEY, SIGNER, None)], [APP, PLANTED]),
        # a second, untrusted signer covers what the pinned one does not
        (
            {APP: ENTRY, PLANTED: ENTRY},
            [("PUB", SIGNER_KEY, SIGNER, [APP]), ("ZZZ", STRANGER_KEY, STRANGER_CERT, [PLANTED])],
            [APP, PLANTED],
        ),
        # the same name twice: which copy was signed is anyone's guess
        (
            {APP: ENTRY, PLANTED: ENTRY},
            [("PUB", SIGNER_KEY, SIGNER, None)],
            [APP, PLANTED, PLANTED],
        ),
    ],
    ids=["section-not-signed", "no-digest", "untrusted-signer-only", "duplicate-name"],
)
def test_only_what_a_pinned_signer_covers_is_signed(
    tmp_path: Path,
    sections: dict[str, bytes | None],
    signers: list[tuple[str, object, x509.Certificate, list[str] | None]],
    files: list[str],
) -> None:
    import warnings

    with warnings.catch_warnings():
        warnings.simplefilter("ignore")  # zipfile warns about the duplicate name
        jar = _jar(sections, signers, [(n, ENTRY) for n in files])
    policy = _policy(tmp_path / "k", SIGNER)
    result = inspect(write(tmp_path / "d", {"lib/app.jar": jar}), policy_yaml=policy)
    found = _signature_findings(result)
    [missing] = found["package.signature.missing"]
    assert PLANTED in missing.detail["entries"] and APP not in missing.detail["entries"]
    assert "package.signature.invalid" not in found
    assert artifact(result, "lib/app.jar").verifications == ()


def test_a_signature_file_listing_every_section_covers_the_jar(tmp_path: Path) -> None:
    jar = _jar(
        {APP: ENTRY, PLANTED: ENTRY}, [("PUB", SIGNER_KEY, SIGNER, [APP, PLANTED])], [
            (APP, ENTRY), (PLANTED, ENTRY)
        ]
    )  # fmt: skip
    policy = _policy(tmp_path / "k", SIGNER)
    result = inspect(write(tmp_path / "d", {"lib/app.jar": jar}), policy_yaml=policy)
    assert _signature_findings(result) == {}
    [check] = artifact(result, "lib/app.jar").verifications
    assert check.anchor == "publisher"
