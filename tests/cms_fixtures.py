"""CMS signatures for tests: signed with generated keys, with what ``cryptography`` cannot add
(RFC 3161 timestamp tokens and countersignatures in a signer's unsigned attributes) spliced in
with a small DER encoder. Synthetic, as every fixture is; the readers were also checked on real
signed files (see the tests that use these)."""

import hashlib
from datetime import UTC, datetime, timedelta

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.x509.oid import NameOID

from superscrubber104.formats import cms


def _length(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def tlv(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + _length(len(body)) + body


def oid(dotted: str) -> bytes:
    parts = [int(p) for p in dotted.split(".")]
    out = bytearray([parts[0] * 40 + parts[1]])
    for part in parts[2:]:
        chunk = [part & 0x7F]
        part >>= 7
        while part:
            chunk.append(0x80 | (part & 0x7F))
            part >>= 7
        out += bytes(reversed(chunk))
    return tlv(0x06, bytes(out))


def certificate(name: str, *, issuer: tuple | None = None) -> tuple:  # type: ignore[type-arg]
    """(key, certificate): self-signed, or issued by ``issuer`` = (key, certificate)."""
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
    return key, builder.sign(issuer[0] if issuer else key, hashes.SHA256())


def sign(content: bytes, signer: tuple, *, detached: bool) -> bytes:  # type: ignore[type-arg]
    # Binary always: otherwise cryptography rewrites line endings in the content it signs
    options = [pkcs7.PKCS7Options.Binary]
    if detached:
        options.append(pkcs7.PKCS7Options.DetachedSignature)
    return (
        pkcs7.PKCS7SignatureBuilder()
        .set_data(content)
        .add_signer(signer[1], signer[0], hashes.SHA256())
        .sign(serialization.Encoding.DER, options)
    )


def timestamp_token(signature: bytes, tsa: tuple, when: datetime) -> bytes:  # type: ignore[type-arg]
    """An RFC 3161 token over ``signature``: a TSTInfo signed by ``tsa``."""
    imprint = tlv(
        0x30,
        tlv(0x30, oid("2.16.840.1.101.3.4.2.1") + b"\x05\x00")
        + tlv(0x04, hashlib.sha256(signature).digest()),
    )
    gen_time = tlv(0x18, when.strftime("%Y%m%d%H%M%SZ").encode())
    info = tlv(
        0x30,
        tlv(0x02, b"\x01") + oid("1.2.3.4.1") + imprint + tlv(0x02, b"\x2a") + gen_time,
    )
    return sign(info, tsa, detached=False)


def with_unsigned(
    signed: bytes, attributes: list[tuple[str, bytes]], extra_certificates: list[x509.Certificate]
) -> bytes:
    """``signed`` with unsigned attributes added to its first signer, and certificates added."""
    top = cms._tlv(signed, 0)
    content_type, explicit = cms._children(signed, top)
    [signed_data] = cms._children(signed, explicit)
    parts = cms._children(signed, signed_data)
    rebuilt = []
    for index, part in enumerate(parts):
        raw = part.raw(signed)
        if part.tag == 0xA0 and extra_certificates:
            more = b"".join(c.public_bytes(serialization.Encoding.DER) for c in extra_certificates)
            raw = tlv(0xA0, part.body(signed) + more)
        elif index == len(parts) - 1:  # signer infos: the first gets the unsigned attributes
            infos = cms._children(signed, part)
            first = infos[0]
            body = first.body(signed) + tlv(
                0xA1,
                b"".join(tlv(0x30, oid(name) + tlv(0x31, value)) for name, value in attributes),
            )
            raw = tlv(0x31, tlv(0x30, body) + b"".join(i.raw(signed) for i in infos[1:]))
        rebuilt.append(raw)
    inner = tlv(0x30, b"".join(rebuilt))
    return tlv(0x30, content_type.raw(signed) + tlv(0xA0, inner))


def countersignature(signature: bytes, counter: tuple) -> bytes:  # type: ignore[type-arg]
    """A SignerInfo by ``counter`` over ``signature`` (a PKCS #9 countersignature's value)."""
    detached = sign(signature, counter, detached=True)
    top = cms._tlv(detached, 0)
    [signed_data] = cms._children(detached, cms._children(detached, top)[1])
    infos = [p for p in cms._children(detached, signed_data) if p.tag == 0x31][-1]
    return cms._children(detached, infos)[0].raw(detached)


COUNTERSIGNATURE = "1.2.840.113549.1.9.6"
TIMESTAMP = "1.2.840.113549.1.9.16.2.14"
