"""CMS (PKCS #7) SignedData, read and verified statically (RFC 5652).

Jar signatures (``META-INF/*.RSA``, ``*.EC``, ``*.DSA``), NuGet's ``.signature.p7s`` and others
are CMS SignedData. ``cryptography`` can build these but not verify them, so this module reads
the DER itself, strictly and within bounds, and checks one signer:

* the content's digest against the signed ``messageDigest`` attribute (or the content itself is
  what is signed, when there are no signed attributes);
* the signature over the signed attributes, with the signer certificate's public key (RSA PKCS #1
  v1.5, DSA, ECDSA or Ed25519);
* a chain from the signer certificate to a pinned anchor certificate, each link checked with
  ``verify_directly_issued_by``, every issuer checked as a certificate authority allowed to
  issue it, and the chain checked as issued for the purpose (``x509path``). Validity is
  checked only at the signed ``signingTime``: a time the signer did not sign is not trusted,
  and without one the dates are reported, not judged.

Nothing here decides trust beyond that: the caller says which anchors are pinned for what.
"""

from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed25519, padding, rsa
from cryptography.x509.oid import ObjectIdentifier

from superscrubber104.formats import x509path

_MAX_DEPTH = 32


class CMSError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class _TLV:
    tag: int
    start: int  # of the whole element, header included
    value: int  # of the content
    end: int

    def raw(self, data: bytes) -> bytes:
        return data[self.start : self.end]

    def body(self, data: bytes) -> bytes:
        return data[self.value : self.end]


def _tlv(data: bytes, pos: int, limit: int | None = None) -> _TLV:
    limit = len(data) if limit is None else limit
    if pos + 2 > limit:
        raise CMSError("truncated DER")
    tag = data[pos]
    if tag & 0x1F == 0x1F:
        raise CMSError("multi-byte DER tags are not used by CMS")
    first = data[pos + 1]
    at = pos + 2
    if first < 0x80:
        length = first
    else:
        count = first & 0x7F
        if count == 0 or count > 4 or at + count > limit:
            raise CMSError("indefinite or oversized DER length")
        length = int.from_bytes(data[at : at + count], "big")
        at += count
    if at + length > limit:
        raise CMSError("DER element runs past its container")
    return _TLV(tag, pos, at, at + length)


def _children(data: bytes, node: _TLV) -> list[_TLV]:
    out, pos = [], node.value
    while pos < node.end:
        child = _tlv(data, pos, node.end)
        out.append(child)
        pos = child.end
    return out


def _oid(data: bytes, node: _TLV) -> str:
    if node.tag != 0x06:
        raise CMSError("expected an OBJECT IDENTIFIER")
    raw = node.body(data)
    if not raw:
        raise CMSError("empty OBJECT IDENTIFIER")
    parts = [raw[0] // 40, raw[0] % 40] if raw[0] < 80 else [2, raw[0] - 80]
    value = 0
    for byte in raw[1:]:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(value)
            value = 0
    return ".".join(str(p) for p in parts)


_DIGESTS: dict[str, type[hashes.HashAlgorithm]] = {
    "1.3.14.3.2.26": hashes.SHA1,
    "2.16.840.1.101.3.4.2.1": hashes.SHA256,
    "2.16.840.1.101.3.4.2.2": hashes.SHA384,
    "2.16.840.1.101.3.4.2.3": hashes.SHA512,
}
_SIGNED_DATA = "1.2.840.113549.1.7.2"
_MESSAGE_DIGEST = "1.2.840.113549.1.9.4"
_SIGNING_TIME = "1.2.840.113549.1.9.5"
_COUNTERSIGNATURE = "1.2.840.113549.1.9.6"
_TIMESTAMP_ATTRIBUTE = "1.2.840.113549.1.9.16.2.14"  # an RFC 3161 time-stamp token
_RSA = (
    "1.2.840.113549.1.1.1",
    "1.2.840.113549.1.1.5",
    "1.2.840.113549.1.1.11",
    "1.2.840.113549.1.1.12",
    "1.2.840.113549.1.1.13",
)
_ECDSA = ("1.2.840.10045.2.1", "1.2.840.10045.4.3.2", "1.2.840.10045.4.3.3", "1.2.840.10045.4.3.4")
_ED25519 = "1.3.101.112"
_DSA = (
    "1.2.840.10040.4.1",
    "1.2.840.10040.4.3",
    "2.16.840.1.101.3.4.3.1",
    "2.16.840.1.101.3.4.3.2",
)


@dataclass(frozen=True, slots=True)
class Signer:
    digest: str  # digest algorithm OID
    signature_algorithm: str
    signature: bytes
    signed_attributes: bytes | None  # DER, re-tagged as a SET, as it was signed
    message_digest: bytes | None
    signing_time: datetime | None
    issuer: bytes | None  # DER Name, with serial, or a subject key identifier
    serial: int | None
    key_id: bytes | None
    unsigned: tuple[tuple[str, bytes], ...] = ()  # (attribute OID, each value's DER)


@dataclass(frozen=True, slots=True)
class SignedData:
    content: bytes | None  # encapsulated content, if any
    certificates: tuple[x509.Certificate, ...]
    signers: tuple[Signer, ...]


@dataclass
class Result:
    valid: bool
    reason: str | None = None
    signer: str | None = None  # the signer certificate's subject
    anchor: str | None = None  # the name of the pinned anchor its chain reached
    details: dict[str, Any] = field(default_factory=dict)
    # the signature itself holds (content and signer key); only the chain to a pinned
    # certificate may still be missing. False when the signed content was altered.
    signature_valid: bool = False
    unreadable: bool = False  # the signature could not be parsed: not assessed, not altered


def parse(data: bytes) -> SignedData:
    """A CMS ContentInfo holding SignedData. Raises ``CMSError`` on anything else."""
    top = _tlv(data, 0)
    if top.tag != 0x30:
        raise CMSError("not a CMS ContentInfo")
    info = _children(data, top)
    if len(info) < 2 or _oid(data, info[0]) != _SIGNED_DATA or info[1].tag != 0xA0:
        raise CMSError("not CMS SignedData")
    [signed] = _children(data, info[1])
    parts = _children(data, signed)
    if len(parts) < 4:
        raise CMSError("SignedData is incomplete")
    encap = _children(data, parts[2])
    content = None
    if len(encap) > 1 and encap[1].tag == 0xA0:
        [octets] = _children(data, encap[1])
        content = octets.body(data)
    certificates: list[x509.Certificate] = []
    index = 3
    if parts[index].tag == 0xA0:
        for cert in _children(data, parts[index]):
            if cert.tag == 0x30:
                try:
                    certificates.append(x509.load_der_x509_certificate(cert.raw(data)))
                except ValueError as exc:
                    raise CMSError(f"unreadable certificate: {exc}") from exc
        index += 1
    if index < len(parts) and parts[index].tag == 0xA1:
        index += 1  # CRLs: not used
    if index >= len(parts) or parts[index].tag != 0x31:
        raise CMSError("SignedData has no signer infos")
    signers = tuple(_signer(data, node) for node in _children(data, parts[index]))
    if not signers:
        raise CMSError("SignedData has no signer")
    return SignedData(content, tuple(certificates), signers)


def _signer(data: bytes, node: _TLV) -> Signer:
    fields = _children(data, node)
    if len(fields) < 5:
        raise CMSError("SignerInfo is incomplete")
    sid = fields[1]
    issuer = serial = key_id = None
    if sid.tag == 0x30:
        name, number = _children(data, sid)[:2]
        issuer, serial = name.raw(data), int.from_bytes(number.body(data), "big", signed=True)
    elif sid.tag == 0x80:
        key_id = sid.body(data)
    digest = _oid(data, _children(data, fields[2])[0])
    at = 3
    attributes = message_digest = None
    signing_time = None
    if fields[at].tag == 0xA0:
        raw = fields[at].raw(data)
        attributes = b"\x31" + raw[1:]  # signed as a SET OF, not with the [0] tag
        for attribute in _children(data, fields[at]):
            kind, values = _children(data, attribute)[:2]
            first = _children(data, values)[0]
            attribute_type = _oid(data, kind)
            if attribute_type == _MESSAGE_DIGEST:
                message_digest = first.body(data)
            elif attribute_type == _SIGNING_TIME:
                signing_time = _time(data, first)
        at += 1
    algorithm = _oid(data, _children(data, fields[at])[0])
    signature = fields[at + 1].body(data)
    unsigned: list[tuple[str, bytes]] = []
    if len(fields) > at + 2 and fields[at + 2].tag == 0xA1:  # timestamps, countersignatures
        for attribute in _children(data, fields[at + 2]):
            kind, values = _children(data, attribute)[:2]
            unsigned_type = _oid(data, kind)
            unsigned += [(unsigned_type, value.raw(data)) for value in _children(data, values)]
    return Signer(
        digest, algorithm, signature, attributes, message_digest, signing_time, issuer, serial,
        key_id, tuple(unsigned),
    )  # fmt: skip


def _time(data: bytes, node: _TLV) -> datetime | None:
    text = node.body(data).decode("ascii", "replace")
    try:
        if node.tag == 0x17:  # UTCTime: YYMMDDHHMMSSZ
            parsed = datetime.strptime(text, "%y%m%d%H%M%SZ")
        elif node.tag == 0x18:  # GeneralizedTime, fractions of a second dropped
            parsed = datetime.strptime(text.split(".")[0].rstrip("Z") + "Z", "%Y%m%d%H%M%SZ")
        else:
            return None
    except ValueError:
        return None
    return parsed.replace(tzinfo=UTC)


def _certificate_for(signed: SignedData, signer: Signer) -> x509.Certificate | None:
    for cert in signed.certificates:
        if (
            signer.serial is not None
            and cert.serial_number == signer.serial
            and (signer.issuer is None or cert.issuer.public_bytes() == signer.issuer)
        ):
            return cert
        if signer.key_id is not None:
            try:
                ski = cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier)
            except x509.ExtensionNotFound:
                continue
            if ski.value.digest == signer.key_id:
                return cert
    return None


def _der_sorted(attributes: bytes) -> bytes:
    """The same SET OF with its elements in DER order (sorted by their encodings)."""
    node = _tlv(attributes, 0)
    elements = sorted(child.raw(attributes) for child in _children(attributes, node))
    return attributes[: node.value - node.start] + b"".join(elements)


def _check_signature(cert: x509.Certificate, signer: Signer, signed_bytes: bytes) -> None:
    key = cert.public_key()
    algorithm = _DIGESTS.get(signer.digest)
    if algorithm is None:
        raise CMSError(f"unsupported digest algorithm {signer.digest}")
    if isinstance(key, rsa.RSAPublicKey) and signer.signature_algorithm in _RSA:
        key.verify(signer.signature, signed_bytes, padding.PKCS1v15(), algorithm())
    elif isinstance(key, ec.EllipticCurvePublicKey) and signer.signature_algorithm in _ECDSA:
        key.verify(signer.signature, signed_bytes, ec.ECDSA(algorithm()))
    elif isinstance(key, ed25519.Ed25519PublicKey) and signer.signature_algorithm == _ED25519:
        key.verify(signer.signature, signed_bytes)
    elif isinstance(key, dsa.DSAPublicKey) and signer.signature_algorithm in _DSA:
        key.verify(signer.signature, signed_bytes, algorithm())
    else:
        raise CMSError(f"unsupported signature algorithm {signer.signature_algorithm}")


def _digest(algorithm: type[hashes.HashAlgorithm], content: bytes) -> bytes:
    h = hashes.Hash(algorithm())
    h.update(content)
    return h.finalize()


def verify(
    data: bytes,
    content: bytes | None,
    anchors: Sequence[tuple[str, x509.Certificate]],
    timestamp_anchors: Sequence[tuple[str, x509.Certificate]] | None = None,
    purpose: ObjectIdentifier = x509path.CODE_SIGNING,
) -> Result:
    """Verify CMS SignedData ``data`` over ``content`` (detached), or over its own encapsulated
    content when ``content`` is None, against the pinned ``anchors`` (name, certificate), with a
    chain issued for ``purpose``."""
    try:
        signed = parse(data)
    except (CMSError, IndexError, ValueError) as exc:
        return Result(False, f"unreadable CMS signature: {exc}", unreadable=True)
    body = content if content is not None else signed.content
    if body is None:
        return Result(False, "the signature carries no content and none was given")
    last = Result(False, "no signer could be verified")
    for signer in signed.signers:
        result = _verify_signer(signed, signer, body, anchors, timestamp_anchors, purpose)
        if result.valid:
            return result
        if result.signature_valid or not last.signature_valid:
            last = result  # an untrusted but intact signature says more than a broken one
    return last


def _verify_signer(
    signed: SignedData,
    signer: Signer,
    body: bytes,
    anchors: Sequence[tuple[str, x509.Certificate]],
    timestamp_anchors: Sequence[tuple[str, x509.Certificate]] | None = None,
    purpose: ObjectIdentifier = x509path.CODE_SIGNING,
) -> Result:
    cert = _certificate_for(signed, signer)
    if cert is None:
        return Result(False, "the signer's certificate is not in the signature")
    subject = cert.subject.rfc4514_string()
    algorithm = _DIGESTS.get(signer.digest)
    if algorithm is None:
        return Result(False, f"unsupported digest algorithm {signer.digest}", subject)
    if signer.signed_attributes is not None:
        if signer.message_digest != _digest(algorithm, body):
            return Result(False, "the content does not match the signed digest", subject)
        # as sent, then in DER's canonical order: some signers (the VS Marketplace) sign the
        # sorted SET OF and send it unsorted; the attributes are the same set either way
        candidates = [signer.signed_attributes, _der_sorted(signer.signed_attributes)]
    else:
        candidates = [body]
    try:
        for index, signed_bytes in enumerate(dict.fromkeys(candidates)):
            try:
                _check_signature(cert, signer, signed_bytes)
                break
            except InvalidSignature:
                if index == len(dict.fromkeys(candidates)) - 1:
                    raise
    except InvalidSignature:
        return Result(False, "the signature does not verify", subject)
    except (CMSError, ValueError, TypeError) as exc:
        return Result(False, f"the signature cannot be checked: {exc}", subject)
    details: dict[str, Any] = {
        "signingTime": signer.signing_time.isoformat() if signer.signing_time else None
    }
    at = signer.signing_time
    token = next((raw for name, raw in signer.unsigned if name == _TIMESTAMP_ATTRIBUTE), None)
    if token is not None and timestamp_anchors is None:
        details["timestampProblem"] = "not checked: no timestamp authority is pinned"
    elif token is not None and timestamp_anchors is not None:
        stamped, stamp = verify_timestamp(token, signer.signature, timestamp_anchors)
        if stamped is not None:  # a trusted authority's time is the strongest one there is
            at = stamped
            details["timestamp"] = {
                "time": stamped.isoformat(),
                "authority": stamp.signer,
                "anchor": stamp.anchor,
            }
        else:
            details["timestampProblem"] = stamp.reason
    if at is None:
        details["validity"] = "not checked: no signed or trusted time"
    anchor, problem = _chain(cert, signed.certificates, anchors, at, purpose)
    if anchor is None:
        return Result(False, problem, subject, None, details, signature_valid=True)
    return Result(True, None, subject, anchor, details, signature_valid=True)


def _chain(
    cert: x509.Certificate,
    pool: Sequence[x509.Certificate],
    anchors: Sequence[tuple[str, x509.Certificate]],
    at: datetime | None,
    purpose: ObjectIdentifier,
) -> tuple[str | None, str]:
    """(the anchor reached, why not): each link checked, each issuer a certificate authority
    allowed to issue for ``purpose``; validity only at a signed time."""
    if not anchors:
        return None, "no certificate is pinned for this kind of signature"
    problem = x509path.purpose_problem(cert, purpose)
    if problem:
        return None, problem
    current = cert
    below = 0  # certificate authorities between the next issuer and the signer
    for _ in range(_MAX_DEPTH):
        if at is not None and not (
            current.not_valid_before_utc <= at <= current.not_valid_after_utc
        ):
            return None, f"{current.subject.rfc4514_string()} was not valid at the signing time"
        for name, anchor in anchors:
            if current == anchor:
                return name, ""
            try:
                current.verify_directly_issued_by(anchor)
            except (ValueError, TypeError, InvalidSignature):
                continue
            return name, ""
        issuer = next((c for c in pool if c != current and c.subject == current.issuer), None)
        if issuer is None:
            return None, "the certificate chain does not reach a pinned certificate"
        try:
            current.verify_directly_issued_by(issuer)
        except (ValueError, TypeError, InvalidSignature):
            return None, "a certificate in the chain is not signed by its issuer"
        problem = x509path.issuer_problem(issuer, below, purpose)
        if problem:
            return None, problem
        below += 0 if x509path.self_issued(issuer) else 1
        current = issuer
    return None, "the certificate chain is too long"


def verify_timestamp(
    token: bytes,
    signature: bytes,
    anchors: Sequence[tuple[str, x509.Certificate]],
) -> tuple[datetime | None, Result]:
    """An RFC 3161 timestamp token over ``signature``: (its time, or None, and why). The token is
    itself CMS over a TSTInfo; its message imprint must be the digest of the signature value,
    and it must verify to a pinned timestamp authority."""
    result = verify(token, None, anchors, purpose=x509path.TIME_STAMPING)
    if not result.valid:
        return None, result
    try:
        info = parse(token).content or b""
        fields = _children(info, _tlv(info, 0))
        imprint = _children(info, fields[2])
        algorithm = _DIGESTS.get(_oid(info, _children(info, imprint[0])[0]))
        hashed = imprint[1].body(info)
        when = _time(info, fields[4])
    except (CMSError, IndexError, ValueError) as exc:
        return None, Result(False, f"unreadable timestamp: {exc}", unreadable=True)
    if algorithm is None or hashed != _digest(algorithm, signature):
        return None, Result(False, "the timestamp is not over this signature", result.signer)
    if when is None:
        return None, Result(False, "the timestamp has no readable time", result.signer)
    return when, result


def countersignatures(
    data: bytes,
    anchors: Sequence[tuple[str, x509.Certificate]],
    timestamp_anchors: Sequence[tuple[str, x509.Certificate]] | None = None,
) -> list[Result]:
    """Every countersignature (PKCS #9) on the signers of ``data``, each verified over the
    signature value it countersigns: a repository's countersignature on an author's signature."""
    try:
        signed = parse(data)
    except (CMSError, IndexError, ValueError) as exc:
        return [Result(False, f"unreadable CMS signature: {exc}", unreadable=True)]
    out = []
    for signer in signed.signers:
        for name, raw in signer.unsigned:
            if name != _COUNTERSIGNATURE:
                continue
            try:
                counter = _signer(raw, _tlv(raw, 0))
            except (CMSError, IndexError, ValueError) as exc:
                out.append(Result(False, f"unreadable countersignature: {exc}", unreadable=True))
                continue
            out.append(
                _verify_signer(signed, counter, signer.signature, anchors, timestamp_anchors)
            )
    return out
