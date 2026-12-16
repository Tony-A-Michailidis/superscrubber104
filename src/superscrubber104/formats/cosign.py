"""Cosign's image signatures, as an OCI layout keeps them beside the image.

``cosign sign`` stores a signature as an OCI manifest tagged ``sha256-<image digest>.sig``. Each
of its layers is one signature: the layer blob is a *simple signing* payload, a small JSON
document naming the signed image by manifest digest, and the layer's annotations hold the rest:

* ``dev.cosignproject.cosign/signature``: the signature over the payload's bytes, base64;
* ``dev.sigstore.cosign/certificate`` and ``.../chain``: the signer's certificate and its chain,
  PEM, when it signed with a certificate or keyless (a Fulcio certificate);
* ``dev.sigstore.cosign/bundle``: the Rekor transparency-log entry and its signed promise.

The layer becomes a message-signature ``Bundle`` (``formats/sigstore.py``) so that it is verified
exactly as Zarf's and the model signatures are, offline, against what the policy pins. Anything
malformed is a ``BundleError``.
"""

import base64
import json
import re
from dataclasses import dataclass
from typing import Any

from cryptography import x509

from superscrubber104.formats.sigstore import Bundle, BundleError

SIMPLE_SIGNING = "application/vnd.dev.cosign.simplesigning.v1+json"
SIGNATURE = "dev.cosignproject.cosign/signature"
CERTIFICATE = "dev.sigstore.cosign/certificate"
CHAIN = "dev.sigstore.cosign/chain"
REKOR = "dev.sigstore.cosign/bundle"
TIMESTAMP = "dev.sigstore.cosign/rfc3161timestamp"
_TYPE = "cosign container image signature"
_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")


@dataclass(frozen=True, slots=True)
class ImageSignature:
    bundle: Bundle
    digest: str  # the manifest the payload names, sha256:...
    reference: str | None  # the image name the payload names, if any


def _text(value: object, what: str) -> str:
    if not isinstance(value, str) or not value:
        raise BundleError(f"{what} is missing")
    return value


def _tlog(annotation: str) -> dict[str, Any]:
    """The Rekor annotation as a Sigstore bundle's log entry, which ``verify_sigstore`` reads."""
    doc = json.loads(annotation)
    payload = doc["Payload"]
    return {
        "logIndex": int(payload["logIndex"]),
        "logId": {"keyId": base64.b64encode(bytes.fromhex(payload["logID"])).decode()},
        "integratedTime": int(payload["integratedTime"]),
        "canonicalizedBody": _text(payload["body"], "the log entry's body"),
        "inclusionPromise": {
            "signedEntryTimestamp": _text(doc["SignedEntryTimestamp"], "the log's promise")
        },
    }


def parse_layer(annotations: dict[str, Any], payload: bytes) -> ImageSignature:
    """One signature layer: its annotations and the payload blob's bytes."""
    try:
        return _parse_layer(annotations, payload)
    except BundleError:
        raise
    except (AttributeError, TypeError, KeyError, IndexError, ValueError, RecursionError) as exc:
        raise BundleError(f"malformed cosign signature: {type(exc).__name__}: {exc}") from exc


def _parse_layer(annotations: dict[str, Any], payload: bytes) -> ImageSignature:
    doc = json.loads(payload)
    critical = doc["critical"]
    if str(critical["type"]).lower() != _TYPE:
        raise BundleError(f"the payload is not a {_TYPE}: {str(critical['type'])[:100]}")
    digest = _text(critical["image"]["docker-manifest-digest"], "the signed image digest")
    if not _DIGEST.match(digest):
        raise BundleError(f"the signed image digest is not a sha256 digest: {digest[:100]}")
    identity = critical.get("identity")
    reference = identity.get("docker-reference") if isinstance(identity, dict) else None
    encoded = _text(annotations.get(SIGNATURE), "the signature annotation")
    try:
        signature = base64.b64decode(encoded, validate=True)
    except ValueError as exc:
        raise BundleError("the signature annotation is not base64") from exc
    certificates: list[x509.Certificate] = []
    if annotations.get(CERTIFICATE):
        certificates += x509.load_pem_x509_certificates(
            _text(annotations[CERTIFICATE], "the certificate").encode()
        )[:1]
        if annotations.get(CHAIN):
            certificates += x509.load_pem_x509_certificates(
                _text(annotations[CHAIN], "the chain").encode()
            )
    tlog = (_tlog(_text(annotations[REKOR], "the log entry")),) if annotations.get(REKOR) else ()
    bundle = Bundle(
        media_type=SIMPLE_SIGNING,
        payload_type=SIMPLE_SIGNING,
        payload=payload,
        signature=signature,
        key_hint=None,
        certificates=tuple(certificates),
        tlog=tlog,
        statement={},
        kind="message",
    )
    return ImageSignature(bundle, digest, str(reference)[:300] if reference else None)
