"""What each certificate in a chain is allowed to do (RFC 5280 §4.2.1.3, §4.2.1.9, §4.2.1.12).

A signature that verifies up to a pinned certificate is not enough on its own: every certificate
that issued another one must be a certificate authority, allowed to sign certificates, within its
path length, and the chain must be issued for what it is being used for (code signing, or time
stamping for a timestamp authority). Without these checks, any end-entity certificate under a
pinned root (a web server's, say) could mint a "code signing" certificate in any name.

A pinned certificate is trusted as given: the owner pinned it, so it is not itself judged here.
An extension that cannot be read is a problem, never a pass.
"""

from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID, ObjectIdentifier

CODE_SIGNING = ExtendedKeyUsageOID.CODE_SIGNING
TIME_STAMPING = ExtendedKeyUsageOID.TIME_STAMPING

_PURPOSES = {CODE_SIGNING: "code signing", TIME_STAMPING: "time stamping"}


def _name(cert: x509.Certificate) -> str:
    return cert.subject.rfc4514_string() or "a certificate with no subject"


def purpose_problem(cert: x509.Certificate, purpose: ObjectIdentifier) -> str | None:
    """Why ``cert`` may not be used for ``purpose``, or None. No extended key usage means any."""
    try:
        usage = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    except x509.ExtensionNotFound:
        return None
    except ValueError as exc:
        return f"{_name(cert)} has an unreadable extension: {exc}"
    if purpose in usage or ExtendedKeyUsageOID.ANY_EXTENDED_KEY_USAGE in usage:
        return None
    return f"{_name(cert)} is not issued for {_PURPOSES.get(purpose, purpose.dotted_string)}"


def issuer_problem(cert: x509.Certificate, below: int, purpose: ObjectIdentifier) -> str | None:
    """Why ``cert`` may not issue the certificate below it, or None. ``below`` counts the
    certificate authorities already between it and the signer (RFC 5280's path length)."""
    try:
        constraints = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    except x509.ExtensionNotFound:
        return f"{_name(cert)} is not a certificate authority, so it cannot issue certificates"
    except ValueError as exc:
        return f"{_name(cert)} has an unreadable extension: {exc}"
    if not constraints.ca:
        return f"{_name(cert)} is not a certificate authority, so it cannot issue certificates"
    try:
        usage = cert.extensions.get_extension_for_class(x509.KeyUsage).value
    except x509.ExtensionNotFound:
        usage = None
    except ValueError as exc:
        return f"{_name(cert)} has an unreadable extension: {exc}"
    if usage is not None and not usage.key_cert_sign:
        return f"{_name(cert)} may not sign certificates"
    if constraints.path_length is not None and below > constraints.path_length:
        return f"the chain below {_name(cert)} is longer than its path length allows"
    return purpose_problem(cert, purpose)


def self_issued(cert: x509.Certificate) -> bool:
    return cert.subject == cert.issuer
