"""The policy's own signature, checked against the machine's policy trust file.

The policy is the receiving side's root of trust: it pins every key, scanner, waiver and rule. Its
digest is in every assessment, so a changed policy is evident afterwards; a signed policy stops
one from being used at all. Its signature cannot be checked with a key the policy holds itself,
so the keys that may sign policies live apart from it, in a small file the system owner installs
once per machine (``policy-trust.yaml``, in ``/etc/superscrubber104/`` or, on Windows, the
common application data folder's ``superscrubber104\\``). It lists those keys and how many of
them must sign (``quorum``: 2 makes every policy change a two-person decision).

When the file is present, every command that reads a policy refuses one that is not signed by a
quorum of listed, valid keys, that was changed after it was signed, or that carries a signature
from a listed key that does not verify: nothing is inspected under a policy no one vouched for.
The built-in defaults are not signed either. When the file is absent, policies run as before,
and the assessment records the policy as unsigned (``policy.unsigned``).

The signature is a DSSE envelope beside the policy (``policy.yaml.sig``) over the SHA-256 of the
policy's bytes, the same bytes the policy is read from (pinned files are covered by their hashes
in it). Each signer adds a signature (``superscrubber104 policy sign``); editing the policy
invalidates them all.
"""

import contextlib
import json
import sys
from dataclasses import dataclass
from datetime import date
from pathlib import Path

from superscrubber104.core.canonical import sha256_digest
from superscrubber104.core.errors import ConfigError, Superscrubber104Error
from superscrubber104.core.signing import (
    Envelope,
    Signature,
    SigningError,
    SigningKey,
    VerifyKey,
    load_verify_key,
    sign_envelope,
)
from superscrubber104.core.yamlio import Reader, load_yaml_file

PAYLOAD_TYPE = "application/vnd.superscrubber104.policy-sha256"
TRUST_NAME = "policy-trust.yaml"
_SIGNATURE_LIMIT = 1 << 20


class PolicyRefused(Superscrubber104Error):
    """The policy may not be used on this machine: a refusal (exit code 3), not a usage error."""


@dataclass(frozen=True, slots=True)
class TrustedSigner:
    key_id: str
    holder: str
    key: VerifyKey
    valid_from: date | None = None
    valid_until: date | None = None
    revoked: bool = False

    def usable(self, today: date) -> bool:
        if self.revoked:
            return False
        if self.valid_from and today < self.valid_from:
            return False
        return not (self.valid_until and today > self.valid_until)


@dataclass(frozen=True, slots=True)
class PolicyTrust:
    source: str
    quorum: int
    signers: tuple[TrustedSigner, ...]

    def key(self, key_id: str, today: date) -> VerifyKey | None:
        found = next((s for s in self.signers if s.key_id == key_id), None)
        return found.key if found is not None and found.usable(today) else None


def _common_appdata() -> Path:
    """Windows' common application data folder, from the shell rather than the environment,
    which whoever runs the command controls."""
    import ctypes
    from ctypes import wintypes

    buffer = ctypes.create_unicode_buffer(wintypes.MAX_PATH)
    windll = ctypes.windll  # type: ignore[attr-defined,unused-ignore]
    if windll.shell32.SHGetFolderPathW(None, 0x0023, None, 0, buffer) == 0:  # CSIDL_COMMON_APPDATA
        return Path(buffer.value)
    return Path("C:/ProgramData")


def trust_location() -> Path:
    """Where this machine's policy trust file is. Not configurable from the command line or the
    environment: whoever runs a command must not choose who may sign its policy."""
    windows = sys.platform == "win32"
    if windows:
        return _common_appdata() / "superscrubber104" / TRUST_NAME
    return Path("/etc/superscrubber104") / TRUST_NAME


def load_trust(path: Path | None = None) -> PolicyTrust | None:
    """This machine's policy trust file, or None when there is none. A trust file that cannot be
    read refuses every policy: the machine was meant to require signed policies."""
    path = path or trust_location()
    try:
        present = path.is_file()
    except OSError as exc:
        raise PolicyRefused(f"the policy trust file {path} cannot be checked: {exc}") from exc
    if not present:
        return None
    try:
        data, _ = load_yaml_file(path)
        doc = Reader(data, source=str(path))
        if doc.req_str("apiVersion") != "superscrubber104/v1alpha1":
            raise doc.error("expected apiVersion: superscrubber104/v1alpha1", "apiVersion")
        if doc.req_str("kind") != "PolicyTrust":
            raise doc.error("expected kind: PolicyTrust", "kind")
        quorum = doc.opt_int("quorum") or 1
        signers = []
        for s in doc.sections("signers"):
            key_id = s.req_str("keyId")
            try:
                key = load_verify_key(s.req_str("publicKey").encode())
            except SigningError as exc:
                raise s.error(str(exc), "publicKey") from exc
            if key.key_id != key_id:
                raise s.error(f"the key has key id {key.key_id}", "keyId")
            signers.append(
                TrustedSigner(
                    key_id=key_id,
                    holder=s.req_str("holder"),
                    key=key,
                    valid_from=s.opt_date("validFrom"),
                    valid_until=s.opt_date("validUntil"),
                    revoked=bool(s.opt_bool("revoked")),
                )
            )
            s.done()
        doc.done()
        if quorum < 1 or quorum > len(signers):
            raise doc.error(f"quorum {quorum} needs that many listed signers", "quorum")
        if len({s.key_id for s in signers}) != len(signers):
            raise doc.error("a key is listed twice", "signers")
    except ConfigError as exc:
        raise PolicyRefused(f"the policy trust file cannot be used: {exc}") from exc
    return PolicyTrust(str(path), quorum, tuple(signers))


def signature_path(policy: Path) -> Path:
    return policy.with_name(policy.name + ".sig")


def _envelope(policy: Path) -> Envelope | None:
    where = signature_path(policy)
    try:
        if not where.is_file():
            return None
        if where.stat().st_size > _SIGNATURE_LIMIT:
            raise SigningError("the signature file is larger than any signature")
        return Envelope.from_data(json.loads(where.read_bytes()))
    except (OSError, ValueError) as exc:
        raise SigningError(f"{where}: {exc}") from exc


def signed_by(
    policy: Path | None, raw: bytes | None, trust: PolicyTrust, today: date
) -> tuple[tuple[str, ...], str | None]:
    """(listed keys whose valid signature covers these policy bytes, why the policy may not be
    used, or None). ``raw`` must be the bytes the policy was read from."""
    if policy is None or raw is None:
        return (), "the built-in default policy is not signed: give a signed policy (--policy)"
    try:
        envelope = _envelope(policy)
    except SigningError as exc:
        return (), f"its signature cannot be read: {exc}"
    if envelope is None:
        return (), f"it is not signed (no {signature_path(policy).name} beside it)"
    if envelope.payload_type != PAYLOAD_TYPE:
        return (), "its signature file is not a policy signature"
    if envelope.payload.decode("ascii", "replace") != sha256_digest(raw):
        return (), "it was changed after it was signed"
    good, bad = envelope.verified_by(lambda key_id: trust.key(key_id, today))
    if bad:
        return (), f"a signature by a listed key does not verify ({', '.join(sorted(bad))})"
    signers = tuple(sorted(set(good)))
    if len(signers) < trust.quorum:
        return signers, (
            f"it is signed by {len(signers)} of the {trust.quorum} listed, valid keys this "
            "machine requires"
        )
    return signers, None


def require(policy: Path | None, raw: bytes | None, today: date) -> tuple[str, ...] | None:
    """The listed keys that signed the policy, or None when this machine has no trust file.
    Raises PolicyRefused when the machine requires a signed policy and this one is not."""
    trust = load_trust()
    if trust is None:
        return None
    signers, problem = signed_by(policy, raw, trust, today)
    if problem is not None:
        name = policy.name if policy is not None else "the policy"
        raise PolicyRefused(
            f"{name} may not be used on this machine: {problem} (policy trust file {trust.source})"
        )
    return signers


def sign(policy: Path, key: SigningKey) -> tuple[Path, int]:
    """Add ``key``'s signature to the policy's signature file; signatures over other bytes (an
    earlier version of the policy) are dropped. Returns the file and how many signatures it
    holds."""
    raw = policy.read_bytes()
    payload = sha256_digest(raw).encode("ascii")
    kept: tuple[Signature, ...] = ()
    with contextlib.suppress(SigningError):
        existing = _envelope(policy)
        if existing is not None and (existing.payload_type, existing.payload) == (
            PAYLOAD_TYPE,
            payload,
        ):
            kept = tuple(s for s in existing.signatures if s.key_id != key.key_id)
    fresh = sign_envelope(PAYLOAD_TYPE, payload, key)
    envelope = Envelope(PAYLOAD_TYPE, payload, (*kept, *fresh.signatures))
    where = signature_path(policy)
    where.write_text(json.dumps(envelope.to_data(), indent=2) + "\n", encoding="utf-8")
    return where, len(envelope.signatures)
