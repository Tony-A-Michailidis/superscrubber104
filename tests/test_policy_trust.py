"""Signed policies: where a machine has a policy trust file, only a policy signed by its quorum of
listed, valid keys is used; without one, policies run as before and are recorded as unsigned."""

import base64
import json
from datetime import date
from pathlib import Path

import pytest
from click.testing import CliRunner

from superscrubber104.cli import main
from superscrubber104.core import policy_trust
from superscrubber104.core.model import Assessment, Result
from superscrubber104.core.policy import Policy, load_policy
from superscrubber104.core.signing import SigningKey, generate_key, save_key
from superscrubber104.pack import pack
from tests.helpers import NOW, make_delivery

POLICY = (
    "apiVersion: superscrubber104/v1alpha1\nkind: Policy\nmetadata: {name: site, version: '1'}\n"
)


def run(*args: object) -> tuple[int, str]:
    result = CliRunner().invoke(main, [str(a) for a in args])
    return result.exit_code, result.output


def write_policy(directory: Path, text: str = POLICY) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / "policy.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def trust_file(
    monkeypatch: pytest.MonkeyPatch,
    where: Path,
    keys: list[SigningKey],
    *,
    quorum: int | None = None,
    extra: dict[int, str] | None = None,
) -> Path:
    """Install a policy trust file listing ``keys`` (``extra`` adds lines to a signer)."""
    lines = ["apiVersion: superscrubber104/v1alpha1", "kind: PolicyTrust"]
    if quorum is not None:
        lines.append(f"quorum: {quorum}")
    lines.append("signers:")
    for n, key in enumerate(keys):
        pem = key.verify_key.pem().decode().strip().splitlines()
        lines += [f"  - holder: officer {n}", f"    keyId: {key.key_id}", "    publicKey: |"]
        lines += [f"      {line}" for line in pem]
        if extra and n in extra:
            lines.append(f"    {extra[n]}")
    path = where / policy_trust.TRUST_NAME
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    monkeypatch.setattr(policy_trust, "trust_location", lambda: path)
    return path


def assess(tmp_path: Path, policy: Policy) -> Assessment:
    delivery = make_delivery(tmp_path / "d")
    return pack(
        [delivery], tmp_path / "b", signer=generate_key(), policy=policy, now=NOW
    ).assessment


def key_file(directory: Path, name: str) -> tuple[SigningKey, Path]:
    key = generate_key()
    directory.mkdir(parents=True, exist_ok=True)
    save_key(key, directory / f"{name}.key", directory / f"{name}.pub", None)
    return key, directory / f"{name}.key"


def test_without_a_trust_file_the_policy_runs_and_is_recorded_unsigned(tmp_path: Path) -> None:
    policy = load_policy(write_policy(tmp_path / "p"))
    assert policy.signed_by is None
    unsigned = [f for f in assess(tmp_path, policy).findings if f.rule == "policy.unsigned"]
    assert [f.result for f in unsigned] == [Result.FAIL]


def test_a_signed_policy_is_used_and_recorded_as_signed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    key = generate_key()
    trust_file(monkeypatch, tmp_path, [key])
    path = write_policy(tmp_path / "p")
    policy_trust.sign(path, key)
    policy = load_policy(path)
    assert policy.signed_by == (key.key_id,)
    assessment = assess(tmp_path, policy)
    assert not [f for f in assessment.findings if f.rule == "policy.unsigned"]
    (row,) = [c for c in assessment.coverage if c.rule == "policy.unsigned"]
    assert (row.passed, row.failed) == (1, 0)


def test_an_unsigned_or_altered_policy_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    key = generate_key()
    trust_file(monkeypatch, tmp_path, [key])
    path = write_policy(tmp_path / "p")
    with pytest.raises(policy_trust.PolicyRefused, match="not signed"):
        load_policy(path)
    policy_trust.sign(path, key)
    path.write_text(POLICY + "waivers: []\n", encoding="utf-8")
    with pytest.raises(policy_trust.PolicyRefused, match="changed after it was signed"):
        load_policy(path)


def test_only_listed_valid_keys_count(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    listed, stranger = generate_key(), generate_key()
    trust_file(monkeypatch, tmp_path, [listed])
    path = write_policy(tmp_path / "p")
    policy_trust.sign(path, stranger)  # a signature by a key the machine does not list
    with pytest.raises(policy_trust.PolicyRefused, match="signed by 0 of the 1"):
        load_policy(path)

    for line in ("revoked: true", "validUntil: 2020-01-01", "validFrom: 2999-01-01"):
        trust_file(monkeypatch, tmp_path, [listed], extra={0: line})
        signed = write_policy(tmp_path / line.split(":")[0])
        policy_trust.sign(signed, listed)
        with pytest.raises(policy_trust.PolicyRefused, match="signed by 0 of the 1"):
            load_policy(signed)


def test_a_bad_signature_by_a_listed_key_refuses(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    first, second = generate_key(), generate_key()
    trust_file(monkeypatch, tmp_path, [first, second])
    path = write_policy(tmp_path / "p")
    policy_trust.sign(path, first)
    policy_trust.sign(path, second)
    where = policy_trust.signature_path(path)
    envelope = json.loads(where.read_text(encoding="utf-8"))
    sig = bytearray(base64.b64decode(envelope["signatures"][1]["sig"]))
    sig[0] ^= 1
    envelope["signatures"][1]["sig"] = base64.b64encode(bytes(sig)).decode()
    where.write_text(json.dumps(envelope), encoding="utf-8")
    # One good signature meets the quorum of 1, but a forged one by a listed key is never ignored.
    with pytest.raises(policy_trust.PolicyRefused, match="does not verify"):
        load_policy(path)
    where.write_text("not json", encoding="utf-8")
    with pytest.raises(policy_trust.PolicyRefused, match="cannot be read"):
        load_policy(path)


def test_a_quorum_of_two_needs_two_signers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    first, first_file = key_file(tmp_path / "k", "first")
    second, second_file = key_file(tmp_path / "k", "second")
    trust_file(monkeypatch, tmp_path, [first, second], quorum=2)
    path = write_policy(tmp_path / "p")

    code, output = run("policy", "sign", path, "--key", first_file)
    assert code == 0, output
    assert "1 signature(s)" in output
    assert "not yet usable here: it is signed by 1 of the 2" in output
    code, output = run("policy", "sign", path, "--key", first_file)  # the same key again
    assert "1 signature(s)" in output
    code, output = run("policy", "check", path)
    assert code == 3, output
    assert "signed:  1 of 2 required" in output

    code, output = run("policy", "sign", path, "--key", second_file)
    assert code == 0, output
    assert "2 signature(s)" in output
    assert "usable on this machine" in output
    code, output = run("policy", "check", path)
    assert code == 0, output
    assert "signed:  2 of 2 required" in output
    assert load_policy(path).signed_by == tuple(sorted((first.key_id, second.key_id)))

    # Editing the policy and signing it again starts over: the old signatures cover other bytes.
    path.write_text(POLICY + "waivers: []\n", encoding="utf-8")
    code, output = run("policy", "sign", path, "--key", first_file)
    assert "1 signature(s)" in output


def test_commands_refuse_with_exit_code_3(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    key, key_path = key_file(tmp_path / "k", "pack")
    trust_file(monkeypatch, tmp_path, [key])
    delivery = make_delivery(tmp_path / "d")
    path = write_policy(tmp_path / "p")

    code, output = run("pack", delivery, "-o", tmp_path / "b1", "--key", key_path, "--policy", path)
    assert code == 3, output
    assert "refused: policy.yaml may not be used on this machine: it is not signed" in output
    assert not (tmp_path / "b1").exists()

    # The built-in defaults are not signed either.
    code, output = run("pack", delivery, "-o", tmp_path / "b2", "--key", key_path)
    assert code == 3, output
    assert "the built-in default policy is not signed" in output

    code, output = run("policy", "check", path)  # check still loads it, and says why
    assert code == 3, output
    assert "this machine refuses it: it is not signed" in output


def test_a_broken_trust_file_refuses_everything(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    key = generate_key()
    path = write_policy(tmp_path / "p")
    for extra, problem in (
        ({}, None),
        ({0: "colour: blue"}, "colour"),
    ):
        trust_file(monkeypatch, tmp_path, [key], extra=extra)
        policy_trust.sign(path, key)
        if problem is None:
            assert load_policy(path).signed_by == (key.key_id,)
        else:
            with pytest.raises(policy_trust.PolicyRefused, match="trust file cannot be used"):
                load_policy(path)
    trust_file(monkeypatch, tmp_path, [key], quorum=2)
    with pytest.raises(policy_trust.PolicyRefused, match="quorum 2"):
        load_policy(path)
    trust = trust_file(monkeypatch, tmp_path, [key, key])
    with pytest.raises(policy_trust.PolicyRefused, match="listed twice"):
        load_policy(path)
    trust.write_text("[not, a, mapping", encoding="utf-8")
    with pytest.raises(policy_trust.PolicyRefused):
        load_policy(path)


def test_dates_come_from_the_day_checked() -> None:
    signer = policy_trust.TrustedSigner(
        "k", "h", generate_key().verify_key, date(2026, 1, 1), date(2026, 12, 31)
    )
    assert signer.usable(date(2026, 6, 1))
    assert not signer.usable(date(2025, 12, 31))
    assert not signer.usable(date(2027, 1, 1))
