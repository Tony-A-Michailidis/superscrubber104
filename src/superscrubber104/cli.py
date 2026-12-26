"""Command-line entry point."""

import contextlib
import functools
import io
import json
import os
import sys
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import ParamSpec

import click

from superscrubber104 import __version__
from superscrubber104.approvals import approve as run_approve
from superscrubber104.core import policy_trust
from superscrubber104.core.errors import ConfigError, Superscrubber104Error
from superscrubber104.core.model import Assessment
from superscrubber104.core.policy import KeyRole, Policy, load_policy
from superscrubber104.core.progress import NO_PROGRESS, JsonLinesProgress, Progress
from superscrubber104.core.request import load_request
from superscrubber104.core.signing import (
    SigningKey,
    generate_key,
    load_signing_key,
    load_verify_key,
    save_key,
)
from superscrubber104.ledger import Ledger, check_ledger_signer, receipt_keys
from superscrubber104.pack import pack as run_pack
from superscrubber104.report import FORMATS, load_source
from superscrubber104.report import render as render_report
from superscrubber104.request_tool import show as show_request
from superscrubber104.request_tool import skeleton as request_skeleton
from superscrubber104.rule_reference import rules_data, rules_markdown
from superscrubber104.session import (
    EXIT_BLOCKED,
    EXIT_OK,
    EXIT_REFUSED,
    EXIT_USAGE,
    exit_code,
    utc_now,
)
from superscrubber104.summary import render
from superscrubber104.verify import verify as run_verify

P = ParamSpec("P")
_FILE = click.Path(exists=True, dir_okay=False, path_type=Path)
_PROGRESS = click.option(
    "--progress",
    "progress_path",
    type=click.Path(dir_okay=False, path_type=Path),
    help="Append progress events to this file while the run goes, one JSON object per line "
    "(for people watching; never evidence).",
)


@contextlib.contextmanager
def _watched(path: Path | None, command: str) -> Iterator[Progress]:
    """Progress for one run: ``start``, then ``failed`` if it raises; the command emits ``done``."""
    if path is None:
        yield NO_PROGRESS
        return
    reporter = JsonLinesProgress(path)
    reporter.emit("start", command=command)
    try:
        yield reporter
    except Exception as exc:
        reporter.emit("failed", error=str(exc)[:500])
        raise
    finally:
        reporter.close()


def _done(progress: Progress, assessment: "Assessment") -> int:
    code = exit_code(assessment)
    progress.emit("done", verdict=assessment.summary.verdict.value, exit=code)
    return code


_PASSPHRASE = click.option(
    "--passphrase-env",
    metavar="VAR",
    help="Environment variable holding the private key's passphrase.",
)


def _reports_errors(command: Callable[P, None]) -> Callable[P, None]:
    """Turn expected failures (bad input, bad config) into a message and exit code 2, and anything
    unexpected into a refusal (exit code 3): a command that failed part-way has not accepted
    anything, and must never be read as a pass or as an ordinary policy blocker."""

    @functools.wraps(command)
    def wrapper(*args: P.args, **kwargs: P.kwargs) -> None:
        try:
            command(*args, **kwargs)
        except policy_trust.PolicyRefused as exc:  # not a usage error: this machine says no
            click.echo(f"refused: {exc}", err=True)
            sys.exit(EXIT_REFUSED)
        except Superscrubber104Error as exc:
            click.echo(f"error: {exc}", err=True)
            sys.exit(EXIT_USAGE)
        except (click.ClickException, click.exceptions.Exit, click.Abort):
            raise
        except Exception as exc:
            click.echo(
                f"internal error: {type(exc).__name__}: {exc}\n"
                "The command did not complete; treat its result as refused.",
                err=True,
            )
            sys.exit(EXIT_REFUSED)

    return wrapper


def _passphrase(variable: str | None) -> bytes | None:
    if variable is None:
        return None
    value = os.environ.get(variable)
    if not value:
        raise ConfigError(f"environment variable {variable} is not set")
    return value.encode("utf-8")


def _policy(path: Path | None) -> Policy:
    if path is not None:
        return load_policy(path)
    policy_trust.require(None, None, utc_now().date())  # refuses where policies must be signed
    return Policy.default()


def _key(path: Path | None, variable: str | None) -> SigningKey | None:
    return load_signing_key(path, _passphrase(variable)) if path else None


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.version_option(__version__, prog_name="superscrubber104")
def main() -> None:
    """Prepare, inspect, sign and verify deliveries for transfer across an air gap."""
    # Text from the delivery is shown as it was found, so it may hold what the console cannot
    # encode (a lone surrogate, or anything outside a Windows code page): escape it, never fail.
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(errors="backslashreplace")


def _write_text(path: Path, text: str) -> None:
    """Write a report as UTF-8 with LF line ends. Text from the delivery that UTF-8 cannot hold
    (a lone surrogate read from hostile JSON) is written as an escape, never an error."""
    path.write_bytes(text.encode("utf-8", "backslashreplace"))


@main.command()
@click.option("-o", "--out", type=click.Path(file_okay=False, path_type=Path), default=Path())
@click.option("--name", default="signing", show_default=True, help="Base name of the key files.")
@click.option("--holder", default="CHANGE-ME", help="Who holds this key (for the policy snippet).")
@click.option(
    "--role",
    type=click.Choice([r.value for r in KeyRole]),
    default=KeyRole.PACK.value,
    show_default=True,
    help="What the key is for, in the policy snippet: pack bundles, approve findings, or sign "
    "receipts.",
)
@_PASSPHRASE
@_reports_errors
def keygen(out: Path, name: str, holder: str, role: str, passphrase_env: str | None) -> None:
    """Create an Ed25519 key pair: NAME.key (private) and NAME.pub."""
    out.mkdir(parents=True, exist_ok=True)
    key = generate_key()
    public = out / f"{name}.pub"
    passphrase = _passphrase(passphrase_env)
    save_key(key, out / f"{name}.key", public, passphrase)
    import hashlib

    pin = hashlib.sha256(public.read_bytes()).hexdigest()
    click.echo(f"key id: {key.key_id}")
    if passphrase is None:
        click.echo("warning: the private key is not encrypted; protect the file", err=True)
    click.echo(
        "\nTo trust this key, add it to the receiving side's policy "
        "(publicKey is relative to the policy file):\n"
    )
    click.echo(
        "trust:\n  signers:\n"
        f'    - keyId: "{key.key_id}"\n'
        f"      publicKey: {public.as_posix()}\n"
        f'      sha256: "{pin}"\n'
        f"      holder: {holder}\n"
        f"      roles: [{role}]"
    )


@main.command()
@click.argument("inputs", nargs=-1, required=True, type=click.Path(exists=True, path_type=Path))
@click.option("-o", "--out", required=True, type=click.Path(file_okay=False, path_type=Path))
@click.option("--key", required=True, type=_FILE, help="Private signing key.")
@click.option("--policy", type=_FILE, help="Policy file (default: built-in defaults).")
@click.option("--request", type=_FILE, help="Transfer request.")
@click.option("--link", is_flag=True, help="Hard-link files into the payload instead of copying.")
@click.option("-v", "--verbose", is_flag=True, help="Also list allowed findings.")
@_PROGRESS
@_PASSPHRASE
@_reports_errors
def pack(
    inputs: tuple[Path, ...],
    out: Path,
    key: Path,
    policy: Path | None,
    request: Path | None,
    link: bool,
    verbose: bool,
    progress_path: Path | None,
    passphrase_env: str | None,
) -> None:
    """Inventory, inspect and sign INPUTS into a bundle.

    A single directory becomes the bundle root. Several inputs are each placed under their own
    name. A bundle with policy blockers is still signed (overriding them is for approvers and
    the receiving side) and exits 1. A bundle that is refused outright is not signed and
    exits 3.
    """
    signer = _key(key, passphrase_env)
    assert signer is not None  # noqa: S101
    with _watched(progress_path, "pack") as progress:
        result = run_pack(
            inputs,
            out,
            signer=signer,
            policy=_policy(policy),
            request_path=request,
            link=link,
            progress=progress,
        )
        code = _done(progress, result.assessment)
    click.echo(render(result.assessment, verbose=verbose))
    click.echo(f"manifest: {result.manifest_digest}")
    if result.signed:
        click.echo(f"bundle:   {result.bundle} (signed by {signer.key_id})")
    else:
        click.echo(f"bundle:   {result.bundle} (NOT SIGNED: refused)")
    sys.exit(code)


@main.command()
@click.argument("bundle", type=click.Path(exists=True, file_okay=False, path_type=Path))
@click.option("--policy", type=_FILE, help="This side's policy (default: built-in defaults).")
@click.option("--pubkey", type=_FILE, help="Packer's public key, if the policy pins none.")
@click.option(
    "--state",
    type=click.Path(file_okay=False, path_type=Path),
    help="State directory holding the ledger of earlier imports.",
)
@click.option("--key", type=_FILE, help="Private key for signing the receipt and ledger entry.")
@click.option(
    "--out",
    type=click.Path(file_okay=False, path_type=Path),
    help="Where to write the assessment and receipt (default: under --state).",
)
@click.option("-v", "--verbose", is_flag=True, help="Also list allowed findings.")
@_PROGRESS
@_PASSPHRASE
@_reports_errors
def verify(
    bundle: Path,
    policy: Path | None,
    pubkey: Path | None,
    state: Path | None,
    key: Path | None,
    out: Path | None,
    verbose: bool,
    progress_path: Path | None,
    passphrase_env: str | None,
) -> None:
    """Verify BUNDLE with this side's own policy, keys and checks.

    Exit codes: 0 accepted; 1 a policy blocker stands or approvals are outstanding (both can
    be cleared with 'superscrubber104 approve'); 2 usage or configuration error; 3 refused: an
    integrity or authenticity check failed, or a block the policy marks 'overridable: false'
    stands; nothing can override either.
    """
    loaded = _policy(policy)
    if pubkey is None and not loaded.signers:
        raise ConfigError(
            "no trusted signer: pin one in the policy (trust.signers) or pass --pubkey"
        )
    with _watched(progress_path, "verify") as progress:
        result = run_verify(
            bundle,
            policy=loaded,
            pubkey=load_verify_key(pubkey) if pubkey else None,
            state=state,
            receipt_signer=_key(key, passphrase_env),
            out=out,
            progress=progress,
        )
        code = _done(progress, result.assessment)
    click.echo(render(result.assessment, verbose=verbose))
    for path in result.outputs:
        click.echo(f"wrote:    {path}")
    sys.exit(code)


@main.command()
@click.argument("bundle", type=click.Path(exists=True, file_okay=False, path_type=Path))
@click.option("--key", required=True, type=_FILE, help="The approver's private key.")
@click.option(
    "-f",
    "--finding",
    "findings",
    multiple=True,
    required=True,
    metavar="ID",
    help="Finding id, as shown in brackets by pack and verify. Repeatable.",
)
@click.option("-j", "--justification", required=True, help="Why this is acceptable. Signed.")
@click.option(
    "--assessment",
    type=_FILE,
    help="The assessment you reviewed (default: the packer's, inside the bundle). On the "
    "receiving side, pass this side's assessment.verify.json.",
)
@_PASSPHRASE
@_reports_errors
def approve(
    bundle: Path,
    key: Path,
    findings: tuple[str, ...],
    justification: str,
    assessment: Path | None,
    passphrase_env: str | None,
) -> None:
    """Sign an approval of findings in BUNDLE, with a written justification.

    Clears findings decided 'require-approval' and overrides policy blockers, once enough
    distinct approvers have signed. Integrity and authenticity failures cannot be approved.
    The packer cannot approve its own bundle. Whether an approval counts is decided by the
    verifying side's policy; run 'superscrubber104 verify' again to see.
    """
    signer = _key(key, passphrase_env)
    assert signer is not None  # noqa: S101
    approvals = run_approve(
        bundle,
        signer=signer,
        findings=findings,
        justification=justification,
        now=utc_now(),
        assessment_path=assessment,
    )
    for approval in approvals:
        click.echo(f"approved [{approval.finding}] as {signer.key_id}")


@main.group()
def ledger() -> None:
    """Maintain the receiving side's ledger of imports."""


@ledger.command("adjust-clock")
@click.option(
    "--state", required=True, type=click.Path(exists=True, file_okay=False, path_type=Path)
)
@click.option("--reason", required=True, help="Why the clock was set back. Recorded and signed.")
@click.option("--policy", type=_FILE, help="This side's policy (default: built-in defaults).")
@click.option("--key", type=_FILE, help="The receipt key the policy pins, to sign the entry.")
@_PASSPHRASE
@_reports_errors
def adjust_clock(
    state: Path, reason: str, policy: Path | None, key: Path | None, passphrase_env: str | None
) -> None:
    """Record that this system's clock was deliberately set back.

    'superscrubber104 verify' refuses imports while the clock is earlier than the ledger's latest
    entry, because age and ordering checks would be meaningless. If the clock was wrong earlier and
    has now been corrected, this records the correction as a signed ledger entry and lets imports
    resume. The adjustment and its reason are listed in the next import's assessment.

    The ledger is checked as verify checks it, with the receipt keys this side's policy pins,
    and the entry must be signed by one of them (or unsigned when none is pinned).
    """
    if not reason.strip():
        raise ConfigError("a reason is required")
    site = _policy(policy)
    signer = _key(key, passphrase_env)
    now = utc_now()
    check_ledger_signer(site, signer, now.date())
    book = Ledger(state)
    pinned = receipt_keys(site)
    problems = book.load(pinned, require_signed=bool(site.signers_with_role(KeyRole.RECEIPT)))
    if problems:
        raise ConfigError(
            "the ledger is damaged or signed by a key this policy does not pin; restore it "
            "before adjusting: " + "; ".join(problems)
        )
    mark = book.high_water
    if mark is None or now >= mark:
        click.echo(f"the clock ({now.isoformat()}) is not behind the ledger; nothing recorded")
        return
    book.adjust_clock(now=now, reason=reason.strip(), signer=signer)
    click.echo(f"ledger high-water mark was {mark.isoformat()}")
    click.echo(
        f"recorded clock adjustment to {now.isoformat()}" + ("" if signer else " (unsigned)")
    )


@main.command("rules")
@click.option(
    "--format",
    "output_format",
    type=click.Choice(["md", "json"]),
    default="md",
    show_default=True,
    help="Markdown or JSON.",
)
@click.option(
    "-o",
    "--out",
    type=click.Path(dir_okay=False, path_type=Path),
    help="Write to a file instead of standard output.",
)
def rules_command(output_format: str, out: Path | None) -> None:
    """List every rule: what it means, its severity, its controls, and whether it is final."""
    if output_format == "json":
        text = json.dumps(rules_data(), indent=2, sort_keys=True) + "\n"
    else:
        text = rules_markdown()
    if out is not None:
        _write_text(out, text)
    else:
        click.echo(text, nl=False)


@main.group("policy")
def policy_group() -> None:
    """Check and sign policies."""


@policy_group.command("check")
@click.argument("policy", type=_FILE)
@_reports_errors
def policy_check(policy: Path) -> None:
    """Load POLICY as verify would: schema, pinned files, keys, and its signature where this
    machine requires signed policies. Exit 0 if it loads and may be used, 2 if it does not load,
    3 if this machine would refuse it."""
    loaded = load_policy(policy, enforce=False)
    click.echo(f"policy:  {loaded.name} {loaded.version}")
    click.echo(f"digest:  {loaded.digest}")
    trust = policy_trust.load_trust()
    refused = None
    if trust is None:
        click.echo("signed:  not required on this machine (no policy trust file)")
    else:
        signers, refused = policy_trust.signed_by(
            policy, policy.read_bytes(), trust, utc_now().date()
        )
        click.echo(
            f"signed:  {len(signers)} of {trust.quorum} required ({', '.join(signers) or 'none'})"
        )
    for label, count in (
        ("rules", len(loaded.rules)),
        ("waivers", len(loaded.waivers)),
        ("signers", len(loaded.signers)),
        ("upstream keys", len(loaded.upstream)),
        ("plugins", len(loaded.plugins)),
        ("allowlists", len(loaded.allowlists)),
    ):
        click.echo(f"{label + ':':<15}{count}")
    today = utc_now().date()
    for waiver in loaded.expired_waivers(today):
        click.echo(f"note: waiver {waiver.id} expired on {waiver.expires.isoformat()}")
    if refused is not None:
        click.echo(f"The policy loads, but this machine refuses it: {refused}.")
        sys.exit(EXIT_REFUSED)
    click.echo("The policy loads.")


@policy_group.command("sign")
@click.argument("policy", type=_FILE)
@click.option("--key", required=True, type=_FILE, help="A key the policy trust file lists.")
@_PASSPHRASE
@_reports_errors
def policy_sign(policy: Path, key: Path, passphrase_env: str | None) -> None:
    """Add your signature to POLICY (in POLICY.sig beside it).

    The policy is checked first. Each signer adds a signature; editing the policy invalidates
    them all. Where a machine has a policy trust file, it uses only a policy signed by its quorum
    of listed keys."""
    loaded = load_policy(policy, enforce=False)
    signer = load_signing_key(key, _passphrase(passphrase_env))
    where, count = policy_trust.sign(policy, signer)
    click.echo(f"signed {loaded.name} {loaded.version} with key {signer.key_id}")
    click.echo(f"{where}: {count} signature(s)")
    trust = policy_trust.load_trust()
    if trust is not None:
        _, problem = policy_trust.signed_by(policy, policy.read_bytes(), trust, utc_now().date())
        if signer.key_id not in {s.key_id for s in trust.signers}:
            click.echo(f"note: this machine's policy trust file does not list key {signer.key_id}")
        click.echo(f"not yet usable here: {problem}" if problem else "usable on this machine")


@main.group()
def request() -> None:
    """Transfer requests: what is meant to cross, and who answers for it."""


@request.command("init")
@click.option("-o", "--out", required=True, type=click.Path(dir_okay=False, path_type=Path))
@click.option(
    "--from",
    "delivery",
    type=click.Path(exists=True, file_okay=False, path_type=Path),
    help="The delivery: one content entry per top-level directory, one for the top files.",
)
@click.option("--id", "request_id", default="TR-0001", show_default=True)
@click.option("--title", default="Describe this delivery", show_default=True)
@click.option("--source", default="low-side", show_default=True, help="Sending network.")
@click.option("--destination", default="high-side", show_default=True, help="Receiving enclave.")
@click.option("--stream", default="default", show_default=True)
@click.option("--owner", default="Delivery owner", show_default=True)
@_reports_errors
def request_init(
    out: Path,
    delivery: Path | None,
    request_id: str,
    title: str,
    source: str,
    destination: str,
    stream: str,
    owner: str,
) -> None:
    """Write a transfer request to edit. Never overwrites a file."""
    if out.exists():
        raise ConfigError(f"{out} exists; choose another name or remove it first")
    text = request_skeleton(
        delivery=delivery,
        request_id=request_id,
        title=title,
        source=source,
        destination=destination,
        stream=stream,
        owner=owner,
    )
    _write_text(out, text)
    click.echo(f"wrote:    {out}")
    click.echo("Edit the purpose, owner and contents, then check it: superscrubber104 request show")


@request.command("show")
@click.argument("path", type=_FILE)
@click.option(
    "--delivery",
    type=click.Path(exists=True, file_okay=False, path_type=Path),
    help="Also show what each entry covers here, and what no entry declares.",
)
@_reports_errors
def request_show(path: Path, delivery: Path | None) -> None:
    """Check a transfer request and print it.

    Exit codes: 0 valid (and, with --delivery, every file declared or undeclared files allowed);
    1 files that no entry declares; 2 not a valid request.
    """
    shown = show_request(load_request(path), delivery)
    click.echo(shown.text)
    sys.exit(EXIT_BLOCKED if shown.undeclared else EXIT_OK)


@main.command("report")
@click.argument("source", type=click.Path(exists=True, path_type=Path))
@click.option(
    "-f",
    "--format",
    "fmt",
    type=click.Choice(FORMATS),
    default="md",
    show_default=True,
    help="md for reviewers; json.",
)
@click.option("-o", "--out", type=click.Path(dir_okay=False, path_type=Path), help="Write here.")
@click.option("--policy", type=_FILE, help="Policy whose control catalogue to report against.")
@_reports_errors
def report(source: Path, fmt: str, out: Path | None, policy: Path | None) -> None:
    """Render a report from SOURCE: a bundle, an 'superscrubber104 verify' output directory, or an
    assessment file.

    A bundle holds the packing side's assessment; for this side's own, report on the directory
    'superscrubber104 verify --out' wrote.
    """
    catalog = _policy(policy).catalog() if policy else None
    text = render_report(load_source(source), fmt, catalog)
    if out is None:
        click.echo(text, nl=False)
    else:
        _write_text(out, text)
        click.echo(f"wrote:    {out}")
