"""Every policy setting the parser reads has help beside it (superscrubber104.core.policy_help)."""

import ast
from pathlib import Path

import pytest

from superscrubber104.core import policy as policy_module
from superscrubber104.core.policy import load_policy
from superscrubber104.core.policy_help import POLICY_HELP, help_key
from superscrubber104.core.yamlio import Reader
from tests.core.test_policy import EXAMPLES, pin, signer_block, write_policy


def read_paths(monkeypatch: pytest.MonkeyPatch, path: Path) -> set[str]:
    """Every setting path the parser reads while loading the policy at ``path``."""
    seen: set[str] = set()
    original = Reader._get

    def recording(self: Reader, key: str, required: bool) -> object:
        value = original(self, key, required)
        if value is not None:
            seen.add(self._loc(key))
        return value

    monkeypatch.setattr(Reader, "_get", recording)
    load_policy(path)
    monkeypatch.undo()
    return seen


def full_policy(tmp_path: Path) -> Path:
    """A policy using every section, with pinned files where the schema needs them."""
    block, key_id = signer_block(
        tmp_path, extra="sources: [dev]\n          validFrom: 2026-01-01\n          revoked: false"
    )
    gpg = pin(tmp_path, "keys/alma.asc", b"gpg key")
    root = pin(tmp_path, "keys/trusted_root.json", b"{}")
    allow = pin(tmp_path, "allow/python.txt", b"requests\n")
    catalogue = pin(
        tmp_path, "controls.yaml", b"framework: site\ntitle: Site\ncontrols:\n  SI-7: x\n"
    )
    data = pin(tmp_path, "tools/db/main.cvd", b"cvd")
    body = f"""\
    identity: {{enclave: b, acceptSources: [dev]}}
    transfer: {{maxBundleAge: 30d, clockTolerance: 10m}}
    trust:
      signers:
{block}
      upstream:
        - name: alma
          type: gpg
          file: keys/alma.asc
          sha256: "{gpg}"
          scope: [package.rpm]
          fingerprints: ["ABCD"]
          validFrom: 2026-01-01
          validUntil: 2030-01-01
          revoked: false
        - name: sigstore
          type: sigstore
          file: keys/trusted_root.json
          sha256: "{root}"
          scope: ["model.*"]
          identities: ["release@example.org"]
          issuers: ["https://issuer.example"]
      minimum: {{"package.rpm": signature}}
    defaults:
      severity: {{critical: block, high: block, medium: warn, low: warn, info: allow}}
      notAssessed: warn
      error: require-approval
      approvals: 1
      overrideApprovals: 2
    rules:
      - rule: "malware.*"
        paths: ["a/**"]
        where: {{kev: "true"}}
        disposition: block
        notAssessed: block
        error: block
        approvals: 2
        overridable: false
    waivers:
      - id: W-1
        rule: container.user.root
        subject: images/x.tar
        sha256: "{"0" * 64}"
        where: {{cve: CVE-2026-0001}}
        justification: accepted
        approvedBy: "{key_id}"
        expires: 2027-01-01
    licences: {{allow: [MIT], requireApproval: [MPL-2.0], deny: [AGPL-*], unknown: warn}}
    allowlists:
      python: {{mode: enforce, file: allow/python.txt, sha256: "{allow}"}}
      models: {{mode: report, entries: [{{id: "huggingface:o/m", revision: "{"a" * 40}"}}]}}
    limits:
      archive: {{maxDepth: 4, maxMembers: 10, maxRatio: 200, ratioMinBytes: 16MiB,
                 maxExpandedBytes: 1GiB}}
      maxArtifactBytes: 1TiB
      maxPathLength: 1024
    plugins:
      clamav:
        required: true
        path: tools/clamscan
        database: tools/db
        binarySha256: "{"0" * 64}"
        files: {{main.cvd: "{data}"}}
        minVersion: "1.4"
        maxDbAge: 7d
        timeout: 2h
        args: ["--x"]
    runtimes:
      llama:
        path: tools/llama
        binarySha256: "{"0" * 64}"
        args: ["{{prompt}}"]
        versionArgs: ["--version"]
        stdin: true
        timeout: 10m
    runtime:
      compatibility:
        - when: {{vllm: "0.6.*"}}
          requires: {{torch: "2.4.*"}}
          reason: built together
    freshness: {{feeds: {{default: 7d, kev: 2d}}, mirrors: {{default: 30d}}}}
    controls:
      framework: nist-800-53r5
      catalog: {{file: controls.yaml, sha256: "{catalogue}"}}
      overrides: {{"offline.*": [SC-7]}}
    extensions: {{x: 1}}
    """
    return write_policy(tmp_path, body)


@pytest.mark.parametrize("which", ["example", "full"])
def test_every_setting_read_has_help(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, which: str
) -> None:
    path = EXAMPLES / "policy.yaml" if which == "example" else full_policy(tmp_path)
    paths = read_paths(monkeypatch, path)
    assert len(paths) > 30
    # Below these, names are the site's own (a file name, an artifact kind, a component), and may
    # hold dots themselves: the container's help covers them.
    data = {
        "allowlists.*.entries",
        "rules[].where",
        "waivers[].where",
        "runtime.compatibility[].when",
        "runtime.compatibility[].requires",
        "plugins.*.files",
        "runtimes.*.files",
        "trust.minimum",
        "freshness.feeds",
        "freshness.mirrors",
        "controls.overrides",
    }
    assert data <= set(POLICY_HELP)

    def under_data(path: str) -> bool:
        parts = path.split(".")
        return any(help_key(".".join(parts[:i])) in data for i in range(1, len(parts)))

    missing = sorted(p for p in paths if help_key(p) is None and not under_data(p))
    assert missing == []


def test_every_key_the_parser_names_has_help() -> None:
    """A key added to the parser in any section must get help, even before an example uses it."""
    tree = ast.parse(Path(policy_module.__file__).read_text(encoding="utf-8"))
    methods = {
        "req_str",
        "opt_str",
        "opt_int",
        "opt_bool",
        "opt_date",
        "opt_enum",
        "enum",
        "opt_size",
        "opt_duration",
        "str_list",
        "opt_section",
        "section",
        "sections",
        "mapping",
        "raw",
        "_pinned",
        "_sha256_field",
        "_key_id",
        "_plugins",
    }
    keys = set()
    calls = (node for node in ast.walk(tree) if isinstance(node, ast.Call))
    for call in calls:
        if not isinstance(call.func, ast.Attribute) or call.func.attr not in methods:
            continue
        for arg in call.args:
            if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                keys.add(arg.value)
    named = {segment.removesuffix("[]") for key in POLICY_HELP for segment in key.split(".")}
    assert sorted(keys - named) == []
