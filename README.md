# superscrubber104

[![CI](https://github.com/Tony-A-Michailidis/superscrubber104/actions/workflows/ci.yml/badge.svg)](https://github.com/Tony-A-Michailidis/superscrubber104/actions/workflows/ci.yml)

> **Community edition, pre-alpha.** This is the public version. For the complete product and its documentation please contact me. The public version works end to end, but it is not yet ready for real transfers and it excludes advanced features, design and how-to documentation.

**Move a delivery across an air gap with integrity, chain of custody and control-mapped evidence.**

superscrubber104 packs a delivery into a signed bundle on the connected side and verifies it on the disconnected side. It hashes and records every file and archive member, never extracts or runs anything, and records each check as a finding mapped to NIST SP 800-53 Rev 5 controls.

This is the community edition: the transfer core. Content-aware inspection (AI models, software packages, containers and more), external scanners, vendor signature checks, multi-volume and delta bundles, staging and the web interface are not part of it. If you are interested in these advanced features and the overall system's documentation, please contact me. 

## What it does

- **Inventory everything.** Every file is hashed, whole and in chunks, and recorded in a manifest. Anything unrecognised is still signed and listed as "unclassified", never dropped.
- **Sign and verify.** The bundle is signed with Ed25519 (DSSE). The receiving side checks the signature against keys pinned in its own policy, re-hashes every byte and re-inspects the content. It never trusts the packer's analysis.
- **Inspect archives without extracting them.** zip and tar archives (compressed or not, nested to a limit) are read member by member. Path traversal, link escapes, devices, setuid bits, encrypted and duplicate members and archive bombs are reported. A member name never becomes a filesystem path.
- **Catch replay.** A hash-chained ledger on the receiving side catches a bundle that is replayed, out of order, too old, or meant for another enclave.
- **Policy decides, with approvals.** One YAML policy decides every finding. Integrity and authenticity failures are final: no policy, waiver or approval changes them. A policy blocker can be overridden for one bundle only by a quorum of approvers, each with a written, signed justification.
- **Evidence.** Markdown and JSON reports, each with a control matrix. A report never marks a control as satisfied; that is the assessor's call.

It runs fully offline and depends only on `click`, `cryptography` and `pyyaml`.

## Demo

```console
$ python examples/demo/demo.py
```

The [demo](examples/demo/demo.py) builds a small software delivery: an application, its settings, a vendored library archive, a data file and documentation. It packs the delivery on the "low side", then verifies it on the "high side" with a policy that pins the packing key. The import is accepted.

Then it tampers with the bundle, as someone with access to the transfer media could:

- changes 16 bytes of the data file;
- slips in a file that nobody declared;
- adds `vendor/update.zip`, whose member would be written outside the folder it is extracted to.

And verifies again:

```console
$ superscrubber104 verify bundle --policy high/policy.yaml --state high/state --out import-2
REFUSE          integrity.entry.unexpected  [28acb79bd69f8e44]
                app/patch-notes.txt: Payload contains content that is not in the manifest
REFUSE          integrity.entry.unexpected  [21b1759adea99aaa]
                vendor/update.zip: Payload contains content that is not in the manifest
REFUSE          integrity.hash.mismatch  [369e0d0dc9183dca]
                data/reference.bin: Content does not match the manifest
REFUSE          replay.bundle.already-accepted  [c501d5f35b1d7013]
                bundle: A bundle with this id and signed statement was already accepted
BLOCK           archive.member.path-traversal  [45808637d4459687]
                vendor/update.zip!/../../etc/cron.d/job: Archive member would be written outside the extraction directory
                approvals: 0 of 2 required
...
32 of 49 rules exercised, 90 checks passed; findings: 5 block, 0 need approval, 6 warn, 0 allowed
verdict: REFUSED - an integrity or authenticity check failed; this cannot be overridden
```

All three are caught, and the ledger also notices the same signed bundle arriving a second time. The hash mismatch and the unexpected files are refusals that no policy or approval can override. Each import gets a report with a control matrix:

| Control | Title | Status | Passed | Failed | Not assessed |
|---|---|---|---|---|---|
| AU-10 | Non-repudiation | no-findings | 6 | 0 | 0 |
| CM-8 | System Component Inventory | findings | 28 | 7 | 0 |
| SI-3 | Malicious Code Protection | findings | 9 | 1 | 0 |
| SI-7 | Software, Firmware, and Information Integrity | findings | 50 | 6 | 0 |

The demo exits 0 only when everything happens as described, and the test suite runs it.

## Quick start

Requires Python 3.11+. From a clone: `pip install -e .`

**1. A key for the packing side.** `keygen` prints the policy snippet that pins it:

```console
$ superscrubber104 keygen -o keys --name pack --holder build-pipeline
```

**2. The receiving side's policy**, `policy.yaml`, with that snippet pasted in as `trust:`:

```yaml
apiVersion: superscrubber104/v1alpha1
kind: Policy
metadata:
  name: high-side
  version: "1"
identity:
  enclave: enclave-b
  acceptSources: [dev-unclass]
transfer:
  maxBundleAge: 30d            # older bundles are possible replays
trust:                         # as printed by keygen
  signers:
    - keyId: "ed25519:…"
      publicKey: keys/pack.pub
      sha256: "…"
      holder: build-pipeline
      roles: [pack]
```

**3. A transfer request**, `request.yaml`, saying what is meant to cross. superscrubber104 can write one from the delivery, then check what it covers:

```console
$ superscrubber104 request init -o request.yaml --from delivery --source dev-unclass --destination enclave-b
$ superscrubber104 request show request.yaml --delivery delivery
```

**4. Pack on one side, verify on the other, render the evidence:**

```console
$ superscrubber104 pack delivery --request request.yaml --key keys/pack.key -o bundle
$ superscrubber104 verify bundle --policy policy.yaml --state state --out import
$ superscrubber104 report import -o import/report.md
```

`--state` keeps the receiving side's ledger, which is how replayed and out-of-order bundles are caught. Without it, or without `identity` or `transfer.maxBundleAge` in the policy, those checks cannot run, and the bundle needs a reviewer's approval (`superscrubber104 approve`, signed, with a justification) whatever the policy says. The full examples are [examples/policy.yaml](examples/policy.yaml) and [examples/request.yaml](examples/request.yaml). `superscrubber104 rules` lists every check, with its severity, default outcome and controls.

Exit codes are the same for every command, so they work as CI gates:

| Code | Meaning |
|---|---|
| 0 | Accepted |
| 1 | A policy blocker stands, or approvals are outstanding |
| 2 | Usage or configuration error |
| 3 | Refused: an integrity or authenticity check failed, a block the policy marks `overridable: false` stands, or the tool itself failed part-way |

## Development

```console
$ python -m venv .venv && . .venv/bin/activate
$ pip install -e ".[dev]"
$ pre-commit install
$ pytest
```

The test suite blocks all network access. If a test needs a socket, that is a design bug. [CONTRIBUTING.md](CONTRIBUTING.md) has the guardrails and design rules every change keeps to. To report a vulnerability, see [SECURITY.md](SECURITY.md).

## Licence

Apache-2.0. See [LICENSE](LICENSE).
