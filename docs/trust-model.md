# The trust model: who signs what, and what it proves

This page follows trust through one transfer: which keys exist, who holds them, what each signature proves and does not prove, and where each is pinned. The rules behind it are in the design documents ([17](design/17-core-models.md), [18](design/18-bundle-and-verification.md), [24](design/24-signatures-and-eval.md), [27](design/27-vendor-trust.md)); this is the map.

## The short version

```
 publisher ──signs──▶ content (RPM, wheel, jar, model, image, Zarf package…)     "it is genuine"
                          │
 packing side ──signs──▶ bundle statement (manifest digest, source, destination)  "it crossed intact"
                          │
 approvers ──sign──▶ approvals in the custody log                                  "people accepted a risk"
                          │
 receiving side ──signs──▶ receipt in the ledger                                   "this side accepted it, once"

 Every key above is checked against the RECEIVING side's policy. Nothing the packer says is believed.
```

Two layers of trust are kept apart, and both are recorded:

* **Transit:** the bundle signature. It proves the bundle is what the packing side signed, for this destination, once.
* **Genuineness:** the publisher's own signatures and checksums. They prove the content is what its publisher released.

A transit signature never stands in for genuineness, and a publisher's signature never stands in for transit. A signature also never proves that content is safe: every content check runs on signed content exactly as on unsigned content.

## Where trust is pinned

All trust is rooted in **the receiving side's policy**, a local file controlled by the receiving site. Every key, root and scanner it trusts is a file pinned there by sha256. A key or root is read once and checked against its pin, and those same bytes are used, so a file swapped after the check is never trusted. A scanner's binary and every database file are hashed against their pins before each run.

| What | Pinned under | Pinned by | Limited by |
|---|---|---|---|
| Our own keys: pack, approve, receipt | `trust.signers` | public key file and its sha256, key id | role, holder, validity dates, `revoked`, `sources` (networks a pack key may pack for) |
| Publishers' keys and roots | `trust.upstream` | key, certificate or trusted root file and its sha256 | `scope` (what it may vouch for), validity dates, `revoked`, `fingerprints`; for keyless, `identities` and `issuers` |
| Scanners and their databases | `plugins.<name>` | `binarySha256`, and a sha256 for every database or rule file | version, maximum database age; an unpinned file in its directory is refused |
| Evaluation runtimes | `runtimes` | as scanners | as scanners |
| How strong genuineness must be | `trust.minimum` | per artifact kind | |

The policy itself is not signed by the tool: it is the site's configuration, protected like the rest of the host. What the tool does is make every change visible: each import records the policy's digest, and a change since the previous import is reported (`policy.digest.changed`), so a rotated or added key is an explicit event in the evidence.

## Our keys

`superscrubber104 keygen` makes an Ed25519 key pair and prints the policy snippet that pins the public half. Each key has one or more **roles**; a key is only ever accepted for a role the receiving policy gives it.

### Pack: "this bundle crossed intact"

The packing side signs an in-toto statement in a DSSE envelope. Its subjects are the sha256 of the manifest, analysis, assessment and transfer request; its predicate names the bundle id, source, destination, stream and time ([18.2](design/18-bundle-and-verification.md)).

* **Proves:** every byte of the payload is what was packed (the manifest lists every file's sha256, and verify re-hashes everything); the bundle was made for this destination, from an accepted source, at that time.
* **Does not prove:** that the content is genuine or safe. The packer's analysis and assessment are signed so reviewers can rely on what the packer saw, but verify never reads them: it analyses the bytes again with its own handlers and policy.
* **Checked against:** a `pack` key pinned in the receiving policy, valid today, not revoked, allowed for the bundle's source. Anything else is refused (final): `integrity.signature.invalid`, `integrity.signature.untrusted-key`. A key given on the command line instead of the policy is `trust.signer.unpinned`.

An unauthenticated statement is not acted on at all: with no trusted signature there is no trusted manifest, so content checks are "not assessed" and nothing reaches the ledger.

### Approve: "named people accepted this risk"

A policy blocker (a pickle model, an install script, a licence) can be overridden for one bundle by a quorum of approvers, each signing an approval for one finding with a written justification. Approvals are appended to the bundle's hash-chained custody log.

* **Proves:** that holders of `approve` keys accepted these specific findings, for this manifest, for these reasons.
* **Never:** clears a final finding (integrity, authenticity, replay, wrong enclave), counts the packer's own key, or counts two keys of one holder twice (quorums count distinct holders).
* **Checked against:** the verifying side's policy only. An approval that does not count is listed with the reason.

### Receipt: "this side accepted it, once"

On acceptance the receiving side signs a receipt and appends it to its ledger, a hash-chained log of every import. The ledger is what makes replay, reordering and delta bases checkable.

* **Proves:** what this side accepted, when, under which policy digest.
* **Checked against:** only a `receipt` key the policy pins may sign the ledger. A ledger entry signed by any other key makes the ledger broken (`integrity.ledger.broken`, which refuses every import), so verify, stage and `ledger adjust-clock` refuse up front to write one.

Keep the roles on different keys and holders: the packer should not hold an approve key, and the receipt key stays on the receiving side.

## Publishers' signatures

`trust.upstream` pins what publishers sign with. A key vouches only for what its `scope` names: an Ubuntu archive key cannot vouch for an RPM, and a key pinned for repositories cannot vouch for a loose download.

```yaml
trust:
  upstream:
    - name: almalinux-9
      type: gpg
      file: keys/RPM-GPG-KEY-AlmaLinux-9
      sha256: "…"
      scope: ["package.rpm", "repo.dnf"]
    - name: sigstore-public-good
      type: sigstore
      file: keys/sigstore/trusted_root.json
      sha256: "…"
      scope: ["container.image", "model.signature"]
      identities: ["krel-trust@k8s-releng-prod.iam.gserviceaccount.com"]
      issuers: ["https://accounts.google.com"]
```

| Scope | What is signed | Anchor type | What a verified signature covers |
|---|---|---|---|
| `package.rpm` | RPM header and payload | `gpg` | the header, and the payload only through a checked payload digest ([27](design/27-vendor-trust.md)) |
| `repo.dnf`, `repo.apt`, `chart.helm` | repository metadata (`repomd.xml`, `InRelease`, Helm index) | `gpg` | the metadata, and through its digests every package it lists ([28](design/28-package-mirrors.md)) |
| `file.checksums`, `file.signed` | a checksum list, a detached signature | `gpg` | the listed files, the signed file |
| `package.jar`, `package.nuget`, `package.nuget.repository`, `ide.vsix` | CMS signatures in the archive | `x509` (a CA certificate) | only the entries the signature lists; the chain must be CAs issued for code signing |
| `timestamp` | RFC 3161 timestamps on those signatures | `x509` | the time the signature existed, so certificate validity is judged then |
| `model.signature` | OpenSSF model signing (`model.sig`) | `x509` key or CA, or `sigstore` | every model file the statement lists, by digest ([24](design/24-signatures-and-eval.md)) |
| `zarf.package` | `zarf.yaml` | `x509` or `sigstore` | the whole package, through Zarf's checksum chain ([35](design/35-zarf-and-hauler.md)) |
| `container.image` | cosign's simple-signing payload | `x509` or `sigstore` | the image manifest (or index) digest it names, and through it every layer ([20](design/20-software-and-agents.md)) |
| `vm.glance`, `vm.ova` | image signatures | `x509` | as described in [32](design/32-vm-images.md) |

Windows Authenticode is checked by the `osslsigncode` plugin against roots pinned with that plugin, never the host's trust store ([33](design/33-patching-and-feeds.md)).

**Keyless (Sigstore) signatures are verified entirely offline.** The certificate must chain to a Fulcio CA in the pinned `trusted_root.json`; the transparency log's signed promise must verify with a Rekor key from the same file; the log entry must record this signature; the certificate must have been valid at the logged time; and its identity and OIDC issuer must match the policy. Pinning the trusted root alone trusts no one: `identities` is required.

**Times come only from signed fields** (a log's signed timestamp, an RFC 3161 token, a signature's own signed creation time), never from file dates or unsigned metadata.

### Outcomes

| Outcome | Meaning | Rule | Can policy change it? |
|---|---|---|---|
| verified | holds, for a key or identity the policy pins for this scope | | |
| invalid | does not hold: something was altered | `*.signature.invalid` | no, final |
| untrusted | holds, but not for anything pinned in scope; or, with a bare key, could not be verified (another key and altered content cannot be told apart) | `*.signature.untrusted` | yes, policy |
| unverifiable | the policy pins nothing that could check it, or it cannot be read | `*.signature.untrusted` | yes, policy |
| not assessed | a form this tool does not read yet (cosign attestations, Sigstore-bundle referrers) | recorded with the reason | the site's `notAssessed` setting |

A hash mismatch against a record that travelled with the content (an image digest, a wheel's `RECORD`, a lockfile hash, Zarf's checksums) is final too: the content is not what its own publisher said.

## Trust levels

Each artifact carries the verifications that passed for it, each at a level, weakest to strongest:

| Level | Established by |
|---|---|
| `none` | nothing |
| `asserted` | a claim from the packing side, such as a repository revision |
| `checksum` | a checksum list that is itself unauthenticated (Zarf's chain without a signature) |
| `pinned-checksum` | a digest pinned in the receiving side's own policy |
| `signature` | a signature verified against a key pinned in scope |

`trust.minimum` sets the weakest level accepted per artifact kind:

```yaml
trust:
  minimum:
    "package.rpm": signature
    "model.*": pinned-checksum
    "hauler.haul": signature
```

Anything weaker is `trust.upstream.insufficient`. Trust is granted only for what a signature covers: a haul earns `signature` only when every image in it has a verified cosign signature and it holds nothing else (a chart or a file is not covered by an image signature).

## Following one file across

A model inside a container image, inside a Hauler haul, packed and verified:

1. **Packing side.** The haul is walked; every blob is hashed against its name, the image's cosign signature is verified against the `container.image` pin, and the model file inside the image layer is read statically and checked like any model. The pack key signs the statement over the manifest.
2. **Transfer.** The bundle crosses on media. Nothing on the media is trusted.
3. **Receiving side, transit.** The statement's signature is checked against a pinned pack key; every file is re-hashed against the manifest; destination, age and the ledger are checked for replay.
4. **Receiving side, genuineness.** The haul is analysed again from its bytes, with this side's handlers and policy: blob digests (final), the cosign signature against this side's `container.image` pin, the model's own checks. The packer's verdict is not consulted.
5. **Decision.** Final failures refuse the bundle. Policy blockers stand unless a quorum approves them. The receipt key signs the receipt into the ledger.
6. **Evidence.** Every check above, with the key or anchor used, the rule and tool versions, is in the assessment, mapped to NIST 800-53 controls, for the assessor to judge.

## What this model does not cover

* **Revocation is a policy change.** Offline, there is no CRL or OCSP check: a key is revoked by marking it `revoked` (or ending its validity) in the policy, and the change is logged.
* **A pinned root is trusted as given.** Pinning Sigstore's public trusted root trusts its Fulcio CAs and Rekor keys for the identities listed; pin a site's own root instead where that matters.
* **The policy is the root.** Whoever can change the receiving side's policy can change what is trusted. Protect it as the host's other security configuration is protected, and review `policy.digest.changed` in the evidence.
* **A signature is about origin, not behaviour.** A signed pickle can still run code when loaded; the content checks run regardless.
