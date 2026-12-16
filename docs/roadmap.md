# Roadmap: what comes next

Phase 1 is built: `pack`, `verify`, `report`, `approve`, `stage`, `patch`, `eval`, `request` and `model inspect` work end to end, and have been tried on two real deliveries with real scanners. This page lists everything that is not built yet, so that nothing is implied that the tool does not do. Each item comes from the "known limits" or "not built" section of a design document ([docs/design/](design/README.md), 18 to 35), or from what the real trials found. Within a group, the items most likely to matter for a real AI delivery come first. The last section lists what the guardrails rule out, and why.

Until an item is built, the tool records the gap: a check that could not run is *not assessed*, never left out.

## Now: a front end

The current focus (from 2026-12-04). The tables below are on hold meanwhile; their order is in the next section.

A user interface to watch runs, configure the tool and approve or reject findings, on these terms:

* **The command line and the signed evidence stay the source of truth.** The interface reads assessments and writes approvals and policy files through the same core; it decides nothing itself.
* **Offline and vendorable.** No CDN, no telemetry, every asset bundled: it crosses its own airlock like the rest.
* **Optional.** Its own package beside the core, with no dependency of its own; the core still bans every network module, and nothing listens unless `superscrubber104-ui` is run.
* **Approvals stay signed by people.** The interface never holds approvers' keys; each approver signs with their own (a hardware token where possible), in the existing approval format.
* **It is attack surface on the high side.** Local-only, authenticated by a session token, every action kept as a job (its command line, output and evidence; a signed log of actions comes with roles), with its own threat model ([doc 36](design/36-front-end.md#363-threat-model)).

Built (2026-12-04, [doc 36](design/36-front-end.md)): `superscrubber104-ui`, with a screen for each of the operator who packs, the reviewer who verifies and approves, and the assessor who reads the evidence, a list of jobs, and every long run shown as it happens (`--progress` events from the core). One user, localhost only, no roles.

The aim is an interface as friendly and intuitive as possible: nobody should need the command line or this documentation to use it.

| Next | What | Risk |
|---|---|---|
| 0 | Friendliness, first: **built 2026-12-04** (a Keys screen that generates keys with their role and policy lines; Windows paths translated under WSL; a folder and file picker; a line that always says what the run is doing, with totals and bars for every phase, large files and each scanner whose work can be counted; plain-language help beside findings; a first-run guide; parser warnings kept out of the output). **Built 2026-12-09**, after the owner's first full run: every scanner the policy configures listed from the start of a run (waiting, pre-flight, running, done, with a moving bar for one that reports no steps); a guided transfer above every screen (where it stands in steps 1 to 5, and the next thing to do); equal columns and a shortened command line for approvals of thousands of findings | low |
| 1 | Policy workbench: **built 2026-12-09**: a Policy screen with help beside every setting (complete by test), saved beside the original and never over it, `policy check`, and `policy what-if` to preview an edited policy's decisions on existing evidence (defaults, rules, waivers; 83 s on the real 416 MB assessment). Still to come: a form for each setting instead of YAML, and previewing sections that change what is checked (they need a new run today) | low |
| 2 | Roles and separation of duties (packer, approver, assessor), with several users on one host, and a signed log of interface actions | medium: needs its own design |
| 3 | Screens for `stage`, `patch`, `eval` and the request commands | low |
| 4 | History across bundles; a shared server for several reviewers, with TLS | high: users, authentication, more to accredit |

## On hold: the order

Everything below, in the order it will be taken up after the front end. Each item is a row in the tables that follow, or in the upkeep list.

1. **What the first large real run (2026-12-04, 505 files, 6.8 GB) found**, before anything else:
   * **First (owner, 2026-12-09): close the coverage gaps the real run left; speed is secondary.** The pack of 2026-12-09 recorded 303 checks as not assessed, each with its reason. To close in code:
     * ~~Semgrep's per-rule timeout (5 s) gave up on about 105 file-and-rule pairs~~: done 2026-12-16, `--timeout 0 --timeout-threshold 0`, so every rule runs on every file to the end; only the plugin's run timeout remains.
     * ~~Joblib model files: the pickle stream after the first array is not analysed (88)~~: done 2026-12-16, the walk skips each array's data by its recorded size and goes on.
     * ~~OSV could not place 25 versions (no exact version; local labels such as `2.13.0+cpu`)~~: done 2026-12-16. A PyPI requirement with no exact version is matched against the range it allows (findings with `version: range`); a malformed advisory version such as `2.6.0-cu124` stays a gap by decision (it is never ordered). Still a gap: ranges outside PyPI (npm, Cargo, Go and the rest name exact versions in their lockfiles).
     * ~~20 Java jars with no Maven identity: identify them from their other metadata, or by hash~~: done 2026-12-16, by SHA-1 from a pinned copy of Trivy's Java database (`plugins.maven-index`): 20 of 22 named on the real delivery. Manifests were not used: they name the wrong group too often (JNA's says `com.sun.jna`, its Maven group is `net.java.dev.jna`).
     * ~~The offline checks read only the first 8 MiB of 3 large files: read them whole~~: done 2026-12-16. Every byte is streamed, at any size; a line longer than 16 KiB is searched in pieces overlapping by 8 KiB (until then it was skipped without a record, which hid most of a minified bundle).
     * ~~Content inside archives that is asked to be delivered unpacked~~: done 2026-12-16. Checksum lists, detached signatures, mirror indexes and vendored infrastructure dependencies reach their neighbours in the same archive (`nearby`); skills and MCP servers are copied out with safe names and scanned by SkillSpector. Still not assessed inside archives: model external data, Ollama blobs, model signatures, VSIX `.sigzip`, and Go `replace` targets outside the archive (Go's `.ziphash`, `vendor/modules.txt` and `replace` targets inside it are checked since 2026-12-16).
     * ~~An image's RPM database in the SQLite format could not be read (1)~~: done 2026-12-16. It was in WAL mode; it is read as rollback, and a log beside it that holds transactions is applied (the patch inventory too).
     * ~~Cosign signatures (6)~~: done 2026-12-16 (item 2). Two signature timestamps need a certificate pinned (policy).
   * **Priority (owner, 2026-12-05): spread the slow single-core work over several cores.** The whole-delivery offline readiness check took 8 to 10 minutes on one core (about 150,000 files and archive members read for endpoints, downloads and hosts), and the analysis phase another 10. Profile first, then run independent per-file work in parallel processes, with the evidence identical to a single-core run (the same findings, in the same order). Bandit belongs here too: it has no option to use more than one core, so one process read every Python file in turn (9 minutes on the trial). Split its files into one share per core, run the shares side by side, and merge the results in a fixed order; files with identical content are scanned once and the result recorded for every copy (every file still appears in the evidence, scanned or not assessed).
   * ~~SciPy reported as AGPL-3.0~~: done 2026-12-04. Every licence in a text is reported (SciPy: BSD-3-Clause AND GPL-3.0-or-later WITH GCC-exception-3.1), and the GNU licences are told apart by their title lines.
   * The OSV copy (465,375 advisories, 14 ecosystems) takes minutes to load and most of 13 GB of memory: load only the ecosystems the delivery holds, or an on-disk index.
   * ~~Semgrep's 458 batches~~: done 2026-12-04, one run per folder of up to 20,000 files (six times faster on a sample), default ignores and the 1 MB limit off, skipped files recorded as gaps. Still open: identical archives scanned once and reported everywhere they occur.
   * ~~Trivy wrote into its pinned cache~~: done 2026-12-04, each run gets a checked private copy; the Java database is fetched and pinned ([scanners.md](scanners.md)).
   * ~~ClamAV's limits~~: done 2026-12-04, every limit lifted that can be; archives scanned part by part; files over 2 GiB in slices and by hash (`malware.scan.partial`).
2. ~~**Cosign verification** for signed container images and Hauler hauls~~: done 2026-12-16, offline against `trust.upstream` scope `container.image` (key, certificate or keyless). Attestations and Sigstore-bundle referrers are still recorded as not assessed.
3. **Deliveries of millions of files** (the inventory spilled to disk): needed before a real large transfer.
4. ~~**A trust-model walkthrough**~~: done 2026-12-16, [trust-model.md](trust-model.md).
5. **Gaps the real delivery left**: ~~Semgrep rule timeouts~~ (done 2026-12-16), SkillSpector's unfinished files, and the OSV match for Alpine, Red Hat, Fedora and SUSE packages and for CVSS v4.
6. **Upkeep**: the real delivery's report regenerated; the scanners added to the pinned AI trial.
7. **Zarf split packages and chunked hauls.**
8. **VM guests inspected with libguestfs**, in a sandboxed plugin.
9. **Signatures still only recorded**: OVA certificates and JetBrains Marketplace plugins.
10. **GPU driver, CUDA and firmware advisories.**
11. **Phase 2** (controls as code for coding agents), then **phase 3** (an MCP policy gateway).
12. The rest of the tables, by group, most likely to matter for a real AI delivery first.

## Trust and verification

| Item | Today | Where |
|---|---|---|
| Cosign attestations, and signatures kept as Sigstore bundles in OCI referrers | recorded as not assessed (simple-signing signatures are verified) | [20](design/20-software-and-agents.md) |
| Signatures still only recorded: OVA certificates over the manifest, JetBrains Marketplace plugins | recorded, not verified (jar, NuGet and VS Code Marketplace signatures, timestamps and countersignatures are verified) | [31](design/31-ide-extensions.md), [32](design/32-vm-images.md) |
| Authenticode, codesign and ELF signatures on any executable, and Authenticode results feeding `trust.minimum` | recorded as present or absent; Authenticode verified for Windows updates only, as findings | [21](design/21-scanners-and-basics.md), [33](design/33-patching-and-feeds.md) |
| Sigstore: RFC 3161 timestamps, certificate transparency entries, Rekor inclusion proofs against a checkpoint, Rekor v2 | the signed entry timestamp from a pinned Rekor key is verified | [24](design/24-signatures-and-eval.md) |
| Offline certificate revocation (pinned CRL bundles) | not checked | [24](design/24-signatures-and-eval.md) |
| Model signature coverage checked against every file in the model's directory | checked against the files assigned to the model package | [24](design/24-signatures-and-eval.md) |
| Ledger anchoring: counter-signed checkpoints, so a truncated ledger or custody log is detectable | truncation of the tail is not detectable from the log alone | [18](design/18-bundle-and-verification.md) |
| A signed policy file, waivers included | its digest is in every assessment: tampering is evident, not prevented | [18](design/18-bundle-and-verification.md) |
| Signed reports from `superscrubber104 report` | inputs are covered by the bundle signature and the receipt; the rendered report is not signed | [25](design/25-reports-and-controls.md) |
| A trusted time source for hosts whose clock cannot be relied on | the local clock, checked against the ledger and bundle times | [18](design/18-bundle-and-verification.md) |
| Each scanner's whole environment pinned, not only its launcher (SkillSpector, Semgrep, Bandit) | the launcher is pinned | [21](design/21-scanners-and-basics.md) |
| Scanner release signatures (Trivy's Sigstore bundle) verified by the tool | the operator verifies them on the connected side | [docs/scanners.md](scanners.md) |
| Installed Python packages checked against their wheel's `RECORD` when the wheel is also delivered | installed packages are listed, their `RECORD` not verified (installers rewrite it) | [20](design/20-software-and-agents.md) |
| Installed Node packages checked against a delivered tarball or mirror | matched by path and version; npm keeps no hash of an installed package | [20](design/20-software-and-agents.md) |
| Patch bundles' dependency closure verified offline | resolved on the connected side by the package manager | [33](design/33-patching-and-feeds.md) |

## Coverage: archives and containers

| Item | Today | Where |
|---|---|---|
| Model packages inside archives assembled as units; download records, Ollama blobs and ONNX external data resolved inside archives | inventoried, not assembled; those checks not assessed | [18](design/18-bundle-and-verification.md), [19](design/19-model-packages.md) |
| Zarf split packages (`.partNNN`) and packages pulled from OCI registries; chunked hauls (`.zst.001`) | not read | [35](design/35-zarf-and-hauler.md) |
| 7z and RAR contents | inventoried, contents not inspected | [18](design/18-bundle-and-verification.md) |
| zip archives behind a prefix (self-extracting executables, llamafile-style polyglots) | detection reads leading bytes; not opened | [18](design/18-bundle-and-verification.md) |
| zstd without the optional extra before Python 3.14 | not assessed, with advice to install `superscrubber104[zstd]` | [18](design/18-bundle-and-verification.md) |
| Python bytecode for another Python version compared with its source (a pinned interpreter per version, pre-flighted like a scanner) | not assessed: only bytecode for the running Python is compared | [20](design/20-software-and-agents.md) |
| zstd-compressed container layers | recognised, not assessed | [20](design/20-software-and-agents.md) |
| An optional mode that applies layer whiteouts, to inspect the image as it runs | every layer inspected separately, deleted files included (the conservative default) | [20](design/20-software-and-agents.md) |

## Coverage: models

| Item | Today | Where |
|---|---|---|
| The Hugging Face cache layout (`models--org--name/snapshots/…` with symlinks into `blobs/`) | links recorded, not followed; use `local_dir` downloads | [19](design/19-model-packages.md) |
| TensorFlow SavedModel and TFLite custom operators | reported as not inspected | [19](design/19-model-packages.md) |
| A real HDF5 reader for Keras `.h5` (layer names, Lambda layers by name) | searched by marker | [19](design/19-model-packages.md) |
| Compressed joblib | not assessed (uncompressed joblib is walked to the end since 2026-12-16) | [19](design/19-model-packages.md) |
| GGUF tensor sizes for every quantisation type | common fixed-layout types checked; others listed | [19](design/19-model-packages.md) |
| Multimodal models: `mmproj` projectors linked to their model, and whether an architecture needs one | projectors recorded and form their own packages | [19](design/19-model-packages.md) |
| Conversion history beyond what safetensors `__metadata__` records | limited to that metadata | [19](design/19-model-packages.md) |
| Licence identification by text comparison, not only distinctive phrases and identifiers | anything else is reported as unidentified | [19](design/19-model-packages.md) |
| MLflow flavours other than `python_function`; custom code beyond `MLmodel` | recorded, not checked further | [22](design/22-data-and-knowledge.md) |
| Semantic comparison in `eval`, not only character-level similarity | `difflib` ratio of whitespace-normalised outputs | [24](design/24-signatures-and-eval.md) |
| `eval` runtimes sandboxed beyond their closed network | closed proxies; run evaluations on an isolated host | [24](design/24-signatures-and-eval.md) |

## Coverage: software ecosystems and mirrors

| Item | Today | Where |
|---|---|---|
| Maven `pom.xml` resolution (parents, BOMs, properties, ranges) | not resolved without a lockfile or verification metadata | [29](design/29-more-ecosystems.md) |
| `go.work`, `replace` directives outside the delivery, Cargo `[patch]` sections | not interpreted | [29](design/29-more-ecosystems.md) |
| Conda, Ruby gems, PHP Composer, Swift | inventoried as generic files | [29](design/29-more-ecosystems.md) |
| Environment markers evaluated against the target runtime profile | conditional requirements reported at low severity | [20](design/20-software-and-agents.md) |
| dnf mirrors: `filelists`, `other` and `modules.yaml` (RHEL modularity) read; `xml:base` followed | hashes checked against `repomd.xml`, contents not read; `xml:base` not followed | [28](design/28-package-mirrors.md) |
| apt mirrors: `Contents`, `i18n` and `by-hash` read | not read | [28](design/28-package-mirrors.md) |
| MCP server capabilities followed into helper modules | per file, by pattern (Python, JavaScript/TypeScript, Go, Java, Kotlin, C#, Rust); tool names fill part of the gap | [20](design/20-software-and-agents.md) |

## Coverage: data, documents and agents

| Item | Today | Where |
|---|---|---|
| Parquet column contents (PII, injected text in training data) | footers read, values not | [22](design/22-data-and-knowledge.md) |
| Arrow files parsed (row counts) | recognised, not parsed | [22](design/22-data-and-knowledge.md) |
| LangChain docstore text extracted | the pickle is flagged, its text not read | [22](design/22-data-and-knowledge.md) |
| Chroma databases over 512 MiB; LanceDB, Qdrant, Milvus, Weaviate, pgvector, Neo4j contents | not opened, or not read | [22](design/22-data-and-knowledge.md) |
| Corpus folders found without being declared | scanned when declared in the request or with `--corpus` | [22](design/22-data-and-knowledge.md) |
| Text in images (OCR) and in PDF fonts without a text map | not scanned | [22](design/22-data-and-knowledge.md) |
| Embedding models matched to knowledge bases by more than name | by name; record the pairing in the request | [22](design/22-data-and-knowledge.md) |
| Every PDF stream inflated; encrypted PDFs | object streams only | [21](design/21-scanners-and-basics.md) |
| Secrets in git history (packfiles), in binaries, and encoded or split credentials | found by shape in text only | [21](design/21-scanners-and-basics.md) |
| Prompt injection found by meaning (a paraphrased instruction), with a pinned local model | by pattern, plus every invisible character | [20](design/20-software-and-agents.md) |

## Coverage: infrastructure, IDEs and VM images

| Item | Today | Where |
|---|---|---|
| Helm templates, Kustomize overlays and Jsonnet rendered offline before inspection | not rendered; templated images skipped | [30](design/30-infrastructure-code.md), [23](design/23-offline-and-runtime.md) |
| `.tfvars` and Terraform `backend` settings | not read | [30](design/30-infrastructure-code.md) |
| CloudFormation, ARM and Bicep templates | inventoried and scanned as configuration | [30](design/30-infrastructure-code.md) |
| IDE extensions: engine and build ranges compared with the site's editor versions | recorded | [31](design/31-ide-extensions.md) |
| Visual Studio, Eclipse and Neovim plugins identified | inventoried, not identified | [31](design/31-ide-extensions.md) |
| VM guests inspected with libguestfs in a sandboxed plugin: guest OS, packages into the SBOM, users, keys, cloud-init, models | headers read, never mounted | [32](design/32-vm-images.md) |
| VDI, QED and Parallels images; compressed qcow2 clusters | unclassified; clusters not decompressed | [32](design/32-vm-images.md) |
| Expansion limits for compressed exports based on virtual size | the archive limits apply | [32](design/32-vm-images.md) |

## Offline readiness and runtime

| Item | Today | Where |
|---|---|---|
| Downloads behind helper functions and URLs assembled at run time | found by pattern; third-party code deliberately not read | [23](design/23-offline-and-runtime.md) |
| Hub ids matched to delivered models by more than name and path | by name | [23](design/23-offline-and-runtime.md) |
| A driver table for Windows | Linux only | [23](design/23-offline-and-runtime.md) |
| GPU compute capability, GPU memory and TensorRT engine targets checked against the profile | recorded from the profile, not checked | [23](design/23-offline-and-runtime.md) |
| Image versions when the tag gives none (`latest`): from the image's labels or contents | taken from the tag | [23](design/23-offline-and-runtime.md) |

## Accuracy and noise

| Item | Today | Where |
|---|---|---|
| Recommended policy presets for scanner findings (the Semgrep, Bandit and SkillSpector tuning the real trials needed) | documented examples to copy | [docs/scanners.md](scanners.md#tuning), [21](design/21-scanners-and-basics.md) |

## Scanners

| Item | Today | Where |
|---|---|---|
| A plugin for the site's licensed antivirus (one that reads files over 2 GiB whole), pinned and pre-flighted like ClamAV, beside it under the `malware` capability; until then a file over ClamAV's 2 GiB ceiling is `malware.scan.partial` | ClamAV only | [21](design/21-scanners-and-basics.md) |
| Grype and OSV-Scanner plugins | Trivy, and superscrubber104's own offline OSV match (`plugins.osv`) | [21](design/21-scanners-and-basics.md) |
| OSV match for Alpine (apk version ordering) and for Red Hat, Fedora and SUSE packages (ecosystem names); CVSS v4 scores | recorded gaps; Trivy covers them inside images; a CVSS v4-only advisory takes its own rating, or high | [21](design/21-scanners-and-basics.md) |
| A Semgrep run that exceeds the plugin's timeout: retry its files in smaller runs, so one slow file cannot cost a whole run | the run is not assessed (per-rule time limits were lifted 2026-12-16) | [21](design/21-scanners-and-basics.md) |
| SkillSpector files it does not finish (138 in the real delivery): its output and runtime limits set from the policy | recorded as not assessed, with its reason | [21](design/21-scanners-and-basics.md) |
| qemu-img and osslsigncode run for real | tested against stand-ins only | [32](design/32-vm-images.md), [33](design/33-patching-and-feeds.md) |
| ClamAV detections named by archive member | the archive that holds the detection is named | [21](design/21-scanners-and-basics.md) |
| SkillSpector runs in parallel (27 folders took 13.5 minutes) | one folder at a time | [21](design/21-scanners-and-basics.md) |
| Extra folders for SkillSpector chosen in the policy (an agent application the site wants checked as well) | only agent skills and MCP servers' package roots | [21](design/21-scanners-and-basics.md) |
| Semgrep on Windows | run it on Linux, macOS or WSL | [21](design/21-scanners-and-basics.md) |

## Scale and operations

| Item | Today | Where |
|---|---|---|
| Deliveries of millions of files: the inventory spilled to disk while packing | about 5 KiB of memory per file or archive member; flat in file size | [18](design/18-bundle-and-verification.md), [examples/scale/](../examples/scale/README.md) |
| Packing without a second copy where the filesystem supports it (reflinks) | `pack` copies; `--link` hard-links | [18](design/18-bundle-and-verification.md) |
| Resumable verification of very large bundles | chunk hashes make it possible; not implemented | [26](design/26-volumes-and-deltas.md) |
| Verification of split files without reassembling them in scratch space | needs room for the largest split file | [26](design/26-volumes-and-deltas.md) |
| Filesystem overhead allowed for in volume sizes | sizes are exact content bytes: leave a margin | [26](design/26-volumes-and-deltas.md) |
| Media identifiers (serial numbers, labels) recorded automatically | recorded by hand in the custody log | [26](design/26-volumes-and-deltas.md) |
| Approvals on read-only media, kept outside the bundle's custody log | appended in place: the bundle must be writable | [18](design/18-bundle-and-verification.md) |

## Patching and staging

| Item | Today | Where |
|---|---|---|
| GPU driver, CUDA and firmware advisory feeds | versions inventoried, no feed matched | [33](design/33-patching-and-feeds.md) |
| Ubuntu OVAL and Red Hat CSAF/VEX | OSV covers the same advisories | [33](design/33-patching-and-feeds.md) |
| Windows feature updates, Office click-to-run, driver updates, WSUS metadata | cumulative updates and supersedence (the KB model) | [33](design/33-patching-and-feeds.md) |
| A feed's origin verified in `patch plan` | feeds read as given | [33](design/33-patching-and-feeds.md) |
| The patch plan compared with the bundle's packages | downgrades refused at staging | [33](design/33-patching-and-feeds.md), [34](design/34-staging.md) |
| Two versions of one OS package in a patch bundle: only the newest staged, or a policy rule for it | the older are `package.superseded` (info); both staged | [33](design/33-patching-and-feeds.md) |
| Repository metadata generated for loose RPMs and debs (`createrepo_c`, reprepro) as a pinned plugin | the stager prints the command to run | [34](design/34-staging.md) |
| A Hugging Face cache layout as a `models` staging target | the delivered layout is kept | [34](design/34-staging.md) |

## Reporting

| Item | Today | Where |
|---|---|---|
| OSCAL assessment plan, assessment subjects and risks | assessment results only | [25](design/25-reports-and-controls.md) |
| OSCAL validated with its exact Unicode patterns | checked with an approximation (Python's `re` lacks `\p{L}`) | [25](design/25-reports-and-controls.md) |
| VEX statements in CycloneDX output | components only | [25](design/25-reports-and-controls.md) |
| Unidentified files listed in the CycloneDX output | they are in the manifest and the report's inventory | [25](design/25-reports-and-controls.md) |
| A rule for CM-4 (impact analyses) | evidence present, no rule | [25](design/25-reports-and-controls.md) |
| Long reports grouped by rule, with counts | every finding listed; HTML folds long lists | [25](design/25-reports-and-controls.md) |

## New phases

| Phase | Purpose |
|---|---|
| 2: controls as code | Control-mapped gap reports for coding-agent setups on workstations and repositories, with the same policy and evidence model |
| 3: MCP policy gateway | Runtime enforcement between agents and their tool servers: a rule written once is enforced at the gate, on the workstation and at run time |

## Zero-trust audit (2026-11-29)

Every item the audit left open is done; nothing is to be skipped, lowered or left unknown, and anything found later is added here.

## Upkeep

* Keep the "known limits" of the design documents in step with what is built, as each item here is done.
* Add the scanners, SkillSpector included, to the pinned [ai-trial](../examples/ai-trial/README.md) run, as a standing benchmark.
* Regenerate [the real delivery's report](../examples/demo/real-delivery-report.pdf): the PDF is from the first run of 2026-11-20 and calls the tool by its working name.

## Decided against, and why

These are known and recorded, and stay out because a guardrail rules them out ([CONTRIBUTING.md](../CONTRIBUTING.md#guardrails)). Each is reconsidered only if the guardrail can be kept.

| Item | Why not |
|---|---|
| Running what Zarf would run (actions, deployments) to see what it does | never execute what is inspected; deploy actions are reported, not run |
| Checking a Zarf package or manifests against a live cluster | no network at run time; the high side's own tools can do it after staging |
| Publishing staged content to registries, Pulp, Artifactory or WSUS | staging writes local files only; the site's tools publish them ([34](design/34-staging.md)) |
| OPA/Gatekeeper or Kyverno policy evaluation | done better by those tools on the high side ([30](design/30-infrastructure-code.md)) |
| Hugging Face hub datasets whose data files are remote URLs counted as complete | offline, they are missing, and are reported so |
