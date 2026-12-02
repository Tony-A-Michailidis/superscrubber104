# Changelog

All notable changes are recorded here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/). Until 1.0, a minor version may change the command line, the policy schema or the bundle format (`superscrubber104/v1alpha1`).

## [Unreleased]

### Added

- `superscrubber104 request init` writes a transfer request to edit, from the delivery if given; `request show` validates one and lists the files it does not declare.
- Zarf completeness covers every part of a component: charts, values files, manifests, kustomizations, git repositories and data injections, which are also listed in the evidence.
- `trust.minimum` can require signed Zarf packages (`zarf.package: signature`).
- The analysis and the assessment record the Python version and whether zstd could be read.
- NVIDIA SkillSpector as a pinned plugin for agent skills and MCP servers (`skill.finding`): static only (`--no-llm`, always, and a report that says a model took part refused), offline, the matched text never recorded, and what it could not finish recorded as not assessed. Run for real on Anthropic's public skills and the official MCP servers ([doc 21](docs/design/21-scanners-and-basics.md)).

### Fixed

- A second real trial (DistilBERT SST-2 in five formats, its dataset, the official MCP servers) took blockers from 8 to 5 and approvals from 49 to 29 with these fixes:
  - Hugging Face `verifyToken` evaluation receipts in model cards are marked as such (only when the payload is just `hash` and `version`).
  - Only an import of the MCP server SDK makes a file MCP server code, not a mention of the package in a comment or list.
  - A format folder with its own config (`onnx/`) is one package, a variant of its repository; Keras `save_weights` files (`tf_model.h5`) and rust-bert's `rust_model.ot` count as weights.
  - A variant's inherited licence is decided once, on its repository.
  - Trivy with nothing at all to scan is recorded as not assessed, not as zero vulnerabilities.
- Noise and accuracy from the first real delivery:
  - A cloud AI endpoint, hub model or image named only in a comment or a Python docstring is marked "comment or docstring". When code names it as well, the code's line is shown and the comment lines listed.
  - Secret-shaped strings inside installed third-party packages (`site-packages`, `node_modules`, wheels) are marked "third-party package".
  - A fine-tuned model is named after its folder, not the parent repository its config's `_name_or_path` names; that value is kept as `configNameOrPath`, and provenance and the SBOM purl no longer claim the parent's repository.
- Only the first copy of a duplicated archive member was inspected; every copy is now. Zarf packages and Hauler hauls holding two different copies of one file get `package.member.conflicting-copies` (critical, final).
- A label (Hauler's `kind` annotation, a `.sig` tag) could turn a real image into a "signature" and switch off its image checks. Content now decides.
- Zarf and Hauler decompression honours the archive ratio limit, not only the 500 GiB size limit.
- A renamed Zarf package or haul was walked as a plain archive with no record of the missing package checks; they are now recorded as not assessed, with the name to give it.
- An empty `checksums.txt` or `zarf.yaml` got the wrong reason; trust could miss a member with an escaped name; symlinks of a file in Zarf's temporary directory were not listed as host files.
- `stage` copied a whole Zarf package or haul into the `oci` target for an image inside it; it now says how to push such images instead.
- The source may not import `socket`, `ssl` or any other network module (ruff).
- A Python MCP client (`ClientSession`, `mcp.client`, `mcp.types`) was taken for an MCP server. MCP clients are now their own kind, `agent.mcp-client`, recorded with how they reach their servers (stdio, SSE, streamable HTTP, WebSocket), in Python and JavaScript. SkillSpector scans their package roots as well as skills and servers, and every `skill.finding` says what its folder was scanned as (`target`).
- `plugins check` and every scan took about 100 seconds longer than needed reading Semgrep's version: `semgrep --version` retried its online version check against the closed proxy. It is now asked with `--disable-version-check`.

### Security

- **No finding is lowered or dropped by the tool any more.** Several checks used to lower a finding's severity, or drop it, because of where it was or what it looked like: secrets in tests and third-party packages, placeholders, low-entropy values and evaluation receipts; offline hits in tests; MCP server capabilities in tests; SkillSpector, Semgrep and Bandit results with low confidence or in tests; links and setuid bits in root filesystems; the project's own npm install scripts; known `.pth` files; missing optional npm packages and conditional Python requirements; local hosts and IP addresses in the host list (IP addresses were never matched at all). Each now keeps its severity and carries the context as an attribute, which only a site's policy may weigh ([docs/scanners.md](docs/scanners.md#weighing-context)). Python code that imports the MCP SDK without clear client evidence gets an MCP server's checks.
- **Nothing is out of scope any more.** Third-party code (`site-packages`, `node_modules`, `vendor`, wheels, npm tarballs, image layers) is checked by the offline checks, Semgrep and Bandit, SkillSpector and the infrastructure-code checks, its findings marked `origin: third-party package`; it used to be left out. Source inside packages and images is recorded as not assessed for static analysis instead of being left out. Files over the offline checks' 8 MiB or the MCP detector's 4 MiB are checked (the rest recorded as not assessed) instead of skipped. A JavaScript file that names the MCP server SDK without importing it gets a server's checks. Skill and agent front matter that cannot be read (unclosed, not YAML, aliases, too large) makes the permission check not assessed instead of being taken as empty.
- **No file a handler cannot read is skipped.** Agent files, model package files, npm and Python packages, IDE extensions, vendored Rust crates, NuGet lockfiles, VM descriptors and dataset metadata that were too large or malformed used to be marked "skipped" in metadata only; every rule of the handler's family is now recorded as not assessed on them, with the reason. An Ollama model's system prompt is scanned for injection (it was never read), its template, licence and prompt are read past 1 MiB, and its manifest is recognised at any size. Document text past the read limits (64 MiB, Office parts over 32 MiB, PDF streams, 16 million characters) is a recorded gap; an Office relationships part too large to check is reported. Hugging Face download records with a git SHA-1 are verified at any size, streamed.
- An npm tarball that could not be read (too large, not gzip or tar, no readable `package.json`) recorded a pass for "no install scripts". It is a recorded gap now, and tarballs are read at any size, streamed. A crate's `Cargo.toml` too large to read, an oversized `go.mod`, a VS Code `package.json` over 16 MiB and a checksum sidecar over 4 KiB are checked or recorded as gaps instead of passing by unnoticed.
- A hub model reference was skipped whenever `local_files_only=True` appeared anywhere on its line, a comment included. It is recorded now, marked `localFilesOnly: claimed on the line`.
- A jar or pom whose Maven identity could not be established was left unknown, so no vulnerability check covered it. It is a recorded gap now (`vuln.component.known` not assessed, with the reason), and every library merged into a shaded jar is listed as a component.
- A file named like something it could not be read as was set aside without a word. Each is a recorded gap now: an MCP configuration with no readable server (or with entries that are not objects), agent settings that are not an object, a `package.json` that is not an object, an npm tarball or installed Python package without a readable name and version, a wheel whose file name breaks the naming rules, a PyTorch-named zip whose pickles are not where PyTorch keeps them, and anything in an Ollama store that is not a readable Ollama manifest.
- The evidence named folders on the operator's machine. Trivy's target for an image was its absolute path (and, being part of the finding's identity, made the same finding's id differ from machine to machine); a Semgrep timeout named the rules directory under the operator's home and the scanned file's absolute path; any scanner's error output could name either. All are replaced by delivery paths or masked now, and the finding ids are the same on every machine.
- superscrubber104's own source quoted AWS's documented example key in a comment, which its secrets check now reports (the self-transfer CI job blocked on it). The comment no longer quotes it, and a test requires the tool's source to hold no credential-shaped string. The self-transfer's site policies accept, by exact path and attribute, the three findings the tool raises on itself and its dependencies.
- A host list entry for a package index under a documentation domain (`pypi.python.org` under `python.org`) was labelled a documentation host, so a site rule accepting documentation hosts would have accepted a package source. `hostKind` now has four distinct values: `package, model or code source` (checked first), `local or reserved name`, `documentation or standards site` and `IP address`.
- The HTML and Markdown reports did not say which policy entry decided a finding, so a warning set by a site's own rule looked like a warning by default. Every row now has a "Decided by" column (`site policy rules[n]`, `default: severity low`, `final: ...`). The list of all findings says how many not-assessed checks are listed above it, the control matrix has a legend of its statuses, SC-28 has its evidence statement (it was empty), and SA-11's and SI-2's statements match what is built.
- More of the audit's silent skips are recorded gaps now: an Ollama model's params that cannot be read (any size), a dataset card's unreadable front matter or a card past 4 MiB, a licence file past 4 MiB (identified from its start), an OpenPGP signature that cannot be read beside a readable one (the readable one still decides), and a static-analysis result naming a file the scanner was not given (an error). An Ollama store is recognised by its content wherever it sits, not only under a path naming Ollama.
- The last of the audit's judgement calls are closed: a private-key header with no key body (a parser's constant, or a header whose body could sit elsewhere) is recorded, marked `looksLike: private-key header without a key body`; a built-in dataset loader whose `data_files` is a URL is a runtime download; a Go module replaced by a local directory must have that directory in the delivery (missing is `environment.lock.unresolvable`, inside an archive not assessed); a skops `schema.json` that cannot be read is a gap for its type check instead of a handler error; Glance metadata is recognised at any size.
- Every rule's default severity was reviewed for zero trust. Raised to high: `trust.signer.unpinned` (a key from the command line, not pinned in policy, now blocks) and `plugin.unpinned`. Raised to medium: `python.requirements.unhashed`, `package.maintainer-scripts`, `package.build-hooks`, `agent.skill.scripts`, `notebook.cell.shell`, `iac.workload.root`, `iac.image.unpinned`, `zarf.component.host-files`, `model.format.opaque`, `vm.image.snapshots`, `repo.content.missing`, `replay.clock.skew` and `offline.network.public-service`. Raised to low: `inventory.artifact.unclassified` and `source.minified`, so they show as warnings instead of being merely logged. The rest stay as they were: record-keeping (a clock adjusted, a policy digest changed) or operational, not security.
- MCP servers and clients written with the official Go, Java, Kotlin, C# and Rust SDKs are recognised (they were not at all); an SDK import that is neither clearly a server nor a client gets a server's checks. Servers go to SkillSpector from their package root, and the capability and tool-description checks, not built for those languages, are recorded as not assessed on each server.
- Semgrep and Bandit scan source one level inside archives (a zipped project, a wheel, an npm tarball, any zip or tar): each file is extracted into the scanner's private working directory under a safe name and a 64 MiB cap, and findings are reported on the archive member. Source in a nested archive (an image's layers) is one recorded gap per archive, with the count and a sample.
- A root filesystem inside a non-image archive (a rootfs tarball) was skipped by Trivy without any record: the check compared `os-release` with the archive's path instead of the member's. It is scanned now from its package databases (`os-release`, dpkg, apk and rpm), copied out at fixed paths and nothing else; one in a nested archive is a recorded gap.
- Jar signatures are verified, not only recorded: the CMS signature over the signature file against a certificate pinned for `package.jar` (a new static CMS reader, `formats/cms.py`, since `cryptography` cannot verify PKCS #7), the signature file's digest of the manifest, and every entry against the manifest. An altered entry is `package.signature.invalid`, an unpinned chain `package.signature.untrusted`, an entry the signature does not cover `package.signature.missing`, and an unreadable signature block not assessed.
- NuGet package signatures are verified, not only recorded: the package digest the signature covers is recomputed, streamed, over the package as it was before signing, and the CMS signature must reach a certificate pinned for `package.nuget`. The check needs only the zip's directory, so an altered package is invalid even when its content cannot be read. A package without a readable `.nuspec`, and a `.sha512` sidecar too large to be one, are recorded gaps (they were set aside without a word).
- Archives nested in archives, an image's layers included, are written out once each (`archive.Spool`, by the analyzer's member names, under a size cap), so Semgrep and Bandit scan source at any depth and Trivy scans a root filesystem nested at any depth. Both were recorded gaps beyond the first level.
- The GitHub Actions in CI and the release workflow are pinned by commit hash, not by tag.

## [0.1.0] - 2026-11-20

The first release. superscrubber104 is pre-alpha: every command works end to end and is tested, it has been tried on one real delivery, and it has not yet been used for a real transfer.

### Transfer

- `pack` inventories, hashes, inspects and signs a delivery into a bundle; `verify` re-hashes and re-inspects it on the other side against that side's own policy, with a hash-chained ledger against replay. Multi-volume and delta bundles.
- `approve` records approvals by pinned keys; a policy blocker is overridden only by a quorum with a written justification, and integrity failures never.
- `report` renders Markdown, HTML, JSON, CycloneDX (with ML-BOM) and OSCAL, with a NIST SP 800-53 Rev 5 control matrix or a site's own control profile.
- `stage` places an accepted bundle into local repositories; `patch` matches host inventories against offline OSV, dnf, Microsoft CVRF and CISA KEV feeds.

### Inspection

- Model packages (safetensors, GGUF, pickle formats read statically and never unpickled, Keras, ONNX, Ollama, adapters), model signatures and a behavioural evaluation run through a pinned runtime.
- Agents and MCP servers, datasets, knowledge bases and notebooks, offline readiness and runtime profiles.
- Containers, Python, npm, Java, Go, Rust and .NET environments resolved against what is delivered; RPM and Debian signatures, checksum lists and OpenPGP; dnf, apt, PyPI, npm and Helm mirrors; infrastructure code; IDE extensions; VM images; Zarf packages and Hauler hauls.
- Secrets, executables, macros and PDF JavaScript in every file; ClamAV, Trivy with the CISA KEV catalogue, Semgrep and Bandit as optional, hash-pinned plugins.

### Assurance

- Fails closed: any error inside the tool is recorded as a check error or "not assessed", never an accept, and `tests/test_fail_closed.py` checks every format with values of the wrong type.
- Crosses its own airlock: [examples/self-transfer/](examples/self-transfer/README.md) packs superscrubber104, installs it on a machine with no network, and verifies the bundle it arrived in. CI runs it on every push.
- Measured at scale ([examples/scale/](examples/scale/README.md)): a 16 GiB file needs the same memory as a 1 GiB one (146 MiB); memory grows by about 5 KiB per file or archive member.
- Releases carry SHA256SUMS and are reproducible in content: rebuilding the tag gives the same files, which anyone can check ([RELEASING.md](RELEASING.md)).

[Unreleased]: https://github.com/Tony-A-Michailidis/superscrubber104/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/Tony-A-Michailidis/superscrubber104/releases/tag/v0.1.0
