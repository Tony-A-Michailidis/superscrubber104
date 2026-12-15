# Changelog

All notable changes are recorded here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/). Until 1.0, a minor version may change the command line, the policy schema or the bundle format (`superscrubber104/v1alpha1`).

## [Unreleased]

### Added

- Pictures of every interface screen, from one transfer of the demo delivery, in the README and `docs/ui.md`.

### Changed

- A check on the transfer itself that could not run is never decided below `require-approval`, whatever the policy says: the replay checks without a state folder, the destination checks without `identity`, the age check without `transfer.maxBundleAge`, a delta's carried files without `--base` (final rules under `integrity.*`, `replay.*`, `transfer.*` and `delta.*`). Until now they warned by default, so a replayed bundle, or one addressed to another enclave, was accepted with warnings when a field was left empty. A reviewer now signs for the gap, or the site configures the check. Final rules about records inside the content (an upstream checksum list inside an archive, a missing Authenticode verifier) are still the policy's to decide when they cannot run.
- `stage` verifies the bundle again without the ledger, so it no longer repeats the replay checks: the signed receipt records that the same statement passed them at acceptance.
- The README quick start and the AI trial's policy set `transfer.maxBundleAge`.

### Fixed

- The interface: a drive that is still mounted under WSL but gone (a removed disk) made the page's first call fail, so the version and the path picker's places were missing; such a drive is now skipped.
- The interface: a finding's detail showed a stray "null" for a check that ran.
- The interface: the Pack hint said every input becomes a top-level folder; one folder becomes the bundle's root, as `pack --help` says.
- The interface: a long path in the evidence's file card ran out of its box.
- A finding recorded under an id already taken by a different finding was dropped: a check that first recorded "not assessed" and then a failure on the same file kept only the "not assessed", and a second secret on the same line was lost. Every different finding is now kept, the later ones under an id derived from the first (the same on every run). Found by instrumenting the full test suite: three cases.
- A multi-volume bundle's signed index could name a piece outside its volume (`../`, an absolute path), and a link on the media was followed: verify read and hashed a file from the receiving side's own disk before refusing. Piece locations are now only `payload/<path>` or `parts/NNNNNN.part`, and a link on the media is an unexpected entry, never opened.
- A pinned public key was read from disk twice, once to check its pin and once to verify: a file swapped in between would have been trusted under the pinned id. The key checked at load is the one used.
- The interface accepted a negative or oversized `Content-Length` and read until the client hung up; such a request is now refused with 400.
- A multi-volume delta verified against a multi-volume base joined both bundles' split files in one scratch folder under names that could collide: the base's file could replace the delta's after it was hashed, so verify passed and inspected other bytes. Each bundle now joins into a folder of its own.
- The bundle id in the signed statement named the evidence folder: `/../../x` wrote it outside the state folder, and on Windows `con:1` crashed verify after the ledger had recorded the import. A bundle id is now up to 64 letters, digits, `_` or `-`, or the statement is malformed; and the ledger entry is written last, after the evidence.

## [0.3.0] - 2026-12-11

The interface release. `superscrubber104-ui` runs the whole low-to-high cycle from a browser on the same machine: keys, pack, carry across, verify, approve and the evidence, with every long run shown as it happens and a guide to the next step. It was tried end to end on a real delivery of 212,026 files and members, whose 416 MB assessment and 19,000 findings to decide it now handles. A policy can be edited with help beside every setting and its effect previewed on evidence already gathered (`policy what-if`), without a new run. Nothing in the checks, findings or bundle format changed from 0.2.0 except the fixes below.

### Added

- A local web interface, `superscrubber104-ui` ([doc 36](docs/design/36-front-end.md)): a screen for the operator who packs, one for the reviewer who verifies and approves, one for the assessor who reads the evidence, and the jobs run from them. Long runs are shown as they happen (phase, file, each scanner and its time, SkillSpector's folders). Every action is a run of the command line with the same arguments; the interface decides nothing, never opens a private key (a passphrase goes to the one child process that needs it), listens on the loopback address only, and needs a session token on every call. Python's standard library only, and no script or style the page does not serve itself.
- `pack`, `verify` and `model inspect` take `--progress FILE`: progress events, one JSON object per line, for people watching. Never evidence.
- The interface made friendlier after its first real run: a **Keys** screen that generates keys (`keygen`) with their role and the policy lines for the other side; Windows paths translated under WSL, each translation shown with its job; a **Browse** picker beside every path field; a line that always says what the run is doing now; totals and bars for every phase (the read phase counts the delivery first), large files reporting every 64 MiB, named steps in the units, checks and decide phases, and a bar for each scanner whose work can be counted (ClamAV by the files it reports, Trivy by run, OSV by package, Semgrep and Bandit by batch, SkillSpector by folder); a scanner's time includes its pre-flight; "What this means" and "What to do" beside each finding; a first-run guide.
- The interface's menu is numbered in the order of a transfer (1 Keys, 2 Pack, 3 Carry across, 4 Verify & approve, 5 Evidence) and grouped by side, low and high in their own colours; each screen opens with its step and side. *Carry across* shows the last bundle packed and its verdict.
- The interface reads an assessment on the server and answers the page in parts (cards, a page of filtered findings, one finding, the findings to decide): a real delivery's 416 MB assessment would not load in the page.
- `superscrubber104 policy check` loads a policy as verify would and says what it holds; `superscrubber104 policy what-if` decides an existing assessment's findings again under an edited policy (defaults, rules, waivers; the approvals already counted) and shows what would change, without a new run. A preview, never evidence. Plain-language help for every policy setting (`core/policy_help.py`), tested to be complete.
- A **Policy** screen in the interface: open a policy, edit it with help beside the setting at the cursor, save it beside the original (never over a file the interface did not write), check it, and preview what it would change on evidence already gathered (`policy what-if`), without a new run.
- A guided transfer: above every screen, where the latest transfer stands in steps 1 to 5 and one button for the next thing to do (pack, carry across, verify, approve, verify again, read the evidence), worked out from the jobs.
- Every scanner is listed from the start of a run: `pack`, `verify` and `model inspect` announce each one (`waiting` if the policy configures it, `not-configured` if not) before the read phase, and the interface shows each as waiting, pre-flight, running and done, with its time and what it is doing; one that reports no steps (SkillSpector with nothing outside archives) shows a moving bar.
- `keygen --role pack|approve|receipt`: the policy snippet names the key's role (it always said `pack`).

### Fixed

- From the interface's first real run (505 files, 6.8 GB), so that a run of it is clean:
  - SciPy was reported as AGPL-3.0, which a policy denies: GPL-3.0's text names the Affero licence in its section 13. Every licence in a text is now reported, joined with AND (SciPy: BSD-3-Clause AND GPL-3.0-or-later WITH GCC-exception-3.1, for the `libgfortran` its wheel bundles), and the GNU licences are told apart by their own title lines.
  - ClamAV stopped at its default limits on six files. Every limit that can be lifted is (file count, scan time, recursion); an archive ClamAV still cannot finish is scanned part by part, findings on the member; a file over ClamAV's 2 GiB ceiling that is not an archive is scanned in overlapping slices and its whole-file hashes looked up in ClamAV's own hash signatures and allow lists, recorded as `malware.scan.partial` (new rule) for the policy to weigh. The ceiling was believed to be 4000 MiB; it is 2 GiB - 1.
  - Semgrep and Bandit run over one folder per 20,000 files instead of 200-file batches (six times faster on a sample); Semgrep's default ignores and 1 MB file limit no longer skip files silently, and a file a tool does not report as scanned is recorded as not assessed.
  - Trivy gets a checked private copy of its pinned cache for each run: it had created an empty Java database file in the pinned cache, which the pre-flight then refused.
- From the first full run of a real delivery (212,026 files and members, about 19,000 findings to decide):
  - The whole-delivery offline readiness check compared each model id named in code with every path in the delivery, and took 8 to 10 minutes; the paths are now indexed once (under a second, the same answers).
  - Approving many findings re-read the custody log for each one; the approvals are now appended in one pass, byte for byte as before. **Findings to decide** has a box that selects every finding listed, and counts the selection.
- The interface, from the same run: the job panel no longer shows an empty box or folds anything away; findings to decide have equal columns; an approval of thousands of findings shows its command as the first few and a count; ordinary buttons are outlined so they show on the dark theme.
- Python's parser warnings about delivered code (`SyntaxWarning: invalid escape sequence`) filled a run's output; they are silenced while delivered code is read.

### Security

- The source may not import `http.server`, `socketserver` or `webbrowser` (ruff), except the interface's listener, `superscrubber104_ui/serve.py`, which refuses any address but loopback.

## [0.2.0] - 2026-12-02

The zero-trust release. The tool no longer lowers or drops any finding, leaves no file or code out of scope, and records every check it cannot make as not assessed. It also verifies jar, NuGet and VS Code Marketplace signatures with their timestamps and countersignatures, scans source and root filesystems in archives at any depth, checks MCP servers in seven languages, and matches every package against a pinned, offline OSV copy. A site upgrading from 0.1.0 will see more findings: several default severities are higher, third-party code is checked, and `vuln.component.advisory` is not assessed until `plugins.osv` is configured.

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
- MCP servers and clients written with the official Go, Java, Kotlin, C# and Rust SDKs are recognised (they were not at all); an SDK import that is neither clearly a server nor a client gets a server's checks. Servers go to SkillSpector from their package root.
- Semgrep and Bandit scan source one level inside archives (a zipped project, a wheel, an npm tarball, any zip or tar): each file is extracted into the scanner's private working directory under a safe name and a 64 MiB cap, and findings are reported on the archive member. Source in a nested archive (an image's layers) is one recorded gap per archive, with the count and a sample.
- A root filesystem inside a non-image archive (a rootfs tarball) was skipped by Trivy without any record: the check compared `os-release` with the archive's path instead of the member's. It is scanned now from its package databases (`os-release`, dpkg, apk and rpm), copied out at fixed paths and nothing else; one in a nested archive is a recorded gap.
- Jar signatures are verified, not only recorded: the CMS signature over the signature file against a certificate pinned for `package.jar` (a new static CMS reader, `formats/cms.py`, since `cryptography` cannot verify PKCS #7), the signature file's digest of the manifest, and every entry against the manifest. An altered entry is `package.signature.invalid`, an unpinned chain `package.signature.untrusted`, an entry the signature does not cover `package.signature.missing`, and an unreadable signature block not assessed.
- NuGet package signatures are verified, not only recorded: the package digest the signature covers is recomputed, streamed, over the package as it was before signing, and the CMS signature must reach a certificate pinned for `package.nuget`. The check needs only the zip's directory, so an altered package is invalid even when its content cannot be read. A package without a readable `.nuspec`, and a `.sha512` sidecar too large to be one, are recorded gaps (they were set aside without a word).
- Archives nested in archives, an image's layers included, are written out once each (`archive.Spool`, by the analyzer's member names, under a size cap), so Semgrep and Bandit scan source at any depth and Trivy scans a root filesystem nested at any depth. Both were recorded gaps beyond the first level.
- An offline OSV match (`plugins.osv`, rule `vuln.component.advisory`): a pinned local copy of osv.dev's per-ecosystem exports, matched by superscrubber104 itself against every delivered package and every package a lockfile or requirements file declares (the environment units now list them as `declared` purls). Version ordering for PEP 440, SemVer, Maven, RubyGems, rpm and dpkg; OSV ranges by the schema's rule; CVSS v3 base scores computed; malicious-package reports critical. It is the offline source for SkillSpector's SC4 lookup, and a second source beside Trivy. A distribution package that does not name its release takes it from the `os-release` of the root filesystem it was installed in. Every package it cannot match (no exact version, an ecosystem the copy lacks, an unknown distribution release, an unorderable version) is a recorded gap, and a copy with one bad record is not used at all.
- MCP servers in Go, Java, Kotlin, C# and Rust get the capability checks (shell, filesystem writes, network, credentials, dynamic tools, with each language's APIs) and the tool-description checks (injection and hidden characters), read from each SDK's tool declarations; both were recorded as not assessed. String literals of every form are read and escapes decoded. A description built from a constant or a call is recorded as not assessed, a tool with a non-literal name is checked under its line, and a padded file stays linear: one pass matches brackets, each declaration is read within 64 KiB, and declarations past 10,000 are a recorded gap.
- VS Code Marketplace signatures (`.sigzip` beside a `.vsix`) are verified: CMS over the signature manifest to a certificate pinned for `ide.vsix`, the package and every entry against it; a `.vsix` with no signature beside it is `package.signature.missing`. NuGet repository countersignatures are verified (pinned for `package.nuget.repository`), and RFC 3161 timestamps on jar, NuGet and VSIX signatures (pinned for `timestamp`), whose time certificate validity is then checked at. Without a signed or trusted time, validity is a recorded gap; it was only a note. The CMS reader re-sorts signed attributes a signer sent unsorted, as the Marketplace does.
- The GitHub Actions in CI and the release workflow are pinned by commit hash, not by tag.
- The first real delivery was run again with every scanner and the OSV match ([examples/demo/real-delivery.md](examples/demo/real-delivery.md)), and the pinned AI trial again; both accounts give the zero-trust numbers. The AI trial now pins its packing key in the receiving side's policy, as a site would: a key given only with `--pubkey` blocks.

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

[Unreleased]: https://github.com/Tony-A-Michailidis/superscrubber104/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/Tony-A-Michailidis/superscrubber104/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/Tony-A-Michailidis/superscrubber104/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/Tony-A-Michailidis/superscrubber104/releases/tag/v0.1.0
