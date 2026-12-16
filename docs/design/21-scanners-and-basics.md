# 21. The basics: secrets, executables, active content, and scanner plugins

> **Status: implemented** (task 7). Spec: [§17](13-checks-and-controls.md) (secrets, malware, vulnerability matching, scanner plugins), the binaries and documents rows of [§6](04-artifact-coverage.md). Setup guide for operators: [docs/scanners.md](../scanners.md).

Every delivery gets these checks, AI or not. Three are built in and need nothing external; two need a scanner and a database that changes daily, and are optional plugins. The project's guardrail applies throughout: what could not be checked is recorded as *not assessed*, never left out.

## 21.1 Built in

### Secrets

The secrets handler reads **every artifact but an archive**, wherever it sits: project files, archive members, files inside container image layers, wheel and sdist contents, notebooks, datasets. A text file is searched line by line. A binary file (compiled code, `.pyc`, databases, model files, UTF-16 text such as some PowerShell scripts) is searched in its printable runs of at least 8 characters, ASCII and UTF-16LE, each run a line; a hit is reported by the byte offset of its run (`#byte N`, detail `offset` and `encoding`) instead of a line number. An archive is not searched as bytes: its members are, one by one. It never classifies a file; it only records findings.

| Kind | Severity | Shape |
|---|---|---|
| Cloud and platform tokens | high | AWS access key ids, GitHub (classic and fine-grained), GitLab, Slack tokens and webhooks, Anthropic, OpenAI, Hugging Face, Google API, Stripe live, npm, PyPI, Azure storage keys |
| Private keys | high | a PEM `BEGIN ... PRIVATE KEY` header **followed by a key body** (on the next line, or after `\n` inside a JSON string, as in service-account files). A bare header, as parsers and docs contain, is not reported |
| JWTs | medium | three base64url segments starting `eyJ` |
| Credentials in URLs | medium | `scheme://user:password@host` |
| Password assignments | medium | `password`, `secret`, `api_key`, `access_token`, ... assigned a quoted literal; placeholders (`${VAR}`, `<your-key>`, `changeme`, `xxxx`) and values with Shannon entropy below 3 bits per character are recorded too, marked `looksLike: placeholder or example` |

**The secret is never recorded.** A finding carries the type, line and length. **Nothing credential-shaped is dropped or lowered.** What may make a hit harmless is recorded as attributes, and only the site's policy may weigh it ([docs/scanners.md](../scanners.md#weighing-context)):

* `looksLike: placeholder or example`: a vendor's documented example (AWS's documentation key, which ends in `EXAMPLE`), an obvious dummy, a placeholder, a low-entropy value, or a value shaped like a variable name (`GIT_AUTH_HEADER`, as BuildKit provenance names build secrets).
* `looksLike: Hugging Face evaluation receipt`: a JWT that is the value of a model card's `verifyToken` and whose payload holds only `hash` and `version`.
* `context: test or example path`: under test, example, fixture and docs paths (including `__tests__/`, `*.test.*`, `*.spec.*`) and in files named `example*` or `sample*`.
* `origin: third-party package`: a published package's own files (a wheel's members, `site-packages`, `dist-packages`, `node_modules`, Python's standard library inside an image), where such strings are usually documentation examples (urllib's and pydantic's docstrings in a real trial).

A live key in a test file or in a vendored package is still a live key, so each keeps its severity.

Scale: literal triggers are found with `bytes.find` over each 8 MiB block, which is about the speed of memory. Only the lines holding one go through the patterns, and a very long line (minified JSON, one-line data files) only in windows around each trigger. Every byte of every file is searched, at any size. A line longer than 1 MiB is searched in pieces that repeat the last 4 KiB of the piece before, so a credential on a cut is whole in one piece (found in both, it is recorded once); a printable run in a binary that reaches the end of a block is carried whole into the next (one longer than 64 KiB is cut the same way). On 108 MB of real installed Python packages the binary strings added two hits, both in `.pyc` copies of source that already had them, marked as a placeholder and as a key header with no key. Validated against real packages: the botocore wheel (96 MB of JSON once unpacked) produces only its documented example passwords, at low severity, and the cryptography sdist only its test and documentation keys, also at low.

### Executables

ELF, PE and Mach-O binaries (including universal binaries, told apart from Java class files) and scripts (by `#!` interpreter, or by extension for PowerShell, batch, VBScript, WSH and HTA) get kinds `executable.*` with format, architecture and word size. For PE files the record also says whether the file is a DLL, its subsystem, whether it is a .NET assembly, and whether it carries an Authenticode signature (recorded as present; verification belongs to Windows patching, 1c). Nothing is executed or loaded.

### Active content in documents

| Format | What is found | Severity |
|---|---|---|
| Office Open XML (`.docx`, `.xlsm`, `.pptx`, ...) | VBA projects; Excel 4.0 macro sheets (`xl/macrosheets/`); ActiveX; embedded objects, each by part name and by the content type `[Content_Types].xml` declares for it (a renamed VBA project is still declared as one for Office to load it); DDE fields in Word parts (`DDEAUTO` in field instructions) and DDE links in Excel's external links; relationships to **external** templates, OLE objects, frames or sub-documents (remote template injection) | medium; Excel 4.0 macros, DDE and external targets high |
| Legacy Office (OLE2) | `_VBA_PROJECT` / `Macros` storage; `\x01Ole10Native` packages; object pools; Excel 4.0 macro sheets (a `BOUNDSHEET` record of type 1, its length checked against its name); DDE fields (a field code starting `DDE` or `DDEAUTO`, single-byte or UTF-16) | medium; packages, Excel 4.0 macros and DDE high |
| PDF | `/JavaScript`, `/JS`, `/Launch`, `/EmbeddedFile`, `/RichMedia`, `/XFA`, `/SubmitForm`, `/ImportData`, `/GoToE`. Names are decoded (`/J#61vaScript`) and searched for in dictionaries, not inside streams (binary data there spells `/JS` by chance: a real 6 MB public PDF did). Compressed object streams (`/ObjStm`, where modern PDFs keep their dictionaries) are decoded and searched: Flate, ASCIIHex, ASCII85, LZW and RunLength, chained; an object stream is known by its `/ObjStm` name (escapes decoded) anywhere between its object's start and its `stream` keyword, and read by its direct `/Length` or to its `endstream` | JavaScript and launch high; others medium |
| RTF | `\objdata`, `\objemb`, `\objocx`, `\objhtml` and other embedded-object control words | high |
| SVG | `<script>`, event-handler attributes, `javascript:` URLs; embedded HTML content (`<iframe>`, `<embed>`, `<object>`) | medium |

Rule: `document.active-content`. Every byte of every document is read, at any size; compressed parts are decoded within the policy's archive expansion allowance for the file. A document that cannot be read is not assessed, and so is any part of one that was not read, with the reason (on the subject `#unread parts`), even when something was found in the rest: an encrypted PDF's object streams, a filter or predictor this tool does not decode, a stream that cannot be decoded, a dictionary longer than 4 KiB in front of an object stream, object streams or Office parts past the allowance, an object stream decoded whole (a filter other than Flate alone) past 256 MiB.

## 21.2 Scanner plugins

```
src/superscrubber104/scanners/
  base.py      pre-flight (find, hash, pin, version, data age), process runner, Scanner protocol
  clamav.py    clamscan: malware.detected
  trivy.py     trivy image / rootfs / sbom: vuln.component.known
  kev.py       CISA KEV catalogue: kev=true/false on vulnerability findings
  maven_index.py  Trivy's Java database: jars with no Maven identity, named by SHA-1
  __init__.py  identify_components(), then run_scanners(): runs what the policy configures;
               not assessed for the rest
```

`pack`, `verify` and `inspect` call `identify_components` and then `run_scanners` after analysis, with the delivery's top-level files on disk (in `pack`, the copies in the bundle payload, which is what gets signed). Each plugin's status (version, binary hash, pinned or not, database version and age, or the reason it could not run) is recorded in `Assessment.plugins`, and the plugin's name, version and database version are the `tool` on every finding it produces.

### Pre-flight

| Step | Failure | Rule | Class |
|---|---|---|---|
| Find the binary (policy `path`, else `PATH`) | not found | `plugin.required.missing` if `required` | policy |
| Hash the binary against `binarySha256` | mismatch | `plugin.integrity.mismatch` | **final** |
| Hash pinned data `files`; refuse unpinned signature files in the database directory | mismatch, missing, extra | `plugin.integrity.mismatch` | **final** |
| Nothing pinned | | `plugin.unpinned` (high) | policy |
| Read the version, compare with `minVersion` | too old | `plugin.version.unsupported` (scanner not run) | policy |
| Read the database age, compare with `maxDbAge` | too old | `plugin.data.stale` (scanner still runs) | policy |
| Run | timeout, bad exit code, unreadable output | `plugin.scan.error`; affected content not assessed | policy |

A scanner that fails its pins is a hash mismatch on a tool that decides what crosses: if it could be waved through, a tampered scanner could wave anything through. That makes `plugin.integrity.mismatch` final, under the owner's rule for integrity failures (doc 17 §17.7).

The process runner uses an argument list (no shell), no standard input, a private working directory as `HOME`/`TEMP` (so every path handed to a scanner is absolute), and an environment stripped to the essentials, with every proxy variable pointing at a closed local port (`127.0.0.1:9`). That is defence in depth for the offline-first rule: superscrubber104 itself makes no network calls, and a scanner that tries fails at once instead of leaving the enclave.

### ClamAV

One `clamscan` run per delivery, over a file list of the top-level files, with the policy's signature directory. The database version and age come from the CVD/CLD headers (Talos build time), not from `freshclam` state. Empty files are not sent: there is nothing in them to scan, and clamscan answers "Empty file" rather than OK, so superscrubber104 counts them clean itself. A detection is `malware.detected` (critical) on the file or member that holds it, with the signature name.

ClamAV has two limits nothing can raise: it reads no file over 2 GiB - 1 bytes, and scans at most 4000 MiB of what one file unpacks to. Every other limit is lifted (`--max-files=0`, `--max-scantime=0`, `--max-recursion=64`); a real delivery hit the default file count (a PyTorch wheel, container images) and the 2-minute scan time (an image). What ClamAV still cannot finish goes on (`scanners/clamav.py`):

* **Part by part.** An archive (zip or tar, compressed or not: a container image, a wheel, a PyTorch checkpoint) is written out member by member into the scanner's private directory, under index names (never the members' own), and each member is scanned on its own, down to three levels. Findings are recorded on the member (`image.tar!/blobs/sha256/...`); a member that cannot be read is not assessed. A container image goes straight to this pass: scanned whole, a 558 MB image ran ten minutes only to stop at the limit.
* **In slices, and by hash.** A file over 2 GiB that is not an archive (model weights) is scanned in overlapping 1 GiB slices (64 MiB overlap, longer than any content signature) for ClamAV's content signatures, and its whole-file MD5, SHA-1 and SHA-256 are looked up in ClamAV's hash signatures (`.hdb`, `.hsb`) and allow lists (`.fp`, `.sfp`), read from the pinned CVD and CLD files themselves (on the real databases: 20,448 MD5 and 521,543 SHA hashes, read in under a second). A match either way is `malware.detected`. The file also gets `malware.scan.partial` (medium), saying what was checked and what was not (signatures that need ClamAV to parse the whole file's own format), for the policy to weigh. A signature container that cannot be read is named there too.

Anything left (a format ClamAV unpacks itself past its limits, archives nested deeper than three levels) is not assessed, never clean.

### Trivy

Every finding is placed on the artifact that carries the package:

* each top-level container image (archive or OCI layout) → `trivy image --input`;
* each top-level root filesystem directory → `trivy rootfs`;
* every other component superscrubber104 identified with a language purl (pypi, npm, maven, golang, cargo, nuget, gem, composer, ...) and not already inside a scanned image or root filesystem → one CycloneDX SBOM → `trivy sbom`, with findings mapped back through `bom-ref` (or purl).

Always offline: `--skip-db-update --skip-java-db-update --offline-scan --cache-dir <database>`. A root filesystem inside a non-image archive, at any depth, is scanned from its package databases: `os-release` and the dpkg, apk and rpm databases are copied out at fixed paths (nothing else, never by the member's own name, regular files only, under a size cap) and given to `trivy rootfs`; the archives it is nested in are written out first. (Until 2026-12-01 such a root filesystem was skipped without a record: the check compared `os-release` with the archive's own path.) Severity is Trivy's; attributes `id`, `severity`, `package`, `ecosystem`, `fixed`, `kev`, `scanner` are there for policy `where` clauses. The finding's subject locator is `package@version`, which keeps waivers stable.

### KEV

The KEV feed is a data-only plugin (no binary) so that it gets the same pinning, age check and status record as a scanner. It loads first; Trivy marks each finding `kev=true` if the vulnerability id or any vendor alias is in the catalogue, `kev=false` if not, `kev=unknown` if no catalogue was loaded.

### Maven index (jars that do not name themselves)

`plugins.maven-index` is a data-only plugin: a pinned copy of Trivy's Java database (`trivy-java.db`, Maven Central's SHA-1 for every file it holds, with group, artifact and version), read by superscrubber104 itself through Python's `sqlite3`, from a copy in the plugin's working directory checked against the pin as it is made. It runs before every other plugin, because what it finds is part of the analysis: each jar the JVM handler could not name (no `pom.properties`, a shaded jar, an unreadable one; the handler records its SHA-1) and whose SHA-1 the index holds becomes a component, `pkg:maven/<group>/<artifact>@<version>` with the property `superscrubber104:identified-by: sha1`, so the SBOM lists it, Trivy scans it through the SBOM and the OSV copy matches it. The same bytes anywhere in the delivery are the same component (evidence lists every place). The match is by content, never by name: a renamed copy is found, an altered one is not. With no `maven-index` section, the Java database `plugins.trivy` pins (both `java-db/` files) is the index, under Trivy's `maxDbAge`, and the plugin status says so (`index_from_trivy`): the site pinned that file already, and a second declaration would only be a step to forget. A name the index gives that is not a plain Maven name (`[A-Za-z0-9][A-Za-z0-9_.+~-]*`) is refused, never quoted into a purl.

A jar it cannot name is `vuln.component.known` and `vuln.component.advisory` not assessed on that jar, with the handler's reason and the index's: not in the index, not configured, failed its pre-flight, unreadable, or plugins not run. Until 2026-12-16 the handler recorded only the first rule, and the OSV match passed over such jars without a record. On the real delivery of 2026-12-09 it names 20 of the 22 jars that did not name themselves (Lucene, Scala, JNA, Netty, Parquet and others in a public database image); the two left are a plugin not published to Maven Central and the JDK's `jrt-fs.jar`.

### OSV (offline advisory match)

`plugins.osv` is a data-only plugin, like KEV: a local copy of osv.dev's per-ecosystem exports (`<Ecosystem>/all.zip`, one JSON record per advisory), each file pinned by SHA-256 and dated from its newest `modified`. superscrubber104 matches against it itself (`feeds/osv_match.py`, `scanners/osv.py`), with no scanner binary and no network. It is the offline source for SkillSpector's known-vulnerability lookup (SC4, which asks OSV.dev) and a second source beside Trivy, under its own rule, `vuln.component.advisory`, so that a missing Trivy is never masked.

Two kinds of package are matched:

* **delivered** packages: every SBOM component whose purl is in an OSV ecosystem (PyPI, npm, crates.io, Go, NuGet, Maven, RubyGems, Packagist, Hex, Pub, SwiftURL, ConanCenter; rpm and deb packages whose release names their distribution: AlmaLinux or Rocky Linux from `.elN`, Debian from `+debNu`, Ubuntu from `~YY.MM`; otherwise the `os-release` of the root filesystem they were installed in names it, the same folder or layer first, then the same image, and two different releases there are a recorded gap);
* **declared** packages: everything a lockfile or requirements file names, whether or not a distribution crossed, because that is what the high side will install. The Python, Node and locked-environment units (Cargo, Go, Maven, NuGet) carry them as purls in a `declared` attribute; the SBOM still lists only what was delivered.

Each version is placed with its ecosystem's ordering (`feeds/versions.py`: PEP 440, SemVer read leniently for npm, Go, crates.io, NuGet and the rest, Maven's, RubyGems', rpm's and dpkg's) against each affected entry's explicit `versions` and its `ECOSYSTEM` and `SEMVER` ranges, by the OSV schema's rule (events in version order, the last that applies wins). Severity is the highest the advisory gives: its own rating (`database_specific`, `ecosystem_specific`) or a CVSS v3 base score computed from the vector; a malicious-package report (`MAL-`) is critical; with nothing to go on, high (the stricter reading), with `severity=unknown`. Attributes `id`, `severity`, `package`, `ecosystem`, `fixed`, `malicious`, `how` (`delivered` or `declared`), `version`, `fixedAllowed`, `kev` and `scanner` are there for `where` clauses; the subject locator is `package@version`.

A version that is not valid in its ecosystem is never ordered, even where part of it could be: torch's PYSEC records give `last_affected: 2.6.0-cu124`, which is not PEP 440, so each such advisory is a recorded gap on every torch version, never "not affected" (owner's decision, 2026-12-16).

**Requirements with no exact version.** A PyPI requirement such as `torch>=2.0` or a bare `pyyaml` can install any version its specifier allows, so it is matched against the whole range (`feeds/specifiers.py`; no specifier: any version). Every advisory that covers a version in the range is a finding with `version: range` and the range in `detail.allowed` (`version: exact` everywhere else), and `fixedAllowed: true` when a fixed version is itself allowed, so a newer allowed version avoids it. The range is wider than pip's, never narrower: `!=X.*` is not taken out, pre-releases are not left out, and a name required twice (under different markers) is matched against each of its ranges. A site that wants pins rather than advisories on ranges can decide `where: {version: range}` differently; `python.requirements.unpinned` still records the requirement itself. Python environment units carry the ranges in a `declaredRanges` attribute beside `declared`.

Nothing is left out silently. Each of these is `vuln.component.advisory` not assessed on that package, with the reason: no exact version (outside PyPI, or a PyPI range that cannot be read); an ecosystem whose export the copy does not hold (a record that also lists another ecosystem's package never makes that ecosystem covered); an rpm, deb or apk whose distribution release is not known from the package; an advisory the version cannot be placed against (a range it cannot be ordered against, or only `GIT` commit ranges). A listed version that cannot be ordered does not undo what the ranges decide: lists match by equality only. A copy with an unreadable, malformed or oversized record is not used at all (a partial copy silently misses advisories), and a copy that changed between the pre-flight and the match is refused. Withdrawn advisories are not matches.

Checked on the real PyPI and crates.io exports from osv.dev (30,395 records, indexed in 3.4 seconds): requests 2.19.0 matches PYSEC-2018-28 and nine others, PyYAML 5.3 its two critical advisories, smallvec 0.6.9 its RUSTSEC and GHSA advisories, and serde 1.0.200 nothing.

### Semgrep and Bandit (static analysis)

Static analysis looks at **every** source file on disk: the delivery's own files, scripts, agent hooks and skills, MCP servers and clients, model custom code (`modeling_*.py`), and third-party code under `site-packages`, `node_modules` and virtual environments too, whose findings carry `origin: third-party package`. A tampered library is exactly where a payload would hide, and the vulnerability scan only knows published flaws, not a planted one. Source inside archives, at any depth (a zipped project, a wheel, an npm tarball, a zip in a zip, an image's layers), is extracted into the scanner's private working directory, under safe names and a 64 MiB cap per file, scanned, and reported on its full member path (`project.zip!/src/run.py#line 3`). Each nested archive is written out once (`archive.Spool`, matched by the analyzer's member names, never used as paths, under a size cap); source that cannot be extracted is recorded as not assessed with the reason.

* **Semgrep** (`semgrep scan`) runs with the pinned local rules directory as `--config`, `--metrics=off` and `--disable-version-check`; its version is read with `semgrep --version --disable-version-check` too, since without it Semgrep retries its online version check against the closed proxy for about 100 seconds. It never fetches rules from a registry, and a rules directory holding an unpinned rule file is refused like an unpinned ClamAV signature. Severity: `ERROR` high, `WARNING` medium, `INFO` low.
* **Bandit** runs its built-in tests over Python files. Severity is Bandit's, never lowered. Each finding has the attributes `confidence` (the scanner's) and, under test paths, `context: test or example path`, as Semgrep's do.

Each tool runs over a folder, not a list of files: every chosen file is linked (or copied) into a private folder under a numbered name that keeps its own name's characters, so the rules load once per run. On 1,041 files that took Semgrep 40 seconds instead of 244 in batches of 200; the real delivery's 67,000 files had taken 2.5 hours in batches. A run holds at most 20,000 files. Semgrep's default ignore list (`tests/`, minified files and more) is replaced by an empty `.semgrepignore`, its 1 MB file size limit is lifted (`--max-target-bytes 0`), and `--no-git-ignore` is set: files over 1 MB used to be skipped and counted clean. Semgrep's time limits are lifted too (`--timeout 0 --timeout-threshold 0`): by default it gives up on a rule after 5 seconds on one file and on the whole file after three such timeouts, which in the real delivery left about 105 file-and-rule pairs unrun (in third-party libraries inside image layers and wheels) and made results vary between runs. Every rule now runs on every file to the end; the plugin's `timeout` bounds a whole run, and a run cut short is `plugin.scan.error` with its content not assessed. A file the tool does not report as scanned (Semgrep's `paths.scanned`, Bandit's `metrics`) is not assessed, never clean. Each result is `sast.finding` on the file and line, with the rule, message, CWE and confidence, and the attributes `scanner`, `ruleId` and `category` for policy `where` clauses. Semgrep's ids lose the dotted rules-directory prefix Semgrep adds (it would put the operator's path in the evidence and give a rule a different id on every host); `category` is the rule's metadata category, and `security` for every Bandit test. [docs/scanners.md](../scanners.md#tuning) shows the policy a real trial needed. When neither tool is configured and the delivery holds first-party source, `sast.finding` is not assessed for the bundle.

### SkillSpector (agent skills and MCP servers)

[NVIDIA SkillSpector](https://github.com/NVIDIA/SkillSpector) (Apache-2.0) scans agent skills, MCP servers and MCP clients for instructions and code an agent would act on. Each agent skill (a folder with a `SKILL.md`) and the package root of each MCP server and MCP client (the nearest folder above the code with a `package.json` or `pyproject.toml`) is scanned as a folder, outside dependency folders; a folder inside another chosen one is covered by it. Skills, servers and clients inside an archive (a zip, a package, an image layer, at any depth) are found the same way among its members; each such folder is copied into the plugin's private working directory, scanned there and deleted, and its findings name the archive members. The copy rebuilds every part of every name from letters, digits, `.`, `_` and `-` (Windows device names prefixed), so no member name is used as given; a member that cannot be copied (an unsafe or colliding name, a name held twice, over 64 MiB, unreadable) is recorded as not assessed. Each finding records what its folder was scanned as, in the attribute and detail `target` (`skill`, `mcp-server` or `mcp-client`; a folder holding several is the first of these), so a policy can weigh an application that calls MCP servers differently from a skill or a server. A client application is scanned whole: on the first real delivery, a RAG application took one 30-minute run. The command is `skillspector scan <folder> --format json [--yara-rules-dir <database>] [args] --no-llm`, with the report read from standard output (SkillSpector refuses to write report files on Windows).

* `--no-llm` is always last: its default mode sends file contents to a hosted model. The report is checked as well: one whose `metadata.llm_requested` is not `false`, or that records any `inference_usage`, is refused (`plugin.scan.error`, and the folder not assessed); none of its issues are recorded.
* Each issue becomes `skill.finding` on the file and line, with the attributes `scanner`, `ruleId` and `category`, and the detail `rule`, `category`, `pattern`, `explanation`, `remediation`, `confidence`. The matched text (`finding`, `code_snippet`) is never recorded: it can be the secret a pattern found.
* Severity is SkillSpector's, never lowered. A confidence below 0.5 adds the attribute `confidence: low`, and a file in tests or examples adds `context: test or example path`, for the policy to weigh.
* What SkillSpector could not finish is not assessed on that file: every entry of its `analysis_completeness.ledger_exceptions`, and its `AE1` issues ("Incomplete referenced artifact analysis", which it calls "not proof of malicious evasion"). Its SC4 lookup asks OSV.dev, which the sandbox never reaches; the reason says only its built-in list was used.
* Its own patterns and YARA rules are part of the program; `database`, when set, is a directory of site YARA rules, each pinned.

**Real run.** SkillSpector 2.13.4 (installed from its tag, pinned by the hash of its launcher) through the plugin, on Anthropic's public skills (`anthropics/skills` at `e4bb5d9`, 20 skills) and the official MCP servers (`modelcontextprotocol/servers` at `c799c85`), offline: no errors, 13.5 minutes, 531 findings and 138 not assessed, and no matched text in the evidence. The first run had 280 blockers; 59 were `AE1` (now gaps) and most credential-access hits were in the servers' tests (now low), leaving 143, all on content published as benign: tool-misuse and credential patterns in documentation and examples, for instance. That is the scanner's precision on legitimate content, and a policy should say how much of it blocks:

```yaml
rules:
  - rule: skill.finding          # what a skill tells the agent to do: always a stop
    where: { category: "Prompt Injection" }
    disposition: block
  - rule: skill.finding          # everything else: a reviewer looks, the delivery does not stop
    disposition: require-approval
```

### Gaps are explicit

If no malware scanner ran, `malware.detected` is not assessed for the bundle, with the reason "no malware scanner is configured (plugins.clamav)", or, when one is configured but did not run, which one and why ("clamav is configured but failed (see plugin.scan.error)"). The same goes for `vuln.component.known`, and for `vuln.component.advisory` when the delivery holds a package in an OSV ecosystem ("no local OSV copy is configured (plugins.osv)"). Defaults make that a warning; `notAssessed: block` on the rule makes scanning mandatory.

`superscrubber104 plugins check --policy P` runs the pre-flight only and prints each plugin's state.

## 21.3 Rules

| Rule | Severity | Class |
|---|---|---|
| `plugin.integrity.mismatch` | critical | **final** |
| `malware.detected` | critical | policy (a site may set `overridable: false`) |
| `secret.detected` | high (per type; low under test paths) | policy |
| `vuln.component.known` | from the scanner | policy |
| `vuln.component.advisory` | from the advisory (critical for malicious packages; high when it gives none) | policy |
| `sast.finding` | from the analyser (medium by default) | policy |
| `plugin.version.unsupported`, `plugin.scan.error`, `plugin.required.missing` | high | policy |
| `document.active-content` | medium (high for launch actions, JavaScript, external templates, OLE packages) | policy |
| `plugin.data.stale` | medium | policy |
| `plugin.unpinned` | high | policy |

## 21.4 Known limits

- **Tested with a stand-in, trialled for real.** The test suite never runs a scanner: a stand-in process runner answers as the tools do, from its own private working directory. ClamAV 1.4.6, Trivy 0.76.1, Semgrep 1.186.0, Bandit 1.9.4, SkillSpector 2.13.4, the KEV feed and the OSV match were run for real on AlmaLinux 10 over a 3.3 GB delivery ([examples/demo/real-delivery.md](../../examples/demo/real-delivery.md#with-every-scanner)). The first such run found four bugs the stand-in had hidden (relative paths, empty files, the reason for a failed scanner's gap, host paths in Semgrep rule ids); the run of 2026-12-02 found two in the OSV match (distribution releases, unorderable listed versions). The qemu-img and osslsigncode plugins have not been run for real. Check any installation with `superscrubber104 plugins check` before relying on it.
- **Trivy's own release signature** (a Sigstore bundle over its checksums file) is checked by the operator with `cosign` on the connected side, as [docs/scanners.md](../scanners.md#trivy) describes; superscrubber104 pins the binary's hash but does not verify that signature.
- **Secrets** are found by shape. A credential with no recognisable shape, assigned to an innocuous name, is missed; so is one split across lines or encoded. Git history inside git bundles is not searched (packfiles are compressed objects). In a binary, a credential stored compressed, encrypted or split across non-printable bytes is not seen.
- **Executables:** Authenticode, codesign and ELF signatures are recorded as present or absent, not verified.
- **PDF:** streams other than object streams are not decoded (JavaScript code is in streams, but the `/JS` or `/JavaScript` key that runs it is in a dictionary, which is read), and encrypted PDFs are not decrypted: their object streams are recorded as not assessed. Image predictors on object streams are not undone (not assessed).
- **ClamAV** reports the archive that contains a detection, not the member, unless the archive went part by part. A file over 2 GiB that is not an archive cannot have its whole format parsed by ClamAV (`malware.scan.partial` says so).
- **Trivy:** lockfile entries without a distribution in the delivery are not scanned by Trivy (they are reported as unresolvable); the OSV match covers them as declared packages. Grype and OSV-Scanner are not wrapped yet; the `Scanner` protocol is where they would go.
- **OSV:** Alpine packages (no apk version ordering yet) and Red Hat, Fedora or SUSE rpms (no ecosystem mapping yet) are recorded gaps; Trivy matches them inside images and root filesystems. CVSS v4 vectors are not scored; their advisory's own rating is used when there is one.
- **SkillSpector** runs static only (no LLM), and its SC4 vulnerability lookup uses only its built-in list offline; `plugins.osv` is the offline equivalent, over every package in the delivery. Its launcher is pinned, not every file of its environment. One run per skill folder is slow on large skills (13.5 minutes for 27 folders). Its findings on legitimate skills are numerous; see the real run above.
- **Static analysis** sees every source file, on disk and inside archives at any depth; what cannot be extracted is recorded as not assessed. Semgrep's native Windows support is limited; run it on Linux, macOS or WSL. Neither tool was run in development (the same stand-in approach as the other scanners).
