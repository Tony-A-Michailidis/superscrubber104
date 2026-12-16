# 20. Agents, containers, packages and source

> **Status: implemented** (task 6). Spec: [§9](07-knowledge-bases-and-agents.md) (MCP and agents), the developer-environment and software rows of [§6](04-artifact-coverage.md), and [§10](08-offline-readiness.md) (offline resolvability). Core models: [17](17-core-models.md). Bundle and archive walk: [18](18-bundle-and-verification.md).

These handlers cover the rest of a project delivery: agent configuration and MCP servers, container images, OS packages, Python and npm packages with their lockfiles, and source code. They follow the same rules as model packages ([19](19-model-packages.md)):

* Handlers report what one file is. Units (container images, Python and Node environments) are formed by assemblers from claim facts, so they also form inside archives.
* Nothing is executed. No `pip`, `npm`, `docker` or `rpm` is called, no install script runs and no layer is mounted. Lockfiles, metadata and manifests are parsed as data.
* Text is the only thing read from a script or a prompt. What a script *does* is judged by pattern, never by running it.

The questions a reviewer needs answered are: *will this install offline on the high side, from exactly these bytes*, and *what can this agent do once it is there*.

## 20.1 Agents and MCP

| Kind | Recognised by | What is checked |
|---|---|---|
| `agent.mcp-config` | `.mcp.json`, `claude_desktop_config.json`, `cline_mcp_settings.json`, `.vscode/mcp.json` (`servers` key), any dot-directory JSON with `mcp` in its name | Each server: launched through a shell (`sh -c`, `cmd /c`, ...); fetched when it starts (`npx`, `pnpx`, `bunx`, `uvx`, `pipx`, `deno`, `docker run`, `uv run --with`); reached over the network (a URL that is not localhost); literal credentials in `env`, `headers` or arguments; Cline `alwaysAllow`/`autoApprove`. The server inventory is recorded. |
| `agent.settings` | `.claude/settings.json`, `.claude/settings.local.json`, `managed-settings.json` | `bypassPermissions`; bare `Bash`, `WebFetch` or `*` allow rules; `enableAllProjectMcpServers`; every hook command, and whether it reaches the network; literal credentials in `env`. |
| `agent.skill`, `agent.command`, `agent.subagent` | `SKILL.md`; Markdown under `.claude/commands/` and `.claude/agents/` | Front matter (`name`, `description`, `allowed-tools`); broad tool grants; the body is scanned as model-facing text. |
| `agent.instructions` | `AGENTS.md`, `CLAUDE.md`, `CLAUDE.local.md`, `GEMINI.md`, `CONVENTIONS.md`, `.cursorrules`, `.windsurfrules`, `.clinerules`, `copilot-instructions.md`, `.cursor/rules/*`, `*.instructions.md` | Scanned as model-facing text. |
| `agent.system-prompt` | `*system*prompt*` text and template files, `.prompt`, `.prompty` | Scanned as model-facing text. |
| `agent.script` | Scripts in a skill (a `skills/<name>/` folder holding a `SKILL.md`, or anywhere under `.claude/skills/`) and under `.claude/hooks/` | Bundled executable code; network access. An application's own `skills` package, with no `SKILL.md`, is ordinary source. |
| `agent.mcp-server` | Python importing the server side of the SDK (`mcp.server…`, `ServerSession` or `stdio_server` from `mcp`, or `fastmcp` other than its `Client`; a client importing `ClientSession`, `mcp.client` or `mcp.types` is a client); JS/TS importing or naming `@modelcontextprotocol/sdk` or `@modelcontextprotocol/server` (a file that only names it, in a comment or a list, gets the same checks with `mcpEvidence: mention`: a renamed or dynamic import hides that way; the SDK's `client` module is a client); any of these at any size, installed packages included. The SDK markers are looked for in every byte: detection reads a file's first 64 KiB, and a larger source file (`.py`, `.js`, `.mjs`, `.cjs`, `.jsx`, `.ts`, `.mts`, `.cts`, `.tsx`, and the other languages below) is searched whole, in overlapping windows, by the source handler, so a server bundled into one large file is still found | Tools declared (`@mcp.tool`, `.tool()`, `.registerTool()`) with their descriptions; each description scanned as model-facing text; capabilities (below). |
| `agent.mcp-server` (other languages) | Go (`modelcontextprotocol/go-sdk`, `mark3labs/mcp-go`), Java and Kotlin (`io.modelcontextprotocol`), C# (`ModelContextProtocol`), Rust (`rmcp`): an SDK import with server evidence, or with neither server nor client evidence | Recognised as servers and sent to SkillSpector (package roots by `go.mod`, `pom.xml`, Gradle, `Cargo.toml`, `.csproj`). The same capability checks as Python and TypeScript (shell, filesystem writes, network, credentials, dynamic tools), with each language's APIs (`exec.Command`, `ProcessBuilder`, `Process.Start`, `Command::new` and so on), and the same tool-description checks: descriptions are read from each SDK's declarations (Go `NewTool(..., WithDescription(...))` and `mcp.Tool{Name, Description}`, Java `new McpSchema.Tool(...)`, the builder's `.name().description()` and `@Tool`/`@McpTool`, Kotlin `addTool(name =, description =)`, C# `[McpServerTool]` with `[Description]`, Rust `#[tool(description = ...)]` or the `///` doc comment above a bare `#[tool]`). String literals of every form are read (Go raw strings, text blocks, C# verbatim strings, Rust raw strings, `+` concatenation) and escapes are decoded, so an invisible character written as `\u200b` is still seen. A description built from a constant or a call, a declaration that does not close within 64 KiB, and declarations past the 10,000th in one file are recorded as not assessed; a tool whose name is not a literal is checked under its line number. Declarations inside comments and strings are not tools. |
| `agent.mcp-client` | Any other import of the SDK: Python `mcp` or `fastmcp` (its `Client`), JS/TS `@modelcontextprotocol/sdk/client` or `@modelcontextprotocol/client` | How it reaches its servers (`mcpClient.transports`: `stdio`, `sse`, `streamable-http`, `websocket`, from the SDK names it uses). A client is code that calls MCP servers and hands their tools' descriptions and results to a model; it stays Python or JavaScript source for every other check, and its package root goes to SkillSpector (doc 21). |

**Model-facing text** (`superscrubber104/text.py`, shared with chat templates) is checked for instruction overrides ("ignore previous instructions"), role reassignment, pseudo-markup aimed at the model (`<IMPORTANT>`), instructions to hide something from the user, requests for secrets (`~/.ssh`, `.env`, API keys), tool-use preconditions ("before using this tool you must ...") and invisible characters (zero-width, bidirectional controls, Unicode tag characters). A tool description is where a poisoned MCP server hides its instructions, so findings name the tool (`server.py#tool run`).

**Capabilities** of an MCP server are what its tools can reach: `shell` (high), `filesystem-write`, `network`, `dynamic-tools` (medium: the tool list changes at run time; a client's `roots` announcing changes is not it) and `credentials` (low: credential-named variables such as `GITHUB_TOKEN`, a keyring, or the whole environment handed out; reading `PORT` is configuration). Each is detected from the code by language-specific patterns; the evidence is the matching line. When the code is in a helper module the scan cannot follow, the tool names still say what the server does (`write_file`, `run_command`, `fetch_url`), and the finding's evidence is those names, located at `#tool names`. In a server's tests and tooling (test, example and docs paths, `__tests__/`, `*.test.*`, `*.spec.*`) every capability is reported at the same severity with the attribute `context: test or example path`: tests spawn processes and write files to exercise the server, and only the site's policy may weigh that lighter. A capability is not a defect: the finding exists so that an approver sees, per server, what was granted.

## 20.2 Container images

| Kind | Recognised by |
|---|---|
| `container.image.archive` | A tar (`docker save` or OCI archive) with `manifest.json` or `index.json` + `oci-layout` at its root |
| `container.image.oci-layout` | `index.json` beside an `oci-layout` marker in a directory |
| `container.image.part` | The marker and the `blobs/sha256/*` files of an OCI layout directory (checked through `index.json`) |

The reader follows OCI indexes (nested up to two levels, as multi-platform images are) and Docker `manifest.json`. For every image it verifies:

* every blob the index, manifests and config name is present, with the **size and sha256 its name and descriptor claim**;
* for legacy `docker save` archives, each `layer.tar` against the config's `diff_ids`;
* a multi-platform index may be delivered for some of its platforms only. `docker save` with the containerd image store (Docker 25 and later) keeps the whole index but only the local platform's manifest, layers and attestation. When at least one platform's image is present, the platforms that are not are recorded under `notDelivered` (`linux/arm64/v8`, `attestation-manifest`), not as missing; what is present is checked in full. An index with no platform present is `container.image.incomplete`;
* the config: user (empty, `root`, `0`, `root:*` or `0:*` is root), environment variables with literal credentials, architecture, OS, entrypoint, labels.

An OCI layout can hold more than images. Each manifest is classified from its config and layer media types, and from Hauler's `kind` annotation where there is one:
* Helm charts, files, cosign signatures, attestations and SBOMs have their blobs checked like any other;
* they get no image checks (user, environment, start command);
* they are listed under `artifacts` instead of `images`.

**Cosign signatures** kept beside an image in a layout (a manifest tagged `sha256-<digest>.sig`, one *simple-signing* layer per signature) are verified offline (`formats/cosign.py`). The layer blob is a small JSON payload naming the signed manifest's digest; its annotations hold the signature, the signer's certificate and chain (PEM), and the Rekor log entry with its signed promise. Each layer becomes the same message-signature bundle Zarf's and the model signatures use ([24](24-signatures-and-eval.md)), and is checked against `trust.upstream` keys with scope `container.image`: a pinned public key, a certificate chain to a pinned CA, or keyless against a pinned Sigstore trusted root with the accepted identities and OIDC issuers.

* A signature that does not hold is `upstream.signature.invalid` (final); one that holds for nothing the policy pins, or that cannot be read, is `upstream.signature.untrusted` (policy), with the status (`untrusted`, `unverifiable`) and reasons for each. With a bare key a failed signature cannot tell a changed payload from another key, so it is untrusted, as everywhere; the changed payload blob is a final digest mismatch anyway.
* The payload names a manifest digest. A signed image index vouches for the manifests it lists, each hash-checked (registry.k8s.io signs the multi-platform index). A signature for a digest the layout does not hold covers nothing, and says so (`signedPresent: false`).
* Each image's summary records `cosign`: verified with signer and anchor, or not. The layout as a whole (the image archive, or a haul) gets a signature-level verification for `trust.minimum` only when every image in it is covered and it holds nothing else a signature would have to vouch for (a chart or a file is not signed by an image signature); attestations and the signatures themselves don't count.
* Cosign attestations, and signatures kept as Sigstore bundles in OCI referrers (newer cosign), are recorded as not assessed, with the reason.

Checked on a real keyless signature of `registry.k8s.io/pause:3.10` against Sigstore's public trusted root: verified for `krel-trust@k8s-releng-prod.iam.gserviceaccount.com` (`https://accounts.google.com`), untrusted for another identity, invalid with one byte of the payload changed.

The same checks run over layouts inside other archives: the Zarf and Hauler handlers ([35](35-zarf-and-hauler.md)) fill an in-memory store from one streaming pass.

The image ID (config digest) is computed from the config content, never taken from a file name. Layers are archives, so the archive walk ([18](18-bundle-and-verification.md)) inspects their contents with every other handler: a model, a wheel or an MCP config inside a layer is found and checked.

**Root filesystems.** A layer, or a rootfs tarball, has absolute symlinks (`bin/sh -> /bin/busybox`) and setuid binaries as a matter of course. When an archive's top level holds at least three of `bin`, `sbin`, `etc`, `usr`, `lib`, `lib64`, `var`, `opt`, `root`, `home`, absolute links and setuid bits are reported at their normal severity with the attribute `context: root filesystem`, for the policy to weigh; they are usual there, but the tool does not decide that they are harmless. Link targets are never followed on the host either way.

**OS packages** inside an image or rootfs: dpkg `status` (Debian, Ubuntu: `pkg:deb`), apk `installed` (Alpine: `pkg:apk`) and `os-release` become SBOM components. RPM databases are recognised and recorded as not parsed.

The `container-image` unit holds every image of an archive or layout, with an `oci` purl (`pkg:oci/<name>@sha256:<digest>`) per image and the layer digests in its attributes.

## 20.3 Python

| Kind | What it is | What is checked |
|---|---|---|
| `python.wheel` | `.whl` | `METADATA` (name, version, requires-python, licence from `License-Expression`, classifiers or `License`); **every file against the wheel's `RECORD`** (content differs, listed but missing, present but not listed); `.pth` files. |
| `python.sdist` | `.tar.gz`, `.zip` named `name-version` | Installing it runs its build backend: always reported. |
| `python.installed` | `*.dist-info/METADATA` in a `site-packages` | Recorded as an installed package of its environment. |
| `python.pth` | `.pth` files | Lines starting with `import` run at every interpreter start. Every one is high: known names (`distutils-precedence.pth`, `_virtualenv.pth`) carry the attribute `knownName: true` for the policy, since a known name can hold any code. |
| `python.virtualenv` | `pyvenv.cfg` | Python version, home, system site packages. |
| `python.lockfile` | `requirements*.txt`, `requirements*.lock`, `uv.lock`, `poetry.lock`, `Pipfile.lock`, `pylock.toml` | Each requirement: exact pin, hashes, source (index, URL, VCS, local path), environment markers. Options that point at an index (`--index-url`, `--extra-index-url`, `--find-links` to a URL) are remote sources. |
| `python.bytecode` | `.pyc`, or any file that starts with this Python's bytecode magic (`python <file>` runs it) | **Compared with the source it would be run instead of**; delivered without source (below). |

**Offline resolvability.** The `python-environment` unit, rooted at a lockfile's directory, resolves every locked requirement against the distributions anywhere in the delivery (names canonicalised per PEP 503, versions per PEP 440 with trailing `.0` stripped):

* A pinned requirement with hashes resolves only to a distribution whose sha256 is one of them. A distribution with the right name and version but **a different hash is `python.environment.hash-mismatch`**, reported on the distribution, and final.
* A requirement with no matching distribution is `python.environment.unresolvable`: high when unconditional; low when it has environment markers, which may not apply to the target (`; sys_platform == "win32"`).
* A wheelhouse with wheels for more than one platform is `python.environment.platform-mixed` (low; usually a mistake, sometimes deliberate). A stable-ABI wheel (`cp311-abi3`) runs on that CPython and every later one, so it counts as another Python only when it needs a newer one than the version-specific wheels beside it (`cryptography` ships this way).

**Bytecode against its source.** The interpreter runs a `.pyc` in `__pycache__` instead of its source whenever the header matches the source (size and timestamp, or a hash), and an *unchecked-hash* `.pyc` always; a `.pyc` named after its module (`mod.pyc` where `mod.py` would be) is imported with no source at all. Reviewers and scanners read the source, so bytecode that differs from it runs unseen. The source beside it (`../mod.py` for `__pycache__/mod.cpython-312.opt-1.pyc`, read from the same archive when inside one) is compiled, never run, as `py_compile` does it, with the file name and optimisation level the `.pyc` records (all three levels for a legacy `.pyc`, which records none). The two code objects are compared as read by a static marshal reader (`formats/pyc.py`): `marshal.loads` is not meant for untrusted data and is never called on delivered bytes. A difference is `python.bytecode.mismatch` (high, policy), with the innermost function that differs (`differsIn`), the header's `validation` and whether the header still matches the source (`stale`: `no` means a checking interpreter runs this bytecode too; `unknown` for a timestamp header of the right size, since the source's modification time does not travel). Bytecode for another Python version, a source that does not compile here and bytecode that cannot be read are recorded as not assessed. Bytecode with no source is `python.bytecode.no-source` (medium, policy), with `importedWithoutSource: yes` unless it sits in `__pycache__`. Checked on real environments with no difference: every `.pyc` of a CPython 3.12 standard library (1,639), a container image's site-packages compiled by another 3.12 patch release (13,940) and this project's own environment.

A `site-packages` without a lockfile forms an installed-environment unit instead, listing what is installed. Each distribution is a `pkg:pypi` SBOM component.

## 20.4 Node

| Kind | What it is | What is checked |
|---|---|---|
| `npm.package-manifest` | `package.json` at a package root (nested manifests such as `lib/package.json` with only `type` are ignored) | `preinstall`, `install` and `postinstall` scripts, and `binding.gyp` (an implicit `node-gyp rebuild`). The project's own scripts are low; a dependency's are medium. |
| `npm.tarball` | `.tgz` with gzip magic and `package/package.json` | The same manifest checks; sha512 and sha1 integrity computed in SRI form. A tarball read whole with a `Chart.yaml` at its top and no `package.json` is a packaged Helm chart (`helm.chart-package`), not an npm package: no npm checks, no npm component, never staged as npm; its chart is checked inside it ([30](30-infrastructure-code.md)). |
| `npm.lockfile` | `package-lock.json` / `npm-shrinkwrap.json` (v1, v2, v3), `yarn.lock` (v1 and Berry), `pnpm-lock.yaml` | Each entry's name, version, integrity, `resolved` source, optional flag. Git and URL sources are `node.lockfile.remote-source`. |

**Offline resolvability.** The `node-environment` unit resolves each locked entry in this order: the installed package at its `node_modules/...` path with the locked version; a tarball whose integrity equals the lock's; a tarball with the same name and version. A tarball found by name whose integrity differs from the lock is **`node.environment.integrity-mismatch`**, final. Anything else is `node.environment.unresolvable`, low for optional entries (`fsevents` on Linux). Installed `node_modules` carry no integrity of their own, so installed packages are matched by path and version only.

**Declared packages.** The `python-environment` and `node-environment` units list every package their lockfile or requirements file names, as purls in a `declared` attribute (a requirement with no exact version, or from a URL or VCS source, by name only). Python environments also list, in `declaredRanges`, the specifier each requirement with no exact version allows (`""`: any), so advisories are matched against the whole range. The SBOM lists what was delivered; `declared` is what the high side will install, and `plugins.osv` matches advisories against it ([21](21-scanners-and-basics.md)).

## 20.5 Source

Source files are classified by extension (`source.python`, `source.typescript`, `source.go`, ...) so that they are inventoried as what they are rather than as unclassified. Minified or generated JavaScript and CSS (very long lines, little whitespace) is `source.minified` at info: a reviewer cannot read it, so its provenance matters. Git bundles (`# v2 git bundle`) record their refs. Static analysis, secret scanning and egress checks on source are in [21](21-scanners-and-basics.md) and [23](23-offline-and-runtime.md).

## 20.6 Package allowlists

The same policy section governs Python and npm packages, by name or name and version:

```yaml
allowlists:
  python:
    mode: enforce                  # report: findings at info only
    entries: ["requests==2.32.3", "numpy", "urllib3>=2"]
  npm:
    mode: report
    entries: ["react@^18", "zod", "@scope/thing@2.0.0"]
    file: allowlists/npm.txt       # optional: one entry per line, pinned by hash
    sha256: "..."
```

An exact-version entry matches that version (normalised the same way as the lockfile's); a range or a bare name approves the name. Every locked or installed package outside the list is collected into one `package.allowlist.unapproved` finding per environment.

## 20.7 Rules

| Rule | Severity | Class |
|---|---|---|
| `container.layer.digest-mismatch` | critical | **final** |
| `python.wheel.record-mismatch` | critical | **final** |
| `python.environment.hash-mismatch` | critical | **final** |
| `node.environment.integrity-mismatch` | critical | **final** |
| `mcp.server.shell`, `mcp.server.runtime-fetch`, `mcp.config.credential`, `agent.prompt.injection`, `agent.permissions.broad`, `agent.hook.network`, `container.image.incomplete`, `container.env.credential`, `python.environment.unresolvable`, `python.package.pth-file`, `python.bytecode.mismatch`, `node.environment.unresolvable`, `package.allowlist.unapproved` | high | policy |
| `mcp.server.remote`, `mcp.server.capability`, `agent.prompt.hidden-characters`, `agent.hook.command`, `container.user.root`, `python.requirements.unpinned`, `python.requirements.remote-source`, `python.package.build-script`, `npm.package.install-script`, `node.lockfile.remote-source` | medium | policy |
| `agent.skill.scripts`, `python.requirements.unhashed`, `python.bytecode.no-source` | medium | policy |
| `python.environment.platform-mixed` | low | policy |
| `source.minified` | low | policy |

The four final rules are hash mismatches against a record that travelled with the content (a manifest digest, a `RECORD`, a lockfile hash, an SRI integrity): the content is not what its own publisher or lockfile says it is. Like the bundle's integrity checks, no policy, waiver or approval changes them. Everything else is a policy matter: an install script, a root user or an MCP server with shell access can be acceptable, and the policy or an approval quorum decides. No finding lowers its own severity: context that may make one harmless (an optional or conditional entry, the project's own script, a known `.pth` name, a root filesystem, a test path) is an attribute, and only the site's policy may weigh it.

New controls: **AC-6** (least privilege: permissions, root user, capabilities), **IA-5** (authenticator management: literal credentials) and **SI-10** (information input validation: model-facing text).

## 20.8 Known limits

- **MCP capabilities** are found per file by pattern, for Python, JavaScript/TypeScript, Go, Java, Kotlin, C# and Rust servers. Helper modules are not followed; tool names fill part of that gap.
- **Injection detection** is pattern-based. It catches the common forms and every invisible character; a paraphrased instruction passes. A finding is a prompt for review, not proof; no finding is not proof of safety.
- **Container layers** are inspected as separate archives. Whiteouts are not applied, so a file deleted in a later layer is still inspected (the conservative choice). zstd-compressed layers are recognised and reported as not assessed (no zstd in the standard library). Cosign's simple-signing image signatures are verified (above); cosign attestations, Sigstore-bundle referrers and Notation signatures are recorded, not verified.
- **Python bytecode** is compared only when it was compiled for the Python version running the check (its magic number); bytecode for any other version is recorded as not assessed. Run the check under the delivery's Python version to compare it.
- **Installed Python packages** are listed but their `RECORD` is not verified (installers rewrite it); only wheels are.
- **Environment markers** are not evaluated against a target; conditional requirements are reported at the same severity, with the attribute `kind: conditional`. Runtime profiles ([23](23-offline-and-runtime.md)) now describe the target, but markers are not yet evaluated against them ([roadmap](../roadmap.md)).
- **Node installed packages** cannot be checked against lockfile integrity (npm keeps no hash of an installed package). Ship tarballs, or an offline mirror, for integrity.
- **Vulnerability matching**, SAST, secret scanning and egress checks are not done by these handlers; see [21](21-scanners-and-basics.md) and [23](23-offline-and-runtime.md).
- **Other ecosystems:** Go modules, Cargo, Maven (Gradle locks) and NuGet are covered since [29](29-more-ecosystems.md); Conda, Ruby gems, PHP Composer and Swift are inventoried by the generic handler only.
