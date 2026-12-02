# A real delivery

The demo uses small synthetic files. This is a trial on real, public projects: `superscrubber104 model inspect` run in place over a delivery of 3.5 GB, first with no scanners and the default policy, then with every scanner and a site's tuned policy. The numbers below are from superscrubber104 0.2.0, run on 2026-12-02 under WSL (AlmaLinux 10, Python 3.12).

[real-delivery-report.pdf](real-delivery-report.pdf) is the report of the first run, on 2026-11-20: the HTML report printed to PDF with every section expanded (71 pages). It predates the zero-trust audit and the rename, so it calls the tool by its earlier working name, `airlock`, and its numbers are those of the account under [The first run](#the-first-run-2026-11-20) below. `superscrubber104 report` renders the same report from any run.

## What was in it

| Folder | Content | Source |
|---|---|---|
| `app/private-gpt` | a RAG application, without its dependencies | github.com/zylon-ai/private-gpt |
| `app/rag-client` | a small client with hash-pinned requirements, and their wheels in `wheels/` | ollama, pypdf, tiktoken from PyPI |
| `mcp/servers` | the MCP reference servers, without `node_modules` | github.com/modelcontextprotocol/servers |
| `mcp/.mcp.json` | an MCP client configuration that starts servers with `uvx` and `npx` | written for the trial |
| `models/all-MiniLM-L6-v2` | an embedding model, with every format the repository publishes | Hugging Face |
| `models/smollm2-135m` | a small chat model, with its ONNX variants and training files | Hugging Face |
| `models/qwen2.5-0.5b-gguf` | one GGUF file | Hugging Face |
| `images/python-3.12-slim.tar` | a container image, from `docker save` (Docker 29) | Docker Hub |

## Without scanners

1,800 files and 5,645 archive members (with 728 directories, 502 symbolic links and a hard link inside archives), 34 units, inspected in 53 seconds with the default policy. The verdict is `BLOCKED`, with 206 blockers, 168 approvals and 1,032 warnings.

| Blockers | Why |
|---|---|
| 184 × `archive.member.link-escape` | absolute symbolic links in the image's root filesystem, such as `/etc/alternatives/awk` → `/usr/bin/mawk`. Inside a container they resolve within the image; a tool that extracts the layer and follows them reaches the host. They used to be lowered because they sit in a root filesystem; now they keep their severity, marked `context: root filesystem`, for the site's policy to weigh |
| 8 × `offline.endpoint.cloud-ai` | private-gpt defaults to `api.openai.com`; two of the eight are only in comments, and say so (`looksLike: comment or docstring`) |
| 6 × `*.environment.unresolvable` | private-gpt, three Python MCP servers and the npm workspace arrived without their packages; one of the six is the workspace's optional platform binaries (`kind: optional`) |
| 4 × `mcp.server.capability` (shell) | the MCP repository's release scripts start processes; they name the server SDK without importing it (`mcpEvidence: mention`) |
| 2 × `mcp.server.runtime-fetch` | `uvx` and `npx` download the servers when they start |
| 1 × `model.pickle.unknown-import` | the chat model's `training_args.bin` is a pickle that imports training classes; inference does not need it |
| 1 × `secret.detected` | a string shaped like an AWS access key id in one of private-gpt's tests (`context: test or example path`) |

The 168 approvals are questions for a reviewer: 54 credential-shaped strings, almost all in private-gpt's documentation and tests and marked as such; 41 things the MCP servers can reach; 22 licences (the default policy asks about every licence); 16 container base images that are not in the delivery; 11 setuid and setgid programs in the image; 8 downloads at run time; 5 model files that can run code when loaded; and a handful of single findings. Malware, vulnerabilities, the OSV match, static analysis and agent skills are recorded as not assessed, because no scanner is configured.

## With every scanner

The same delivery, with every scanner pinned by hash in the policy and checked by `superscrubber104 plugins check` first, and the site's tuned policy from [docs/scanners.md](../../docs/scanners.md#tuning):

| Scanner or data | Version | Data |
|---|---|---|
| ClamAV (AlmaLinux EPEL) | 1.4.6 | main 63, daily 28196, bytecode 339 |
| Trivy (checked against the release checksums) | 0.76.1 | vulnerability database of 2026-11-29 |
| CISA KEV catalogue | | 2026.11.27 |
| OSV, matched by superscrubber104 | | osv.dev's exports for 14 ecosystems, 465,375 advisories, of 2026-12-02 |
| Semgrep | 1.186.0 | the 337 Python rules of `semgrep-rules` at `a5ad171` |
| Bandit | 1.9.4 | its built-in tests |
| NVIDIA SkillSpector | 2.13.4 | static only, offline |

The run took 51 minutes, most of it ClamAV reading 3.3 GB and SkillSpector reading the MCP servers and private-gpt. It ended `BLOCKED`: 1,096 blockers, 1,399 approvals, 4,973 warnings and 7,351 allowed. What the scanners added:

* **Malware:** none found.
* **Known vulnerabilities, Trivy:** 265, all in the image: 259 in its Debian packages, 6 in its Python packages. None is in the KEV catalogue. The 55 high-severity ones block and the 126 medium ones need approval.
* **OSV, matched offline:** 655 advisories on 53 packages. 544 of them are on packages that private-gpt's `uv.lock` (539) and the MCP npm workspace (5) declare but the delivery does not hold, which Trivy cannot see: what the high side would install from a mirror. 17 are critical (Pillow 10.4, aiohttp 3.13.3, cryptography 46.0.5, nltk 3.10.3 and others), and two, on Starlette 0.52.1 (CVE-2026-48710), are in the KEV catalogue. The other 111 are in the image: 87 on 8 Debian packages, whose release the image's `os-release` names (Trivy flags the same 8), and 24 on its Python packages. No malicious-package report matched.
* **Static analysis:** 11,638 findings. The tuned policy allows those in tests (7,343, still recorded) and makes non-security categories warnings (3,562). Of the 242 blockers, 36 are security findings in the delivery's own code: subprocess calls, raw SQL through SQLAlchemy's `text()`, weak hashes, a Jinja template without autoescaping, a Trojan Source character. The other 206 are in third-party code: Python's standard library and packages in the image's layers (187) and the delivered wheels (19), all marked `origin: third-party package`. Third-party code used to be left out.
* **Agent skills and MCP servers, SkillSpector:** 699 findings, in the MCP servers, private-gpt and the MCP repository's own `.claude/skills`. The 226 high-severity ones block, chiefly privilege escalation (104) and tool misuse (60), then anti-refusal, server-side request forgery, prompt injection and memory poisoning.
* **Not assessed, 153 checks, each with its reason:**
  * 138 files SkillSpector did not finish: 115 security-relevant expressions it could not resolve, 18 obfuscated instructions it could not evaluate, 2 known-vulnerability lookups (its SC4 needs OSV.dev; the OSV match above is the offline equivalent), and one each for its output and runtime limits.
  * 12 Semgrep rule timeouts, in the image's layers and in two wheels.
  * The image's one cosign signature, which superscrubber104 does not verify yet.
  * One OSV match: torch 2.11 against nine advisories whose own data gives a version PEP 440 cannot read (`last_affected: 2.6.0-cu124`).
* **Policy:** 22 models are `model.allowlist.unapproved`, because the tuned policy keeps the example policy's model allowlist in `enforce` mode and lists none of these models.

## What the trials changed in superscrubber104

### The first run (2026-11-20)

The first run reported 25 blockers and 147 approvals. Several were superscrubber104's mistakes, not the delivery's, and were fixed:

* a multi-platform image saved for one platform was called incomplete;
* coreutils' `sha256sum` binary was taken for a checksum list;
* an application's `skills` package was taken for agent skills;
* TorchScript's own pickle references were called dangerous;
* MCP servers' tests were treated like their servers;
* ONNX variants of a model were reported without a licence.

With those fixes it reported 19 blockers and 91 approvals, all real. Its first scanner run, in 13 minutes with ClamAV, Trivy, Semgrep and Bandit, found four more:

* scanners were given paths relative to the operator's directory, but run in a private one, so with `inspect delivery` every scanner failed (the stand-in used by the tests now runs there too);
* clamscan answers "Empty file", not OK, so the delivery's 158 empty `__init__.py` files were reported as not scanned;
* the gap left by a scanner that failed said that no scanner was configured;
* Semgrep's rule ids carried the operator's home directory.

### The zero-trust audit (2026-11-29)

Between the two runs, the tool stopped lowering or dropping findings because of where they are or what they look like, and brought third-party code into scope. That is most of the difference between 19 and 206 blockers: the image's symbolic links, comments that name a cloud endpoint, optional packages and SDK mentions all keep their severity now, with the context recorded for the site's policy. None of it is the tool correcting for the site.

### This run (2026-12-02)

The scanner run found two defects in the new OSV match, both fixed with regression tests before the numbers above were taken:

* the 246 Debian packages in the image were all recorded as not assessed, because dpkg versions rarely name their release; a distribution package now takes its release from the `os-release` of the root filesystem it was installed in;
* an advisory listing one version PEP 440 cannot read (ipython's historic versions) made every match against it "cannot tell", even when its ranges placed the version outside; listed versions now match by equality only.

Each fix has a regression test built from the layout the real files had.
