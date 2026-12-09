# 36. The front end (as built)

A local web interface over the command line: one screen for the low-side operator who packs, one for the high-side reviewer who verifies and approves, one for the assessor who reads the evidence, each showing a long run (a 50-minute scan) as it happens.

It adds no decision and no evidence of its own. Every action is a run of the `superscrubber104` command, with the same arguments an operator would type; what the interface shows is that command's own output and evidence files.

## 36.1 Terms

* **The command line and the signed evidence stay the source of truth.** The interface starts `superscrubber104 pack`, `verify`, `approve` and `model inspect` as child processes and reads what they write. It never builds an assessment, never decides a finding, never writes an approval itself. The one file it writes is a policy edited on the Policy screen, saved as a new file beside the original (never over a file it did not write itself); checking it and previewing it are runs of `superscrubber104 policy check` and `policy what-if`, and verify decides with it only when someone points verify at it.
* **Offline and vendorable.** Python's standard library only (`http.server`), and plain HTML, CSS and JavaScript served from the package: no CDN, no web fonts, no framework, no build step, nothing fetched at run time.
* **Its own package.** The interface is `superscrubber104_ui`, beside the core in the same wheel. The core still bans every network module (`socket`, `http.server`, `socketserver` and the rest, enforced by ruff); the one exemption is the interface's listener, `superscrubber104_ui/serve.py`. Nothing listens unless an operator runs `superscrubber104-ui`.
* **Approvals stay signed by people.** The interface never reads a private key. It passes the path of the approver's key to `superscrubber104 approve`, which signs; a passphrase typed in the form goes to that one child process in an environment variable and is not stored or logged.
* **Localhost, one user, for now.** No roles and no separation of duties yet: any screen can do anything the person running it can do on the command line. Roles come later, with their own design.

## 36.2 How it works

```text
browser ──HTTP (127.0.0.1 only, session token)──► superscrubber104_ui
                                                     │  argument list, never a shell
                                                     ▼
                                    python -m superscrubber104 <command> ... --progress events.jsonl
                                                     │
                                       evidence files, stdout, exit code, progress events
```

**Jobs.** Each action is a job: a child process with its own folder under the interface's state directory (`--state`, default `~/.superscrubber104-ui`), holding the command line (`job.json`), the command's output (`output.txt`), its progress events (`events.jsonl`) and, for `verify` and `model inspect`, the evidence it writes. Jobs run one at a time per kind of command, in the background; the page polls for their state. A job can be cancelled (the child is terminated). Job folders are kept, so a finished run can be reopened.

**Progress events.** `pack`, `verify` and `model inspect` take `--progress FILE` and append one JSON object per line while they run. Progress is for people watching; it is never evidence and never changes a result. The events:

| `event` | Fields | When |
|---|---|---|
| `start` | `command` | the run begins |
| `phase` | `name` (`read`, `analyse`, `units`, `scanners`, `checks`, `assess`), and `total` and `bytes` when known (the read phase counts names and sizes first, only when someone watches) | a phase begins |
| `file` | `phase`, `index`, `total`, `path`, `size`, `doneBytes` (the phase's bytes before this file) | before each top-level file is read or analysed |
| `bytes` | `phase`, `path`, `done`, `size`, `doneBytes` | every 64 MiB of a large file, so it never looks frozen |
| `step` | `phase`, `index`, `total`, `label` | a named step of the units, checks or decide phase ("Checking offline readiness across the delivery") |
| `scanner` | `name`, `state` (`waiting`, `not-configured`, `preflight`, `running`, `done`, `failed`), `reason` | every scanner at the start of the run (`waiting` if the policy configures it, else `not-configured`), then each in run order as it changes state |
| `step` | `scanner`, `index`, `total`, `label`, and `doneBytes` and `bytes` where known | how far a scanner has got, at most once a second and always the last: ClamAV by the files `clamscan` reports (its output is followed line by line), Trivy by its runs, OSV by package, Semgrep and Bandit by batch, SkillSpector by folder |
| `done` | `verdict`, `exit` | the run ends |

Every event carries `elapsed`, seconds since the start. Paths are delivery paths, never the host's.

Python's parser warnings about delivered code (an invalid escape in a regex string) are silenced while the code is read, so they never fill a run's output.

**Paths.** Under WSL, a Windows path in a form (`C:\...`, `\\wsl.localhost\<distro>\...`) is translated to its WSL path before the command is built, and each translation is kept with the job and shown with it. **Browse** lists one folder at a time (`POST /api/browse`): names, kinds and sizes, nothing opened or read, at most 5,000 entries shown (the rest counted).

**Help.** `GET /api/rules` gives every rule's title, rationale and remediation, shown as "What this means" and "What to do" beside each finding. A first-run guide names the five steps, with a link to each screen, and a strip above every screen guides a transfer through them: the state of each step and the next thing to do, worked out in the page from the job list (the last pack, the verify of a bundle of the same name since, approvals since that verify), never stored and never evidence. The menu is numbered in the same order and grouped by side (both sides, low, across the gap, high), so the screen and the network it belongs on are never confused; step 3, *Carry across*, is guidance only, because moving the bundle is the site's transfer, not the tool's.

**Screens.**

* **Keys:** what the key is for (packing, approving, receipts), its name and holder, the folder, a passphrase typed twice; `superscrubber104 keygen --role ...` writes it, and the screen shows the key id, both paths and the policy lines for the other side, with Copy and a button that puts the key in the right form.
* **Pack (low-side operator):** the delivery folder, the transfer request, the packing key, the policy, the output folder, volume size and hard links; then the run, live, and its verdict, findings and output.
* **Verify and approve (high-side reviewer):** a bundle, this side's policy, state folder and output folder; `verify` live; then the findings that block or need approval, each with its context; select findings, write the justification, give the approver's key, and `approve`; then verify again to see whether the quorum is met.
* **Evidence (assessor):** open an assessment (`assessment.*.json`) and read it: the verdict and counts, the plugins and their data, every finding filterable by rule, result, disposition, severity, path and attribute, with its detail and the policy entry that decided it, and the control matrix. Read only.
* **Policy (either side):** open a policy, edit it with help beside the setting at the cursor (`core/policy_help.py`, complete by test) and a list of every section marked *previewed* (defaults, rules, waivers) or *needs a new run*; save it beside the original under a new name; *Save and check* runs `policy check`; *Save and preview* runs `policy what-if` on an assessment (by default the last verify's) and shows the verdict and each disposition before and after, and which rules' findings would move, including a block that becomes final or needs more approvals. A preview is never evidence.

## 36.3 Threat model

What it protects: the signing keys and their passphrases, the evidence and its integrity, the approvals (who approved what), and the host it runs on.

| Threat | Control |
|---|---|
| Another machine reaches the interface | it binds to `127.0.0.1` (or `::1`) only; any other address is refused before a socket is opened |
| A web page in the same browser drives it (cross-site requests, DNS rebinding) | every API call needs the session token, a random 256-bit value printed in the start-up URL (in the fragment, so it is never sent in a `Referer`) and sent by the page in a header; the `Host` header must be the loopback address and port; state-changing calls must be `POST` with a JSON body and, if an `Origin` is sent, the interface's own; no CORS headers are ever sent |
| Another local user | the token; the state directory is created readable by its owner only |
| Hostile evidence: file names, finding details and scanner text are written by whoever made the delivery | the page never builds HTML from data: text is set with `textContent`; a Content Security Policy allows scripts and styles from the interface only (`default-src 'none'`, no inline script, no `eval`), no frames (`frame-ancestors 'none'`), and `X-Content-Type-Options: nosniff` |
| Command injection through a form field | commands are argument lists built from fixed parts and the form's values, never a shell string; values that are paths stay single arguments |
| Reading files through the static server | static files are served from a fixed table of names, never from a path in the URL |
| Reading files through the picker | it lists names, kinds and sizes of one folder; it never returns a file's content (the same person can already read their own files) |
| A passphrase leaks | it is passed to the one child process as an environment variable and never written to the job folder, the output or the log; the job record says only that one was given; a new key's passphrase is typed twice and the page warns before making a key without one |
| A key is copied | the interface never opens a private key; the child process does, exactly as on the command line |
| A forged approval | approvals are signed by `superscrubber104 approve` with the approver's key; the interface cannot sign, and the verifying side's policy decides whether an approval counts |
| A policy is changed behind its owner's back through the Policy screen | the interface saves only under a `.yaml` or `.yml` name in an existing folder, never over a file it did not write (it keeps a list of those in its state directory), at most 512 KiB, written whole then renamed; a policy takes effect only when verify is pointed at it, and every change of policy changes its digest, which the ledger records |
| Reading files through the Policy screen | it opens only a file of at most 512 KiB of UTF-8 text, the same person's own files; a policy holds no secrets (keys are pinned by hash and path, never included) |
| Runaway jobs fill the disk or the process table | one job per command kind at a time; a job's captured output is capped; jobs can be cancelled |

Not addressed yet, and recorded as limits: several users on one host with different rights (roles), TLS (localhost only), and a log of interface actions signed like the ledger.

## 36.4 Limits

* One user, localhost only, no roles.
* Progress inside a scanner is what the scanner lets the plugin see: a Trivy run, a Semgrep or Bandit batch, or a SkillSpector folder is one step however long it takes; a scanner's pre-flight (loading a large OSV copy) shows only its clock.
* An assessment is read on the server and kept (the one most recently opened); the page asks for what it shows: the cards and tables, one page of findings under its filters (at most 2,000 in one answer; filter or search to reach the others), one finding, or the findings a reviewer can decide. A real delivery's 416 MB assessment (411,585 findings) is read in about 9 seconds and held in about 2 GiB; the findings to decide (19,000) come to the page as 23 MiB.
* `stage`, `patch`, `eval` and the request commands have no screen yet; the command line does them.
