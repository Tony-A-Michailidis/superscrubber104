# Running the local interface

`superscrubber104-ui` is a web page over the `superscrubber104` command line, for this machine only. Every button runs the same command you could type; this page says how to start it and use each screen. The design and its security model are in [design/36-front-end.md](design/36-front-end.md).

There are two commands, from the same installation:

| Command | What it does |
|---|---|
| `superscrubber104-ui` | starts this interface; each button then runs `superscrubber104` for you |
| `superscrubber104` | the command line itself, for anything the interface has no screen for yet (`stage`, `patch`, `eval`, `request`) |

These steps assume Windows with WSL (AlmaLinux 10) and the repository cloned in WSL at `~/airlock`, as in [the WSL quick start](quickstart-wsl.md). Without WSL, run the same commands in any Linux or macOS shell.

## 1. Start it (in WSL)

Update the clone and its environment once, so that the `superscrubber104-ui` command exists:

```bash
cd ~/airlock
git pull
.venv/bin/pip install -e .
```

Then start the interface:

```bash
~/airlock/.venv/bin/superscrubber104-ui
```

It prints one address:

```text
superscrubber104 interface, for this machine only. Open:
  http://127.0.0.1:8765/#token=Xy3...
The token in the address is this session's key; do not share it. Ctrl+C stops.
```

Leave this terminal open: the interface runs as long as it does. Options:

| Option | Default | Use |
|---|---|---|
| `--port 8766` | 8765 | another port, if 8765 is taken |
| `--state DIR` | `~/.superscrubber104-ui` | where jobs, their output and their evidence are kept |
| `--open` | off | open the address in a browser (on Linux desktops) |

## 2. Open it (in Windows)

Copy the whole address, `#token=...` included, into a browser on Windows. WSL forwards `127.0.0.1` from Windows to WSL, so nothing else is needed.

* The token is new each time the interface starts. After a restart, use the new address; the old one is refused.
* The page removes the token from the address bar once it has read it. Reloading the tab keeps working; a new tab needs the full address again.
* The first time, a **Start here** guide opens above the screens: the five steps, each with a link to its screen. **Guide**, top right, opens it again.

## 3. Paths

Type paths the way Windows shows them, or click **Browse** beside any path field.

* `C:\Deliveries\project-x` and `\\wsl.localhost\AlmaLinux-10\home\you\keys` are translated for WSL (`/mnt/c/Deliveries/project-x`, `/home/you/keys`). Each job lists the translations it made, under "Windows path(s) translated".
* **Browse** shows the folders and files on this machine (names and sizes only; nothing is opened), starting from your home, with shortcuts to `/mnt/c` and the other drives. Choose a folder with **Choose this folder**, or a file with **Choose** on its row. In a field that takes several paths, each choice is added as a new line.
* Bundles and evidence are faster on WSL's own disk (`/home/you/...`) than on `/mnt/c`.

## 4. The screens

The menu runs in the order of a transfer and says which side each step belongs to: **1 Keys** (both sides, once), **2 Pack** (low side, connected), **3 Carry across** (the gap between them), **4 Verify & approve** and **5 Evidence** (high side, disconnected), and **Jobs** at any time. Each screen opens with the same coloured label.

The pictures on this page are one transfer of the demo delivery (`examples/demo`) through the interface, both sides on one machine, with no scanners configured.

Above every screen, **Your transfer** shows where the latest transfer stands (keys, the last pack and its verdict, whether it has been verified, approvals given since) and one button for the next thing to do. It is worked out from the jobs run here, so a machine that only verifies starts at step 4.

![Your transfer above the Carry across screen: keys ready, the bundle packed and blocked for the high side to decide, carry it across next](images/ui-carry.png)

### 1. Keys (both sides)

Make the keys first. Choose what the key is for:

* **Packing bundles**, on the low side: the private key signs each bundle.
* **Approving findings**, one per reviewer on the high side.
* **Signing import receipts**, on the high side.

Give it a name and who holds it, the folder for the key files (your `keys` folder by default), and a passphrase (recommended, typed twice). **Generate the key** runs `superscrubber104 keygen`. The result shows:

* the private key's path: it stays on this machine, readable only by you;
* the public key's path: give it to the other side;
* the lines for the other side's policy (`trust: signers`, with the key's role and the SHA-256 that pins the exact file), with **Copy**;
* **Use it to pack** (or approve, or sign receipts), which puts the key's path in the right form.

A key file is never overwritten: generating one with a name already used fails.

![The Keys screen making an approver key for a security reviewer](images/ui-keys.png)

### 2. Pack (the low-side operator)

* **What to deliver**: folders or files, one per line. One folder becomes the bundle's root; several are each placed under a top-level folder of their own name.
* **Policy**: the rules and the scanners to use. Empty: the built-in defaults, with no scanners.
* **Transfer request** (optional): a `request.yaml`; `superscrubber104 request init` writes one.

**Inspect only, in place** checks all of it without copying or signing anything. To make a bundle, also give:

* **Packing key**: the private key (`NAME.key`). No key yet? The link beside the field opens **Keys**.
* **Key passphrase**: only if the key has one. It goes to that one run and is never stored.
* **Bundle folder**: a folder that does not exist yet.
* **Volume size** (optional): to split the bundle for removable media, for example `25GB`.

and click **Pack**. A bundle that is refused (an integrity failure, or a block the policy says cannot be overridden) is written but not signed, and says so.

![The Pack screen with the finished run: blocked, the command that ran and its output](images/ui-pack.png)

### 3. Carry across

superscrubber104 does not move the bundle; the site's approved route does (removable media, a data diode, a cross-domain solution). The screen shows the last bundle packed here and its verdict. When both sides run on one machine (a trial), it gives the command that copies the bundle into the high side's inbox: the folder the last verify read its bundle from.

### 4. Verify & approve (the high-side reviewer)

* **Bundle folder**: the bundle as it arrived.
* **This side's policy**: it pins the packing key it trusts. Without a pinned key, give **Packer's public key** instead; the run then blocks on `trust.signer.unpinned`, as the command line does.
* **State folder**: this side's record of earlier imports; it catches a bundle replayed or out of order. Left empty, those checks cannot run, and the bundle needs a reviewer's approval for each.
* **Evidence folder** (optional): where the assessment is written; kept with the job otherwise.

Click **Verify**. When it ends, **Findings to decide** lists what blocks or needs approval and a reviewer can decide: each with its title, its context, and **What this means** (why the rule exists and what to do). A check that could not run says so ("Not assessed: ..."): that is a gap, not a detection. Tick the findings (the box at the top of the list selects every one), give **Your approver key**, write the **Justification** (it is signed), and click **Approve selected**. Then **Verify again**: the policy decides whether the approvals count. Integrity and authenticity refusals are listed but cannot be approved.

![Verify blocked: the run, its output, and the one finding to decide](images/ui-verify-blocked.png)

![Approving the finding with a reviewer's key and a signed justification](images/ui-approve.png)

![Verify again after two approvals: passed](images/ui-verify-passed.png)

### 5. Evidence (the assessor)

Give an assessment file (`assessment.verify.json`, `assessment.inspect.json`, a bundle's `assessment.pack.json`) or the folder that holds one, and click **Open**; or click **Open the evidence** on any finished job.

* The cards give the verdict and the counts; **Plugins** shows which scanners ran, their versions and the age of their data.
* **Findings**: filter by decision, result, severity and rule, or search text. Click a row for **What this means** and **What to do**, its attributes, its controls and the policy entry that decided it.
* **Coverage by control** counts checks per control; whether a control is satisfied is the assessor's judgement.
* **Download the HTML report** renders the full report (`superscrubber104 report`).

![The Evidence screen: verdict cards, plugins and the findings](images/ui-evidence.png)

![One finding opened: what it means, what to do, its decision, approvals needed and controls](images/ui-finding.png)

### Policy (either side, any time)

Open a policy and edit it in the page. Help for the setting at the cursor shows beside it, with every section marked *previewed* or *needs a new run*. Your file is never overwritten: the edit is saved beside it as `NAME-edited.yaml`, and saving again updates that copy.

* **Save and check** loads it as verify would (`superscrubber104 policy check`).
* **Save and preview what would change** decides the findings of an assessment you already have again under the edited policy (`superscrubber104 policy what-if`): the verdict and counts before and after, and which rules' findings would move. On a large real assessment it takes a minute or two, against an hour for a new verify. Changes to defaults, rules and waivers show this way; anything else (scanners, keys, limits, licences, allowlists) needs a new verify.

To use the edited policy, give it as *This side's policy* in step 4.

![The Policy screen: the policy at the cursor's setting, with help beside it and every section marked previewed or needs a new run](images/ui-policy.png)

![What would change: requiring three approvals instead of two would turn the passed verdict into blocked](images/ui-what-if.png)

### Jobs

Every run started here, newest first, with its status and exit code. Click one to see its progress, output and evidence again. Each job's folder is under the state directory: `job.json` (the command, never a passphrase), `output.txt`, `events.jsonl` (progress) and `evidence/`.

![The Jobs screen: every run with its status, exit code and the command that ran](images/ui-jobs.png)

## 5. Watching a long run

While a job runs, its panel says in plain words what it is doing now, every second:

| Phase | What you see |
|---|---|
| Read and hash | the file being read, "n of N files, x of y GiB", and for a large file its own bar ("2.1 of 4.3 GiB") |
| Analyse | the file being analysed, with the same totals |
| Units | each step by name: "Assembling python environment units from 12 files", "Checking offline readiness across the delivery", ... |
| Scanners | each scanner with its state, its time (its pre-flight included) and its own bar where its work can be counted: ClamAV by the files it reports, Trivy by its runs, OSV by package, Semgrep and Bandit by batch, SkillSpector by folder |
| Checks, Decide | each step by name, then the verdict |

Every scanner the policy configures is listed from the start of a run, as "waiting" until the delivery has been analysed. One that reports no steps of its own shows a moving bar while it works. A scanner shown as "preflight" is being checked before it runs: its binary and data are hashed against the policy's pins, its version and the age of its data are read. Loading a large OSV copy can take minutes there.

**Cancel** stops the run. One job of each kind runs at a time. Exit codes are those of the command line: 0 accepted, 1 a blocker or an approval outstanding, 2 a usage or configuration error (see the output), 3 refused.

## 6. Stop it

Press Ctrl+C in the WSL terminal. Running jobs stop with it; finished jobs stay in the state directory and are listed again next time.

## If something goes wrong

| What you see | Why, and what to do |
|---|---|
| "No session token" or 403 | the address is missing its `#token=...`, or the interface restarted: copy the new address from the terminal |
| 421 | the page was opened under another name than `127.0.0.1` or `localhost` |
| exit 2, "File ... does not exist" | a path is wrong: use **Browse** |
| exit 2, "Invalid value for '--key'" | the key field must be the key **file** (`NAME.key`), not a passphrase |
| "a pack job is already running" | wait for it, or cancel it |
| REFUSED with `plugin.integrity.mismatch` | a scanner's binary or data no longer matches its pin, or holds a file nobody pinned: refresh and re-pin it ([scanners.md](scanners.md)) before trusting it again |
| the browser cannot connect | the interface is not running, or uses another `--port` |
