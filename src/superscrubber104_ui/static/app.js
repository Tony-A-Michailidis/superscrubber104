// superscrubber104 interface. Evidence is written by whoever made the delivery, so nothing here
// turns data into HTML: every element is built with createElement and filled with textContent.
"use strict";

// --- session token --------------------------------------------------------------------------
const TOKEN = (() => {
  const match = /(?:^|[#&])token=([A-Za-z0-9_-]+)/.exec(location.hash);
  let token = match ? match[1] : null;
  try {
    if (token) sessionStorage.setItem("ss104-token", token);
    else token = sessionStorage.getItem("ss104-token");
  } catch (e) { /* storage may be unavailable; the token stays in memory */ }
  if (match) history.replaceState(null, "", location.pathname); // keep it out of the address bar
  return token;
})();

async function api(method, path, body) {
  const options = { method, headers: { "X-Session-Token": TOKEN || "" } };
  if (body !== undefined) {
    options.headers["Content-Type"] = "application/json";
    options.body = JSON.stringify(body);
  }
  const response = await fetch(path, options);
  let data = null;
  try { data = await response.json(); } catch (e) { data = null; }
  if (!response.ok) throw new Error((data && data.error) || `HTTP ${response.status}`);
  return data;
}

// --- small helpers --------------------------------------------------------------------------
function el(tag, props, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props || {})) {
    if (value === undefined || value === null || value === false) continue;
    if (key === "class") node.className = value;
    else if (key === "text") node.textContent = String(value);
    else if (key === "style") Object.assign(node.style, value); // CSSOM: allowed by the CSP, unlike a style attribute
    else if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
    else node.setAttribute(key, value === true ? "" : String(value));
  }
  for (const child of children.flat()) {
    if (child === null || child === undefined || child === false) continue;
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}
const $ = (selector) => document.querySelector(selector);
function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); return node; }

function notice(message) {
  const box = $("#notice");
  box.textContent = message;
  box.hidden = !message;
  if (message) window.scrollTo({ top: 0, behavior: "smooth" });
}

function duration(seconds) {
  if (seconds === null || seconds === undefined || isNaN(seconds)) return "";
  seconds = Math.max(0, Math.round(seconds));
  const h = Math.floor(seconds / 3600), m = Math.floor((seconds % 3600) / 60), s = seconds % 60;
  return h ? `${h}h ${String(m).padStart(2, "0")}m` : m ? `${m}m ${String(s).padStart(2, "0")}s` : `${s}s`;
}
function bytes(n) {
  if (n === null || n === undefined) return "";
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let i = 0;
  while (n >= 1024 && i < units.length - 1) { n /= 1024; i += 1; }
  return `${n.toFixed(i ? 1 : 0)} ${units[i]}`;
}
function when(epochSeconds) {
  return epochSeconds ? new Date(epochSeconds * 1000).toLocaleString() : "";
}
function formFields(form) {
  const fields = {};
  for (const element of form.elements) {
    if (!element.name) continue;
    fields[element.name] = element.type === "checkbox" ? element.checked : element.value;
  }
  return fields;
}
function subjectText(subject) {
  if (!subject) return "";
  let text = "";
  if (subject.artifact) {
    text = subject.artifact.path + (subject.artifact.member || []).map((m) => "!/" + m).join("");
  } else if (subject.unit) text = subject.unit;
  else if (subject.component) text = subject.component;
  else if (subject.name) text = subject.name;
  else text = subject.kind || "";
  if (subject.locator) text += "#" + subject.locator;
  return text;
}
// A bar for work that cannot be counted: a band moving across. The panel is rebuilt every second,
// so the animation is offset by the clock to carry on smoothly instead of starting again.
function busyBar() {
  return el("div", { class: "bar busy" }, el("div", { style: { animationDelay: `-${Date.now() % 2000}ms` } }));
}

function bar(share) {
  const value = Math.max(0, Math.min(1, share || 0));
  return el("div", { class: "bar" }, el("div", { style: { width: `${(value * 100).toFixed(1)}%` } }));
}
function remember(key, value) { try { localStorage.setItem(key, value); } catch (e) { /* optional */ } }
function recall(key) { try { return localStorage.getItem(key); } catch (e) { return null; } }

// --- what the server tells us ---------------------------------------------------------------
let INFO = { home: "", wsl: false, places: [] };
let RULES = {};
async function rule(id) {
  if (!Object.keys(RULES).length) {
    try { RULES = await api("GET", "/api/rules"); } catch (e) { RULES = {}; }
  }
  return RULES[id] || null;
}

// --- tabs and the guide ---------------------------------------------------------------------
function showTab(name) {
  for (const tab of document.querySelectorAll(".tab")) {
    if (tab.dataset.tab === name) tab.setAttribute("aria-current", "step"); else tab.removeAttribute("aria-current");
  }
  for (const panel of document.querySelectorAll(".panel")) {
    panel.hidden = panel.id !== `tab-${name}`;
  }
  if (name === "jobs") refreshJobs();
  if (name === "transfer") showTransfer();
  if (name === "policy") suggestPolicy();
  refreshJourney();
}

// --- the guided transfer ----------------------------------------------------------------------
// Where the latest transfer stands, worked out from the jobs run here, and the one thing to do
// next. Nothing is stored: it is read again on every screen and whenever a job ends. One machine
// may hold one side only: a high side that never packed starts at step 4.
const baseName = (path) => String(path || "").replace(/[\\/]+$/, "").split(/[\\/]/).pop();
const ran = (job) => job.status !== "running" && [0, 1].includes(job.exit);

function journey(jobs) {
  // jobs: newest first.
  const keys = jobs.find((job) => job.kind === "keygen" && job.exit === 0);
  const pack = jobs.find((job) => job.kind === "pack");
  const name = pack && pack.fields ? baseName(pack.fields.out) : "";
  const after = (job) => !pack || job.started >= pack.started;
  const verify = jobs.find((job) => job.kind === "verify" && after(job) && (!name || baseName(job.fields && job.fields.bundle) === name));
  const approvals = verify ? jobs.filter((job) => job.kind === "approve" && job.exit === 0 && job.started > verify.started) : [];
  const steps = [];
  const step = (num, title, state, text) => steps.push({ num, title, state, text });

  if (!pack && verify) {
    step(1, "Keys", "done", "made on each side");
    step(2, "Pack", "done", "on the low side");
    step(3, "Carry across", "done", `${baseName(verify.fields.bundle)} arrived`);
  } else {
    step(1, "Keys", keys || pack ? "done" : "todo", keys || pack ? "ready" : "none made here yet");
    if (!pack) step(2, "Pack", "todo", "not yet");
    else if (pack.status === "running") step(2, "Pack", "running", `${name}: running`);
    else if (pack.exit === 0) step(2, "Pack", "done", `${name}: passed`);
    else if (pack.exit === 1) step(2, "Pack", "done", `${name}: blocked, for the high side to decide`);
    else step(2, "Pack", "problem", `${name}: ${pack.status === "cancelled" ? "cancelled" : pack.exit === 3 ? "refused" : `stopped (exit ${pack.exit})`}`);
    const packed = pack && ran(pack);
    step(3, "Carry across", verify ? "done" : packed ? "todo" : "later", verify ? "arrived" : packed ? "to do" : "after packing");
  }
  if (!verify) step(4, "Verify & approve", "later", "after it arrives");
  else if (verify.status === "running") step(4, "Verify & approve", "running", "verifying");
  else if (verify.exit === 0) step(4, "Verify & approve", "done", "passed");
  else if (verify.exit === 1) step(4, "Verify & approve", "todo", `blocked; ${approvals.length} approval(s) since`);
  else if (verify.exit === 3) step(4, "Verify & approve", "problem", "refused");
  else step(4, "Verify & approve", "problem", verify.status === "cancelled" ? "cancelled" : `stopped (exit ${verify.exit})`);
  const evidence = verify && verify.status !== "running" && verify.assessment;
  step(5, "Evidence", evidence ? "ready" : "later", evidence ? "ready to read" : "after verifying");

  // The next thing to do: the first step not done.
  let next = null;
  const [k, p, c, v] = steps;
  if (p.state === "running" || v.state === "running") next = { text: "A run is in progress: follow it on its screen.", go: v.state === "running" ? "verify" : "pack", label: "Show the run" };
  else if (k.state === "todo") next = { text: "Start by making the keys: a packing key for the low side; approver and receipt keys for the high side.", go: "keys", label: "1 Keys" };
  else if (p.state === "todo") next = { text: "Pack the delivery into a signed bundle.", go: "pack", label: "2 Pack" };
  else if (p.state === "problem") next = { text: "The last pack did not produce a bundle: read its output on the Pack screen, fix the cause and pack again.", go: "pack", label: "2 Pack" };
  else if (c.state === "todo") next = { text: `Carry ${name} to the high side, every file unchanged.`, go: "transfer", label: "3 Carry across" };
  else if (v.state === "later") next = { text: "On the high side, verify the bundle as it arrived.", go: "verify", label: "4 Verify" };
  else if (v.state === "todo" && approvals.length) next = { text: `${approvals.length} approval(s) given since the last verify: verify again to see whether they meet the quorum.`, go: "verify", label: "4 Verify again" };
  else if (v.state === "todo") next = { text: "Blocked: each reviewer approves the findings to decide with their own key, then verify again.", go: "verify", label: "4 Approve" };
  else if (v.state === "problem" && verify.exit === 3) next = { text: "Refused: something about the bundle's integrity, signature or addressing failed, which no approval can override. Read why in the evidence.", go: "evidence", label: "5 Evidence" };
  else if (v.state === "problem") next = { text: "The last verify did not finish: read its output and verify again.", go: "verify", label: "4 Verify" };
  else next = { text: "The transfer passed. Read the evidence, or download the report for the assessor.", go: "evidence", label: "5 Evidence" };
  return { steps, next, verify };
}

async function refreshJourney() {
  if (!TOKEN) return;
  let jobs;
  try { jobs = await api("GET", "/api/jobs"); } catch (error) { return; }
  const { steps, next, verify } = journey(jobs);
  clear($("#journey-steps")).append(...steps.map((s) => el("li", { class: `j-${s.state}` },
    el("span", { class: "num", text: s.state === "done" ? "✓" : String(s.num) }),
    el("span", {}, el("strong", { text: s.title }), el("span", { class: "muted small-text", text: ` ${s.text}` })))));
  $("#journey-text").textContent = next.text;
  const go = $("#journey-go");
  go.hidden = false;
  go.textContent = next.label;
  go.onclick = () => {
    if (next.go === "evidence" && verify && verify.assessment) openEvidence(verify.id);
    else showTab(next.go);
  };
  $("#journey").hidden = false;
}

// Step 3: the last bundle packed here, and (both sides on one machine) the copy into the inbox.
async function showTransfer() {
  if (!TOKEN) return;
  let jobs;
  try { jobs = await api("GET", "/api/jobs"); } catch (error) { return; }
  const packed = jobs.find((job) => job.kind === "pack" && (job.exit === 0 || job.exit === 1) && job.fields && job.fields.out);
  if (!packed) return;
  $("#transfer-bundle").textContent = packed.fields.out;
  let verdict = packed.exit === 0 ? "accepted" : "blocked or waiting for approval";
  try {
    const full = await api("GET", `/api/jobs/${encodeURIComponent(packed.id)}`);
    if (full.progress && full.progress.done && full.progress.done.verdict) verdict = String(full.progress.done.verdict);
  } catch (error) { /* the exit code says enough */ }
  $("#transfer-verdict").textContent = `${verdict.toUpperCase()} (packed ${when(packed.ended || packed.started)})`;
  // The inbox: where the last verify that ran read its bundle from.
  const verified = jobs.find((job) => job.kind === "verify" && [0, 1, 3].includes(job.exit) && job.fields && job.fields.bundle);
  const target = verified ? verified.fields.bundle : "";
  const inbox = target ? target.slice(0, target.lastIndexOf("/")) : "";
  const quote = (path) => `'${path.replace(/'/g, "'\\''")}'`;
  $("#transfer-local").hidden = !inbox;
  if (inbox) $("#transfer-command").textContent = `cp -a ${quote(packed.fields.out)} ${quote(inbox)}/`;
}
function showGuide(visible) {
  $("#guide").hidden = !visible;
  remember("ss104-guide-hidden", visible ? "" : "1");
}
document.addEventListener("click", (event) => {
  const target = event.target.closest("[data-go]");
  if (target) { event.preventDefault(); showTab(target.dataset.go); window.scrollTo({ top: 0 }); }
});
$("#guide-open").addEventListener("click", () => showGuide(true));
$("#guide-close").addEventListener("click", () => showGuide(false));

// --- the path picker ------------------------------------------------------------------------
const picker = { input: null, mode: "any", path: "", selected: null };

function addBrowseButtons() {
  for (const field of document.querySelectorAll("[data-browse]")) {
    const button = el("button", { type: "button", class: "browse", text: "Browse", onclick: () => openPicker(field) });
    field.parentElement.append(button);
  }
}

async function openPicker(field) {
  picker.input = field;
  picker.mode = field.dataset.browse;
  picker.selected = null;
  $("#picker-title").textContent = { folder: "Choose a folder", file: "Choose a file", any: "Choose a file or folder" }[picker.mode];
  $("#picker-choose").hidden = picker.mode === "file";
  const current = field.tagName === "TEXTAREA" ? "" : field.value.trim();
  clear($("#picker-places")).append(...(INFO.places || []).map((place) =>
    el("button", { type: "button", class: "chip-button", text: place, onclick: () => browse(place) })));
  $("#picker").showModal();
  await browse(current || picker.path || INFO.home);
}

async function browse(path) {
  let data;
  try { data = await api("POST", "/api/browse", { path }); }
  catch (error) { $("#picker-note").textContent = error.message; return; }
  picker.path = data.path;
  $("#picker-path").value = data.path;
  $("#picker-up").disabled = !data.parent;
  $("#picker-up").onclick = () => data.parent && browse(data.parent);
  $("#picker-note").textContent = data.more ? `${data.more} more entries not shown` : "";
  const join = (name) => data.path.replace(/\/$/, "") + "/" + name;
  clear($("#picker-list")).append(...data.entries.map((entry) => {
    const pickable = entry.folder ? picker.mode !== "file" : picker.mode !== "folder";
    return el("div", { class: `picker-row ${entry.folder ? "folder" : "file"} ${entry.name === data.selected ? "selected" : ""}` },
      el("button", {
        type: "button", class: "link name",
        text: (entry.folder ? "📁 " : "📄 ") + entry.name,
        onclick: () => entry.folder ? browse(join(entry.name)) : pickable && choose(join(entry.name)),
        disabled: !entry.folder && !pickable,
      }),
      el("span", { class: "muted", text: entry.folder ? "" : bytes(entry.size) }),
      pickable ? el("button", { type: "button", class: "small", text: "Choose", onclick: () => choose(join(entry.name)) }) : null);
  }));
}
function choose(path) {
  const field = picker.input;
  if (field.tagName === "TEXTAREA") {
    const lines = field.value.split("\n").map((l) => l.trim()).filter(Boolean);
    if (!lines.includes(path)) lines.push(path);
    field.value = lines.join("\n");
  } else {
    field.value = path;
  }
  field.dispatchEvent(new Event("input"));
  $("#picker").close();
}
$("#picker-choose").addEventListener("click", () => choose(picker.path));
$("#picker-close").addEventListener("click", () => $("#picker").close());
$("#picker-go").addEventListener("click", () => browse($("#picker-path").value));
$("#picker-path").addEventListener("keydown", (event) => { if (event.key === "Enter") { event.preventDefault(); browse($("#picker-path").value); } });

// --- a job, live ----------------------------------------------------------------------------
const PHASES = ["read", "analyse", "units", "scanners", "checks", "assess"];
const PHASE_NAMES = { read: "Read and hash", analyse: "Analyse", units: "Units", scanners: "Scanners", checks: "Checks", assess: "Decide" };
const SCANNER_WORK = {
  kev: "Loading CISA's catalogue of exploited vulnerabilities",
  clamav: "ClamAV is scanning for malware",
  trivy: "Trivy is looking up known vulnerabilities",
  osv: "Matching packages against the local OSV copy",
  semgrep: "Semgrep is analysing source code",
  bandit: "Bandit is analysing Python code",
  skillspector: "SkillSpector is checking agent skills and MCP servers",
  "qemu-img": "qemu-img is checking disk images",
  osslsigncode: "osslsigncode is checking Windows signatures",
};
const KIND_NAMES = { pack: "Pack", verify: "Verify", inspect: "Inspect", approve: "Approve", report: "Report", keygen: "Generate a key", policycheck: "Check a policy", whatif: "Preview a policy" };

function wallElapsed(job) { return (job.ended || Date.now() / 1000) - job.started; }

function nowText(job, p) {
  if (job.status === "cancelled") return "Cancelled.";
  if (job.status !== "running") {
    if (p.done) return `Finished: ${String(p.done.verdict).toUpperCase()} (exit ${p.done.exit}).`;
    if (p.failed) return `Stopped: ${p.failed}`;
    return job.exit === 0 ? "Finished." : `Finished with exit ${job.exit}: see the output below.`;
  }
  if (!p.phase) {
    if (job.kind === "keygen") return "Generating the key...";
    if (job.kind === "policycheck") return "Loading the policy as verify would: schema, pinned files, keys...";
    if (job.kind === "whatif") return "Deciding every finding again under the edited policy (a large assessment takes a minute or two)...";
    return "Starting...";
  }
  const file = p.file || {};
  if (p.phase === "read") {
    if (p.inFile) return `Reading and hashing ${p.inFile.path}: ${bytes(p.inFile.done)} of ${bytes(p.inFile.size)}`;
    return file.path ? `Reading and hashing ${file.path} (${bytes(file.size)})` : "Reading the delivery...";
  }
  if (p.phase === "analyse") return file.path ? `Analysing ${file.path} (${bytes(file.size)})` : "Analysing...";
  if (p.phase === "scanners") {
    const active = (p.scanners || []).find((s) => s.state === "running" || s.state === "preflight");
    if (!active) return "Starting the scanners...";
    if (active.state === "preflight") return `Checking ${active.name} before it runs: pinned hashes, version, age of its data`;
    const work = SCANNER_WORK[active.name] || `${active.name} is running`;
    return active.step && active.step.label ? `${work}: ${active.step.label}` : work;
  }
  if (p.activity && p.activity.label) return p.activity.label;
  return `${PHASE_NAMES[p.phase] || p.phase}...`;
}

class JobView {
  constructor(container, onDone) {
    this.container = container;
    this.onDone = onDone;
    this.timer = null;
    this.job = null;
  }

  async show(jobId) {
    this.stop();
    this.container.hidden = false;
    await this.poll(jobId);
  }

  stop() { if (this.timer) clearTimeout(this.timer); this.timer = null; }

  async poll(jobId) {
    try {
      this.job = await api("GET", `/api/jobs/${encodeURIComponent(jobId)}`);
    } catch (error) {
      notice(`Could not read the job: ${error.message}`);
      return;
    }
    this.render(this.job);
    if (this.job.status === "running") {
      this.timer = setTimeout(() => this.poll(jobId), 1000);
      this.wasRunning = true;
    } else {
      if (this.wasRunning) refreshJourney();  // a run just ended: the next step may have changed
      this.wasRunning = false;
      if (this.onDone) this.onDone(this.job);
    }
  }

  render(job) {
    const p = job.progress || {};
    const running = job.status === "running";
    const wall = wallElapsed(job);
    const done = p.done || {};
    const head = el("div", { class: "job-head" },
      el("span", { class: "title", text: `${KIND_NAMES[job.kind] || job.kind} ${job.id}` }),
      el("span", { class: `chip s-${job.status}`, text: job.status }),
      el("span", { class: "muted", text: `${duration(wall)}${running ? " so far" : ""}` }),
      done.verdict ? el("span", { class: `chip v-${done.verdict}`, text: done.verdict.toUpperCase() }) : null,
      job.exit !== null && job.exit !== undefined ? el("span", { class: "muted", text: `exit ${job.exit}` }) : null,
      running ? el("button", { type: "button", text: "Cancel", onclick: () => this.cancel(job.id) }) : null,
      job.assessmentReady ? el("button", { type: "button", text: "Open the evidence", onclick: () => openEvidence(job.id) }) : null,
      job.report && !running ? el("button", { type: "button", text: "Download the report", onclick: () => downloadReport(job.id) }) : null,
    );
    const parts = [head, el("div", { class: `now ${running ? "running" : ""}`, text: nowText(job, p) })];

    if (p.phases && p.phases.length) {
      const seen = new Set(p.phases);
      parts.push(el("div", { class: "steps" }, PHASES.map((name) => el("span", {
        class: `step ${name === p.phase && running ? "now" : seen.has(name) ? "past" : ""}`,
        text: PHASE_NAMES[name],
      }))));
    }
    if (running && (p.phase === "read" || p.phase === "analyse") && p.total) {
      const share = p.bytes ? p.doneBytes / p.bytes : p.index / p.total;
      parts.push(el("div", {},
        el("div", { class: "muted", text: `${p.phase === "read" ? "Read" : "Analysed"} ${Math.max(0, p.index - 1)} of ${p.total} files, ${bytes(p.doneBytes)} of ${bytes(p.bytes)}` }),
        bar(share)));
      if (p.inFile && p.inFile.size) {
        parts.push(el("div", {}, el("div", { class: "muted mono", text: `${p.inFile.path}: ${bytes(p.inFile.done)} of ${bytes(p.inFile.size)}` }), bar(p.inFile.done / p.inFile.size)));
      }
    } else if (running && p.activity && p.activity.total) {
      parts.push(el("div", {},
        el("div", { class: "muted", text: `Step ${p.activity.index} of ${p.activity.total}` }),
        bar((p.activity.index - 1) / p.activity.total)));
    }
    if (p.scanners && p.scanners.length) {
      const rows = p.scanners.filter((s) => s.state !== "not-configured").map((s) => {
        // A scanner still waiting when the run has ended never got its turn (the run stopped first).
        const state = s.state === "waiting" && !running ? "did not run" : s.state;
        const live = s.state === "running" || s.state === "preflight";
        const time = live ? duration(wall - (s.began ?? s.started ?? 0)) : s.took !== undefined ? duration(s.took) : "";
        const step = s.step;
        const work = SCANNER_WORK[s.name] || `${s.name} is running`;
        let progressCell = el("td", { class: "muted", text: s.reason || "" });
        if (step && step.total && (s.state === "running" || s.state === "done")) {
          const share = s.state === "done" ? 1 : step.bytes ? step.doneBytes / step.bytes : step.index / step.total;
          const words = step.bytes ? `${step.index} of ${step.total} files, ${bytes(step.doneBytes)} of ${bytes(step.bytes)}` : `${step.index} of ${step.total}`;
          const label = s.state === "running" && step.label ? `: ${step.label}` : "";
          progressCell = el("td", { class: "progress-cell" }, bar(share), el("div", { class: "muted small-text", text: s.state === "done" ? "complete" : `${words}${label}` }));
        } else if (s.state === "running") {
          progressCell = el("td", { class: "progress-cell" }, busyBar(), el("div", { class: "muted small-text", text: `${work} (it reports no steps of its own)` }));
        } else if (s.state === "done") {
          progressCell = el("td", { class: "muted", text: "complete" });
        } else if (s.state === "waiting") {
          progressCell = el("td", { class: "muted", text: running ? "runs after the delivery is analysed" : "" });
        } else if (s.state === "preflight") {
          progressCell = el("td", { class: "muted", text: "checking its pinned hashes, version and the age of its data" });
        }
        return el("tr", {},
          el("td", { text: s.name }),
          el("td", { class: `s-${state.replace(/ /g, "-")}`, text: state }),
          el("td", { text: time }),
          progressCell);
      });
      const off = p.scanners.filter((s) => s.state === "not-configured").map((s) => s.name);
      parts.push(el("div", {},
        rows.length ? el("table", { class: "grid" }, el("thead", {}, el("tr", {}, ["Scanner", "State", "Time", "Progress"].map((h) => el("th", { text: h })))), el("tbody", {}, rows)) : null,
        off.length ? el("div", { class: "muted", text: `Not configured in the policy: ${off.join(", ")}` }) : null));
    }
    // Everything is shown, nothing folded away. The panel is rebuilt every second: the output
    // keeps its scroll position.
    const section = (title, ...children) => el("div", { class: "section" }, el("h3", { text: title }), ...children);
    if (job.converted && job.converted.length) {
      parts.push(section(`${job.converted.length} Windows path(s) translated for WSL`,
        el("ul", { class: "mono small-text" }, job.converted.map((c) => el("li", { text: `${c.from}  ->  ${c.to}` })))));
    }
    if (p.failed) parts.push(el("div", { class: "d-block", text: `Failed: ${p.failed}` }));
    parts.push(section("The command that ran", el("pre", { class: "cmd", text: commandText(job.command) })));
    const previous = this.container.querySelector("pre.out");
    const scrolled = previous ? { top: previous.scrollTop, atEnd: previous.scrollTop + previous.clientHeight >= previous.scrollHeight - 4 } : null;
    const output = el("pre", { class: "out", text: job.output || "" });
    parts.push(section("Output", output));
    clear(this.container).append(...parts);
    if (scrolled) output.scrollTop = scrolled.atEnd ? output.scrollHeight : scrolled.top;
  }

  async cancel(jobId) {
    try { await api("POST", `/api/jobs/${encodeURIComponent(jobId)}/cancel`, {}); }
    catch (error) { notice(error.message); }
  }
}

async function startJob(kind, fields, view) {
  notice("");
  try {
    const job = await api("POST", "/api/jobs", { kind, fields });
    await view.show(job.id);
    return job;
  } catch (error) {
    notice(error.message);
    return null;
  }
}

// --- policy workbench -----------------------------------------------------------------------
// Open a policy, edit it with help for the setting at the cursor, save an edited copy beside it,
// check it and preview its decisions on evidence already gathered. The server never overwrites a
// policy it did not write; checking and previewing are runs of the command line.
const policy = { help: null, previewed: [], saved: "", path: "" };

async function policyHelp() {
  if (!policy.help) {
    try {
      const data = await api("GET", "/api/policy/help");
      // In the order a policy is written; the JSON object itself arrives sorted.
      policy.help = Object.fromEntries((data.order || Object.keys(data.help)).map((k) => [k, data.help[k]]));
      policy.previewed = data.previewed;
    } catch (error) { policy.help = {}; }
  }
  return policy.help;
}

// The setting at a position in YAML text, as the help names it: "rules[].where", "plugins.*.path".
// Block style only (the style of every example); a flow mapping gives the key of its line.
function yamlPathAt(text, position) {
  const end = text.indexOf("\n", position);
  const lines = text.slice(0, end < 0 ? text.length : end).split("\n");
  const stack = [];  // { indent, segment, list, open }: the keys and list markers above the line
  const top = () => stack[stack.length - 1];
  for (const raw of lines) {
    const line = raw.replace(/\t/g, "  ");
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const m = /^(\s*)(-(?:\s+|$))?(?:("[^"]*"|'[^']*'|[^\s:#'"-][^:#]*?)\s*:(\s|$))?/.exec(line);
    const indent = m[1].length;
    const key = m[3] ? m[3].replace(/^["']|["']$/g, "") : null;
    const open = key !== null && !line.slice(m[0].length).trim().replace(/#.*$/, "");  // "key:" alone
    if (m[2]) {
      // A list item belongs to the key above it, which may sit at the same indent ("rules:\n- x").
      while (stack.length && top().indent > indent) stack.pop();
      while (stack.length && top().indent === indent && !top().list && !top().open) stack.pop();
      if (!(stack.length && top().list && top().indent === indent)) stack.push({ indent, segment: "[]", list: true });
      if (key) stack.push({ indent: indent + m[2].length, segment: key, open });
    } else if (key) {
      while (stack.length && top().indent >= indent) stack.pop();
      stack.push({ indent, segment: key, open });
    }
  }
  return stack.map((s) => s.segment).join(".").replace(/\.\[\]/g, "[]");
}

// The help for a path: the exact setting, a "*" for a name of the site's own, or the nearest
// setting above it (for the site's own data, e.g. an allowlist's entries).
function helpFor(path, help) {
  const keys = Object.keys(help);
  const matches = (key, candidate) => {
    const a = key.split("."), b = candidate.split(".");
    // "*" is a name of the site's own; "entries" covers "entries[]", an item of that list.
    return a.length === b.length && a.every((part, i) => part === b[i] || (part === "*" && !b[i].endsWith("[]")) || b[i] === `${part}[]`);
  };
  let candidate = path;
  while (candidate) {
    const key = keys.find((k) => matches(k, candidate));
    if (key) return { key, text: help[key], exact: candidate === path };
    candidate = candidate.includes(".") ? candidate.slice(0, candidate.lastIndexOf(".")) : "";
  }
  return null;
}

async function showPolicyHelp() {
  const help = await policyHelp();
  const area = $("#policy-text");
  const path = yamlPathAt(area.value, area.selectionStart);
  const top = path.split(/[.[]/)[0];
  const found = path ? helpFor(path, help) : null;
  const here = clear($("#policy-here"));
  if (!found) {
    here.append(el("p", { class: "muted", text: path ? `${path}: no help for this (the site's own data, or not a setting this version reads).` : "Put the cursor on a setting." }));
  } else {
    here.append(el("p", {}, el("code", { text: path })), el("p", { text: found.text }));
    if (!found.exact) here.append(el("p", { class: "muted small-text", text: `(${found.key})` }));
    // The other settings of the same section, so what can go there is in sight.
    const section = Object.keys(help).filter((k) => k !== top && k.split(/[.[]/)[0] === top && k.split(".").length === 2);
    if (section.length) {
      here.append(el("h3", { text: `In ${top}` }), el("dl", { class: "help-list" },
        ...section.flatMap((k) => [el("dt", {}, el("code", { text: k })), el("dd", { text: help[k] })])));
    }
  }
  for (const row of document.querySelectorAll("#policy-sections dt")) row.classList.toggle("here", row.dataset.section === top);
}

async function renderPolicySections() {
  const help = await policyHelp();
  const tops = Object.keys(help).filter((k) => !k.includes(".") && !k.includes("[]"));
  clear($("#policy-sections")).append(...tops.flatMap((key) => [
    el("dt", { "data-section": key }, el("code", { text: key }), " ",
      el("span", { class: `chip ${policy.previewed.includes(key) ? "v-passed" : ""}`, text: policy.previewed.includes(key) ? "previewed" : "needs a new run" })),
    el("dd", { text: help[key] })]));
}

// An empty policy field starts from the policy of the last verify (else pack) run here.
async function suggestPolicy() {
  const field = $("#policy-open").elements.path;
  if (!TOKEN || field.value.trim()) return;
  try {
    const jobs = await api("GET", "/api/jobs");
    const used = jobs.find((job) => ["verify", "pack", "whatif"].includes(job.kind) && job.fields && job.fields.policy);
    if (used && !field.value.trim()) field.value = used.fields.policy;
  } catch (error) { /* left for the user */ }
}

function policyDirty() { return $("#policy-text").value !== policy.saved; }
function policyState() {
  $("#policy-state").textContent = policyDirty()
    ? "edited, not saved"
    : policy.path ? `as saved in ${policy.path}` : "";
}

$("#policy-open").addEventListener("submit", async (event) => {
  event.preventDefault();
  notice("");
  const where = event.target.elements.path.value.trim();
  let data;
  try { data = await api("POST", "/api/policy/read", { path: where }); }
  catch (error) { notice(error.message); return; }
  // A text area holds line feeds only: compare with what it holds, not the file's own endings.
  const text = data.text.replace(/\r\n?/g, "\n");
  $("#policy-text").value = text;
  policy.saved = text;
  policy.path = data.path;
  $("#policy-actions").elements.saveAs.value = data.saveAs;
  if (!$("#policy-actions").elements.source.value) {
    try {
      const jobs = await api("GET", "/api/jobs");
      const verified = jobs.find((job) => job.kind === "verify" && job.assessment && [0, 1, 3].includes(job.exit));
      if (verified) $("#policy-actions").elements.source.value = verified.assessment;
    } catch (error) { /* left for the user */ }
  }
  $("#policy-work").hidden = false;
  $("#policy-result").hidden = true;
  policyState();
  await renderPolicySections();
  showPolicyHelp();
});
for (const name of ["click", "keyup", "focus"]) $("#policy-text").addEventListener(name, () => { showPolicyHelp(); policyState(); });
$("#policy-text").addEventListener("input", policyState);

// Save the text if it changed (or was never saved under the Save-as name), then give the path.
async function savePolicy() {
  const target = $("#policy-actions").elements.saveAs.value.trim();
  if (!target) { notice("Give a file to save the policy as."); return null; }
  if (!policyDirty() && target === policy.path) return target;
  try {
    const saved = await api("POST", "/api/policy/save", { path: target, text: $("#policy-text").value });
    policy.saved = $("#policy-text").value;
    policy.path = saved.path;
    policyState();
    return saved.path;
  } catch (error) { notice(error.message); return null; }
}

const policyView = new JobView($("#policy-job"), async (job) => {
  if (job.kind !== "whatif" || job.exit !== 0) return;
  try { renderWhatIf(await api("GET", `/api/jobs/${encodeURIComponent(job.id)}/what-if`)); }
  catch (error) { notice(error.message); }
});
$("#policy-save").addEventListener("click", async () => { notice(""); if (await savePolicy()) notice(`Saved as ${policy.path}.`); });
$("#policy-check").addEventListener("click", async () => {
  notice("");
  const saved = await savePolicy();
  if (saved) { $("#policy-result").hidden = true; startJob("policycheck", { policy: saved }, policyView); }
});
$("#policy-actions").addEventListener("submit", async (event) => {
  event.preventDefault();
  notice("");
  const source = event.target.elements.source.value.trim();
  if (!source) { notice("Give the evidence to preview on: an assessment, or the folder that holds one."); markMissing(event.target, ["source"]); return; }
  const saved = await savePolicy();
  if (saved) { $("#policy-result").hidden = true; startJob("whatif", { policy: saved, source }, policyView); }
});

function renderWhatIf(data) {
  const box = clear($("#policy-result"));
  const order = ["block", "require-approval", "warn", "allow"];
  const row = (label, before, after) => el("tr", { class: before !== after ? "changed" : "" },
    el("td", { text: label }), el("td", { text: before }), el("td", { text: after }),
    el("td", { text: before === after ? "" : typeof before === "number" ? `${after - before > 0 ? "+" : ""}${(after - before).toLocaleString()}` : "changes" }));
  box.append(
    el("h2", { text: "What would change" }),
    el("p", { class: "muted", text: `${data.source} (${data.stage}), decided under ${data.policy} as of ${data.today}. A preview, not evidence: nothing was checked again or written.` }),
    el("div", { class: "table-wrap" }, el("table", { class: "grid whatif" },
      el("thead", {}, el("tr", {}, ["", "Before", "After", "Change"].map((h) => el("th", { text: h })))),
      el("tbody", {},
        row("Verdict", data.before.verdict.toUpperCase(), data.after.verdict.toUpperCase()),
        order.map((d) => row(d, data.before.dispositions[d] || 0, data.after.dispositions[d] || 0))))),
    el("p", { text: data.changed ? `${data.changed.toLocaleString()} finding(s) would be decided differently:` : "No finding would be decided differently." }));
  if (data.changes.length) {
    box.append(el("div", { class: "table-wrap" }, el("table", { class: "grid" },
      el("thead", {}, el("tr", {}, ["Findings", "Rule", "From", "To", "For example"].map((h) => el("th", { text: h })))),
      el("tbody", {}, data.changes.map((c) => el("tr", {},
        el("td", { text: c.count.toLocaleString() }), el("td", {}, el("code", { text: c.rule })),
        el("td", { class: `d-${c.from.split(" ")[0]}`, text: c.from }), el("td", { class: `d-${c.to.split(" ")[0]}`, text: c.to }),
        el("td", { class: "where", text: c.example })))))));
    if (data.moreChanges) box.append(el("p", { class: "muted", text: `... and ${data.moreChanges} more rule(s); the command line lists every one.` }));
  }
  const notes = [
    `Approvals: the ${data.approvalsCounted.toLocaleString()} the assessment counted are weighed against the new decisions.`,
    data.contentHashes ? null : "No analysis beside the assessment: waivers pinned to content do not apply here.",
    data.notPreviewed.length ? `This policy also sets ${data.notPreviewed.join(", ")}: changes there show only in a new verify.` : null,
  ].filter(Boolean);
  box.append(el("ul", { class: "muted" }, notes.map((n) => el("li", { text: n }))));
  box.hidden = false;
}

// --- keys -----------------------------------------------------------------------------------
const ROLE_DEFAULTS = {
  pack: { name: "pack", holder: "build-pipeline", help: "The low side signs each bundle with it; the high side pins its public key to trust those bundles." },
  approve: { name: "approver", holder: "", help: "A reviewer signs approvals with it; the high side's policy pins its public key with the approve role. One per person: approvals count distinct holders." },
  receipt: { name: "receipt", holder: "high-side", help: "The high side signs the receipt of each import with it, for the low side or an auditor to check." },
};
$("#keys-form").elements.role.addEventListener("change", (event) => {
  const form = $("#keys-form"), defaults = ROLE_DEFAULTS[event.target.value];
  form.elements.name.value = defaults.name;
  form.elements.holder.value = defaults.holder;
  $("#role-help").textContent = defaults.help;
});
const keysView = new JobView($("#keys-job"), showKey);
$("#keys-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const fields = formFields(event.target);
  if (fields.passphrase !== fields.passphrase2) { notice("The two passphrases differ."); return; }
  if (!fields.passphrase && !confirm("Without a passphrase, anyone who can read the key file can sign with it. Generate it anyway?")) return;
  delete fields.passphrase2;
  $("#keys-result").hidden = true;
  startJob("keygen", fields, keysView);
});

function showKey(job) {
  if (job.exit !== 0) return;
  const output = job.output || "";
  const keyId = (/key id: (\S+)/.exec(output) || [])[1] || "";
  const snippetAt = output.indexOf("trust:");
  const snippet = snippetAt >= 0 ? output.slice(snippetAt).trim() : "";
  const folder = (job.command[job.command.indexOf("-o") + 1] || "").replace(/\/$/, "");
  const name = job.command[job.command.indexOf("--name") + 1];
  const role = job.command[job.command.indexOf("--role") + 1];
  const privatePath = `${folder}/${name}.key`, publicPath = `${folder}/${name}.pub`;
  const copy = el("button", { type: "button", text: "Copy", onclick: async () => {
    try { await navigator.clipboard.writeText(snippet); copy.textContent = "Copied"; } catch (e) { copy.textContent = "Select and copy it"; }
  } });
  const use = role === "approve"
    ? el("button", { type: "button", class: "primary", text: "Use it to approve", onclick: () => { $("#approve-form").elements.key.value = privatePath; showTab("verify"); } })
    : role === "pack"
      ? el("button", { type: "button", class: "primary", text: "Use it to pack", onclick: () => { $("#pack-form").elements.key.value = privatePath; showTab("pack"); } })
      : el("button", { type: "button", class: "primary", text: "Use it for receipts", onclick: () => { $("#verify-form").elements.key.value = privatePath; showTab("verify"); } });
  clear($("#keys-result")).append(
    el("h2", { text: "Your key is ready" }),
    el("dl", { class: "kv" },
      el("dt", { text: "Key id" }), el("dd", { class: "mono", text: keyId }),
      el("dt", { text: "Private key" }), el("dd", { class: "mono", text: `${privatePath}  (keep it here, readable only by you)` }),
      el("dt", { text: "Public key" }), el("dd", { class: "mono", text: `${publicPath}  (give it to the other side)` })),
    el("h3", { text: "For the other side's policy" }),
    el("p", { class: "muted", text: "Give the public key file and these lines to whoever keeps the other side's policy; they go under trust: signers. The sha256 pins the exact file, so a swapped key is refused." }),
    el("pre", { class: "cmd", text: snippet }),
    el("div", { class: "actions" }, copy, use));
  $("#keys-result").hidden = false;
}

function markMissing(form, names) {
  for (const element of form.elements) element.classList.remove("missing");
  names.forEach((name, i) => {
    const element = form.elements[name];
    if (!element) return;
    element.classList.add("missing");
    if (i === 0) element.focus();
    element.addEventListener("input", () => element.classList.remove("missing"), { once: true });
  });
}

// --- pack -----------------------------------------------------------------------------------
const packView = new JobView($("#pack-job"));
$("#pack-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const fields = formFields(event.target);
  const missing = [["inputs", "What to deliver"], ["key", "Packing key"], ["out", "Bundle folder"]]
    .filter(([name]) => !String(fields[name] || "").trim());
  if (missing.length) {
    notice(`To pack, fill in: ${missing.map(([, label]) => label).join(", ")}. To check without packing, use Inspect only.`);
    markMissing(event.target, missing.map(([name]) => name));
    return;
  }
  if (!fields.policy.trim() && !confirm("No policy: the built-in defaults are used, and no scanner runs. Pack anyway?")) {
    markMissing(event.target, ["policy"]);
    return;
  }
  startJob("pack", fields, packView);
});
$("#inspect-only").addEventListener("click", () => {
  const fields = formFields($("#pack-form"));
  if (!fields.inputs.trim()) { notice("Say what to inspect: at least one folder or file."); markMissing($("#pack-form"), ["inputs"]); return; }
  if (!fields.policy.trim() && !confirm("No policy: the built-in defaults are used, and no scanner runs. Inspect anyway?")) {
    markMissing($("#pack-form"), ["policy"]);
    return;
  }
  startJob("inspect", { inputs: fields.inputs, policy: fields.policy }, packView);
});

// --- verify and approve ---------------------------------------------------------------------
let lastVerify = null;
const verifyView = new JobView($("#verify-job"), (job) => { lastVerify = job; loadDecisions(job); });
const approveView = new JobView($("#approve-job"));
$("#verify-form").addEventListener("submit", (event) => {
  event.preventDefault();
  $("#decide").hidden = true;
  startJob("verify", formFields(event.target), verifyView);
});
$("#verify-again").addEventListener("click", () => {
  if (!lastVerify) return;
  $("#decide").hidden = true;
  const fields = Object.assign({}, lastVerify.fields, { passphrase: $("#verify-form").elements.passphrase.value });
  startJob("verify", fields, verifyView);
});

async function loadDecisions(job) {
  if (!job.assessmentReady) return;
  let data;
  $("#decide-note").textContent = "Reading the findings to decide (a large assessment takes a minute)...";
  $("#decide").hidden = false;
  try { data = await api("POST", "/api/assessment/decide", { path: job.assessment }); }
  catch (error) { notice(error.message); return; }
  const findings = new Map(data.open.map((row) => [row.finding.id, row.finding]));
  const open = data.open.map((row) => row.decision);
  const final = data.final;
  const assessment = { summary: data.summary };
  const body = clear($("#decide-table tbody"));
  const rows = document.createDocumentFragment();
  for (const decision of open) {
    const finding = findings.get(decision.finding);
    if (!finding) continue;
    const about = await rule(finding.rule);
    const context = Object.entries(finding.attributes || {}).map(([k, v]) => el("span", { class: "chip", text: `${k}: ${v}` }));
    const assessed = finding.result === "not-assessed"
      ? el("div", { class: "d-require-approval", text: `Not assessed: ${finding.notAssessedReason || "the check could not run"}` })
      : null;
    rows.append(el("tr", {},
      el("td", {}, el("input", { type: "checkbox", value: finding.id, "aria-label": `select ${finding.id}` })),
      el("td", { class: `d-${decision.disposition}`, text: `${decision.disposition}${decision.approvalsRequired ? ` (${decision.approvalsRequired} needed)` : ""}` }),
      el("td", {},
        el("div", { text: finding.title || finding.rule }),
        el("div", { class: "muted small-text", text: `${finding.rule}, ${finding.severity}` }),
        assessed,
        about ? el("p", { class: "small-text", text: `What this means: ${about.rationale}` }) : null,
        about && about.remediation ? el("p", { class: "muted small-text", text: `What to do: ${about.remediation}` }) : null),
      el("td", { class: "where", text: subjectText(finding.subject) }),
      el("td", {}, context)));
  }
  body.append(rows);
  $("#decide-all").checked = false;
  countChosen();
  $("#decide-note").textContent =
    `${open.length} finding(s) a reviewer can decide` +
    (final ? `; ${final} refusal(s) that no approval can change (integrity or authenticity)` : "") +
    `. Verdict: ${assessment.summary.verdict}.`;
  $("#decide").hidden = open.length === 0 && final === 0;
  $("#approve-form").hidden = open.length === 0;
}

function decideBoxes() { return [...document.querySelectorAll("#decide-table tbody input[type=checkbox]")]; }
function countChosen() {
  const boxes = decideBoxes();
  const chosen = boxes.filter((box) => box.checked).length;
  $("#decide-count").textContent = chosen
    ? `${chosen} of ${boxes.length} finding(s) selected.`
    : "None selected. Tick the findings, or the box at the top of the list to select every one.";
}
$("#decide-all").addEventListener("change", (event) => {
  for (const box of decideBoxes()) box.checked = event.target.checked;
  countChosen();
});
$("#decide-table").addEventListener("change", (event) => {
  if (event.target.id !== "decide-all") countChosen();
});

$("#approve-form").addEventListener("submit", (event) => {
  event.preventDefault();
  if (!lastVerify) return;
  const chosen = [...document.querySelectorAll("#decide-table tbody input:checked")].map((box) => box.value);
  if (!chosen.length) { notice("Select the findings to approve."); return; }
  const fields = formFields(event.target);
  fields.findings = chosen;
  fields.bundle = lastVerify.fields.bundle;
  fields.assessment = lastVerify.assessment;
  startJob("approve", fields, approveView);
});

// --- evidence -------------------------------------------------------------------------------
const evidence = { head: null, path: null, total: 0, shown: 200, selected: null, asked: 0 };

async function openEvidence(jobId) {
  showTab("evidence");
  $("#f-count").textContent = "Reading the evidence (a large assessment takes a minute)...";
  try {
    const data = await api("GET", `/api/jobs/${encodeURIComponent(jobId)}/assessment`);
    $("#evidence-form").elements.path.value = data.path;
    renderEvidence(data);
  } catch (error) { notice(error.message); }
}
$("#evidence-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  notice("");
  try { renderEvidence(await api("POST", "/api/assessment", { path: event.target.elements.path.value })); }
  catch (error) { notice(error.message); }
});

function card(number, label, cls) {
  return el("div", { class: "card" }, el("div", { class: `n ${cls || ""}`, text: number }), el("div", { class: "l", text: label }));
}

function renderEvidence(data) {
  const a = data.head;
  evidence.head = a;
  evidence.path = data.path;
  evidence.total = data.total;
  evidence.selected = null;
  const s = a.summary;
  clear($("#ev-head")).append(
    card(s.verdict.toUpperCase(), `verdict (${a.stage})`, `v-${s.verdict}`),
    card(s.dispositions.block, "block", "d-block"),
    card(s.dispositions["require-approval"], "need approval", "d-require-approval"),
    card(s.dispositions.warn, "warn", "d-warn"),
    card(s.dispositions.allow, "allowed", "d-allow"),
    card(s.results["not-assessed"], "not assessed"),
    card(s.results.error, "errors"),
    el("div", { class: "card" }, el("div", { class: "l", text: "file" }), el("div", { class: "mono", text: data.path })),
    el("div", { class: "card" }, el("div", { class: "l", text: "tool" }), el("div", { text: `${a.tool.name} ${a.tool.version}` }),
      el("div", { class: "l", text: `${a.startedAt} to ${a.finishedAt}` })));

  clear($("#ev-plugins tbody")).append(...(a.plugins.length ? a.plugins.map((p) => el("tr", {},
    el("td", { text: p.name }), el("td", { text: p.present ? "yes" : "no" }), el("td", { text: p.version || "" }),
    el("td", { text: p.dataVersion || "" }), el("td", { text: p.dataAgeSeconds !== undefined && p.dataAgeSeconds !== null ? duration(p.dataAgeSeconds) : "" }),
    el("td", { text: p.pinned === false ? "no" : p.present ? "yes" : "" }), el("td", { class: "muted", text: p.reason || "" })))
    : [el("tr", {}, el("td", { colspan: "7", class: "muted", text: "No plugin was configured." }))]));

  const rules = data.rules;
  const ruleSelect = clear($("#f-rule"));
  ruleSelect.append(el("option", { value: "", text: "every rule" }), ...rules.map((r) => el("option", { value: r, text: r })));

  const controls = new Map();
  for (const entry of a.coverage || []) {
    for (const control of entry.controls || []) {
      const row = controls.get(control) || { rules: 0, passed: 0, failed: 0, notAssessed: 0, errors: 0 };
      row.rules += 1; row.passed += entry.passed || 0; row.failed += entry.failed || 0;
      row.notAssessed += entry.notAssessed || 0; row.errors += entry.errors || 0;
      controls.set(control, row);
    }
  }
  clear($("#ev-controls tbody")).append(...[...controls.entries()].sort(([x], [y]) => x.localeCompare(y, undefined, { numeric: true })).map(([control, r]) =>
    el("tr", {}, el("td", { text: control }), el("td", { text: r.rules }), el("td", { text: r.passed }),
      el("td", { class: r.failed ? "d-block" : "", text: r.failed }), el("td", { text: r.notAssessed }), el("td", { text: r.errors }))));

  $("#ev-report-state").textContent = REPORT_NOTE;
  $("#evidence").hidden = false;
  evidence.shown = 200;
  renderFindings();
}

// The server filters and orders the findings (block first, then by severity and rule); the
// page shows the first ones and asks for more. A slower answer never replaces a newer one.
async function renderFindings() {
  const asked = ++evidence.asked;
  const query = {
    path: evidence.path, offset: 0, limit: evidence.shown,
    text: $("#f-text").value.trim(), disposition: $("#f-disposition").value, result: $("#f-result").value,
    severity: $("#f-severity").value, rule: $("#f-rule").value,
  };
  let page;
  try { page = await api("POST", "/api/assessment/findings", query); }
  catch (error) { notice(error.message); return; }
  if (asked !== evidence.asked) return;
  const showing = page.matched > page.rows.length ? `; showing the first ${page.rows.length}` +
    (evidence.shown >= 2000 ? ": filter or search to reach the others" : "") : "";
  $("#f-count").textContent = `${page.matched} of ${page.total} findings${showing} (passes are counted under coverage)`;
  const body = clear($("#ev-findings tbody"));
  const rows = document.createDocumentFragment();
  for (const { finding, decision } of page.rows) {
    const label = finding.result === "fail" ? decision.disposition : `${decision.disposition || ""} (${finding.result})`;
    rows.append(el("tr", { class: evidence.selected === finding.id ? "selected" : "", onclick: () => showFinding(finding.id) },
      el("td", { class: `d-${decision.disposition}`, text: label }),
      el("td", { text: finding.severity }),
      el("td", { text: finding.rule }),
      el("td", { class: "where", text: subjectText(finding.subject) }),
      el("td", { text: finding.title || "" })));
  }
  body.append(rows);
  $("#ev-more").hidden = page.matched <= page.rows.length || evidence.shown >= 2000;
}
let typing = null;
for (const id of ["#f-text", "#f-disposition", "#f-result", "#f-severity", "#f-rule"]) {
  $(id).addEventListener("input", () => {
    evidence.shown = 200;
    clearTimeout(typing);
    typing = setTimeout(renderFindings, id === "#f-text" ? 400 : 0);
  });
}
$("#ev-more").addEventListener("click", () => { evidence.shown = Math.min(evidence.shown + 500, 2000); renderFindings(); });

async function showFinding(id) {
  evidence.selected = id;
  let entry;
  try { entry = await api("POST", "/api/assessment/finding", { path: evidence.path, id }); }
  catch (error) { notice(error.message); return; }
  const { finding, decision } = entry;
  const about = await rule(finding.rule);
  const kv = (pairs) => el("dl", { class: "kv" }, pairs.filter(([, v]) => v !== undefined && v !== null && v !== "").flatMap(([k, v]) => [el("dt", { text: k }), el("dd", { text: v })]));
  const panel = clear($("#ev-detail"));
  panel.append(...[ // DOM append prints a null as the text "null": the absent parts are dropped
    el("h3", { text: finding.title || finding.rule }),
    finding.result === "not-assessed" ? el("p", { class: "d-require-approval", text: `Not assessed: the check could not run here. ${finding.notAssessedReason || ""}` }) : null,
    about ? el("div", { class: "explain" },
      el("h4", { text: "What this means" }), el("p", { text: about.rationale }),
      about.remediation ? el("h4", { text: "What to do" }) : null, about.remediation ? el("p", { text: about.remediation }) : null) : null,
    kv([
      ["Finding", finding.id], ["Rule", `${finding.rule} (v${finding.ruleVersion})`], ["Result", finding.result],
      ["Severity", finding.severity], ["Where", subjectText(finding.subject)],
      ["Decision", decision.disposition], ["Decided by", decision.matched], ["Final", decision.final ? "yes: no policy or approval can change it" : "no"],
      ["Approvals needed", decision.approvalsRequired || ""], ["Controls", (finding.controls || []).join(", ")],
      ["Tool", finding.tool ? `${finding.tool.name} ${finding.tool.version}` : ""],
      ["Error", finding.error],
    ]),
    Object.keys(finding.attributes || {}).length ? el("div", {}, el("h4", { text: "Attributes" }), kv(Object.entries(finding.attributes).map(([k, v]) => [k, String(v)]))) : null,
    finding.detail && Object.keys(finding.detail).length ? el("div", {}, el("h4", { text: "Detail" }), el("pre", { text: JSON.stringify(finding.detail, null, 2) })) : null,
  ].filter(Boolean));
  panel.hidden = false;
  $(".split").classList.add("open");
  renderFindings();
}

// What the page says beside the report button when nothing is rendering (from the page itself).
const REPORT_NOTE = $("#ev-report-state").textContent;
$("#ev-report").addEventListener("click", async () => {
  if (!evidence.path) return;
  const source = evidence.path.replace(/[\\/][^\\/]*$/, "");
  $("#ev-report-state").textContent = "Rendering the report: a few minutes for a large assessment; it downloads when done.";
  try {
    const job = await api("POST", "/api/jobs", { kind: "report", fields: { source } });
    const wait = async () => {
      const state = await api("GET", `/api/jobs/${encodeURIComponent(job.id)}`);
      if (state.status === "running") { setTimeout(wait, 1000); return; }
      if (state.exit === 0) {
        $("#ev-report-state").textContent = REPORT_NOTE;
        downloadReport(job.id);
      } else {
        $("#ev-report-state").textContent = `the report command failed (exit ${state.exit}); see the Jobs tab`;
      }
    };
    wait();
  } catch (error) { $("#ev-report-state").textContent = error.message; }
});

async function downloadReport(jobId) {
  const response = await fetch(`/api/jobs/${encodeURIComponent(jobId)}/report`, { headers: { "X-Session-Token": TOKEN || "" } });
  if (!response.ok) { notice("The report is not available."); return; }
  const blob = await response.blob();
  const link = el("a", { href: URL.createObjectURL(new Blob([blob], { type: "application/octet-stream" })), download: `report-${jobId}.html` });
  document.body.append(link);
  link.click();
  link.remove();
}

// --- jobs -----------------------------------------------------------------------------------
const jobsView = new JobView($("#jobs-job"));
async function refreshJobs() {
  let jobs;
  try { jobs = await api("GET", "/api/jobs"); } catch (error) { notice(error.message); return; }
  clear($("#jobs-table tbody")).append(...jobs.map((job) => el("tr", { onclick: () => jobsView.show(job.id) },
    el("td", { text: when(job.started) }), el("td", { text: KIND_NAMES[job.kind] || job.kind }),
    el("td", { class: `s-${job.status}`, text: job.status }), el("td", { text: job.exit ?? "" }),
    el("td", { class: "where", text: commandText(job.command) }))));
}

// A command as one line, with a long run of one repeated option (an approval's
// "-f <finding>" for each of thousands of findings) shown as its first few and a count.
// The full command stays in the job record.
function commandText(command, keep = 3) {
  const out = [];
  for (let i = 0; i < command.length;) {
    const flag = command[i];
    let j = i;
    while (flag.startsWith("-") && command[j] === flag && j + 1 < command.length) j += 2;
    const pairs = (j - i) / 2;
    if (pairs > keep + 1) {
      out.push(...command.slice(i, i + keep * 2), `... and ${(pairs - keep).toLocaleString()} more ${flag} (${pairs.toLocaleString()} in all)`);
      i = j;
    } else {
      out.push(flag);
      i += 1;
    }
  }
  return out.join(" ");
}

// --- start ----------------------------------------------------------------------------------
for (const tab of document.querySelectorAll(".tab")) tab.addEventListener("click", () => showTab(tab.dataset.tab));
addBrowseButtons();
showTab("pack");
showGuide(!recall("ss104-guide-hidden"));
if (!TOKEN) {
  notice("No session token: open the address superscrubber104-ui printed when it started.");
} else {
  api("GET", "/api/info").then((info) => {
    INFO = info;
    $("#version").textContent = info.version;
    const out = $("#keys-form").elements.out;
    if (!out.value) out.value = `${info.home}/keys`;
  }).catch((error) => notice(error.message));
}
