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

// --- tabs -----------------------------------------------------------------------------------
function showTab(name) {
  for (const tab of document.querySelectorAll(".tab")) {
    tab.setAttribute("aria-selected", tab.dataset.tab === name ? "true" : "false");
  }
  for (const panel of document.querySelectorAll(".panel")) {
    panel.hidden = panel.id !== `tab-${name}`;
  }
  if (name === "jobs") refreshJobs();
}

// --- a job, live ----------------------------------------------------------------------------
const PHASES = ["read", "analyse", "units", "scanners", "checks", "assess"];
const PHASE_NAMES = { read: "Read and hash", analyse: "Analyse", units: "Units", scanners: "Scanners", checks: "Checks", assess: "Decide" };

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
    } else if (this.onDone) {
      this.onDone(this.job);
    }
  }

  render(job) {
    const p = job.progress || {};
    const running = job.status === "running";
    const elapsed = (job.ended || Date.now() / 1000) - job.started;
    const done = p.done || {};
    const head = el("div", { class: "job-head" },
      el("span", { class: "title", text: `${job.kind} ${job.id}` }),
      el("span", { class: `chip s-${job.status}`, text: job.status }),
      el("span", { class: "muted", text: `${duration(elapsed)} ${running ? "so far" : ""}` }),
      done.verdict ? el("span", { class: `chip v-${done.verdict}`, text: done.verdict.toUpperCase() }) : null,
      job.exit !== null && job.exit !== undefined ? el("span", { class: "muted", text: `exit ${job.exit}` }) : null,
      running ? el("button", { type: "button", text: "Cancel", onclick: () => this.cancel(job.id) }) : null,
      job.assessmentReady ? el("button", { type: "button", text: "Open the evidence", onclick: () => openEvidence(job.id) }) : null,
      job.report && !running ? el("a", { href: "#", text: "Download the report", onclick: (e) => { e.preventDefault(); downloadReport(job.id); } }) : null,
    );
    const parts = [head, el("pre", { class: "cmd", text: job.command.join(" ") })];

    if (p.phases && p.phases.length) {
      const seen = new Set(p.phases);
      parts.push(el("div", { class: "steps" }, PHASES.map((name) => el("span", {
        class: `step ${name === p.phase && running ? "now" : seen.has(name) ? "past" : ""}`,
        text: PHASE_NAMES[name],
      }))));
    }
    if (p.total) {
      const index = p.file && p.file.phase === "analyse" ? p.file.index : (seen(p, "analyse") ? p.total : 0);
      const share = p.bytes ? Math.min(1, p.bytesDone / p.bytes) : index / p.total;
      parts.push(el("div", {},
        el("div", { class: "muted", text: `Analysed ${index} of ${p.total} files, ${bytes(p.bytesDone)} of ${bytes(p.bytes)}` }),
        el("div", { class: "bar" }, el("div", { style: { width: `${(share * 100).toFixed(1)}%` } }))));
    } else if (p.read) {
      parts.push(el("div", { class: "muted", text: `Read ${p.read} files` }));
    }
    if (p.file && running && p.phase !== "scanners") {
      parts.push(el("div", { class: "mono muted", text: `${p.file.phase}: ${p.file.path} (${bytes(p.file.size)})` }));
    }
    if (p.scanners && p.scanners.length) {
      const rows = p.scanners.filter((s) => s.state !== "not-configured").map((s) => {
        const time = s.state === "running" ? duration((p.elapsed || 0) - (s.started || 0)) : s.took !== undefined ? duration(s.took) : "";
        return el("tr", {},
          el("td", { text: s.name }),
          el("td", { class: `s-${s.state}`, text: s.state }),
          el("td", { text: time }),
          el("td", { class: "muted", text: s.reason || (p.step && p.step.scanner === s.name && s.state === "running" ? `folder ${p.step.index} of ${p.step.total}: ${p.step.label}` : "") }));
      });
      const off = p.scanners.filter((s) => s.state === "not-configured").map((s) => s.name);
      parts.push(el("div", {},
        rows.length ? el("table", { class: "grid" }, el("thead", {}, el("tr", {}, ["Scanner", "State", "Time", ""].map((h) => el("th", { text: h })))), el("tbody", {}, rows)) : null,
        off.length ? el("div", { class: "muted", text: `Not configured: ${off.join(", ")}` }) : null));
    }
    if (p.failed) parts.push(el("div", { class: "d-block", text: `Failed: ${p.failed}` }));
    parts.push(el("details", { open: !running && job.output ? true : null },
      el("summary", { text: "Output" }), el("pre", { class: "out", text: job.output || "" })));
    clear(this.container).append(...parts);
  }

  async cancel(jobId) {
    try { await api("POST", `/api/jobs/${encodeURIComponent(jobId)}/cancel`, {}); }
    catch (error) { notice(error.message); }
  }
}
function seen(progress, phase) { return (progress.phases || []).includes(phase); }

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

// --- pack -----------------------------------------------------------------------------------
const packView = new JobView($("#pack-job"));
$("#pack-form").addEventListener("submit", (event) => {
  event.preventDefault();
  startJob("pack", formFields(event.target), packView);
});
$("#inspect-only").addEventListener("click", () => {
  const fields = formFields($("#pack-form"));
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
  try { data = await api("GET", `/api/jobs/${encodeURIComponent(job.id)}/assessment`); }
  catch (error) { notice(error.message); return; }
  const assessment = data.assessment;
  const findings = new Map(assessment.findings.map((f) => [f.id, f]));
  const open = assessment.decisions.filter((d) => !d.final && (d.disposition === "block" || d.disposition === "require-approval"));
  const final = assessment.decisions.filter((d) => d.final && d.disposition === "block").length;
  const body = clear($("#decide-table tbody"));
  for (const decision of open) {
    const finding = findings.get(decision.finding);
    if (!finding) continue;
    const context = Object.entries(finding.attributes || {}).map(([k, v]) => el("span", { class: "chip", text: `${k}: ${v}` }));
    body.append(el("tr", {},
      el("td", {}, el("input", { type: "checkbox", value: finding.id, "aria-label": `select ${finding.id}` })),
      el("td", { class: `d-${decision.disposition}`, text: `${decision.disposition}${decision.approvalsRequired ? ` (${decision.approvalsRequired} needed)` : ""}` }),
      el("td", { text: finding.severity }),
      el("td", {}, el("div", { text: finding.rule }), el("div", { class: "muted", text: finding.title || "" })),
      el("td", { class: "where", text: subjectText(finding.subject) }),
      el("td", {}, context)));
  }
  $("#decide-note").textContent =
    `${open.length} finding(s) a reviewer can decide` +
    (final ? `; ${final} refusal(s) that no approval can change (integrity or authenticity)` : "") +
    `. Verdict: ${assessment.summary.verdict}.`;
  $("#decide").hidden = open.length === 0 && final === 0;
  $("#approve-form").hidden = open.length === 0;
}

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
const evidence = { assessment: null, path: null, rows: [], shown: 200, selected: null };

async function openEvidence(jobId) {
  showTab("evidence");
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
  const a = data.assessment;
  evidence.assessment = a;
  evidence.path = data.path;
  evidence.selected = null;
  const decisions = new Map(a.decisions.map((d) => [d.finding, d]));
  evidence.rows = a.findings.map((f) => ({ finding: f, decision: decisions.get(f.id) || {} }));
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

  const rules = [...new Set(a.findings.map((f) => f.rule))].sort();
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

  $("#ev-report-state").textContent = "";
  $("#evidence").hidden = false;
  evidence.shown = 200;
  renderFindings();
}

const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
const DISPOSITION_ORDER = { block: 0, "require-approval": 1, warn: 2, allow: 3 };

function filteredRows() {
  const text = $("#f-text").value.trim().toLowerCase();
  const disposition = $("#f-disposition").value, result = $("#f-result").value;
  const severity = $("#f-severity").value, rule = $("#f-rule").value;
  return evidence.rows.filter(({ finding, decision }) => {
    if (disposition && decision.disposition !== disposition) return false;
    if (result && finding.result !== result) return false;
    if (severity && finding.severity !== severity) return false;
    if (rule && finding.rule !== rule) return false;
    if (text) {
      const hay = [finding.rule, finding.title, subjectText(finding.subject), JSON.stringify(finding.attributes || {}), finding.notAssessedReason || ""].join(" ").toLowerCase();
      if (!hay.includes(text)) return false;
    }
    return true;
  }).sort((x, y) =>
    (DISPOSITION_ORDER[x.decision.disposition] ?? 9) - (DISPOSITION_ORDER[y.decision.disposition] ?? 9) ||
    (SEVERITY_ORDER[x.finding.severity] ?? 9) - (SEVERITY_ORDER[y.finding.severity] ?? 9) ||
    x.finding.rule.localeCompare(y.finding.rule));
}

function renderFindings() {
  const rows = filteredRows();
  $("#f-count").textContent = `${rows.length} of ${evidence.rows.length} findings (passes are counted under coverage)`;
  const body = clear($("#ev-findings tbody"));
  for (const { finding, decision } of rows.slice(0, evidence.shown)) {
    const label = finding.result === "fail" ? decision.disposition : `${decision.disposition || ""} (${finding.result})`;
    const row = el("tr", { class: evidence.selected === finding.id ? "selected" : "", onclick: () => showFinding(finding.id) },
      el("td", { class: `d-${decision.disposition}`, text: label }),
      el("td", { text: finding.severity }),
      el("td", { text: finding.rule }),
      el("td", { class: "where", text: subjectText(finding.subject) }),
      el("td", { text: finding.title || "" }));
    body.append(row);
  }
  $("#ev-more").hidden = rows.length <= evidence.shown;
}
for (const id of ["#f-text", "#f-disposition", "#f-result", "#f-severity", "#f-rule"]) {
  $(id).addEventListener("input", () => { evidence.shown = 200; renderFindings(); });
}
$("#ev-more").addEventListener("click", () => { evidence.shown += 500; renderFindings(); });

function showFinding(id) {
  evidence.selected = id;
  const entry = evidence.rows.find((r) => r.finding.id === id);
  if (!entry) return;
  const { finding, decision } = entry;
  const kv = (pairs) => el("dl", { class: "kv" }, pairs.filter(([, v]) => v !== undefined && v !== null && v !== "").flatMap(([k, v]) => [el("dt", { text: k }), el("dd", { text: v })]));
  const panel = clear($("#ev-detail"));
  panel.append(
    el("h3", { text: finding.title || finding.rule }),
    kv([
      ["Finding", finding.id], ["Rule", `${finding.rule} (v${finding.ruleVersion})`], ["Result", finding.result],
      ["Severity", finding.severity], ["Where", subjectText(finding.subject)],
      ["Decision", decision.disposition], ["Decided by", decision.matched], ["Final", decision.final ? "yes: no policy or approval can change it" : "no"],
      ["Approvals needed", decision.approvalsRequired || ""], ["Controls", (finding.controls || []).join(", ")],
      ["Tool", finding.tool ? `${finding.tool.name} ${finding.tool.version}` : ""],
      ["Not assessed because", finding.notAssessedReason], ["Error", finding.error],
    ]),
    Object.keys(finding.attributes || {}).length ? el("div", {}, el("h3", { text: "Attributes" }), kv(Object.entries(finding.attributes).map(([k, v]) => [k, String(v)]))) : null,
    finding.detail && Object.keys(finding.detail).length ? el("div", {}, el("h3", { text: "Detail" }), el("pre", { text: JSON.stringify(finding.detail, null, 2) })) : null,
  );
  panel.hidden = false;
  $(".split").classList.add("open");
  renderFindings();
}

$("#ev-report").addEventListener("click", async () => {
  if (!evidence.path) return;
  const source = evidence.path.replace(/[\\/][^\\/]*$/, "");
  $("#ev-report-state").textContent = "rendering...";
  try {
    const job = await api("POST", "/api/jobs", { kind: "report", fields: { source } });
    const wait = async () => {
      const state = await api("GET", `/api/jobs/${encodeURIComponent(job.id)}`);
      if (state.status === "running") { setTimeout(wait, 1000); return; }
      if (state.exit === 0) {
        $("#ev-report-state").textContent = "";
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
    el("td", { text: when(job.started) }), el("td", { text: job.kind }),
    el("td", { class: `s-${job.status}`, text: job.status }), el("td", { text: job.exit ?? "" }),
    el("td", { class: "where", text: job.command.join(" ") }))));
}

// --- start ----------------------------------------------------------------------------------
for (const tab of document.querySelectorAll(".tab")) tab.addEventListener("click", () => showTab(tab.dataset.tab));
showTab("pack");
if (!TOKEN) {
  notice("No session token: open the address superscrubber104-ui printed when it started.");
} else {
  api("GET", "/api/info").then((info) => { $("#version").textContent = info.version; }).catch((error) => notice(error.message));
}
