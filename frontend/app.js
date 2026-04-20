// Stegoscope — vanilla JS frontend (light theme).
// Author: Nawal Ebnetaib Mohammed (COMP1682).
//
// All dynamic content rendered via createElement + textContent.
// Zero innerHTML. Zero XSS surface.

const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => Array.from(document.querySelectorAll(sel));

const state = {
  lastReport: null,
};

// ------------------------------------------------------------------- DOM utils

function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") node.className = v;
    else if (k === "text") node.textContent = v;
    else if (k.startsWith("data-")) node.setAttribute(k, v);
    else node[k] = v;
  }
  for (const c of children) {
    if (c == null) continue;
    node.appendChild(typeof c === "string" ? document.createTextNode(c) : c);
  }
  return node;
}

function clear(node) {
  while (node.firstChild) node.removeChild(node.firstChild);
}

// --------------------------------------------------------------------- Health

async function checkHealth() {
  const dot = $("#health-dot");
  const text = $("#health-text");
  try {
    const r = await fetch("/api/health");
    const body = await r.json();
    if (r.ok && body.status === "ok") {
      dot.className = "inline-block w-2 h-2 rounded-full bg-emerald-500 align-middle";
      text.textContent = `api ok · v${body.version}`;
    } else {
      dot.className = "inline-block w-2 h-2 rounded-full bg-rose-500 align-middle";
      text.textContent = "api error";
    }
  } catch (err) {
    dot.className = "inline-block w-2 h-2 rounded-full bg-rose-500 align-middle";
    text.textContent = "offline";
  }
}

// --------------------------------------------------------------------- Upload

const dropzone = $("#dropzone");
const fileInput = $("#file-input");

dropzone.addEventListener("click", () => fileInput.click());
fileInput.addEventListener("change", (e) => {
  if (e.target.files.length > 0) handleFile(e.target.files[0]);
});

["dragenter", "dragover"].forEach((ev) =>
  dropzone.addEventListener(ev, (e) => {
    e.preventDefault();
    dropzone.classList.add("dragover");
  })
);
["dragleave", "drop"].forEach((ev) =>
  dropzone.addEventListener(ev, (e) => {
    e.preventDefault();
    dropzone.classList.remove("dragover");
  })
);
dropzone.addEventListener("drop", (e) => {
  if (e.dataTransfer.files.length > 0) handleFile(e.dataTransfer.files[0]);
});

async function handleFile(file) {
  setStatus(`Scanning ${file.name} (${formatBytes(file.size)})…`);
  try {
    const form = new FormData();
    form.append("file", file);
    const t0 = performance.now();
    const r = await fetch("/api/scan/combined", { method: "POST", body: form });
    const elapsed = (performance.now() - t0).toFixed(0);
    if (!r.ok) {
      const detail = await r.text();
      setStatus(`Scan failed (${r.status}): ${detail}`);
      return;
    }
    const report = await r.json();
    state.lastReport = report;
    renderReport(report);
    setStatus(`Scanned ${file.name} in ${elapsed} ms — ${report.summary}`);
  } catch (err) {
    setStatus(`Scan failed: ${err.message}`);
  }
}

// -------------------------------------------------------------------- Render

function renderReport(report) {
  $("#results-section").classList.remove("hidden");

  const header = $("#report-header");
  clear(header);

  const row = (label, value, extraCls = "") =>
    el("div", {}, [
      el("span", { class: "text-slate-400", text: `${label}: ` }),
      el("code", { class: `text-slate-700 ${extraCls}`, text: value ?? "?" }),
    ]);

  header.appendChild(row("filename", report.filename));
  header.appendChild(row("magic type", report.magic_type));
  const shaDiv = el("div", { class: "md:col-span-2" }, [
    el("span", { class: "text-slate-400", text: "sha-256: " }),
    el("code", { class: "text-xs text-slate-600", text: report.sha256 }),
  ]);
  header.appendChild(shaDiv);

  const typeBadge = el(
    "div",
    { class: report.type_match ? "text-emerald-600" : "text-rose-600" },
    [report.type_match ? "✓ matches extension" : "✗ extension mismatch"]
  );
  header.appendChild(typeBadge);
  header.appendChild(el("div", { class: "text-slate-500", text: report.summary }));

  renderTab(currentTab);
}

let currentTab = "combined";
$$(".tab-btn").forEach((btn) => {
  if (btn.disabled) return;
  btn.addEventListener("click", () => {
    currentTab = btn.dataset.tab;
    $$(".tab-btn").forEach((b) => {
      const active = b === btn;
      b.classList.toggle("border-blue-500", active);
      b.classList.toggle("text-slate-900", active);
      b.classList.toggle("border-transparent", !active);
      b.classList.toggle("text-slate-500", !active);
    });
    renderTab(currentTab);
  });
});

function renderTab(tab) {
  const list = $("#findings-list");
  clear(list);
  if (!state.lastReport) return;
  let findings = state.lastReport.findings;
  if (tab !== "combined") {
    findings = findings.filter((f) => f.pipeline === tab);
  }
  if (findings.length === 0) {
    list.appendChild(
      el("div", { class: "text-slate-400 text-sm py-4", text: "No findings in this tab." })
    );
    return;
  }
  for (const f of findings) {
    list.appendChild(renderFinding(f));
  }
}

function renderFinding(f) {
  const sevClass = `severity-${f.severity}`;
  const card = el("div", {
    class: `finding-card bg-white border border-slate-200 border-l-4 ${sevClass} rounded-lg px-4 py-3 shadow-sm`,
  });

  const details = el("details");
  const summary = el("summary", { class: "flex items-start gap-3" });

  const sevEmoji = { info: "ℹ", warning: "⚠", critical: "✖" }[f.severity] || "•";
  summary.appendChild(el("span", { class: "text-lg", text: sevEmoji }));

  const body = el("div", { class: "flex-1 min-w-0" });
  const titleLine = el("div", { class: `text-sm font-semibold ${sevClass}` });
  titleLine.appendChild(document.createTextNode(f.signal));
  titleLine.appendChild(
    el("span", { class: "text-xs text-slate-400 ml-2", text: `[${f.pipeline}]` })
  );
  if (f.location) {
    titleLine.appendChild(
      el("span", { class: "text-xs text-slate-400 ml-2", text: `@ ${f.location}` })
    );
  }
  body.appendChild(titleLine);
  body.appendChild(el("div", { class: "text-sm text-slate-600 mt-1", text: f.rationale }));
  body.appendChild(el("div", { class: "text-xs text-slate-400 mt-1", text: `Ref: ${f.reference}` }));
  summary.appendChild(body);
  details.appendChild(summary);

  const pre = el("pre", {
    class: "mt-3 text-xs bg-slate-50 border border-slate-200 rounded p-3 overflow-x-auto text-slate-700",
    text: JSON.stringify(f.evidence, null, 2),
  });
  details.appendChild(pre);

  card.appendChild(details);
  return card;
}

// -------------------------------------------------------------------- Export

$$(".export-btn").forEach((btn) => {
  if (btn.disabled) return;
  btn.addEventListener("click", () => {
    if (!state.lastReport) return;
    const fmt = btn.dataset.export;
    if (fmt === "json") downloadJson(state.lastReport);
    else if (fmt === "csv") downloadCsv(state.lastReport);
    else if (fmt === "pdf") downloadPdf(state.lastReport);
  });
});

function downloadJson(report) {
  const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" });
  downloadBlob(blob, `${report.filename}.report.json`);
}

function downloadCsv(report) {
  const header = ["pipeline", "signal", "severity", "location", "rationale", "reference", "evidence_json"];
  const rows = [header.join(",")];
  for (const f of report.findings) {
    const row = [
      f.pipeline,
      f.signal,
      f.severity,
      f.location || "",
      f.rationale,
      f.reference,
      JSON.stringify(f.evidence),
    ].map(csvEscape);
    rows.push(row.join(","));
  }
  const blob = new Blob([rows.join("\n")], { type: "text/csv" });
  downloadBlob(blob, `${report.filename}.report.csv`);
}

async function downloadPdf(report) {
  try {
    const r = await fetch(`/api/report/${report.sha256}/export?format=pdf`);
    if (!r.ok) { setStatus(`PDF export failed (${r.status})`); return; }
    const blob = await r.blob();
    downloadBlob(blob, `${report.filename}.report.pdf`);
  } catch (err) {
    setStatus(`PDF export failed: ${err.message}`);
  }
}

function csvEscape(v) {
  const s = String(v);
  if (s.includes('"') || s.includes(",") || s.includes("\n")) {
    return '"' + s.replace(/"/g, '""') + '"';
  }
  return s;
}

function downloadBlob(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

// --------------------------------------------------------------------- Utils

function setStatus(msg) {
  $("#status").textContent = msg;
}

function formatBytes(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(2)} MB`;
}

// --------------------------------------------------------------------- Init

checkHealth();
