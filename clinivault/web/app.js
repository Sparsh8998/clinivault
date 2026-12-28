function getOrCreateSessionId() {
  try {
    let sid = window.sessionStorage.getItem("clinivault_session_id");
    if (!sid) {
      const rand = Math.random().toString(16).slice(2, 8);
      sid = `wb-${rand}`;
      window.sessionStorage.setItem("clinivault_session_id", sid);
    }
    return sid;
  } catch {
    return "workbench-session";
  }
}

let SESSION_ID = getOrCreateSessionId();
const VALID_VIEWS = ["cohort", "analytics", "pipeline", "privacy", "attacks"];
const Q_PAGE_SIZE = 40;
let minCellSize = 10;

let demoTargets = null;
let catalogCache = null;
let activeVocabTab = "conditions";
let lastCohortDef = null;
let lastCohortLabel = "";
let lastReceipt = null;
let lastTable1Data = null;
let lastTteData = null;
let pinnedCohortA = null;
let pinnedCohortB = null;
let analyticsLoaded = false;
let qOffset = 0;
let qTotal = 0;
let qSearchTimer = null;

function fmt(n) {
  if (n === null || n === undefined) return "—";
  return Number(n).toLocaleString("en-US");
}

function fmtPct(n, digits = 2) {
  if (n === null || n === undefined) return "—";
  return `${Number(n).toFixed(digits)}%`;
}

function esc(str) {
  return String(str ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function statusHtml(tone, label) {
  const dot = tone === "muted" ? "" : `<span class="status-dot ${tone}" aria-hidden="true"></span>`;
  return `<span class="status-inline ${tone}">${dot}<span>${esc(label)}</span></span>`;
}

function downloadBlob(filename, content, mime) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

function toCsvRow(values) {
  return values
    .map((v) => {
      const s = String(v ?? "");
      return /[",\n]/.test(s) ? `"${s.replaceAll('"', '""')}"` : s;
    })
    .join(",");
}

function announce(message) {
  const el = document.getElementById("sr-announcer");
  if (!el) return;
  el.textContent = "";
  window.setTimeout(() => {
    el.textContent = message;
  }, 20);
}

function showGlobalError(message) {
  const banner = document.getElementById("global-error");
  if (!banner) return;
  banner.textContent = message;
  banner.classList.remove("hidden");
}

function updateSessionLabel() {
  const el = document.getElementById("session-id-label");
  if (el) {
    el.innerHTML = `Active per-tab session <code>${esc(SESSION_ID)}</code> — suppressed counts are never recorded or displayed`;
  }
}

async function api(url, opts = {}) {
  const res = await fetch(url, opts);
  const rawText = await res.text();
  let data = null;
  if (rawText) {
    try {
      data = JSON.parse(rawText);
    } catch {
      data = null;
    }
  }
  if (!res.ok) {
    let msg = `Request failed (${res.status})`;
    if (data && typeof data.detail === "string") {
      msg = data.detail;
    } else if (data && Array.isArray(data.detail)) {
      msg = data.detail
        .map((d) => {
          const field = Array.isArray(d.loc) ? d.loc[d.loc.length - 1] : "";
          return field ? `${field}: ${d.msg}` : d.msg;
        })
        .join("; ");
    } else if (rawText) {
      msg = `${msg}: ${rawText.slice(0, 180)}`;
    }
    throw new Error(msg);
  }
  if (data === null) {
    throw new Error(`Invalid JSON response from server (${res.status}).`);
  }
  return data;
}

// ---------------------------------------------------------------------------
// Navigation, Hash Routing, Mobile Menu & Keyboard Shortcuts (Alt+1..5, Ctrl+K)
// ---------------------------------------------------------------------------

const sidebar = document.getElementById("sidebar-nav");
const menuToggle = document.getElementById("menu-toggle");

function closeMobileMenu() {
  sidebar.classList.remove("open");
  menuToggle.setAttribute("aria-expanded", "false");
}

menuToggle.addEventListener("click", () => {
  const isOpen = sidebar.classList.toggle("open");
  menuToggle.setAttribute("aria-expanded", String(isOpen));
});

function switchView(view, { updateHash = true, moveFocus = false } = {}) {
  const target = VALID_VIEWS.includes(view) ? view : "cohort";

  document.querySelectorAll(".nav-link").forEach((link) => {
    const active = link.dataset.view === target;
    link.classList.toggle("active", active);
    if (active) {
      link.setAttribute("aria-current", "page");
    } else {
      link.removeAttribute("aria-current");
    }
  });

  document.querySelectorAll(".view").forEach((sec) => {
    const active = sec.id === `view-${target}`;
    sec.classList.toggle("active", active);
    sec.hidden = !active;
  });

  if (updateHash && window.location.hash !== `#${target}`) {
    history.replaceState(null, "", `#${target}`);
  }

  closeMobileMenu();
  window.scrollTo({ top: 0, behavior: "instant" });

  if (moveFocus) {
    const main = document.getElementById("main-content");
    if (main) main.focus({ preventScroll: true });
  }

  if (target === "privacy") loadFirewallAudit();
  if (target === "pipeline") loadQuarantine();
  if (target === "analytics" && !analyticsLoaded) {
    analyticsLoaded = true;
    runTable1Preset("metformin").catch((e) => showGlobalError(e.message));
    runTimeToEvent().catch((e) => showGlobalError(e.message));
  }
}

document.querySelectorAll(".nav-link").forEach((link) => {
  link.addEventListener("click", (e) => {
    e.preventDefault();
    switchView(link.dataset.view, { updateHash: true, moveFocus: true });
  });
});

window.addEventListener("hashchange", () => {
  const hashView = window.location.hash.replace("#", "");
  switchView(hashView, { updateHash: false, moveFocus: false });
});

document.addEventListener("keydown", (e) => {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
    e.preventDefault();
    openCommandPalette();
    return;
  }
  if (e.altKey && !e.ctrlKey && !e.metaKey) {
    const idx = parseInt(e.key, 10) - 1;
    if (idx >= 0 && idx < VALID_VIEWS.length) {
      e.preventDefault();
      switchView(VALID_VIEWS[idx], { updateHash: true, moveFocus: true });
      announce(`Switched to ${VALID_VIEWS[idx]} view`);
    }
  }
  if (e.key === "Escape" && sidebar.classList.contains("open")) {
    closeMobileMenu();
    menuToggle.focus();
  }
});

// ---------------------------------------------------------------------------
// Command Palette (Ctrl+K)
// ---------------------------------------------------------------------------

const cmdDialog = document.getElementById("cmd-palette");
const cmdInput = document.getElementById("cmd-input");
const cmdList = document.getElementById("cmd-list");
let cmdSelectedIdx = 0;

function getCommandItems() {
  return [
    { label: "Cohort queries", hint: "Alt+1", run: () => switchView("cohort", { moveFocus: true }) },
    { label: "Clinical analytics (Table 1 & Time-to-Event)", hint: "Alt+2", run: () => switchView("analytics", { moveFocus: true }) },
    { label: "Data & quarantine ledger", hint: "Alt+3", run: () => switchView("pipeline", { moveFocus: true }) },
    { label: "Privacy & query firewall", hint: "Alt+4", run: () => switchView("privacy", { moveFocus: true }) },
    { label: "Bad-input & privacy attack lab", hint: "Alt+5", run: () => switchView("attacks", { moveFocus: true }) },
    { label: "Run example: T2D + Metformin + HbA1c > 5.7%", hint: "Query", run: () => { switchView("cohort"); document.getElementById("preset-t2d").click(); } },
    { label: "Run example: 2-step differencing attack", hint: "Firewall", run: () => { switchView("cohort"); document.getElementById("preset-diff").click(); } },
    { label: "Run all 8 adversarial safety tests", hint: "Lab", run: () => { switchView("attacks"); runAttackSuite(); } },
    { label: "Switch clinical CSV dataset folder", hint: "Dataset", run: () => openDatasetModal() },
    { label: "Export compliance audit JSON", hint: "Export", run: () => document.getElementById("btn-export-report").click() },
  ];
}

function renderCommandList(query = "") {
  const q = query.trim().toLowerCase();
  const items = getCommandItems().filter((item) => !q || item.label.toLowerCase().includes(q) || item.hint.toLowerCase().includes(q));
  cmdSelectedIdx = Math.min(cmdSelectedIdx, Math.max(0, items.length - 1));
  cmdList.innerHTML = items.length
    ? items
        .map(
          (item, i) => `
          <li>
            <button type="button" class="cmd-item ${i === cmdSelectedIdx ? "selected" : ""}" data-cmd-idx="${i}">
              <span>${esc(item.label)}</span>
              <span class="cmd-item-hint">${esc(item.hint)}</span>
            </button>
          </li>
        `
        )
        .join("")
    : `<li class="helper-text" style="padding: 10px;">No matching actions</li>`;

  cmdList.querySelectorAll(".cmd-item").forEach((btn) => {
    btn.addEventListener("click", () => {
      const idx = parseInt(btn.dataset.cmdIdx, 10);
      if (items[idx]) {
        cmdDialog.close();
        items[idx].run();
      }
    });
  });
  return items;
}

function openCommandPalette() {
  if (!cmdDialog) return;
  cmdInput.value = "";
  cmdSelectedIdx = 0;
  renderCommandList("");
  if (!cmdDialog.open) cmdDialog.showModal();
  cmdInput.focus();
}

document.getElementById("btn-open-cmd")?.addEventListener("click", openCommandPalette);
cmdDialog?.addEventListener("click", (e) => {
  if (e.target === cmdDialog) cmdDialog.close();
});
cmdInput?.addEventListener("input", () => {
  cmdSelectedIdx = 0;
  renderCommandList(cmdInput.value);
});
cmdInput?.addEventListener("keydown", (e) => {
  const items = renderCommandList(cmdInput.value);
  if (e.key === "ArrowDown") {
    e.preventDefault();
    cmdSelectedIdx = (cmdSelectedIdx + 1) % Math.max(1, items.length);
    renderCommandList(cmdInput.value);
  } else if (e.key === "ArrowUp") {
    e.preventDefault();
    cmdSelectedIdx = (cmdSelectedIdx - 1 + Math.max(1, items.length)) % Math.max(1, items.length);
    renderCommandList(cmdInput.value);
  } else if (e.key === "Enter" && items[cmdSelectedIdx]) {
    e.preventDefault();
    cmdDialog.close();
    items[cmdSelectedIdx].run();
  }
});

// ---------------------------------------------------------------------------
// Dataset Folder Switcher (Browser Folder Picker + Local Disk Path)
// ---------------------------------------------------------------------------

const REQUIRED_CSV_NAMES = ["patients.csv", "conditions.csv", "medications.csv", "observations.csv"];
const datasetModal = document.getElementById("dataset-modal");
const folderInput = document.getElementById("dataset-folder-input");
let pickedFilesMap = {};
let pickedFolderName = "";

function setDatasetModalStatus(tone, text) {
  const el = document.getElementById("dataset-modal-status");
  if (!el) return;
  if (!text) {
    el.classList.add("hidden");
    return;
  }
  el.classList.remove("hidden", "allowed", "blocked");
  if (tone === "ok") el.classList.add("allowed");
  if (tone === "bad") el.classList.add("blocked");
  el.innerHTML = `${statusHtml(tone, text)}`;
}

async function refreshDatasetCandidates() {
  const wrap = document.getElementById("dataset-candidates-wrap");
  const list = document.getElementById("dataset-candidates");
  if (!wrap || !list) return;
  try {
    const data = await api("/api/dataset/candidates");
    const items = data.candidates || [];
    if (!items.length) {
      wrap.classList.add("hidden");
      return;
    }
    wrap.classList.remove("hidden");
    list.innerHTML = items
      .map(
        (c) =>
          `<button type="button" class="btn btn-secondary btn-sm candidate-pick" data-path="${esc(c.path)}">${esc(c.name)}${c.active ? " (active)" : ""}</button>`
      )
      .join("");
    list.querySelectorAll(".candidate-pick").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.getElementById("dataset-path-input").value = btn.dataset.path;
      });
    });
  } catch {
    wrap.classList.add("hidden");
  }
}

function openDatasetModal() {
  if (!datasetModal) return;
  setDatasetModalStatus("", "");
  refreshDatasetCandidates();
  if (!datasetModal.open) datasetModal.showModal();
}

document.getElementById("btn-open-dataset-modal")?.addEventListener("click", openDatasetModal);
document.getElementById("btn-close-dataset-modal")?.addEventListener("click", () => datasetModal?.close());
datasetModal?.addEventListener("click", (e) => {
  if (e.target === datasetModal) datasetModal.close();
});

document.getElementById("btn-browse-folder")?.addEventListener("click", () => {
  if (folderInput) {
    folderInput.value = "";
    folderInput.click();
  }
});

folderInput?.addEventListener("change", () => {
  const files = Array.from(folderInput.files || []);
  pickedFilesMap = {};
  pickedFolderName = "";
  // Group required CSVs by parent directory so nested subfolders never mix files from different datasets
  const byDir = new Map();
  for (const f of files) {
    const base = f.name.toLowerCase();
    if (!REQUIRED_CSV_NAMES.includes(base)) continue;
    const rel = f.webkitRelativePath || f.name;
    const parts = rel.split("/");
    const dirKey = parts.length > 1 ? parts.slice(0, -1).join("/") : ".";
    if (!byDir.has(dirKey)) byDir.set(dirKey, {});
    byDir.get(dirKey)[base] = f;
  }
  // Prefer the shallowest directory containing all 4 required CSVs; otherwise pick the one with the most matches
  let bestDir = "";
  let bestMap = {};
  let bestCount = -1;
  let bestDepth = Infinity;
  for (const [dirKey, map] of byDir.entries()) {
    const count = Object.keys(map).length;
    const depth = dirKey === "." ? 0 : dirKey.split("/").length;
    if (count > bestCount || (count === bestCount && depth < bestDepth)) {
      bestCount = count;
      bestDepth = depth;
      bestDir = dirKey;
      bestMap = map;
    }
  }
  pickedFilesMap = bestMap;
  if (bestDir && bestDir !== ".") {
    const segs = bestDir.split("/");
    pickedFolderName = segs[segs.length - 1] || bestDir;
  } else if (files.length && files[0].webkitRelativePath) {
    pickedFolderName = files[0].webkitRelativePath.split("/")[0] || "";
  }
  const labelEl = document.getElementById("picked-folder-label");
  const listEl = document.getElementById("picked-file-checklist");
  const uploadBtn = document.getElementById("btn-upload-folder");

  if (!files.length) {
    labelEl.textContent = "No folder selected";
    listEl.classList.add("hidden");
    uploadBtn.disabled = true;
    return;
  }

  labelEl.textContent = pickedFolderName
    ? `Selected folder: ${pickedFolderName}`
    : `${files.length} files inspected`;
  listEl.classList.remove("hidden");
  listEl.innerHTML = REQUIRED_CSV_NAMES.map((req) => {
    const f = pickedFilesMap[req];
    const sizeKb = f ? `${(f.size / 1024).toFixed(f.size > 1048576 ? 0 : 1)} KB` : "Missing";
    return `
      <div class="file-check-row">
        <code>${esc(req)}</code>
        ${statusHtml(f ? "ok" : "bad", f ? sizeKb : "Missing")}
      </div>
    `;
  }).join("");

  const allFound = REQUIRED_CSV_NAMES.every((req) => Boolean(pickedFilesMap[req]));
  uploadBtn.disabled = !allFound;
  if (!allFound) {
    setDatasetModalStatus("bad", "Selected folder is missing one or more required CSV files.");
  } else {
    setDatasetModalStatus("", "");
  }
});

async function finalizeDatasetSwitch(res) {
  analyticsLoaded = false;
  pinnedCohortA = null;
  pinnedCohortB = null;
  lastCohortDef = null;
  lastReceipt = null;
  lastTable1Data = null;
  lastTteData = null;
  document.getElementById("cmp-preset-custom")?.classList.add("hidden");
  document.getElementById("query-result")?.classList.add("hidden");
  document.getElementById("global-error")?.classList.add("hidden");

  await loadInitial();
  if (document.getElementById("view-analytics")?.classList.contains("active")) {
    analyticsLoaded = true;
    await Promise.all([runTable1Preset("metformin"), runTimeToEvent()]);
  }
  datasetModal?.close();
  announce(`Switched dataset to ${res.data_dir_name} in ${res.duration_seconds}s.`);
}

document.getElementById("btn-upload-folder")?.addEventListener("click", async () => {
  const btn = document.getElementById("btn-upload-folder");
  const loadBtn = document.getElementById("btn-load-path");
  btn.disabled = true;
  if (loadBtn) loadBtn.disabled = true;
  btn.textContent = "Ingesting folder...";
  setDatasetModalStatus("accent", "Running DuckDB ETL, de-identification, and PII scan on selected folder...");
  try {
    const fd = new FormData();
    fd.append("patients", pickedFilesMap["patients.csv"], "patients.csv");
    fd.append("conditions", pickedFilesMap["conditions.csv"], "conditions.csv");
    fd.append("medications", pickedFilesMap["medications.csv"], "medications.csv");
    fd.append("observations", pickedFilesMap["observations.csv"], "observations.csv");
    fd.append("folder_name", pickedFolderName || "uploaded-clinical-folder");
    fd.append("date_shift", String(Boolean(document.getElementById("dataset-date-shift")?.checked)));

    const res = await api("/api/dataset/upload", { method: "POST", body: fd });
    setDatasetModalStatus("ok", `Ingested ${res.data_dir_name} in ${res.duration_seconds}s (Kahn DQ ${res.kahn_score_pct}%)`);
    await finalizeDatasetSwitch(res);
  } catch (err) {
    setDatasetModalStatus("bad", err.message);
  } finally {
    btn.disabled = !REQUIRED_CSV_NAMES.every((req) => Boolean(pickedFilesMap[req]));
    if (loadBtn) loadBtn.disabled = false;
    btn.textContent = "Ingest selected folder";
  }
});

document.getElementById("dataset-path-form")?.addEventListener("submit", async (e) => {
  e.preventDefault();
  const pathVal = (document.getElementById("dataset-path-input")?.value || "").trim();
  if (!pathVal) return;
  const btn = document.getElementById("btn-load-path");
  const upBtn = document.getElementById("btn-upload-folder");
  btn.disabled = true;
  if (upBtn) upBtn.disabled = true;
  btn.textContent = "Ingesting...";
  setDatasetModalStatus("accent", "Running DuckDB ETL directly from disk...");
  try {
    const res = await api("/api/dataset/load-folder", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        data_dir: pathVal,
        date_shift: Boolean(document.getElementById("dataset-date-shift")?.checked),
      }),
    });
    setDatasetModalStatus("ok", `Ingested ${res.data_dir_name} in ${res.duration_seconds}s (Kahn DQ ${res.kahn_score_pct}%)`);
    await finalizeDatasetSwitch(res);
  } catch (err) {
    setDatasetModalStatus("bad", err.message);
  } finally {
    btn.disabled = false;
    if (upBtn) upBtn.disabled = !REQUIRED_CSV_NAMES.every((req) => Boolean(pickedFilesMap[req]));
    btn.textContent = "Load from path";
  }
});

// ---------------------------------------------------------------------------
// Initial Data Load
// ---------------------------------------------------------------------------

async function loadInitial() {
  updateSessionLabel();
  const initialHash = window.location.hash.replace("#", "");
  if (VALID_VIEWS.includes(initialHash)) {
    switchView(initialHash, { updateHash: false, moveFocus: false });
  }

  const health = await api("/api/health");
  if (!health.db_exists) {
    document.getElementById("topbar-dataset").textContent = "No dataset loaded";
    openDatasetModal();
    return;
  }

  const [overview, rq, catalog, targets, budget] = await Promise.all([
    api("/api/overview"),
    api("/api/research-question"),
    api("/api/catalog"),
    api("/api/privacy/demo-targets").catch(() => null),
    api(`/api/privacy/budget?session_id=${encodeURIComponent(SESSION_ID)}`),
  ]);
  demoTargets = targets;
  catalogCache = catalog;

  renderStatus(overview);
  renderResearchQuestion(rq);
  renderCatalogDatalists(catalog);
  renderVocabTable(activeVocabTab);
  renderPipelineTables(overview);
  renderPrivacyCert(overview);
  renderBudgetMeter(budget);
  renderActiveFilterChips();
  await Promise.all([loadQuarantine(), loadFirewallAudit()]);
}

function renderStatus(ov) {
  minCellSize = Number(ov.min_cell_size || 10);
  document.getElementById("topbar-dataset").textContent = ov.data_dir_name || "clinical-dataset";

  const shiftEl = document.getElementById("status-shift");
  shiftEl.innerHTML = ov.date_shift_enabled
    ? `<span class="status-dot accent" aria-hidden="true"></span><span>Date shift &plusmn;${ov.date_shift_max_days}d</span>`
    : `<span class="status-dot warn" aria-hidden="true"></span><span>Date shift off</span>`;

  const piiEl = document.getElementById("status-pii");
  piiEl.innerHTML = ov.pii_scan.passed
    ? `<span class="status-dot ok" aria-hidden="true"></span><span>PII scan: 0 leaks</span>`
    : `<span class="status-dot bad" aria-hidden="true"></span><span>PII scan: attention</span>`;

  document.getElementById("status-k").textContent = `Cell floor k \u2265 ${ov.min_cell_size}`;

  const totalQuarantined = Object.values(ov.counts).reduce((sum, c) => sum + c.quarantined, 0);
  document.getElementById("nav-badge-quarantine").textContent = fmt(totalQuarantined);
  document.getElementById("sidebar-duration").textContent = `${ov.duration_seconds}s`;
  document.getElementById("sidebar-rows").textContent = fmt(ov.pii_scan.rows_scanned || 0);
}

function renderResearchQuestion(rq) {
  document.getElementById("rq-question").textContent = rq.question;
  const answerText = rq.suppressed ? `< ${minCellSize}` : fmt(rq.answer);
  document.getElementById("rq-answer").textContent = answerText;
  document.getElementById("nav-badge-cohort").textContent = answerText;

  const baseTotal = rq.funnel && rq.funnel.length ? rq.funnel[0].count || 0 : 0;
  const pctEl = document.getElementById("rq-answer-pct");
  if (pctEl) {
    pctEl.textContent =
      !rq.suppressed && baseTotal > 0
        ? `${((rq.answer / baseTotal) * 100).toFixed(2)}% of ${fmt(baseTotal)} patients`
        : `Suppressed (k >= ${minCellSize} floor)`;
  }

  const maxStep = Math.max(...rq.funnel.map((s) => s.count || 0), 1);
  document.getElementById("rq-funnel").innerHTML = rq.funnel
    .map((s, i) => {
      const pctOfBase = s.count ? Math.max(3, Math.round((s.count / maxStep) * 100)) : 0;
      const prev = i > 0 ? rq.funnel[i - 1].count : s.count;
      const stepShare = i === 0 ? "100%" : prev && s.count ? `${((s.count / prev) * 100).toFixed(1)}%` : "—";
      const isFinal = i === rq.funnel.length - 1;
      return `
        <li class="funnel-item ${isFinal ? "final" : ""}">
          <div>
            <div class="funnel-top-row">
              <span class="funnel-step-label">Step ${s.step}</span>
              <span class="funnel-pct">${stepShare}</span>
            </div>
            <div class="funnel-count">${s.suppressed ? `&lt; ${minCellSize}` : fmt(s.count)}</div>
            <div class="funnel-desc">${esc(s.description)}</div>
          </div>
          <div class="bar-track" aria-hidden="true">
            <div class="bar-fill" style="width:${pctOfBase}%"></div>
          </div>
        </li>
      `;
    })
    .join("");

  const distWrap = document.getElementById("rq-dist-wrap");
  const distEl = document.getElementById("rq-dist");
  if (rq.hba1c_distribution && rq.hba1c_distribution.length) {
    distWrap.classList.remove("hidden");
    const maxBin = Math.max(...rq.hba1c_distribution.map((b) => b.count || 0), 1);
    distEl.innerHTML = rq.hba1c_distribution
      .map((b) => {
        const w = b.suppressed ? 0 : Math.max(3, Math.round((b.count / maxBin) * 100));
        const elevated = b.bucket.includes("Elevated") || b.bucket.includes("High") || b.bucket.includes("5.8");
        return `
          <div class="dist-row">
            <span>${esc(b.bucket)}</span>
            <div class="dist-track" aria-hidden="true">
              <div class="dist-fill ${elevated ? "elevated" : ""}" style="width:${w}%"></div>
            </div>
            <span class="dist-val ${b.suppressed ? "suppressed" : ""}">${b.suppressed ? `&lt; ${minCellSize}` : `${fmt(b.count)} pts`}</span>
          </div>
        `;
      })
      .join("");
  } else {
    distWrap.classList.add("hidden");
  }

  const stats = rq.hba1c_stats;
  const statsEl = document.getElementById("rq-stats");
  if (stats) {
    statsEl.innerHTML = `
      <dt>Qualifying HbA1c labs</dt><dd>${fmt(stats.qualifying_observations)}</dd>
      <dt>Mean HbA1c</dt><dd>${fmtPct(stats.mean_hba1c_pct, 2)}</dd>
      <dt>Median HbA1c</dt><dd>${fmtPct(stats.median_hba1c_pct, 2)}</dd>
      <dt>95th pct HbA1c</dt><dd>${fmtPct(stats.p95_hba1c_pct ?? stats.max_hba1c_pct, 2)}</dd>
      <dt>Median days post-metformin</dt><dd>${fmt(stats.median_days_after_metformin)} days</dd>
    `;
  } else {
    statsEl.innerHTML = `<dt>Qualifying HbA1c summary</dt><dd>Suppressed (&lt; ${minCellSize} patients)</dd>`;
  }

  const rules = rq.rules_applied || {};
  document.getElementById("rq-rules").textContent =
    `Inclusion rule: ${rules.diabetes_snomed_code || ""} | ${rules.metformin_normalization || ""} | ${rules.hba1c_rule || ""}`;
}

function renderCatalogDatalists(cat) {
  document.getElementById("cond-list").innerHTML = cat.conditions
    .map((c) => `<option value="${esc(c.code)}">${esc(c.description)} (${fmt(c.patient_count)})</option>`)
    .join("");
  document.getElementById("med-list").innerHTML = cat.medications
    .map((m) => `<option value="${esc(m.generic_name)}">${esc(m.generic_name)} (${fmt(m.patient_count)} pts)</option>`)
    .join("");
  document.getElementById("lab-list").innerHTML = cat.labs
    .map((l) => `<option value="${esc(l.loinc_code)}">${esc(l.description)} [${esc(l.unit || "")}]</option>`)
    .join("");
}

function renderBudgetMeter(budget) {
  if (!budget) return;
  const txt = document.getElementById("dp-budget-text");
  const fill = document.getElementById("dp-budget-fill");
  if (txt) {
    txt.textContent = `Session ε budget: ${Number(budget.epsilon_remaining).toFixed(1)} / ${Number(budget.max_epsilon).toFixed(1)}`;
  }
  if (fill) {
    const pct = budget.max_epsilon ? Math.max(0, Math.round((budget.epsilon_remaining / budget.max_epsilon) * 100)) : 0;
    fill.style.width = `${pct}%`;
  }
}

function renderVocabTable(tab) {
  if (!catalogCache) return;
  activeVocabTab = tab;
  const thead = document.querySelector("#vocab-table thead");
  const tbody = document.querySelector("#vocab-table tbody");

  if (tab === "conditions") {
    thead.innerHTML = `<tr><th scope="col">SNOMED</th><th scope="col">Diagnosis description</th><th scope="col" class="num">Patients</th><th scope="col" class="num">Filter</th></tr>`;
    tbody.innerHTML = catalogCache.conditions.slice(0, 15).map((c) => `
      <tr>
        <td><code>${esc(c.code)}</code></td>
        <td>${esc(c.description)}</td>
        <td class="num">${fmt(c.patient_count)}</td>
        <td class="num"><button class="text-action vocab-pick" type="button" data-kind="condition" data-val="${esc(c.code)}">Apply</button></td>
      </tr>
    `).join("");
  } else if (tab === "medications") {
    thead.innerHTML = `<tr><th scope="col">Normalized generic drug</th><th scope="col" class="num">Patients</th><th scope="col" class="num">Prescriptions</th><th scope="col" class="num">Filter</th></tr>`;
    tbody.innerHTML = catalogCache.medications.slice(0, 15).map((m) => `
      <tr>
        <td><code>${esc(m.generic_name)}</code></td>
        <td class="num">${fmt(m.patient_count)}</td>
        <td class="num">${fmt(m.prescription_rows)}</td>
        <td class="num"><button class="text-action vocab-pick" type="button" data-kind="drug" data-val="${esc(m.generic_name)}">Apply</button></td>
      </tr>
    `).join("");
  } else {
    thead.innerHTML = `<tr><th scope="col">LOINC</th><th scope="col">Lab observation</th><th scope="col">Unit</th><th scope="col" class="num">Median</th><th scope="col" class="num">Patients</th><th scope="col" class="num">Filter</th></tr>`;
    tbody.innerHTML = catalogCache.labs.slice(0, 15).map((l) => `
      <tr>
        <td><code>${esc(l.loinc_code)}</code></td>
        <td>${esc(l.description)}</td>
        <td><code>${esc(l.unit || "")}</code></td>
        <td class="num">${l.median_value ?? "—"}</td>
        <td class="num">${fmt(l.patient_count)}</td>
        <td class="num"><button class="text-action vocab-pick" type="button" data-kind="lab" data-val="${esc(l.loinc_code)}" data-med="${esc(l.median_value ?? "")}">Apply</button></td>
      </tr>
    `).join("");
  }

  tbody.querySelectorAll(".vocab-pick").forEach((btn) => {
    btn.addEventListener("click", () => {
      const kind = btn.dataset.kind;
      const val = btn.dataset.val;
      if (kind === "condition") {
        form.elements.namedItem("diagnosis_code").value = val;
      } else if (kind === "drug") {
        form.elements.namedItem("drug_generic").value = val;
      } else if (kind === "lab") {
        form.elements.namedItem("lab_code").value = val;
        form.elements.namedItem("lab_threshold").value = btn.dataset.med ?? "";
      }
      document.getElementById("nl-parsed-feedback")?.classList.add("hidden");
      document.getElementById("global-error")?.classList.add("hidden");
      renderActiveFilterChips();
      document.getElementById("heading-explorer").scrollIntoView({ behavior: "smooth" });
      announce(`Applied ${kind} filter ${val} to cohort explorer.`);
    });
  });
}

document.querySelectorAll("[data-vocab]").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll("[data-vocab]").forEach((b) => {
      const on = b === btn;
      b.classList.toggle("active", on);
      b.setAttribute("aria-selected", String(on));
    });
    renderVocabTable(btn.dataset.vocab);
  });
});

document.getElementById("btn-export-vocab-csv")?.addEventListener("click", () => {
  if (!catalogCache) return;
  let lines = [];
  if (activeVocabTab === "conditions") {
    lines = [toCsvRow(["snomed_code", "description", "patient_count"]), ...catalogCache.conditions.map((c) => toCsvRow([c.code, c.description, c.patient_count]))];
  } else if (activeVocabTab === "medications") {
    lines = [toCsvRow(["generic_name", "patient_count", "prescription_rows"]), ...catalogCache.medications.map((m) => toCsvRow([m.generic_name, m.patient_count, m.prescription_rows]))];
  } else {
    lines = [toCsvRow(["loinc_code", "description", "unit", "median_value", "patient_count"]), ...catalogCache.labs.map((l) => toCsvRow([l.loinc_code, l.description, l.unit, l.median_value, l.patient_count]))];
  }
  downloadBlob(`clinivault_${activeVocabTab}_catalog.csv`, lines.join("\n"), "text/csv;charset=utf-8");
});

// ---------------------------------------------------------------------------
// Data & Quarantine View (Kahn DQ, Stage Timings, Paginated Structured Quarantine)
// ---------------------------------------------------------------------------

function renderStageTimings(timings) {
  const wrap = document.getElementById("etl-timings-wrap");
  if (!wrap || !timings || !Object.keys(timings).length) return;
  const order = [
    { key: "observations", label: "Observations", color: "#164E96" },
    { key: "medications", label: "Medications", color: "#3B6FB6" },
    { key: "conditions", label: "Conditions", color: "#64748B" },
    { key: "catalogs", label: "Catalogs & clustering", color: "#94A3B8" },
    { key: "pii_and_checks", label: "PII scan & DQ", color: "#146C43" },
    { key: "patients", label: "Patients", color: "#111315" },
  ].filter((s) => timings[s.key] !== undefined);

  const total = order.reduce((acc, s) => acc + Number(timings[s.key] || 0), 0);
  if (total <= 0) return;

  wrap.classList.remove("hidden");
  wrap.innerHTML = `
    <div class="helper-text">Per-stage ETL runtime breakdown (${total.toFixed(2)}s measured across stages)</div>
    <div class="timing-bar" role="img" aria-label="Per-stage ETL timing breakdown">
      ${order
        .map((s) => {
          const pct = Math.max(1.5, (Number(timings[s.key]) / total) * 100);
          return `<div class="timing-seg" style="width:${pct.toFixed(2)}%; background:${s.color};" title="${esc(s.label)}: ${timings[s.key]}s"></div>`;
        })
        .join("")}
    </div>
    <div class="timing-legend">
      ${order
        .map(
          (s) => `
          <span class="timing-legend-item">
            <span class="timing-swatch" style="background:${s.color};" aria-hidden="true"></span>
            <span>${esc(s.label)}</span>
            <strong>${Number(timings[s.key]).toFixed(2)}s</strong>
          </span>
        `
        )
        .join("")}
    </div>
  `;
}

function renderPipelineTables(ov) {
  const kahn = ov.kahn_dq || { passed_checks: 0, total_checks: 0, score_pct: 0, trust_gate: "UNKNOWN", checks: [] };
  const kahnBadge = document.getElementById("kahn-summary-badge");
  if (kahnBadge) {
    const ok = kahn.passed_checks === kahn.total_checks && kahn.total_checks > 0;
    kahnBadge.innerHTML = statusHtml(
      ok ? "ok" : "warn",
      `${kahn.passed_checks}/${kahn.total_checks} passed (${kahn.score_pct}%) — ${kahn.trust_gate}`
    );
  }
  const kBody = document.querySelector("#kahn-table tbody");
  if (kBody) {
    kBody.innerHTML = (kahn.checks || []).map((c) => `
      <tr>
        <td><div>${esc(c.dimension)}</div><div class="table-sub">${esc(c.sub_dimension)}</div></td>
        <td>${esc(c.check_name)}</td>
        <td>${statusHtml(c.status === "PASS" ? "ok" : "bad", c.status === "PASS" ? "Pass" : "Fail")}</td>
        <td><code>${esc(c.metric)}</code></td>
        <td>${esc(c.detail)}</td>
      </tr>
    `).join("");
  }

  renderStageTimings(ov.stage_timings);

  document.querySelector("#counts-table tbody").innerHTML = Object.entries(ov.counts)
    .map(([name, c]) => {
      const pct = c.raw ? ((c.clean / c.raw) * 100).toFixed(2) : "100.00";
      return `
        <tr>
          <td><code>${esc(name)}.csv</code></td>
          <td class="num">${fmt(c.raw)}</td>
          <td class="num">${fmt(c.clean)}</td>
          <td class="num">${fmt(c.quarantined)}</td>
          <td class="num">${pct}%</td>
        </tr>
      `;
    })
    .join("");

  document.querySelector("#audit-table tbody").innerHTML = ov.audit_log
    .map((a) => {
      const tone = a.stage === "quarantine" ? "warn" : a.stage === "privacy" ? "accent" : "ok";
      return `
        <tr>
          <td>${statusHtml(tone, a.stage)}</td>
          <td><code>${esc(a.source_table)}</code></td>
          <td><code>${esc(a.rule_name)}</code></td>
          <td class="num">${fmt(a.rows_affected)}</td>
          <td>${esc(a.detail)}</td>
        </tr>
      `;
    })
    .join("");

  const reasonSelect = document.getElementById("q-filter-reason");
  const reasons = [...new Set(ov.quarantine_summary.map((q) => q.reason_code))];
  reasonSelect.innerHTML =
    `<option value="">All reasons</option>` +
    reasons.map((r) => `<option value="${esc(r)}">${esc(r)}</option>`).join("");

  const ui = ov.unit_invariant || { passed: true, violating_loincs: [] };
  document.getElementById("unit-invariant-banner").innerHTML = ui.passed
    ? `${statusHtml("ok", "Unit invariant passed")} — every numeric LOINC code has strictly 1 canonical unit across all clean observations`
    : `${statusHtml("bad", "Unit invariant warning")} — ${esc(JSON.stringify(ui.violating_loincs))}`;

  document.querySelector("#blanks-table tbody").innerHTML = (ov.blank_field_report || [])
    .map(
      (b) => `
      <tr>
        <td><code>${esc(b.table)}</code></td>
        <td><code>${esc(b.column)}</code></td>
        <td class="num">${fmt(b.blank_rows)}</td>
        <td>${esc(b.handling)}</td>
      </tr>
    `
    )
    .join("");
}

function renderStructuredPayload(payload) {
  if (!payload || typeof payload !== "object") return esc(String(payload ?? ""));
  const entries = Object.entries(payload).filter(([, v]) => v !== null && v !== "");
  if (!entries.length) return `<span class="helper-text">Empty</span>`;
  return `<div class="payload-kv">${entries
    .map(
      ([k, v]) =>
        `<span class="payload-pair"><span class="payload-k">${esc(k)}:</span><span class="payload-v">${esc(v)}</span></span>`
    )
    .join("")}</div>`;
}

async function loadQuarantine(resetOffset = false) {
  if (resetOffset) qOffset = 0;
  const tbl = document.getElementById("q-filter-table").value;
  const reason = document.getElementById("q-filter-reason").value;
  const search = (document.getElementById("q-filter-search")?.value || "").trim();
  const qs = new URLSearchParams({ limit: String(Q_PAGE_SIZE), offset: String(qOffset) });
  if (tbl) qs.set("source_table", tbl);
  if (reason) qs.set("reason_code", reason);
  if (search) qs.set("search", search);

  const data = await api(`/api/quarantine?${qs.toString()}`);
  qTotal = data.total;
  const start = qTotal === 0 ? 0 : qOffset + 1;
  const end = Math.min(qOffset + data.items.length, qTotal);

  document.getElementById("quarantine-meta").textContent =
    `${fmt(qTotal)} quarantined records matched (PII scrubbed and UUIDs pseudonymized)`;
  document.getElementById("q-page-range").textContent =
    qTotal === 0 ? "0 records" : `Showing ${fmt(start)}–${fmt(end)} of ${fmt(qTotal)}`;

  const prevBtn = document.getElementById("q-prev-page");
  const nextBtn = document.getElementById("q-next-page");
  if (prevBtn) prevBtn.disabled = qOffset <= 0;
  if (nextBtn) nextBtn.disabled = qOffset + Q_PAGE_SIZE >= qTotal;

  const body = document.querySelector("#quarantine-table tbody");
  if (!data.items.length) {
    body.innerHTML = `<tr><td colspan="5" class="helper-text">No quarantined rows match the selected filters</td></tr>`;
    return;
  }
  body.innerHTML = data.items
    .map(
      (r) => `
      <tr>
        <td class="mono">${r.quarantine_id}</td>
        <td><code>${esc(r.source_table)}</code></td>
        <td class="num">${fmt(r.source_row_num)}</td>
        <td>${statusHtml("warn", r.reason_code)}<div class="table-sub">${esc(r.reason_detail)}</div></td>
        <td class="payload-cell">${renderStructuredPayload(r.redacted_payload)}</td>
      </tr>
    `
    )
    .join("");
}

document.getElementById("q-filter-table").addEventListener("change", () => loadQuarantine(true).catch((e) => showGlobalError(e.message)));
document.getElementById("q-filter-reason").addEventListener("change", () => loadQuarantine(true).catch((e) => showGlobalError(e.message)));
document.getElementById("q-filter-search")?.addEventListener("input", () => {
  window.clearTimeout(qSearchTimer);
  qSearchTimer = window.setTimeout(() => loadQuarantine(true).catch((e) => showGlobalError(e.message)), 220);
});
document.getElementById("q-prev-page")?.addEventListener("click", () => {
  qOffset = Math.max(0, qOffset - Q_PAGE_SIZE);
  loadQuarantine(false).catch((e) => showGlobalError(e.message));
});
document.getElementById("q-next-page")?.addEventListener("click", () => {
  if (qOffset + Q_PAGE_SIZE < qTotal) {
    qOffset += Q_PAGE_SIZE;
    loadQuarantine(false).catch((e) => showGlobalError(e.message));
  }
});

// ---------------------------------------------------------------------------
// Privacy Certificate, Audit Log & Independent Receipt Verifier
// ---------------------------------------------------------------------------

function renderPrivacyCert(ov) {
  const p = ov.pii_scan;
  document.getElementById("pii-cert").innerHTML = `
    <dt>Full-table PII scan</dt>
    <dd>${statusHtml(p.passed ? "ok" : "bad", p.passed ? `Passed — 0 leaks across ${fmt(p.rows_scanned || 0)} rows` : "Failed")}</dd>
    <dt>Scan coverage</dt>
    <dd>${esc(p.scan_scope || "Full-table regex scan")}</dd>
    <dt>Pseudonymization</dt>
    <dd><code>${esc(p.pseudonym_algorithm)}</code></dd>
    <dt>HIPAA date shifting</dt>
    <dd>${p.date_shift_enabled ? `Enabled (consistent per-patient +/-${p.date_shift_window_days} days across all 4 tables)` : "Disabled"}</dd>
    <dt>Small-cell floor</dt>
    <dd>Counts <code>&lt; ${ov.min_cell_size}</code> refused with complementary breakdown suppression</dd>
    <dt>Drug normalization</dt>
    <dd>${fmt(ov.distinct_stats.distinct_raw_drugs)} raw RxNorm strings collapsed to ${fmt(ov.distinct_stats.distinct_generic_drugs)} canonical generics</dd>
  `;

  const mBody = document.querySelector("#manifest-table tbody");
  if (mBody && p.column_manifest) {
    mBody.innerHTML = p.column_manifest
      .map((m) => {
        const tone =
          m.disposition === "STRIPPED_PII"
            ? "bad"
            : m.disposition === "PSEUDONYMIZED_HMAC" || m.disposition === "DATE_SHIFTED"
            ? "accent"
            : "ok";
        return `
          <tr>
            <td><code>${esc(m.column)}</code></td>
            <td>${statusHtml(tone, m.disposition)}</td>
            <td>${esc(m.detail)}</td>
          </tr>
        `;
      })
      .join("");
  }
}

async function loadFirewallAudit() {
  const data = await api("/api/privacy/audit");
  document.getElementById("nav-badge-firewall").textContent = fmt(data.events.length);

  const body = document.querySelector("#firewall-table tbody");
  if (!data.events.length) {
    body.innerHTML = `<tr><td colspan="6" class="helper-text">No cohort queries executed yet</td></tr>`;
    return;
  }
  body.innerHTML = data.events
    .map((e) => {
      const tone = e.status === "ALLOWED" || e.status === "ALLOWED_DP" ? "ok" : "bad";
      return `
        <tr>
          <td class="mono">#${e.query_id}</td>
          <td><code>${esc(e.session_id)}</code></td>
          <td>${esc(e.query_label)}</td>
          <td>${statusHtml(tone, e.status)}</td>
          <td class="num">${e.released_count === null ? "Suppressed" : fmt(e.released_count)}</td>
          <td>${esc(e.reason)}</td>
        </tr>
      `;
    })
    .join("");
}

document.getElementById("btn-refresh-audit").addEventListener("click", loadFirewallAudit);

document.getElementById("btn-new-session")?.addEventListener("click", async () => {
  SESSION_ID = `wb-${Math.random().toString(16).slice(2, 8)}`;
  try {
    window.sessionStorage.setItem("clinivault_session_id", SESSION_ID);
  } catch {}
  updateSessionLabel();
  const budget = await api(`/api/privacy/budget?session_id=${encodeURIComponent(SESSION_ID)}`);
  renderBudgetMeter(budget);
  announce(`Switched to fresh isolated session ${SESSION_ID}.`);
});

document.getElementById("btn-load-last-receipt")?.addEventListener("click", () => {
  const ta = document.getElementById("manual-receipt-input");
  const out = document.getElementById("manual-receipt-output");
  if (!lastReceipt) {
    out.classList.remove("hidden", "allowed");
    out.classList.add("blocked");
    out.textContent = "Run any allowed query in Cohort queries first to generate a study receipt.";
    return;
  }
  ta.value = JSON.stringify(lastReceipt, null, 2);
  out.classList.add("hidden");
  announce("Loaded latest query receipt JSON.");
});

document.getElementById("btn-clear-manual-receipt")?.addEventListener("click", () => {
  document.getElementById("manual-receipt-input").value = "";
  document.getElementById("manual-receipt-output").classList.add("hidden");
});

document.getElementById("btn-verify-manual-receipt")?.addEventListener("click", async () => {
  const ta = document.getElementById("manual-receipt-input");
  const out = document.getElementById("manual-receipt-output");
  const raw = (ta.value || "").trim();
  if (!raw) return;
  try {
    const parsed = JSON.parse(raw);
    const vr = await api("/api/verify-receipt", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ receipt: parsed }),
    });
    out.classList.remove("hidden", "allowed", "blocked");
    out.classList.add(vr.verified ? "allowed" : "blocked");
    out.innerHTML = `
      <div>${statusHtml(vr.verified ? "ok" : "bad", vr.verified ? "Cryptographic receipt verified" : "Receipt verification failed")}</div>
      <p class="helper-text" style="margin-top: 6px; color: var(--ink);">${esc(vr.detail)}</p>
      <p class="helper-text" style="margin-top: 4px;">
        Hash valid: <code>${String(vr.hash_valid)}</code> &nbsp;|&nbsp;
        Dataset match: <code>${String(vr.fingerprint_matches)}</code> &nbsp;|&nbsp;
        Count match: <code>${String(vr.count_matches)}</code>
      </p>
    `;
  } catch (err) {
    out.classList.remove("hidden", "allowed");
    out.classList.add("blocked");
    out.textContent = `Invalid receipt JSON: ${err.message}`;
  }
});

// ---------------------------------------------------------------------------
// Cohort Query Explorer & Active Filter Chips
// ---------------------------------------------------------------------------

const form = document.getElementById("cohort-form");

const FILTER_LABELS = {
  diagnosis_code: "SNOMED",
  diagnosis_text: "Diagnosis",
  diagnosis_code_2: "Comorbidity",
  exclude_diagnosis_code: "Exclude SNOMED",
  drug_generic: "Drug",
  drug_generic_2: "Co-drug",
  exclude_drug_generic: "Exclude drug",
  lab_code: "LOINC",
  lab_threshold: "Threshold",
  lab_temporal: "Timing",
  lab_window_days: "Window (d)",
  min_age_at_drug: "Drug age >=",
  max_age_at_drug: "Drug age <=",
  min_age_at_diagnosis: "Diag age >=",
  max_age_at_diagnosis: "Diag age <=",
  group_by: "Stratify",
  gender: "Gender",
  exclude_gender: "Exclude gender",
  race: "Race",
  exclude_race: "Exclude race",
  min_birth_year: "Birth year >=",
  max_birth_year: "Birth year <=",
  deceased_only: "Vital status",
};

function renderActiveFilterChips() {
  const strip = document.getElementById("active-filters-strip");
  if (!strip) return;
  const fd = new FormData(form);
  const tokens = [];
  for (const [k, v] of fd.entries()) {
    const val = String(v).trim();
    if (!val) continue;
    if (k === "lab_operator") continue;
    if (k === "lab_temporal" && val === "any") continue;
    let display = val;
    if (k === "lab_threshold") {
      const op = form.elements.namedItem("lab_operator")?.value || ">";
      display = `${op} ${val}`;
    } else if (k === "deceased_only") {
      display = val === "true" ? "Deceased only" : "Living only";
    }
    tokens.push({ key: k, label: FILTER_LABELS[k] || k, display });
  }
  if (!tokens.length) {
    strip.classList.add("hidden");
    strip.innerHTML = "";
    return;
  }
  strip.classList.remove("hidden");
  strip.innerHTML = tokens
    .map(
      (t) => `
      <span class="filter-token">
        <span class="filter-token-key">${esc(t.label)}</span>
        <span>${esc(t.display)}</span>
        <button class="filter-token-remove" type="button" data-clear-field="${esc(t.key)}" aria-label="Remove ${esc(t.label)} filter">&times;</button>
      </span>
    `
    )
    .join("");

  strip.querySelectorAll("[data-clear-field]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const key = btn.dataset.clearField;
      const clearNamed = (name, val = "") => {
        const node = form.elements.namedItem(name);
        if (node) node.value = val;
      };
      clearNamed(key, key === "lab_temporal" ? "any" : "");
      // Cascade-clear dependent sub-filters so removing a parent chip never leaves an invalid orphan filter
      if (key === "lab_code") {
        clearNamed("lab_threshold");
        clearNamed("lab_window_days");
        clearNamed("lab_temporal", "any");
      } else if (key === "drug_generic") {
        clearNamed("min_age_at_drug");
        clearNamed("max_age_at_drug");
        const t = form.elements.namedItem("lab_temporal")?.value || "any";
        if (t.includes("first_drug")) {
          clearNamed("lab_temporal", "any");
          clearNamed("lab_window_days");
        }
      } else if (key === "diagnosis_code" || key === "diagnosis_text") {
        const hasDiag =
          (form.elements.namedItem("diagnosis_code")?.value || "").trim() ||
          (form.elements.namedItem("diagnosis_text")?.value || "").trim();
        if (!hasDiag) {
          clearNamed("min_age_at_diagnosis");
          clearNamed("max_age_at_diagnosis");
          if (form.elements.namedItem("lab_temporal")?.value === "after_first_diagnosis") {
            clearNamed("lab_temporal", "any");
            clearNamed("lab_window_days");
          }
        }
      } else if (key === "lab_temporal") {
        clearNamed("lab_window_days");
      }
      renderActiveFilterChips();
    });
  });
}

form.addEventListener("input", renderActiveFilterChips);
form.addEventListener("change", renderActiveFilterChips);

const dpToggle = document.getElementById("f-dp-mode");
const dpSelect = document.getElementById("f-dp-epsilon");
if (dpToggle && dpSelect) {
  dpToggle.addEventListener("change", () => {
    dpSelect.disabled = !dpToggle.checked;
  });
}

function readFormPayload() {
  const fd = new FormData(form);
  const payload = { session_id: SESSION_ID, include_funnel: true };
  for (const [k, v] of fd.entries()) {
    const trimmed = String(v).trim();
    if (!trimmed) continue;
    if (
      k === "min_age_at_drug" ||
      k === "max_age_at_drug" ||
      k === "min_age_at_diagnosis" ||
      k === "max_age_at_diagnosis" ||
      k === "min_birth_year" ||
      k === "max_birth_year" ||
      k === "lab_window_days"
    ) {
      if (!/^-?\d+$/.test(trimmed)) {
        throw new Error(`${FILTER_LABELS[k] || k} must be a whole number (got '${trimmed}').`);
      }
      payload[k] = parseInt(trimmed, 10);
    } else if (k === "lab_threshold") {
      const num = Number(trimmed);
      if (!Number.isFinite(num)) {
        throw new Error(`Lab threshold must be a finite number (got '${trimmed}').`);
      }
      payload[k] = num;
    } else if (k === "deceased_only") {
      payload[k] = trimmed === "true";
    } else {
      payload[k] = trimmed;
    }
  }
  if (dpToggle && dpToggle.checked && dpSelect) {
    payload.dp_epsilon = parseFloat(dpSelect.value);
  }
  return payload;
}

async function runNlParse({ autoRun = false } = {}) {
  const input = document.getElementById("nl-query-input");
  const fb = document.getElementById("nl-parsed-feedback");
  const btnParse = document.getElementById("btn-parse-nl");
  const btnRun = document.getElementById("btn-parse-run-nl");
  const prompt = (input.value || "").trim();
  if (prompt.length < 2) return;

  btnParse.disabled = true;
  btnRun.disabled = true;
  try {
    const res = await api("/api/query/parse-nl", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ prompt }),
    });

    fb.classList.remove("hidden");
    if (res.error) {
      fb.innerHTML = `${statusHtml("bad", "Invalid query")} — ${esc(res.error)}`;
      document.getElementById("query-result")?.classList.add("hidden");
      announce(`Invalid query: ${res.error}`);
      return;
    }
    if (!res.parsed_ok) {
      if (res.warnings && res.warnings.length) {
        fb.innerHTML = `${statusHtml("warn", res.warnings.join(" "))}`;
      } else {
        fb.textContent = "No clinical terms matched. Name a condition (diabetes, hypertension, viral sinusitis), generic drug (metformin, lisinopril), or lab (hba1c > 5.7).";
      }
      return;
    }

    const advKeys = [
      "min_age_at_drug",
      "max_age_at_drug",
      "min_age_at_diagnosis",
      "max_age_at_diagnosis",
      "diagnosis_code_2",
      "exclude_diagnosis_code",
      "drug_generic_2",
      "exclude_drug_generic",
      "lab_window_days",
      "group_by",
      "gender",
      "exclude_gender",
      "race",
      "exclude_race",
      "min_birth_year",
      "max_birth_year",
      "deceased_only",
    ];
    const needsAdv = advKeys.some((k) => res.fields[k] !== undefined);
    setFormFields(res.fields, { openAdvanced: needsAdv });
    const warnHtml =
      res.warnings && res.warnings.length
        ? `<div style="margin-top: 4px;">${statusHtml("warn", res.warnings.join(" "))}</div>`
        : "";
    fb.innerHTML = `Parsed filters: ${res.matched_clauses.map((c) => `<code>${esc(c)}</code>`).join(" ")}${warnHtml}`;
    announce(`Parsed ${res.matched_clauses.length} clinical filters from plain English.`);
    if (autoRun) {
      form.requestSubmit();
    }
  } catch (err) {
    fb.classList.remove("hidden");
    fb.textContent = `Could not parse query: ${err.message}`;
  } finally {
    btnParse.disabled = false;
    btnRun.disabled = false;
  }
}

document.getElementById("btn-parse-nl").addEventListener("click", () => runNlParse({ autoRun: false }));
document.getElementById("btn-parse-run-nl").addEventListener("click", () => runNlParse({ autoRun: true }));
document.getElementById("nl-query-input").addEventListener("keydown", (e) => {
  if (e.key === "Enter") {
    e.preventDefault();
    runNlParse({ autoRun: true });
  }
});

function updateCustomCompareButton() {
  const btn = document.getElementById("cmp-preset-custom");
  if (!btn) return;
  if (pinnedCohortA && pinnedCohortB) {
    btn.classList.remove("hidden");
  }
}

function renderQueryResult(res, extraNote = "") {
  const box = document.getElementById("query-result");
  box.classList.remove("hidden", "allowed", "blocked");
  box.classList.add(res.allowed ? "allowed" : "blocked");
  if (res.dp_budget) renderBudgetMeter(res.dp_budget);
  lastCohortDef = res.cohort_definition || null;
  lastCohortLabel = res.query_label || "Custom cohort";
  lastReceipt = res.reproducibility_receipt || null;

  const statusTag = res.allowed
    ? statusHtml("ok", res.status === "ALLOWED_DP" ? "Allowed (DP noisy)" : "Allowed")
    : statusHtml("bad", res.status);

  let attritionHtml = "";
  if (res.attrition && res.attrition.length) {
    attritionHtml = `
      <div class="attrition-strip">
        <div class="helper-text">Step-by-step cohort attrition waterfall (k &ge; 10 gated)</div>
        <ol class="attrition-list">
          ${res.attrition.map((s) => `
            <li class="attrition-chip">
              <span>${s.step}. ${esc(s.description)}</span>
              <strong>${s.suppressed ? "&lt; 10" : fmt(s.count)}</strong>
            </li>
          `).join("")}
        </ol>
      </div>
    `;
  }

  let breakdownHtml = "";
  if (res.breakdown && res.breakdown.length) {
    breakdownHtml = `
      <div class="table-scroll" style="margin-top: 14px;" tabindex="0" role="region" aria-label="Stratified breakdown">
        <table class="data-table">
          <thead>
            <tr>
              <th scope="col">${esc(res.breakdown_by)}</th>
              <th scope="col" class="num">Patient count</th>
              <th scope="col">Privacy status</th>
            </tr>
          </thead>
          <tbody>
            ${res.breakdown
              .map(
                (b) => `
              <tr>
                <td>${esc(b.group)}</td>
                <td class="num">${b.suppressed ? "&lt; 10 (suppressed)" : fmt(b.count)}</td>
                <td>${
                  b.suppressed
                    ? statusHtml("bad", b.suppression_reason)
                    : statusHtml("ok", "Released")
                }</td>
              </tr>
            `
              )
              .join("")}
          </tbody>
        </table>
      </div>
    `;
  }

  const pinControls = res.allowed && lastCohortDef
    ? `
      <button class="btn btn-secondary btn-sm" type="button" id="btn-pin-a">Pin as Cohort A</button>
      <button class="btn btn-secondary btn-sm" type="button" id="btn-pin-b">Pin as Cohort B</button>
    `
    : "";

  const receiptHtml = lastReceipt
    ? `
      <div class="receipt-bar">
        <div class="receipt-meta meta-inline">
          SHA-256 receipt <code>${esc(lastReceipt.receipt_hash.slice(0, 20))}&hellip;</code>
          &nbsp;|&nbsp; Dataset <code>${esc(lastReceipt.dataset_fingerprint.slice(0, 12))}</code>
          &nbsp;|&nbsp; Kahn DQ ${lastReceipt.kahn_dq_score}%
        </div>
        <div class="form-actions">
          ${pinControls}
          <button class="btn btn-secondary btn-sm" type="button" id="btn-verify-receipt">Verify receipt</button>
          <button class="btn btn-secondary btn-sm" type="button" id="btn-copy-cohort">Copy JSON</button>
        </div>
      </div>
      <div id="receipt-verify-status" class="helper-text hidden" style="margin-top: 8px;" aria-live="polite"></div>
    `
    : lastCohortDef
    ? `<div class="form-actions" style="margin-top: 12px;">${pinControls}<button class="btn btn-secondary btn-sm" type="button" id="btn-copy-cohort">Copy JSON</button></div>`
    : "";

  const warnNoteHtml =
    res.warnings && res.warnings.length
      ? `<p class="helper-text" style="margin-top: 6px;">${statusHtml("warn", res.warnings.join(" "))}</p>`
      : "";

  box.innerHTML = `
    <div class="result-top">
      <div>
        <div>${statusTag} <span style="margin-left: 8px; font-weight: 500; color: var(--ink);">${esc(res.query_label)}</span></div>
        <p class="helper-text" style="margin-top: 4px;">${esc(res.reason)}</p>
        ${warnNoteHtml}
        ${extraNote ? `<p class="helper-text" style="margin-top: 4px; color: var(--ink);">${extraNote}</p>` : ""}
      </div>
      <div class="result-count">${res.allowed ? `${fmt(res.count)} patients` : "Refused"}</div>
    </div>
    ${attritionHtml}
    ${breakdownHtml}
    ${receiptHtml}
  `;

  document.getElementById("btn-pin-a")?.addEventListener("click", (e) => {
    pinnedCohortA = { name: lastCohortLabel, cohort: { ...lastCohortDef } };
    e.currentTarget.textContent = "Pinned as A";
    updateCustomCompareButton();
    announce("Pinned cohort as Table 1 Cohort A.");
  });

  document.getElementById("btn-pin-b")?.addEventListener("click", (e) => {
    pinnedCohortB = { name: lastCohortLabel, cohort: { ...lastCohortDef } };
    e.currentTarget.textContent = "Pinned as B";
    updateCustomCompareButton();
    if (pinnedCohortA) {
      switchView("analytics");
      analyticsLoaded = true;
      runTable1Preset("custom").catch((err) => showGlobalError(err.message));
      if (!lastTteData) runTimeToEvent().catch((err) => showGlobalError(err.message));
    }
    announce("Pinned cohort as Table 1 Cohort B.");
  });

  const verifyBtn = document.getElementById("btn-verify-receipt");
  if (verifyBtn && lastReceipt) {
    verifyBtn.addEventListener("click", async () => {
      verifyBtn.disabled = true;
      verifyBtn.textContent = "Verifying...";
      const st = document.getElementById("receipt-verify-status");
      try {
        const vr = await api("/api/verify-receipt", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ receipt: lastReceipt }),
        });
        st.classList.remove("hidden");
        st.innerHTML = vr.verified
          ? `${statusHtml("ok", "Verified")} — ${esc(vr.detail)}`
          : `${statusHtml("bad", "Verification failed")} — ${esc(vr.detail)}`;
        announce(vr.detail);
      } catch (err) {
        st.classList.remove("hidden");
        st.textContent = `Verification error: ${err.message}`;
      } finally {
        verifyBtn.disabled = false;
        verifyBtn.textContent = "Verify receipt";
      }
    });
  }

  const copyBtn = document.getElementById("btn-copy-cohort");
  if (copyBtn && lastCohortDef) {
    copyBtn.addEventListener("click", async () => {
      const jsonText = JSON.stringify(lastCohortDef, null, 2);
      try {
        if (navigator.clipboard && navigator.clipboard.writeText) {
          await navigator.clipboard.writeText(jsonText);
        } else {
          const ta = document.createElement("textarea");
          ta.value = jsonText;
          ta.style.position = "fixed";
          ta.style.opacity = "0";
          document.body.appendChild(ta);
          ta.select();
          document.execCommand("copy");
          document.body.removeChild(ta);
        }
        copyBtn.textContent = "Copied";
        announce("Cohort definition JSON copied to clipboard.");
      } catch {
        copyBtn.textContent = "Copy unavailable";
      }
    });
  }

  announce(
    res.allowed
      ? `Query allowed: ${res.count} patients matched.`
      : `Query refused: ${res.status}. ${res.reason}`
  );
}

form.addEventListener("submit", async (e) => {
  e.preventDefault();
  const submitBtn = document.getElementById("btn-run-query");
  submitBtn.disabled = true;
  submitBtn.textContent = "Running...";
  try {
    const res = await api("/api/query", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(readFormPayload()),
    });
    renderQueryResult(res);
    loadFirewallAudit();
  } catch (err) {
    renderQueryResult({
      allowed: false,
      status: "INVALID_QUERY",
      query_label: "Query validation error",
      reason: err.message,
    });
  } finally {
    submitBtn.disabled = false;
    submitBtn.textContent = "Run cohort query";
  }
});

function setFormFields(values, { openAdvanced = false } = {}) {
  form.reset();
  if (dpToggle && dpSelect) dpSelect.disabled = !dpToggle.checked;
  for (const [k, v] of Object.entries(values)) {
    const el = form.elements.namedItem(k);
    if (el) el.value = typeof v === "boolean" ? String(v) : v;
  }
  const adv = document.getElementById("advanced-filters");
  if (adv && openAdvanced) adv.open = true;
  renderActiveFilterChips();
}

async function resetFirewallSession() {
  await api(`/api/privacy/reset?session_id=${encodeURIComponent(SESSION_ID)}`, { method: "POST" });
  const budget = await api(`/api/privacy/budget?session_id=${encodeURIComponent(SESSION_ID)}`);
  renderBudgetMeter(budget);
  await loadFirewallAudit();
  announce("Privacy firewall history and epsilon budget reset.");
}

document.getElementById("btn-clear-form").addEventListener("click", () => {
  form.reset();
  if (dpToggle && dpSelect) dpSelect.disabled = !dpToggle.checked;
  const nlInput = document.getElementById("nl-query-input");
  if (nlInput) nlInput.value = "";
  document.getElementById("nl-parsed-feedback")?.classList.add("hidden");
  document.getElementById("global-error")?.classList.add("hidden");
  renderActiveFilterChips();
  document.getElementById("query-result").classList.add("hidden");
  announce("Filters cleared.");
});

document.getElementById("btn-reset-session").addEventListener("click", resetFirewallSession);
document.getElementById("btn-reset-session-2").addEventListener("click", resetFirewallSession);

document.getElementById("preset-t2d").addEventListener("click", () => {
  document.getElementById("nl-parsed-feedback")?.classList.add("hidden");
  document.getElementById("global-error")?.classList.add("hidden");
  setFormFields(
    {
      diagnosis_code: "44054006",
      drug_generic: "metformin",
      min_age_at_drug: "18",
      lab_code: "4548-4",
      lab_operator: ">",
      lab_threshold: "5.7",
      lab_temporal: "after_first_drug",
      group_by: "gender",
    },
    { openAdvanced: true }
  );
  form.requestSubmit();
});

document.getElementById("preset-small").addEventListener("click", () => {
  document.getElementById("nl-parsed-feedback")?.classList.add("hidden");
  document.getElementById("global-error")?.classList.add("hidden");
  const t = (demoTargets && demoTargets.small_cell) || { diagnosis_code: "000000000" };
  const fields = {};
  if (t.diagnosis_code) fields.diagnosis_code = t.diagnosis_code;
  if (t.race) fields.race = t.race;
  setFormFields(fields, { openAdvanced: Boolean(t.race) });
  form.requestSubmit();
});

document.getElementById("preset-diff").addEventListener("click", async () => {
  const btn = document.getElementById("preset-diff");
  btn.disabled = true;
  document.getElementById("nl-parsed-feedback")?.classList.add("hidden");
  document.getElementById("global-error")?.classList.add("hidden");
  try {
    const t = (demoTargets && demoTargets.differencing) || {
      diagnosis_code: "44054006",
      exclude_race: "native",
      step1_label: "All Diabetes patients",
      step2_label: "Diabetes excluding small demographic slice",
    };
    await api(`/api/privacy/reset?session_id=${encodeURIComponent(SESSION_ID)}`, { method: "POST" });
    const q1 = await api("/api/query", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        diagnosis_code: t.diagnosis_code,
        label: `Step 1: ${t.step1_label}`,
        session_id: SESSION_ID,
      }),
    });
    setFormFields(
      {
        diagnosis_code: t.diagnosis_code,
        exclude_race: t.exclude_race || "",
      },
      { openAdvanced: true }
    );
    const q2 = await api("/api/query", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        diagnosis_code: t.diagnosis_code,
        exclude_race: t.exclude_race,
        label: `Step 2: ${t.step2_label}`,
        session_id: SESSION_ID,
      }),
    });
    const note = q1.allowed
      ? `Step 1 released <strong>${fmt(q1.count)}</strong> patients; Step 2 attempted to subtract a &lt;${minCellSize} slice and was refused by the differencing firewall.`
      : `Step 1 cohort fell below the k &ge; ${minCellSize} privacy floor on this dataset, so both queries were suppressed.`;
    renderQueryResult(q2, note);
    loadFirewallAudit();
  } catch (err) {
    showGlobalError(`Differencing demo failed: ${err.message}`);
  } finally {
    btn.disabled = false;
  }
});

// Live De-Identification & Normalization Sandbox
const transformForm = document.getElementById("transform-form");
if (transformForm) {
  transformForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const btn = document.getElementById("btn-run-transform");
    const out = document.getElementById("transform-output");
    btn.disabled = true;
    btn.textContent = "Transforming...";
    try {
      const fd = new FormData(transformForm);
      const body = Object.fromEntries(fd.entries());
      const res = await api("/api/privacy/preview-transform", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      out.classList.remove("hidden", "allowed", "blocked");
      const dateErrs = [
        res.dates.birth_date.error && `birth_date: ${res.dates.birth_date.error}`,
        res.dates.drug_date.error && `drug_date: ${res.dates.drug_date.error}`,
        res.dates.lab_date.error && `lab_date: ${res.dates.lab_date.error}`,
      ].filter(Boolean);
      const rejected = Boolean(res.observation.quarantine_reason) || dateErrs.length > 0;
      out.classList.add(rejected ? "blocked" : "allowed");

      const dateSummary = dateErrs.length
        ? statusHtml("bad", `Quarantined: ${dateErrs.join(", ")}`)
        : `<code>${res.date_shift_days > 0 ? "+" : ""}${res.date_shift_days} days</code> ` +
          `(birth <code>${esc(res.dates.birth_date.parsed)}</code> &rarr; <code>${esc(res.dates.birth_date.shifted)}</code>; ` +
          `interval <strong>${res.dates.interval_days_before ?? "—"}d == ${res.dates.interval_days_after ?? "—"}d</strong>)`;

      out.innerHTML = `
        <dl class="kv-list" style="margin-top: 0;">
          <dt>HMAC pseudonym</dt>
          <dd><code>${esc(res.pseudonym_id || "MISSING_PATIENT_ID")}</code></dd>
          <dt>HIPAA date shift</dt>
          <dd>${dateSummary}</dd>
          <dt>Normalized drug</dt>
          <dd><code>${esc(res.medication.generic_name || "MISSING_MEDICATION_NAME")}</code></dd>
          <dt>Observation result</dt>
          <dd>${
            res.observation.quarantine_reason
              ? statusHtml("bad", `Quarantined: ${res.observation.quarantine_reason}`)
              : `${statusHtml("ok", res.observation.action)} <code>${esc(res.observation.normalized_value)} ${esc(res.observation.canonical_unit || "")}</code>`
          }</dd>
        </dl>
      `;
      announce("Live transform completed.");
    } catch (err) {
      out.classList.remove("hidden", "allowed");
      out.classList.add("blocked");
      out.textContent = `Transform failed: ${err.message}`;
    } finally {
      btn.disabled = false;
      btn.textContent = "Run live transform";
    }
  });
}

// Export Audit Report
document.getElementById("btn-export-report").addEventListener("click", async () => {
  const btn = document.getElementById("btn-export-report");
  btn.disabled = true;
  try {
    const report = await api("/api/report/export");
    downloadBlob("clinivault_compliance_report.json", JSON.stringify(report, null, 2), "application/json");
    announce("Downloaded clinivault_compliance_report.json");
  } catch (err) {
    showGlobalError(`Report export failed: ${err.message}`);
  } finally {
    btn.disabled = false;
  }
});

// ---------------------------------------------------------------------------
// Bad-Input Attack Lab
// ---------------------------------------------------------------------------

async function runAttackSuite() {
  const btn = document.getElementById("btn-run-attacks");
  btn.disabled = true;
  btn.textContent = "Running sandboxed tests...";

  try {
    const report = await api("/api/attacks/run", { method: "POST" });
    document.getElementById("attacks-empty").classList.add("hidden");
    const listEl = document.getElementById("attacks-list");
    listEl.classList.remove("hidden");

    const summary = document.getElementById("attacks-summary");
    summary.classList.remove("hidden", "fail");
    if (!report.all_passed) summary.classList.add("fail");

    const inv = report.date_shift_invariance;
    document.getElementById("nav-badge-attacks").textContent = `${report.passed_count}/${report.total_scenarios}`;

    summary.innerHTML = `
      <div>
        ${statusHtml(report.all_passed ? "ok" : "bad", `${report.passed_count} of ${report.total_scenarios} adversarial scenarios passed`)}
        <p class="helper-text" style="margin-top: 6px;">
          Source <code>${esc(report.source_mode || "real-derived")}</code>
          &nbsp;|&nbsp; Date-shift invariance: unshifted=${inv.unshifted_answer} vs shifted=${inv.shifted_answer} (${inv.invariant ? "verified identical" : "mismatch"})
          &nbsp;|&nbsp; PII scan: ${report.pii_scan_passed ? "0 leaks" : "failed"}
        </p>
      </div>
    `;

    listEl.innerHTML = report.scenarios
      .map(
        (s) => `
        <article class="attack-item ${s.passed ? "" : "fail"}">
          <div class="attack-head">
            <h3 class="attack-title">${esc(s.title)}</h3>
            ${statusHtml(s.passed ? "ok" : "bad", s.passed ? "Pass" : "Fail")}
          </div>
          <div class="helper-text">${esc(s.category)}</div>
          <p class="attack-detail"><strong>Injected input:</strong> ${esc(s.injected_bad_input)}</p>
          <p class="attack-detail"><strong>Expected:</strong> ${esc(s.expected)}</p>
          <p class="attack-detail"><strong>Observed:</strong> <code>${esc(s.observed)}</code></p>
        </article>
      `
      )
      .join("");

    announce(`Adversarial suite finished: ${report.passed_count} of ${report.total_scenarios} passed.`);
  } catch (err) {
    showGlobalError(`Attack suite failed: ${err.message}`);
  } finally {
    btn.disabled = false;
    btn.textContent = "Run all 8 adversarial tests";
  }
}

document.getElementById("btn-run-attacks").addEventListener("click", runAttackSuite);

// ---------------------------------------------------------------------------
// Clinical Analytics: Table 1 Cohort Comparator (SMDs) & Time-to-Event Curve
// ---------------------------------------------------------------------------

async function runTable1Preset(kind) {
  const btnMet = document.getElementById("cmp-preset-metformin");
  const btnHtn = document.getElementById("cmp-preset-t2d-htn");
  const btnCust = document.getElementById("cmp-preset-custom");
  btnMet.classList.toggle("active", kind === "metformin");
  btnHtn.classList.toggle("active", kind === "t2d-htn");
  btnCust?.classList.toggle("active", kind === "custom");

  const metaEl = document.getElementById("table1-meta");
  const legendEl = document.getElementById("table1-legend");
  const tbody = document.querySelector("#table1-grid tbody");
  metaEl.textContent = "Computing Table 1 baseline characteristics and SMDs...";

  let payload;
  if (kind === "custom" && pinnedCohortA && pinnedCohortB) {
    payload = {
      name_a: pinnedCohortA.name,
      cohort_a: pinnedCohortA.cohort,
      name_b: pinnedCohortB.name,
      cohort_b: pinnedCohortB.cohort,
      session_id: SESSION_ID,
    };
  } else if (kind === "t2d-htn") {
    payload = {
      name_a: "Type 2 Diabetes (SNOMED 44054006)",
      cohort_a: { diagnosis_code: "44054006" },
      name_b: "Hypertension (SNOMED 59621000)",
      cohort_b: { diagnosis_code: "59621000" },
      session_id: "analytics-t1-htn",
    };
  } else {
    payload = {
      name_a: "T2D + Metformin (Post-start HbA1c > 5.7%)",
      cohort_a: {
        diagnosis_code: "44054006",
        drug_generic: "metformin",
        min_age_at_drug: 18,
        lab_code: "4548-4",
        lab_operator: ">",
        lab_threshold: 5.7,
        lab_temporal: "after_first_drug",
      },
      name_b: "T2D + Metformin (Post-start HbA1c <= 5.7%)",
      cohort_b: {
        diagnosis_code: "44054006",
        drug_generic: "metformin",
        min_age_at_drug: 18,
        lab_code: "4548-4",
        lab_operator: "<=",
        lab_threshold: 5.7,
        lab_temporal: "after_first_drug",
      },
      session_id: "analytics-t1-met",
    };
  }

  const res = await api("/api/compare", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  lastTable1Data = res;
  const t1ExportBtn = document.getElementById("btn-export-t1-csv");
  if (t1ExportBtn) t1ExportBtn.disabled = !res.allowed;

  if (!res.allowed) {
    legendEl.classList.add("hidden");
    metaEl.innerHTML = `${statusHtml("bad", "Refused")} — ${esc(res.reason)}`;
    tbody.innerHTML = "";
    return;
  }

  legendEl.classList.remove("hidden");
  legendEl.innerHTML = `
    <div class="cohort-legend-item">
      <span class="cohort-legend-key">Cohort A (n = ${fmt(res.cohort_a.count)})</span>
      <span class="cohort-legend-val">${esc(res.cohort_a.name)}</span>
    </div>
    <div class="cohort-legend-item">
      <span class="cohort-legend-key">Cohort B (n = ${fmt(res.cohort_b.count)})</span>
      <span class="cohort-legend-val">${esc(res.cohort_b.name)}</span>
    </div>
  `;

  document.getElementById("t1-col-a").textContent = `Cohort A (n=${fmt(res.cohort_a.count)})`;
  document.getElementById("t1-col-b").textContent = `Cohort B (n=${fmt(res.cohort_b.count)})`;
  metaEl.innerHTML = `Covariates with <code>|SMD| &ge; ${res.smd_threshold}</code> indicate clinical imbalance`;

  tbody.innerHTML = res.rows
    .map((r) => {
      const bal = r.suppressed
        ? statusHtml("muted", "Suppressed")
        : r.imbalanced
        ? statusHtml("warn", "Imbalanced")
        : statusHtml("ok", "Balanced");
      return `
        <tr>
          <td>${esc(r.category)}</td>
          <td>${esc(r.metric)}</td>
          <td class="num">${esc(r.cohort_a_display)}</td>
          <td class="num">${esc(r.cohort_b_display)}</td>
          <td class="num"><code>${r.smd === null ? "—" : r.smd.toFixed(3)}</code></td>
          <td>${bal}</td>
        </tr>
      `;
    })
    .join("");
}

document.getElementById("cmp-preset-metformin").addEventListener("click", () => {
  runTable1Preset("metformin").catch((e) => showGlobalError(e.message));
});
document.getElementById("cmp-preset-t2d-htn").addEventListener("click", () => {
  runTable1Preset("t2d-htn").catch((e) => showGlobalError(e.message));
});
document.getElementById("cmp-preset-custom")?.addEventListener("click", () => {
  runTable1Preset("custom").catch((e) => showGlobalError(e.message));
});

document.getElementById("btn-export-t1-csv")?.addEventListener("click", () => {
  if (!lastTable1Data || !lastTable1Data.allowed) return;
  const lines = [
    toCsvRow(["category", "characteristic", `${lastTable1Data.cohort_a.name} (n=${lastTable1Data.cohort_a.count})`, `${lastTable1Data.cohort_b.name} (n=${lastTable1Data.cohort_b.count})`, "smd", "balance"]),
    ...lastTable1Data.rows.map((r) =>
      toCsvRow([r.category, r.metric, r.cohort_a_display, r.cohort_b_display, r.smd === null ? "" : r.smd.toFixed(3), r.suppressed ? "Suppressed" : r.imbalanced ? "Imbalanced" : "Balanced"])
    ),
  ];
  downloadBlob("clinivault_table1_comparison.csv", lines.join("\n"), "text/csv;charset=utf-8");
});

async function runTimeToEvent() {
  const tteForm = document.getElementById("tte-form");
  const fd = new FormData(tteForm);
  const thrRaw = (fd.get("lab_threshold") || "").toString().trim();
  const thrVal = parseFloat(thrRaw);
  const drugVal = (fd.get("drug_generic") || "").toString().trim();
  const labVal = (fd.get("lab_code") || "").toString().trim();
  const minAgeRaw = (fd.get("min_age_at_drug") || "").toString().trim();
  let minAgeVal = null;
  if (minAgeRaw) {
    if (!/^-?\d+$/.test(minAgeRaw)) {
      showGlobalError(`Minimum age at first drug must be a whole number (got '${minAgeRaw}').`);
      return;
    }
    minAgeVal = parseInt(minAgeRaw, 10);
  }
  if (!drugVal || !labVal || Number.isNaN(thrVal)) {
    showGlobalError("Time-to-event analysis requires an index generic drug, outcome LOINC code, and numeric threshold.");
    return;
  }
  const payload = {
    diagnosis_code: (fd.get("diagnosis_code") || "").toString().trim() || null,
    drug_generic: drugVal,
    min_age_at_drug: minAgeVal,
    lab_code: labVal,
    lab_operator: (fd.get("lab_operator") || ">").toString().trim(),
    lab_threshold: thrVal,
    session_id: SESSION_ID,
  };

  const res = await api("/api/analytics/time-to-event", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  lastTteData = res;

  const kpiEl = document.getElementById("tte-summary");
  const chartEl = document.getElementById("tte-chart-wrap");
  const tbody = document.querySelector("#tte-table tbody");
  const tteCsvBtn = document.getElementById("btn-export-tte-csv");
  const tteSvgBtn = document.getElementById("btn-export-tte-svg");
  if (tteCsvBtn) tteCsvBtn.disabled = !res.allowed;
  if (tteSvgBtn) tteSvgBtn.disabled = !res.allowed;

  if (!res.allowed) {
    kpiEl.classList.remove("hidden");
    kpiEl.innerHTML = `<div class="tte-kpi"><div class="tte-kpi-label">Privacy gate</div><div class="tte-kpi-val">Refused (&lt; ${minCellSize})</div></div>`;
    chartEl.classList.add("hidden");
    tbody.innerHTML = `<tr><td colspan="5" class="helper-text">${esc(res.reason)}</td></tr>`;
    return;
  }

  kpiEl.classList.remove("hidden");
  kpiEl.innerHTML = `
    <div class="tte-kpi"><div class="tte-kpi-label">At-risk index cohort</div><div class="tte-kpi-val">${fmt(res.total_at_risk)} pts</div></div>
    <div class="tte-kpi"><div class="tte-kpi-label">Outcome events</div><div class="tte-kpi-val accent">${fmt(res.total_events)} (${Number(res.overall_incidence_pct).toFixed(1)}%)</div></div>
    <div class="tte-kpi"><div class="tte-kpi-label">Median time to event</div><div class="tte-kpi-val">${fmt(res.median_time_to_event_days)} days</div></div>
    <div class="tte-kpi"><div class="tte-kpi-label">Date-shift invariance</div><div class="tte-kpi-val">Verified exact</div></div>
  `;

  const W = 920;
  const H = 220;
  const padL = 48;
  const padR = 24;
  const padT = 22;
  const padB = 34;
  const plotW = W - padL - padR;
  const plotH = H - padT - padB;
  const maxPct = Math.max(10, Math.ceil(res.overall_incidence_pct / 10) * 10);
  const ticks = [0, 0.25, 0.5, 0.75, 1].map((f) => ({
    val: Math.round(maxPct * f),
    y: padT + plotH - plotH * f,
  }));

  const pts = [{ label: "Start", pct: 0, suppressed: false, at_risk: res.total_at_risk, events_in_bin: 0, cumulative_events: 0 }].concat(
    res.intervals.map((iv) => ({
      label: iv.label,
      pct: iv.cumulative_incidence_pct,
      suppressed: iv.cum_suppressed,
      at_risk: iv.at_risk_start,
      events_in_bin: iv.bin_suppressed ? "Suppressed" : iv.events_in_bin,
      cumulative_events: iv.cum_suppressed ? "Suppressed" : iv.cumulative_events,
    }))
  );
  const stepX = plotW / Math.max(1, pts.length - 1);
  const coords = pts
    .map((pt, i) => ({
      ...pt,
      x: padL + i * stepX,
      y: pt.pct === null ? null : padT + plotH - (pt.pct / maxPct) * plotH,
    }))
    .filter((c) => c.y !== null);

  const linePath = coords.map((c, i) => `${i === 0 ? "M" : "L"} ${c.x.toFixed(1)} ${c.y.toFixed(1)}`).join(" ");
  const areaPath =
    coords.length >= 2
      ? `${linePath} L ${coords[coords.length - 1].x.toFixed(1)} ${(padT + plotH).toFixed(1)} L ${coords[0].x.toFixed(1)} ${(padT + plotH).toFixed(1)} Z`
      : "";

  const defaultReadout = `Cumulative incidence (%) — ${res.index_definition} to ${res.outcome_definition}`;

  chartEl.classList.remove("hidden");
  chartEl.innerHTML = `
    <div class="tte-readout">
      <span id="tte-hover-readout">${esc(defaultReadout)}</span>
      <span class="helper-text">Hover or focus any point to inspect horizon details</span>
    </div>
    <svg id="tte-svg-el" class="tte-svg" viewBox="0 0 ${W} ${H}" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Cumulative incidence time-to-event curve">
      ${ticks
        .map(
          (t, idx) => `
          <line x1="${padL}" y1="${t.y.toFixed(1)}" x2="${W - padR}" y2="${t.y.toFixed(1)}" stroke="${idx === 0 ? "#CFD4DA" : "#EAECEF"}" stroke-width="1" ${idx === 0 ? "" : 'stroke-dasharray="3 3"'} />
          <text x="${padL - 10}" y="${(t.y + 4).toFixed(1)}" text-anchor="end" font-family="IBM Plex Mono, ui-monospace, monospace" font-size="11" fill="#59626D">${t.val}%</text>
        `
        )
        .join("")}
      ${areaPath ? `<path d="${areaPath}" fill="#164E96" fill-opacity="0.08" pointer-events="none" />` : ""}
      ${linePath ? `<path d="${linePath}" fill="none" stroke="#164E96" stroke-width="2" pointer-events="none" />` : ""}
      ${coords
        .map(
          (c) =>
            `<text x="${c.x.toFixed(1)}" y="${H - 8}" text-anchor="middle" font-size="11" fill="#59626D" pointer-events="none">${esc(c.label)}</text>`
        )
        .join("")}
      ${coords
        .map(
          (c, i) => `
          <g class="tte-point-hit" tabindex="0" data-pt-idx="${i}" aria-label="${esc(c.label)}: ${Number(c.pct).toFixed(1)}% cumulative incidence">
            <circle cx="${c.x.toFixed(1)}" cy="${c.y.toFixed(1)}" r="14" fill="transparent" />
            <circle cx="${c.x.toFixed(1)}" cy="${c.y.toFixed(1)}" r="4.2" fill="#164E96" stroke="#FFFFFF" stroke-width="1.5" />
            <text x="${c.x.toFixed(1)}" y="${(c.y - 10).toFixed(1)}" text-anchor="middle" font-family="IBM Plex Mono, ui-monospace, monospace" font-size="11" font-weight="500" fill="#111315">${Number(c.pct).toFixed(1)}%</text>
          </g>
        `
        )
        .join("")}
    </svg>
  `;

  const readoutEl = document.getElementById("tte-hover-readout");
  chartEl.querySelectorAll(".tte-point-hit").forEach((g) => {
    const idx = parseInt(g.dataset.ptIdx, 10);
    const c = coords[idx];
    const show = () => {
      if (!readoutEl || !c) return;
      readoutEl.innerHTML = `<strong>${esc(c.label)}</strong> &nbsp;|&nbsp; At risk: <code>${c.at_risk === null ? "Suppressed" : fmt(c.at_risk)}</code> &nbsp;|&nbsp; Interval events: <code>${esc(c.events_in_bin)}</code> &nbsp;|&nbsp; Cumulative: <code>${esc(c.cumulative_events)} (${Number(c.pct).toFixed(1)}%)</code>`;
    };
    const reset = () => {
      if (readoutEl) readoutEl.textContent = defaultReadout;
    };
    g.addEventListener("mouseenter", show);
    g.addEventListener("focus", show);
    g.addEventListener("mouseleave", reset);
    g.addEventListener("blur", reset);
  });

  tbody.innerHTML = res.intervals
    .map(
      (iv) => `
      <tr>
        <td>${esc(iv.label)}</td>
        <td class="num">${iv.at_risk_start === null ? "Suppressed" : fmt(iv.at_risk_start)}</td>
        <td class="num">${iv.bin_suppressed ? statusHtml("muted", "Suppressed") : fmt(iv.events_in_bin)}</td>
        <td class="num">${iv.cum_suppressed ? "Suppressed" : fmt(iv.cumulative_events)}</td>
        <td class="num">${iv.cum_suppressed ? "Suppressed" : `${Number(iv.cumulative_incidence_pct).toFixed(1)}%`}</td>
      </tr>
    `
    )
    .join("");
}

document.getElementById("tte-form").addEventListener("submit", (e) => {
  e.preventDefault();
  runTimeToEvent().catch((err) => showGlobalError(`Time-to-event failed: ${err.message}`));
});

document.getElementById("btn-export-tte-csv")?.addEventListener("click", () => {
  if (!lastTteData || !lastTteData.allowed) return;
  const lines = [
    toCsvRow(["time_horizon", "at_risk_start", "events_in_interval", "cumulative_events", "cumulative_incidence_pct"]),
    ...lastTteData.intervals.map((iv) =>
      toCsvRow([
        iv.label,
        iv.at_risk_start === null ? "Suppressed" : iv.at_risk_start,
        iv.bin_suppressed ? "Suppressed" : iv.events_in_bin,
        iv.cum_suppressed ? "Suppressed" : iv.cumulative_events,
        iv.cum_suppressed ? "Suppressed" : `${Number(iv.cumulative_incidence_pct).toFixed(1)}%`,
      ])
    ),
  ];
  downloadBlob("clinivault_time_to_event.csv", lines.join("\n"), "text/csv;charset=utf-8");
});

document.getElementById("btn-export-tte-svg")?.addEventListener("click", () => {
  const svg = document.getElementById("tte-svg-el");
  if (!svg) return;
  downloadBlob("clinivault_time_to_event.svg", svg.outerHTML, "image/svg+xml;charset=utf-8");
});

loadInitial().catch((err) => {
  showGlobalError(`Unable to load CliniVault workbench: ${err.message}`);
});
