// As.Tr.Id frontend - vanilla JS, no build step, no external dependencies.
// Talks to the same-origin FastAPI backend under /api/v1/* and /health.

const API = "";

// Two real rows pulled from the actual CICIDS2017 dataset (not synthetic) -
// one BENIGN flow and one DDoS flow the trained model correctly flags, used
// to seed the "single flow" tester below.
const SAMPLE_BENIGN = {"Destination Port": 54865, "Flow Duration": 3, "Total Fwd Packets": 2, "Total Backward Packets": 0, "Total Length of Fwd Packets": 12, "Total Length of Bwd Packets": 0, "Fwd Packet Length Max": 6, "Fwd Packet Length Min": 6, "Fwd Packet Length Mean": 6, "Fwd Packet Length Std": 0, "Bwd Packet Length Max": 0, "Bwd Packet Length Min": 0, "Bwd Packet Length Mean": 0, "Bwd Packet Length Std": 0, "Flow Bytes/s": 4000000, "Flow Packets/s": 666666.6667, "Flow IAT Mean": 3, "Flow IAT Std": 0, "Flow IAT Max": 3, "Flow IAT Min": 3, "Fwd IAT Total": 3, "Fwd IAT Mean": 3, "Fwd IAT Std": 0, "Fwd IAT Max": 3, "Fwd IAT Min": 3, "Bwd IAT Total": 0, "Bwd IAT Mean": 0, "Bwd IAT Std": 0, "Bwd IAT Max": 0, "Bwd IAT Min": 0, "Fwd PSH Flags": 0, "Bwd PSH Flags": 0, "Fwd URG Flags": 0, "Bwd URG Flags": 0, "Fwd Header Length": 40, "Bwd Header Length": 0, "Fwd Packets/s": 666666.6667, "Bwd Packets/s": 0, "Min Packet Length": 6, "Max Packet Length": 6, "Packet Length Mean": 6, "Packet Length Std": 0, "Packet Length Variance": 0, "FIN Flag Count": 0, "SYN Flag Count": 0, "RST Flag Count": 0, "PSH Flag Count": 0, "ACK Flag Count": 1, "URG Flag Count": 0, "CWE Flag Count": 0, "ECE Flag Count": 0, "Down/Up Ratio": 0, "Average Packet Size": 9, "Avg Fwd Segment Size": 6, "Avg Bwd Segment Size": 0, "Fwd Header Length.1": 40, "Fwd Avg Bytes/Bulk": 0, "Fwd Avg Packets/Bulk": 0, "Fwd Avg Bulk Rate": 0, "Bwd Avg Bytes/Bulk": 0, "Bwd Avg Packets/Bulk": 0, "Bwd Avg Bulk Rate": 0, "Subflow Fwd Packets": 2, "Subflow Fwd Bytes": 12, "Subflow Bwd Packets": 0, "Subflow Bwd Bytes": 0, "Init_Win_bytes_forward": 33, "Init_Win_bytes_backward": -1, "act_data_pkt_fwd": 1, "min_seg_size_forward": 20, "Active Mean": 0, "Active Std": 0, "Active Max": 0, "Active Min": 0, "Idle Mean": 0, "Idle Std": 0, "Idle Max": 0, "Idle Min": 0};

const SAMPLE_ATTACK = {"Destination Port": 80, "Flow Duration": 80034360, "Total Fwd Packets": 8, "Total Backward Packets": 4, "Total Length of Fwd Packets": 56, "Total Length of Bwd Packets": 11601, "Fwd Packet Length Max": 20, "Fwd Packet Length Min": 0, "Fwd Packet Length Mean": 7, "Fwd Packet Length Std": 5.656854249, "Bwd Packet Length Max": 8760, "Bwd Packet Length Min": 0, "Bwd Packet Length Mean": 2900.25, "Bwd Packet Length Std": 4128.319301, "Flow Bytes/s": 145.6499433, "Flow Packets/s": 0.149935603, "Flow IAT Mean": 7275850.909, "Flow IAT Std": 21100000, "Flow IAT Max": 70600000, "Flow IAT Min": 6, "Fwd IAT Total": 78700000, "Fwd IAT Mean": 11200000, "Fwd IAT Std": 26300000, "Fwd IAT Max": 70600000, "Fwd IAT Min": 247, "Bwd IAT Total": 1354806, "Bwd IAT Mean": 451602, "Bwd IAT Std": 777575.2592, "Bwd IAT Max": 1349464, "Bwd IAT Min": 190, "Fwd PSH Flags": 0, "Bwd PSH Flags": 0, "Fwd URG Flags": 0, "Bwd URG Flags": 0, "Fwd Header Length": 172, "Bwd Header Length": 92, "Fwd Packets/s": 0.099957068, "Bwd Packets/s": 0.049978534, "Min Packet Length": 0, "Max Packet Length": 8760, "Packet Length Mean": 897.1538462, "Packet Length Std": 2488.507044, "Packet Length Variance": 6192667.308, "FIN Flag Count": 0, "SYN Flag Count": 0, "RST Flag Count": 0, "PSH Flag Count": 0, "ACK Flag Count": 1, "URG Flag Count": 0, "CWE Flag Count": 0, "ECE Flag Count": 0, "Down/Up Ratio": 0, "Average Packet Size": 971.9166667, "Avg Fwd Segment Size": 7, "Avg Bwd Segment Size": 2900.25, "Fwd Header Length.1": 172, "Fwd Avg Bytes/Bulk": 0, "Fwd Avg Packets/Bulk": 0, "Fwd Avg Bulk Rate": 0, "Bwd Avg Bytes/Bulk": 0, "Bwd Avg Packets/Bulk": 0, "Bwd Avg Bulk Rate": 0, "Subflow Fwd Packets": 8, "Subflow Fwd Bytes": 56, "Subflow Bwd Packets": 4, "Subflow Bwd Bytes": 11601, "Init_Win_bytes_forward": 256, "Init_Win_bytes_backward": 229, "act_data_pkt_fwd": 6, "min_seg_size_forward": 20, "Active Mean": 939, "Active Std": 0, "Active Max": 939, "Active Min": 939, "Idle Mean": 39300000, "Idle Std": 44200000, "Idle Max": 70600000, "Idle Min": 8072664};

const $ = (sel) => document.querySelector(sel);
const fmtPct = (x) => (x == null ? "—" : `${(x * 100).toFixed(1)}%`);

// ---------------- theme toggle (defaults to light, remembers choice) ----------------

function applyTheme(theme) {
  document.documentElement.setAttribute("data-theme", theme);
  const btn = $("#themeToggle");
  if (btn) btn.textContent = theme === "dark" ? "☀" : "☾";
}

(function initTheme() {
  let saved = null;
  try {
    saved = localStorage.getItem("astrid-theme");
  } catch (e) { /* private browsing / storage blocked - fall through to default */ }
  applyTheme(saved === "dark" ? "dark" : "light");
})();

document.addEventListener("DOMContentLoaded", () => {
  const btn = $("#themeToggle");
  if (!btn) return;
  btn.addEventListener("click", () => {
    const current = document.documentElement.getAttribute("data-theme") === "dark" ? "dark" : "light";
    const next = current === "dark" ? "light" : "dark";
    applyTheme(next);
    try { localStorage.setItem("astrid-theme", next); } catch (e) { /* ignore */ }
  });
});

// ---------------- boot: health + model info + metrics ----------------

async function boot() {
  const dot = $("#statusDot");
  const text = $("#statusText");
  try {
    const health = await fetch(`${API}/health`).then((r) => r.json());
    if (health.model_loaded) {
      dot.classList.add("online");
      text.textContent = "Model online";
      $("#cardModelStatus").textContent = "Online";
    } else {
      dot.classList.add("offline");
      text.textContent = "Model not loaded";
      $("#cardModelStatus").textContent = "Not loaded";
    }
  } catch (e) {
    dot.classList.add("offline");
    text.textContent = "Backend unreachable";
    $("#cardModelStatus").textContent = "Unreachable";
    return;
  }

  try {
    const info = await fetch(`${API}/api/v1/model/info`).then((r) => r.json());
    $("#cardFeatures").textContent = info.n_features ?? "—";
    $("#cardClasses").textContent = (info.attack_classes || []).length;
  } catch (e) { /* model not loaded - cards already say so */ }

  try {
    const res = await fetch(`${API}/api/v1/model/metrics`);
    if (res.ok) {
      const m = await res.json();
      $("#cardAccuracy").textContent = fmtPct(m.end_to_end_accuracy);
      $("#cardGateF1").textContent = m.isolation_forest_binary_f1 != null ? m.isolation_forest_binary_f1.toFixed(3) : "—";
      $("#cardClfF1").textContent = m.random_forest_macro_f1 != null ? m.random_forest_macro_f1.toFixed(3) : "—";
    } else {
      $("#cardAccuracy").textContent = "n/a";
      $("#cardGateF1").textContent = "n/a";
      $("#cardClfF1").textContent = "n/a";
    }
  } catch (e) { /* results/metrics.json not present - fine, cards say n/a */ }
}

// ---------------- single flow tester ----------------

$("#flowInput").value = JSON.stringify(SAMPLE_BENIGN, null, 2);

document.querySelectorAll("[data-sample]").forEach((btn) => {
  btn.addEventListener("click", () => {
    const sample = btn.dataset.sample === "benign" ? SAMPLE_BENIGN : SAMPLE_ATTACK;
    $("#flowInput").value = JSON.stringify(sample, null, 2);
  });
});

$("#runDetect").addEventListener("click", async () => {
  const box = $("#detectResult");
  let flow;
  try {
    flow = JSON.parse($("#flowInput").value);
  } catch (e) {
    box.hidden = false;
    box.className = "result-box anomaly";
    box.textContent = "Invalid JSON: " + e.message;
    return;
  }

  $("#runDetect").disabled = true;
  $("#runDetect").textContent = "Running…";
  try {
    const res = await fetch(`${API}/api/v1/detect`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ flow }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || "Request failed");

    box.hidden = false;
    box.className = "result-box " + (data.is_anomaly ? "anomaly" : "benign");
    box.innerHTML = "";
    const rows = [
      ["Verdict", data.is_anomaly ? "ANOMALY" : "Benign"],
      ["Attack type", data.attack_type],
      ["Severity", data.severity],
      ["Confidence", data.confidence != null ? (data.confidence * 100).toFixed(1) + "%" : "—"],
      ["Anomaly score", data.anomaly_score.toFixed(4)],
    ];
    for (const [k, v] of rows) {
      const line = document.createElement("div");
      line.className = "result-line";
      line.innerHTML = `<span class="k">${k}</span><span class="v">${v}</span>`;
      box.appendChild(line);
    }
  } catch (e) {
    box.hidden = false;
    box.className = "result-box anomaly";
    box.textContent = "Error: " + e.message;
  } finally {
    $("#runDetect").disabled = false;
    $("#runDetect").textContent = "Run detection";
  }
});

// ---------------- CSV scan ----------------

let lastSummary = null;
let lastFlaggedIncidents = [];

const SEVERITY_RANK = { Critical: 3, High: 2, Medium: 1, None: 0 };

// Picks the highest-priority individual detections out of a scan's rows -
// used both for the "Flagged incidents" panel and as context sent to the AI
// incident report, so the report can reference real events instead of just
// the aggregate counts.
function pickFlaggedIncidents(rows, limit = 8) {
  return rows
    .filter((r) => r.is_anomaly)
    .sort((a, b) => {
      const sevDiff = (SEVERITY_RANK[b.severity] ?? 0) - (SEVERITY_RANK[a.severity] ?? 0);
      if (sevDiff !== 0) return sevDiff;
      return (b.confidence ?? 0) - (a.confidence ?? 0);
    })
    .slice(0, limit);
}

function renderFlaggedList(incidents) {
  const container = $("#flaggedList");
  if (!incidents.length) {
    container.innerHTML = '<div class="flagged-empty">No anomalies were flagged in this scan.</div>';
    return;
  }
  container.innerHTML = "";
  incidents.forEach((inc, i) => {
    const row = document.createElement("div");
    row.className = "flagged-item";
    row.innerHTML = `
      <span class="rank">#${i + 1}</span>
      <span class="sev-tag ${inc.severity}">${inc.severity}</span>
      <span class="attack-name">${inc.attack_type}</span>
      <span class="row-idx">row ${inc.index}</span>
      <span class="conf">${inc.confidence != null ? (inc.confidence * 100).toFixed(0) + "%" : "—"}</span>
    `;
    container.appendChild(row);
  });
}

function renderBars(container, counts, sevMode) {
  container.innerHTML = "";
  const entries = Object.entries(counts).sort((a, b) => b[1] - a[1]);
  if (entries.length === 0) {
    container.innerHTML = '<div style="color:var(--text-faint);font-size:12px;">None detected</div>';
    return;
  }
  const max = Math.max(...entries.map(([, v]) => v));
  for (const [name, count] of entries) {
    const row = document.createElement("div");
    row.className = "bar-row";
    const fillClass = sevMode ? `bar-fill sev-${name}` : "bar-fill";
    row.innerHTML = `
      <span class="bar-name" title="${name}">${name}</span>
      <span class="bar-track"><span class="${fillClass}" style="width:${(count / max) * 100}%"></span></span>
      <span class="bar-count">${count}</span>
    `;
    container.appendChild(row);
  }
}

function addEventRow(row) {
  const tbody = $("#eventTableBody");
  const tr = document.createElement("tr");
  if (row.is_anomaly) tr.classList.add("is-anomaly");
  tr.innerHTML = `
    <td>${row.index}</td>
    <td><span class="pill ${row.is_anomaly ? "anomaly" : "benign"}">${row.is_anomaly ? "ANOMALY" : "benign"}</span></td>
    <td>${row.attack_type}</td>
    <td><span class="sev-tag ${row.severity}">${row.severity}</span></td>
    <td>${row.confidence != null ? (row.confidence * 100).toFixed(0) + "%" : "—"}</td>
    <td>${row.anomaly_score.toFixed(3)}</td>
  `;
  tbody.prepend(tr);
  // Cap the DOM table so a large scan doesn't bloat the page.
  while (tbody.children.length > 300) tbody.removeChild(tbody.lastChild);
}

async function replayRows(rows, summary) {
  const total = rows.length;
  let shown = 0;
  let anomalies = 0;
  const attackCounts = {};
  const severityCounts = {};

  $("#eventTableBody").innerHTML = "";
  $("#attackBars").innerHTML = "";
  $("#severityBars").innerHTML = "";

  // Reveal rows in short batches so a 500-1000 row scan animates in a few
  // seconds instead of instantly dumping the whole table (this replay is
  // purely a presentation choice - the detection itself already ran
  // server-side in the /api/v1/scan request).
  const batchSize = Math.max(1, Math.ceil(total / 120));
  for (let i = 0; i < total; i += batchSize) {
    const batch = rows.slice(i, i + batchSize);
    for (const row of batch) {
      shown++;
      if (row.is_anomaly) {
        anomalies++;
        attackCounts[row.attack_type] = (attackCounts[row.attack_type] || 0) + 1;
        severityCounts[row.severity] = (severityCounts[row.severity] || 0) + 1;
      }
      addEventRow(row);
    }
    $("#kpiTotal").textContent = shown;
    $("#kpiAnomalies").textContent = anomalies;
    $("#kpiRate").textContent = shown ? ((anomalies / shown) * 100).toFixed(1) + "%" : "0%";
    renderBars($("#attackBars"), attackCounts, false);
    renderBars($("#severityBars"), severityCounts, true);
    await new Promise((r) => setTimeout(r, 16));
  }

  // Snap final numbers to the authoritative server-computed summary.
  $("#kpiTotal").textContent = summary.total_events;
  $("#kpiAnomalies").textContent = summary.anomaly_count;
  $("#kpiRate").textContent = fmtPct(summary.anomaly_rate);
  renderBars($("#attackBars"), summary.attack_counts, false);
  renderBars($("#severityBars"), summary.severity_counts, true);
}

$("#scanForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const fileInput = $("#csvFile");
  if (!fileInput.files.length) return;

  const btn = $("#runScan");
  btn.disabled = true;
  btn.textContent = "Scanning…";
  $("#scanProgress").hidden = false;
  $("#askSoc").disabled = true;
  $("#socReport").hidden = true;
  $("#flaggedList").innerHTML = '<div class="flagged-empty">Scanning…</div>';

  try {
    const form = new FormData();
    form.append("file", fileInput.files[0]);
    const maxRows = $("#maxRows").value || 500;
    const res = await fetch(`${API}/api/v1/scan?max_rows=${encodeURIComponent(maxRows)}`, {
      method: "POST",
      body: form,
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || "Scan failed");

    lastSummary = data.summary;
    lastFlaggedIncidents = pickFlaggedIncidents(data.rows);
    renderFlaggedList(lastFlaggedIncidents);
    await replayRows(data.rows, data.summary);
    $("#askSoc").disabled = false;
  } catch (e) {
    $("#kpiTotal").textContent = "—";
    alert("Scan failed: " + e.message);
  } finally {
    btn.disabled = false;
    btn.textContent = "Start scan";
  }
});

// ---------------- AI incident report rendering ----------------

function escapeHtml(s) {
  const div = document.createElement("div");
  div.textContent = s;
  return div.innerHTML;
}

const RISK_WORDS = ["Critical", "High", "Medium", "Low"];

// Renders a report following the "## SECTION TITLE" convention requested in
// backend/llm.py's prompt. Falls back to plain preformatted text (still
// escaped) if the model didn't follow that convention - a local LLM isn't
// guaranteed to, and this must never silently drop content.
function renderReport(container, text) {
  const sections = text.split(/\n(?=##\s)/).map((s) => s.trim()).filter(Boolean);
  const parsed = sections
    .map((s) => {
      const m = s.match(/^##\s*(.+?)\s*\n([\s\S]*)$/);
      return m ? { title: m[1].trim(), body: m[2].trim() } : null;
    })
    .filter(Boolean);

  if (parsed.length === 0) {
    container.className = "soc-report plain";
    container.textContent = text;
    return;
  }

  container.className = "soc-report";
  container.innerHTML = "";

  for (const { title, body } of parsed) {
    const section = document.createElement("div");
    section.className = "report-section";

    const h4 = document.createElement("h4");
    h4.textContent = title;
    if (/executive summary/i.test(title)) {
      const found = RISK_WORDS.find((w) => new RegExp(`\\b${w}\\b`, "i").test(body));
      if (found) {
        const badge = document.createElement("span");
        badge.className = `report-risk ${found}`;
        badge.textContent = found + " risk";
        h4.appendChild(badge);
      }
    }
    section.appendChild(h4);

    // Turn consecutive numbered/bulleted lines into a real list; everything
    // else becomes paragraphs, split on blank lines.
    const lines = body.split("\n").map((l) => l.trim()).filter(Boolean);
    let list = null;
    for (const line of lines) {
      const bulletMatch = line.match(/^(?:\d+[.)]|[-*])\s+(.*)$/);
      if (bulletMatch) {
        if (!list) {
          list = document.createElement("ol");
          section.appendChild(list);
        }
        const li = document.createElement("li");
        li.innerHTML = escapeHtml(bulletMatch[1]);
        list.appendChild(li);
      } else {
        list = null;
        const p = document.createElement("p");
        p.innerHTML = escapeHtml(line);
        section.appendChild(p);
      }
    }
    container.appendChild(section);
  }
}

$("#askSoc").addEventListener("click", async () => {
  if (!lastSummary) return;
  const btn = $("#askSoc");
  const box = $("#socReport");
  btn.disabled = true;
  btn.textContent = "Generating…";
  box.hidden = false;
  box.className = "soc-report plain";
  box.textContent = "Contacting local Ollama model…";
  try {
    const res = await fetch(`${API}/api/v1/soc-summary`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ summary: lastSummary, flagged_incidents: lastFlaggedIncidents }),
    });
    const data = await res.json();
    if (!data.llm_available) {
      box.className = "soc-report plain";
      box.textContent = data.report + "\n\n(No local Ollama instance was reachable, so this is the raw fallback message rather than a generated report. Set OLLAMA_HOST / run `ollama serve` to enable it.)";
    } else {
      renderReport(box, data.report);
    }
  } catch (e) {
    box.className = "soc-report plain";
    box.textContent = "Error: " + e.message;
  } finally {
    btn.disabled = false;
    btn.textContent = "Generate AI incident report";
  }
});

boot();
