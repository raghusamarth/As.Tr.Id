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

// ---------------- system health pills (real checks, never hardcoded) ----------------

function setHealthPill(id, up, label) {
  const el = $(id);
  el.classList.toggle("up", up === true);
  el.classList.toggle("down", up === false);
  const status = document.createElement("span");
  status.className = "hp-status";
  status.textContent = label;
  const existing = el.querySelector(".hp-status");
  if (existing) existing.remove();
  el.appendChild(status);
}

// ---------------- boot: health + model info + metrics ----------------

let latestMetrics = null;

async function boot() {
  const dot = $("#statusDot");
  const text = $("#statusText");
  let health;
  try {
    health = await fetch(`${API}/health`).then((r) => r.json());
    setHealthPill("#healthApi", true, "up");
    if (health.model_loaded) {
      dot.classList.add("online");
      text.textContent = "Model online";
      $("#cardModelStatus").textContent = "Online";
      setHealthPill("#healthModel", true, "loaded");
    } else {
      dot.classList.add("offline");
      text.textContent = "Model not loaded";
      $("#cardModelStatus").textContent = "Not loaded";
      setHealthPill("#healthModel", false, "not loaded");
    }
    setHealthPill("#healthDb", health.database_connected, health.database_connected ? "connected" : "unavailable");
    setHealthPill("#healthAi", health.ai_assistant_available, health.ai_assistant_available ? "available" : "offline");
  } catch (e) {
    dot.classList.add("offline");
    text.textContent = "Backend unreachable";
    $("#cardModelStatus").textContent = "Unreachable";
    setHealthPill("#healthApi", false, "unreachable");
    setHealthPill("#healthModel", false, "—");
    setHealthPill("#healthDb", false, "—");
    setHealthPill("#healthAi", false, "—");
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
      latestMetrics = m;
      $("#cardAccuracy").textContent = fmtPct(m.end_to_end_accuracy);
      $("#cardGateF1").textContent = m.isolation_forest_binary_f1 != null ? m.isolation_forest_binary_f1.toFixed(3) : "—";
      $("#cardClfF1").textContent = m.random_forest_macro_f1 != null ? m.random_forest_macro_f1.toFixed(3) : "—";
      if (m.isolation_forest_binary_f1_baseline_auto != null) {
        const delta = m.isolation_forest_binary_f1 - m.isolation_forest_binary_f1_baseline_auto;
        $("#cardGateF1Sub").textContent = `${delta >= 0 ? "+" : ""}${delta.toFixed(3)} vs auto`;
      }
    } else {
      $("#cardAccuracy").textContent = "n/a";
      $("#cardGateF1").textContent = "n/a";
      $("#cardClfF1").textContent = "n/a";
    }
  } catch (e) { /* results/metrics.json not present - fine, cards say n/a */ }

  loadRecentScans();
  loadObservatory();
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
    if (data.top_features && data.top_features.length) {
      const explain = document.createElement("div");
      explain.className = "explain-line";
      explain.innerHTML = "<b>Why flagged</b> — largest deviations from benign-training distribution: " +
        data.top_features.map((f) => `<span class="explain-chip">${f.feature}: z=${f.z_score}</span>`).join("");
      box.appendChild(explain);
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

const MITRE_LABEL = "Potential mapping"; // never asserted as ground truth - see backend/mitre.py

function renderIncidents(incidents) {
  const container = $("#incidentsList");
  if (!incidents || !incidents.length) {
    container.innerHTML = '<div class="flagged-empty">No incidents for this scan.</div>';
    return;
  }
  // Server returns most-severe-first (backend/correlation.py) - track the
  // top one as the default context for the AI SOC Analyst's incident-scoped
  // pre-built investigations below, until the analyst picks a specific one.
  lastIncidentId = incidents[0].id;
  container.innerHTML = "";
  incidents.forEach((inc) => {
    const card = document.createElement("div");
    card.className = "incident-card";
    const mitre = inc.mitre_technique
      ? `<span class="mitre-badge" title="${MITRE_LABEL}: ${inc.mitre_reason || ""}">${MITRE_LABEL}: ${inc.mitre_technique} · ${inc.mitre_tactic}</span>`
      : "";
    card.innerHTML = `
      <div class="incident-top">
        <span class="sev-tag ${inc.severity}">${inc.severity}</span>
        <span class="incident-title">${inc.title}</span>
        <span class="incident-count">#${inc.id}</span>
        ${mitre}
      </div>
      ${inc.mitre_reason ? `<div class="mitre-reason">${inc.mitre_reason}</div>` : ""}
      <button type="button" class="btn-ghost agent-ask-btn" data-incident-id="${inc.id}">Ask AI about this</button>
    `;
    container.appendChild(card);
  });
}

// Delegated click handler for every "Ask AI about this" button rendered
// above - the incidents list is rebuilt often (renderIncidents), so one
// listener on the (stable) container is simpler than re-attaching per card.
$("#incidentsList").addEventListener("click", (e) => {
  const btn = e.target.closest(".agent-ask-btn");
  if (!btn) return;
  const incidentId = Number(btn.dataset.incidentId);
  lastIncidentId = incidentId;
  runAgentQuestion("Explain this incident.", incidentId);
  $("#agentPanel").scrollIntoView({ behavior: "smooth", block: "start" });
});

async function loadIncidentsForScan(scanId) {
  try {
    const res = await fetch(`${API}/api/v1/incidents?scan_id=${scanId}`);
    if (!res.ok) return renderIncidents([]);
    renderIncidents(await res.json());
  } catch (e) {
    renderIncidents([]);
  }
}

// ---------------- recent scans (persisted) ----------------

function fmtWhen(iso) {
  try {
    return new Date(iso + (iso.endsWith("Z") ? "" : "Z")).toLocaleString();
  } catch (e) {
    return iso;
  }
}

async function loadRecentScans() {
  const container = $("#recentScansList");
  try {
    const res = await fetch(`${API}/api/v1/scans`);
    if (!res.ok) return;
    const scans = await res.json();
    if (!scans.length) {
      container.innerHTML = '<div class="flagged-empty">No scans yet — run one above.</div>';
      return;
    }
    container.innerHTML = "";
    scans.forEach((s) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "scan-item";
      btn.innerHTML = `
        <span class="scan-file">${s.filename || "upload.csv"}</span>
        <span class="scan-stat">${s.total_events} events</span>
        <span class="scan-stat">${s.anomaly_count} anomalies</span>
        <span class="scan-stat">${s.incident_count} incident${s.incident_count === 1 ? "" : "s"}</span>
        <span class="scan-when">${fmtWhen(s.created_at)}</span>
      `;
      btn.addEventListener("click", () => loadHistoricalScan(s.id));
      container.appendChild(btn);
    });
  } catch (e) { /* backend unreachable - leave empty state */ }
}

async function loadHistoricalScan(scanId) {
  try {
    const [detailRes, incidentsRes] = await Promise.all([
      fetch(`${API}/api/v1/scans/${scanId}`),
      fetch(`${API}/api/v1/incidents?scan_id=${scanId}`),
    ]);
    if (!detailRes.ok) throw new Error("Scan not found");
    const detail = await detailRes.json();
    const incidents = incidentsRes.ok ? await incidentsRes.json() : [];

    $("#scanProgress").hidden = false;
    $("#viewingNote").hidden = false;
    $("#viewingNote").textContent =
      `Viewing scan #${detail.id} (${detail.filename || "upload"}) from ${fmtWhen(detail.created_at)} — historical, not re-running detection.`;

    $("#eventTableBody").innerHTML = "";
    detail.rows.forEach(addEventRow);
    $("#kpiTotal").textContent = detail.total_events;
    $("#kpiAnomalies").textContent = detail.anomaly_count;
    $("#kpiRate").textContent = fmtPct(detail.anomaly_rate);
    renderBars($("#attackBars"), detail.attack_counts, false);
    renderBars($("#severityBars"), detail.severity_counts, true);

    lastSummary = {
      total_events: detail.total_events, anomaly_count: detail.anomaly_count,
      anomaly_rate: detail.anomaly_rate, attack_counts: detail.attack_counts, severity_counts: detail.severity_counts,
    };
    lastFlaggedIncidents = pickFlaggedIncidents(detail.rows);
    renderFlaggedList(lastFlaggedIncidents);
    renderIncidents(incidents);
    $("#askSoc").disabled = false;
    $("#scanProgress").scrollIntoView({ behavior: "smooth", block: "start" });
  } catch (e) {
    alert("Could not load scan: " + e.message);
  }
}

// ---------------- model observatory ----------------

async function loadObservatory() {
  const container = $("#observatoryContent");
  try {
    const res = await fetch(`${API}/api/v1/model/error-analysis`);
    if (!res.ok) return; // leave the "run training first" placeholder
    const data = await res.json();

    const m = latestMetrics;
    const thresholdHtml = (m && m.isolation_forest_binary_f1_baseline_auto != null) ? `
      <div class="threshold-compare">
        <div class="threshold-col">
          <div class="tc-label">sklearn contamination="auto"</div>
          <div class="tc-metrics">
            <span><b>F1</b>${m.isolation_forest_binary_f1_baseline_auto.toFixed(3)}</span>
            <span><b>Recall</b>${m.isolation_forest_binary_recall_baseline_auto.toFixed(3)}</span>
          </div>
        </div>
        <div class="threshold-col tuned">
          <div class="tc-label">Tuned threshold (validation-selected)</div>
          <div class="tc-metrics">
            <span><b>F1</b>${m.isolation_forest_binary_f1.toFixed(3)}</span>
            <span><b>Recall</b>${m.isolation_forest_binary_recall.toFixed(3)}</span>
          </div>
        </div>
      </div>
    ` : "";

    const worstSet = new Set((data.worst_recall_attack_classes || []).map((c) => c.class));
    const perClassRows = (data.per_class || [])
      .slice()
      .sort((a, b) => a.recall - b.recall)
      .map((c) => `
        <tr class="${worstSet.has(c.class) ? "worst-row" : ""}">
          <td>${c.class}</td>
          <td>${(c.recall * 100).toFixed(1)}%</td>
          <td>${(c.precision * 100).toFixed(1)}%</td>
          <td>${c.f1.toFixed(3)}</td>
          <td>${c.support}</td>
        </tr>
      `).join("");

    const confusedHtml = (data.most_confused_pairs || []).slice(0, 8).map((p) => `
      <div class="confused-item">
        <span>${p.true_label}</span><span class="arrow">→ predicted →</span><span>${p.predicted_label}</span>
        <span class="count">${p.count}</span>
      </div>
    `).join("") || '<div class="flagged-empty">No confusions recorded.</div>';

    container.innerHTML = `
      ${thresholdHtml}
      <div class="observatory-grid">
        <div>
          <h3>Per-class recall (end-to-end pipeline)</h3>
          <table class="metrics-table">
            <thead><tr><th>Class</th><th>Recall</th><th>Precision</th><th>F1</th><th>Support</th></tr></thead>
            <tbody>${perClassRows}</tbody>
          </table>
          <p class="fpr-line">Benign false-positive rate: <b>${(data.benign_false_positive_rate * 100).toFixed(1)}%</b>
            (${data.n_benign_incorrectly_flagged} of ${data.n_benign_test_rows} benign test rows)</p>
        </div>
        <div>
          <h3>Most confused label pairs</h3>
          <div class="confused-list">${confusedHtml}</div>
        </div>
      </div>
    `;
  } catch (e) { /* leave placeholder */ }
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

function whyCellContent(row) {
  if (!row.is_anomaly || !row.top_features || !row.top_features.length) return "—";
  const top = row.top_features[0];
  const title = row.top_features.map((f) => `${f.feature}: z=${f.z_score}`).join("\n");
  return `<span title="${title.replace(/"/g, "&quot;")}">${top.feature} (z=${top.z_score})</span>`;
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
    <td>${whyCellContent(row)}</td>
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
  $("#viewingNote").hidden = true;
  $("#askSoc").disabled = true;
  $("#socReport").hidden = true;
  $("#flaggedList").innerHTML = '<div class="flagged-empty">Scanning…</div>';
  $("#incidentsList").innerHTML = '<div class="flagged-empty">Scanning…</div>';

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
    if (data.scan_id != null) {
      loadIncidentsForScan(data.scan_id);
      loadRecentScans();
    }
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

// ---------------- AI SOC Analyst (read-only investigation agent) ----------------
// Talks only to POST /api/v1/agent/investigate. The endpoint is read-only end
// to end (see backend/agent.py, backend/agent_tools.py) - it can retrieve
// evidence and write an assessment, never change a detection result.

let lastIncidentId = null; // most-severe incident from the last scan viewed, if any

const AGENT_PREBUILT = [
  { label: "Investigate highest-risk incident", message: "Investigate the highest-risk incident.", useIncident: false },
  { label: "Explain this incident", message: "Explain this incident.", useIncident: true },
  { label: "Summarize recent activity", message: "Summarize recent attack activity.", useIncident: false },
  { label: "Explain why this was detected", message: "Explain why this incident was detected, referencing the specific detections.", useIncident: true },
  { label: "Analyze attack distribution", message: "Analyze the attack type distribution across recent activity.", useIncident: false },
  { label: "Explain model performance", message: "Explain the model's current performance and where it struggles.", useIncident: false },
  { label: "Map this incident to MITRE", message: "What MITRE ATT&CK technique does this incident correspond to?", useIncident: true },
  { label: "Recommend next steps", message: "What should a SOC analyst do next for this incident?", useIncident: true },
];

function renderAgentPrebuilt() {
  const container = $("#agentPrebuilt");
  if (!container) return;
  AGENT_PREBUILT.forEach((action) => {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "btn-ghost";
    btn.textContent = action.label;
    btn.addEventListener("click", () => {
      if (action.useIncident && lastIncidentId == null) {
        alert("Run a scan (or click “Ask AI about this” on an incident) first, so there's an incident to investigate.");
        return;
      }
      runAgentQuestion(action.message, action.useIncident ? lastIncidentId : null);
    });
    container.appendChild(btn);
  });
}

function agentToolChips(toolsUsed) {
  if (!toolsUsed || !toolsUsed.length) return "";
  return `<div class="agent-tools-consulted">${toolsUsed.map((t) => `<span class="explain-chip">✓ ${t}</span>`).join("")}</div>`;
}

function agentBadges(data) {
  const parts = [];
  (data.incident_ids || []).forEach((id) => parts.push(`<span class="incident-count">Incident #${id}</span>`));
  (data.mitre || []).forEach((m) => {
    if (!m.technique_id) return;
    parts.push(
      `<span class="mitre-badge" title="${MITRE_LABEL}: ${m.reason || ""}">${MITRE_LABEL}: ${m.technique_id}${m.tactic ? " · " + m.tactic : ""}</span>`
    );
  });
  if (!parts.length) return "";
  return `<div class="agent-badges">${parts.join("")}</div>`;
}

async function runAgentQuestion(message, incidentId) {
  const log = $("#agentLog");
  const empty = log.querySelector(".flagged-empty");
  if (empty) empty.remove();

  const turn = document.createElement("div");
  turn.className = "agent-turn";
  turn.innerHTML = `
    <div class="agent-question"><span class="agent-role">Analyst</span>${escapeHtml(message)}${incidentId != null ? ` <span class="incident-count">#${incidentId}</span>` : ""}</div>
    <div class="agent-answer agent-loading"><span class="agent-role">AI SOC Analyst</span>Investigating…</div>
  `;
  log.appendChild(turn);
  turn.scrollIntoView({ behavior: "smooth", block: "nearest" });

  const answerBox = turn.querySelector(".agent-answer");
  const askBtn = $("#agentAsk");
  askBtn.disabled = true;

  try {
    const res = await fetch(`${API}/api/v1/agent/investigate`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ message, incident_id: incidentId ?? undefined }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || "Request failed");

    answerBox.classList.remove("agent-loading");
    answerBox.innerHTML = `<span class="agent-role">AI SOC Analyst <span class="agent-provider">${data.llm_available ? data.provider : "no LLM reachable — evidence only"}</span></span>`;
    answerBox.insertAdjacentHTML("beforeend", agentToolChips(data.tools_used));

    const reportDiv = document.createElement("div");
    reportDiv.className = "soc-report";
    renderReport(reportDiv, data.answer);
    answerBox.appendChild(reportDiv);

    answerBox.insertAdjacentHTML("beforeend", agentBadges(data));
  } catch (e) {
    answerBox.classList.remove("agent-loading");
    answerBox.innerHTML = `<span class="agent-role">AI SOC Analyst</span>Error: ${escapeHtml(e.message)}`;
  } finally {
    askBtn.disabled = false;
    turn.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }
}

renderAgentPrebuilt();

const agentForm = $("#agentForm");
if (agentForm) {
  agentForm.addEventListener("submit", (e) => {
    e.preventDefault();
    const input = $("#agentInput");
    const message = input.value.trim();
    if (!message) return;
    runAgentQuestion(message, lastIncidentId);
    input.value = "";
  });
}

boot();
