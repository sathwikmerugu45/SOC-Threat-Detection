// dashboard.js — handles summary cards, charts, file upload, detection trigger

const API_BASE = "/api";

let alertsTimeChart, alertsByRuleChart, topIpsChart;

const SEVERITY_COLORS = {
  critical: "#ef4444",
  high: "#f97316",
  medium: "#eab308",
  low: "#22c55e",
};

function showToast(message, isError = false) {
  const toast = document.getElementById("toast");
  toast.textContent = message;
  toast.classList.remove("hidden", "error");
  if (isError) toast.classList.add("error");
  setTimeout(() => toast.classList.add("hidden"), 4000);
}

async function fetchJSON(url, options = {}) {
  const res = await fetch(url, options);
  if (!res.ok) {
    const text = await res.text();
    throw new Error(`${res.status}: ${text}`);
  }
  return res.json();
}

async function loadSummary() {
  try {
    const data = await fetchJSON(`${API_BASE}/stats/summary?timeseries_bucket_minutes=60`);

    document.getElementById("statTotalAlerts").textContent = data.total_alerts.toLocaleString();
    document.getElementById("statNewAlerts").textContent = data.new_alerts.toLocaleString();
    document.getElementById("statTotalFlows").textContent = data.total_flows.toLocaleString();

    renderSeverityBreakdown(data.alerts_by_severity);
    renderAlertsTimeChart(data.alerts_timeseries);
    renderAlertsByRuleChart(data.alerts_by_rule);
    renderTopIpsChart(data.top_source_ips);

    populateRuleFilter(data.alerts_by_rule);
  } catch (err) {
    console.error("Failed to load summary:", err);
    showToast("Failed to load dashboard summary", true);
  }
}

function renderSeverityBreakdown(bySeverity) {
  const container = document.getElementById("severityBreakdown");
  if (!bySeverity.length) {
    container.innerHTML = "<span style='color:var(--text-dim)'>No alerts yet</span>";
    return;
  }
  const order = ["critical", "high", "medium", "low"];
  const map = Object.fromEntries(bySeverity.map((s) => [s.severity, s.count]));
  container.innerHTML = order
    .filter((sev) => map[sev] !== undefined)
    .map(
      (sev) => `
      <span class="sev-pill">
        <span class="sev-dot" style="background:${SEVERITY_COLORS[sev]}"></span>
        ${sev}: ${map[sev]}
      </span>`
    )
    .join("");
}

function renderAlertsTimeChart(timeseries) {
  const ctx = document.getElementById("alertsTimeChart");
  const labels = timeseries.map((p) =>
    new Date(p.bucket).toLocaleString(undefined, {
      month: "short", day: "numeric", hour: "2-digit", minute: "2-digit",
    })
  );
  const counts = timeseries.map((p) => p.count);

  if (alertsTimeChart) alertsTimeChart.destroy();
  alertsTimeChart = new Chart(ctx, {
    type: "line",
    data: {
      labels,
      datasets: [{
        label: "Alerts",
        data: counts,
        borderColor: "#3b82f6",
        backgroundColor: "rgba(59,130,246,0.15)",
        tension: 0.3,
        fill: true,
        pointRadius: 2,
      }],
    },
    options: chartOptions(false),
  });
}

function renderAlertsByRuleChart(byRule) {
  const ctx = document.getElementById("alertsByRuleChart");
  const labels = byRule.map((r) => r.rule_name);
  const counts = byRule.map((r) => r.count);

  if (alertsByRuleChart) alertsByRuleChart.destroy();
  alertsByRuleChart = new Chart(ctx, {
    type: "bar",
    data: {
      labels,
      datasets: [{
        label: "Alerts",
        data: counts,
        backgroundColor: "#3b82f6",
        borderRadius: 4,
      }],
    },
    options: chartOptions(false),
  });
}

function renderTopIpsChart(topIps) {
  const ctx = document.getElementById("topIpsChart");
  const labels = topIps.map((r) => r.ip);
  const counts = topIps.map((r) => r.count);

  if (topIpsChart) topIpsChart.destroy();
  topIpsChart = new Chart(ctx, {
    type: "bar",
    data: {
      labels,
      datasets: [{
        label: "Alerts",
        data: counts,
        backgroundColor: "#f97316",
        borderRadius: 4,
      }],
    },
    options: { ...chartOptions(false), indexAxis: "y" },
  });
}

function chartOptions(showLegend) {
  return {
    responsive: true,
    maintainAspectRatio: false,
    plugins: { legend: { display: showLegend } },
    scales: {
      x: {
        ticks: { color: "#8b98a5", font: { size: 10 } },
        grid: { color: "#2a3441" },
      },
      y: {
        ticks: { color: "#8b98a5", font: { size: 10 } },
        grid: { color: "#2a3441" },
        beginAtZero: true,
      },
    },
  };
}

function populateRuleFilter(byRule) {
  const select = document.getElementById("filterRule");
  const existing = new Set(Array.from(select.options).map((o) => o.value));
  byRule.forEach((r) => {
    if (!existing.has(r.rule_code)) {
      const opt = document.createElement("option");
      opt.value = r.rule_code;
      opt.textContent = r.rule_name;
      select.appendChild(opt);
    }
  });
}

// --- Upload CSV ---
document.getElementById("csvUpload").addEventListener("change", async (e) => {
  const file = e.target.files[0];
  if (!file) return;

  showToast(`Uploading ${file.name}…`);
  const formData = new FormData();
  formData.append("file", file);

  try {
    const result = await fetchJSON(`${API_BASE}/ingest`, {
      method: "POST",
      body: formData,
    });
    showToast(
      `Ingested ${result.rows_ingested.toLocaleString()} rows from ${result.filename} (${result.rows_skipped} skipped)`
    );
    await loadSummary();
  } catch (err) {
    console.error(err);
    showToast("Upload failed: " + err.message, true);
  } finally {
    e.target.value = "";
  }
});

// --- Run Detection ---
document.getElementById("runDetectionBtn").addEventListener("click", async () => {
  const btn = document.getElementById("runDetectionBtn");
  btn.disabled = true;
  btn.textContent = "Running…";

  try {
    const result = await fetchJSON(`${API_BASE}/detect`, { method: "POST" });
    showToast(
      `Detection complete: ${result.alerts_created} new alert(s) from ${result.rules_evaluated.length} rule(s)`
    );
    await loadSummary();
    if (typeof loadAlerts === "function") {
      await loadAlerts();
    }
  } catch (err) {
    console.error(err);
    showToast("Detection run failed: " + err.message, true);
  } finally {
    btn.disabled = false;
    btn.textContent = "Run Detection";
  }
});

// Initial load
loadSummary();
