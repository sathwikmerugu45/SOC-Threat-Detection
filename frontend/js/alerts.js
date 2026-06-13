// alerts.js — alert table, filtering, pagination, and triage modal

const PAGE_SIZE = 25;
let currentOffset = 0;
let currentFilters = {};

function severityBadge(sev) {
  return `<span class="badge badge-${sev}">${sev}</span>`;
}

function statusBadge(status) {
  const label = status.replace("_", " ");
  return `<span class="badge badge-${status}">${label}</span>`;
}

function formatTime(iso) {
  const d = new Date(iso);
  return d.toLocaleString(undefined, {
    month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit",
  });
}

async function loadAlerts() {
  const params = new URLSearchParams({
    limit: PAGE_SIZE,
    offset: currentOffset,
    ...currentFilters,
  });

  const tbody = document.getElementById("alertsTableBody");
  tbody.innerHTML = `<tr><td colspan="8" class="empty-row">Loading alerts…</td></tr>`;

  try {
    const data = await fetchJSON(`${API_BASE}/alerts?${params.toString()}`);
    renderAlertsTable(data.items);
    updatePagination(data.total);
  } catch (err) {
    console.error("Failed to load alerts:", err);
    tbody.innerHTML = `<tr><td colspan="8" class="empty-row">Failed to load alerts</td></tr>`;
  }
}

function renderAlertsTable(items) {
  const tbody = document.getElementById("alertsTableBody");

  if (!items.length) {
    tbody.innerHTML = `<tr><td colspan="8" class="empty-row">No alerts found. Try running detection after uploading data.</td></tr>`;
    return;
  }

  tbody.innerHTML = items
    .map(
      (a) => `
    <tr data-alert-id="${a.id}">
      <td>${formatTime(a.created_at)}</td>
      <td>${severityBadge(a.severity)}</td>
      <td>${a.rule_name || a.rule_code || ""}</td>
      <td>${escapeHtml(a.title)}</td>
      <td>${a.src_ip || "–"}</td>
      <td>${a.dst_ip ? a.dst_ip + (a.dst_port ? ":" + a.dst_port : "") : "–"}</td>
      <td>${statusBadge(a.status)}</td>
      <td><button class="btn view-btn" data-id="${a.id}">View</button></td>
    </tr>`
    )
    .join("");

  tbody.querySelectorAll(".view-btn, tr").forEach((el) => {
    el.addEventListener("click", (e) => {
      const row = e.target.closest("tr");
      const id = row.getAttribute("data-alert-id");
      if (id) openAlertModal(id);
    });
  });
}

function escapeHtml(str) {
  const div = document.createElement("div");
  div.textContent = str;
  return div.innerHTML;
}

function updatePagination(total) {
  const page = Math.floor(currentOffset / PAGE_SIZE) + 1;
  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));
  document.getElementById("pageInfo").textContent = `Page ${page} of ${totalPages} (${total} total)`;
  document.getElementById("alertsCount").textContent = `(${total})`;

  document.getElementById("prevPageBtn").disabled = currentOffset === 0;
  document.getElementById("nextPageBtn").disabled = currentOffset + PAGE_SIZE >= total;
}

// --- Filters ---
document.getElementById("applyFiltersBtn").addEventListener("click", () => {
  const severity = document.getElementById("filterSeverity").value;
  const status = document.getElementById("filterStatus").value;
  const ruleCode = document.getElementById("filterRule").value;

  currentFilters = {};
  if (severity) currentFilters.severity = severity;
  if (status) currentFilters.status = status;
  if (ruleCode) currentFilters.rule_code = ruleCode;

  currentOffset = 0;
  loadAlerts();
});

document.getElementById("refreshBtn").addEventListener("click", () => {
  loadAlerts();
  loadSummary();
});

// --- Pagination ---
document.getElementById("prevPageBtn").addEventListener("click", () => {
  if (currentOffset > 0) {
    currentOffset = Math.max(0, currentOffset - PAGE_SIZE);
    loadAlerts();
  }
});

document.getElementById("nextPageBtn").addEventListener("click", () => {
  currentOffset += PAGE_SIZE;
  loadAlerts();
});

// --- Modal ---
const modal = document.getElementById("alertModal");
const modalBody = document.getElementById("modalBody");

async function openAlertModal(alertId) {
  try {
    const a = await fetchJSON(`${API_BASE}/alerts/${alertId}`);
    document.getElementById("modalTitle").textContent = a.title;

    modalBody.innerHTML = `
      <dl>
        <dt>Severity</dt><dd>${severityBadge(a.severity)}</dd>
        <dt>Status</dt><dd>${statusBadge(a.status)}</dd>
        <dt>Rule</dt><dd>${a.rule_name} (${a.rule_code})</dd>
        <dt>Description</dt><dd>${escapeHtml(a.description)}</dd>
        <dt>Evidence</dt><dd><code>${escapeHtml(a.evidence || "–")}</code></dd>
        <dt>Source IP</dt><dd>${a.src_ip || "–"}</dd>
        <dt>Destination</dt><dd>${a.dst_ip || "–"}${a.dst_port ? ":" + a.dst_port : ""}</dd>
        <dt>First Seen</dt><dd>${formatTime(a.first_seen)}</dd>
        <dt>Last Seen</dt><dd>${formatTime(a.last_seen)}</dd>
        <dt>Created</dt><dd>${formatTime(a.created_at)}</dd>
      </dl>
      <div class="modal-actions">
        <button class="btn" data-status="investigating">Mark Investigating</button>
        <button class="btn" data-status="resolved">Mark Resolved</button>
        <button class="btn" data-status="false_positive">Mark False Positive</button>
      </div>
    `;

    modalBody.querySelectorAll("[data-status]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        try {
          await fetchJSON(`${API_BASE}/alerts/${alertId}/status`, {
            method: "PATCH",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ status: btn.getAttribute("data-status") }),
          });
          showToast("Alert status updated");
          closeModal();
          loadAlerts();
          loadSummary();
        } catch (err) {
          showToast("Failed to update status: " + err.message, true);
        }
      });
    });

    modal.classList.remove("hidden");
  } catch (err) {
    showToast("Failed to load alert details: " + err.message, true);
  }
}

function closeModal() {
  modal.classList.add("hidden");
}

document.getElementById("modalCloseBtn").addEventListener("click", closeModal);
modal.addEventListener("click", (e) => {
  if (e.target === modal) closeModal();
});

// Initial load
loadAlerts();
