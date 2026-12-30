const keyInput = document.querySelector("#api-key");
const state = document.querySelector("#connection-state");
const eventsBody = document.querySelector("#events-body");
const alertsList = document.querySelector("#alerts-list");
let liveSocket;
let refreshInProgress = false;
let refreshPending = false;
let refreshTimer;

keyInput.value = sessionStorage.getItem("pwnss-api-key") || "";

function severityBadge(severity) {
  const normalized = ["critical", "high", "medium", "low"].includes(severity) ? severity : "info";
  return `<span class="severity ${normalized}">${escapeHtml(normalized)}</span>`;
}

function escapeHtml(value) {
  return String(value ?? "").replace(/[&<>"']/g, (character) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[character]));
}

async function loadDashboard(connectLive = true) {
  const key = keyInput.value.trim();
  if (!key) {
    state.textContent = "Enter your API key to connect to protected event feeds.";
    return;
  }
  if (refreshInProgress) {
    refreshPending = true;
    return;
  }
  refreshInProgress = true;
  state.textContent = "Loading current database records…";
  try {
    const headers = { "X-API-Key": key };
    const [summaryResponse, alertsResponse] = await Promise.all([
      fetch("/api/v1/dashboard", { headers }),
      fetch("/api/v1/alerts?limit=10", { headers }),
    ]);
    if (!summaryResponse.ok || !alertsResponse.ok) throw new Error("The API key was rejected.");
    const [summary, alerts] = await Promise.all([summaryResponse.json(), alertsResponse.json()]);
    document.querySelector("#total-events").textContent = summary.total_events;
    document.querySelector("#total-alerts").textContent = summary.total_alerts;
    document.querySelector("#critical-high").textContent =
      `${summary.severity.critical + summary.severity.high}`;
    document.querySelector("#medium-low").textContent =
      `${summary.severity.medium + summary.severity.low}`;
    eventsBody.innerHTML = summary.recent_events.length
      ? summary.recent_events.map((event) => `<tr>
          <td>${escapeHtml(new Date(event.timestamp).toLocaleString())}</td>
          <td>${escapeHtml(event.source)}<small> · ${escapeHtml(event.source_ip || "—")}</small></td>
          <td>${escapeHtml(event.signature || event.description)}</td>
          <td>${severityBadge(event.severity)}</td>
          <td>${escapeHtml(event.status)}</td>
        </tr>`).join("")
      : '<tr><td colspan="5" class="empty">No security events have been ingested.</td></tr>';
    alertsList.innerHTML = alerts.length
      ? alerts.map((alert) => `<article class="alert-row">
          <div><strong>${escapeHtml(alert.rule_name)}</strong>
          <small>${escapeHtml(alert.description)} · ${escapeHtml(alert.source_ip || "unknown source")}</small></div>
          ${severityBadge(alert.severity)}
        </article>`).join("")
      : '<p class="empty">No detection alerts are recorded.</p>';
    sessionStorage.setItem("pwnss-api-key", key);
    state.textContent = "Connected · dashboard values reflect persisted event records.";
    if (connectLive) connectLiveFeed(key);
  } catch (error) {
    state.textContent = error.message;
  } finally {
    refreshInProgress = false;
    if (refreshPending) {
      refreshPending = false;
      setTimeout(() => loadDashboard(false), 0);
    }
  }
}

function connectLiveFeed(key) {
  if (liveSocket) liveSocket.close();
  const scheme = location.protocol === "https:" ? "wss:" : "ws:";
  liveSocket = new WebSocket(`${scheme}//${location.host}/api/v1/events/live`);
  liveSocket.addEventListener("open", () => liveSocket.send(key), { once: true });
  liveSocket.addEventListener("message", () => {
    clearTimeout(refreshTimer);
    refreshTimer = setTimeout(() => loadDashboard(false), 250);
  });
  liveSocket.addEventListener("close", () => {
    if (keyInput.value.trim() === key) state.textContent = "Live event connection closed.";
  });
}

document.querySelector("#key-form").addEventListener("submit", (event) => {
  event.preventDefault();
  loadDashboard();
});
document.querySelector("#refresh").addEventListener("click", loadDashboard);
if (keyInput.value) loadDashboard();
