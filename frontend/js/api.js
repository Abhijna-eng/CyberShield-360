/* CyberShield 360 — Shared API & Utility Library */
const CS = (() => {
  // Opened straight from disk: move to the server copy, where the API is.
  if (window.location.protocol === "file:") {
    window.location.replace("http://127.0.0.1:8000/" + window.location.pathname.split("/").pop());
  }
  // Same origin by default; only the Live Server port (5500) needs an absolute API address.
  const API_BASE = window.location.port === "5500" ? `http://${window.location.hostname}:8000` : "";

  const TOKEN_KEY = "cs360_token";
  const USER_KEY = "cs360_user";

  function getToken() { return localStorage.getItem(TOKEN_KEY); }
  function getUser() {
    try { return JSON.parse(localStorage.getItem(USER_KEY) || "null"); }
    catch { return null; }
  }
  function saveSession(token, user) {
    localStorage.setItem(TOKEN_KEY, token);
    localStorage.setItem(USER_KEY, JSON.stringify(user));
  }
  function clearSession() {
    localStorage.removeItem(TOKEN_KEY);
    localStorage.removeItem(USER_KEY);
  }

  function requireAuth() {
    if (!getToken()) {
      const next = encodeURIComponent(window.location.pathname.split("/").pop() || "dashboard.html");
      window.location.href = `login.html?next=${next}`;
      return false;
    }
    return true;
  }

  async function request(path, options = {}) {
    const headers = Object.assign({}, options.headers || {});
    if (options.body && !(options.body instanceof FormData) && !headers["Content-Type"]) {
      headers["Content-Type"] = "application/json";
      options.body = JSON.stringify(options.body);
    }

    let res;
    try {
      res = await fetch(`${API_BASE}${path}`, { ...options, headers });
    } catch {
      throw new Error("Cannot reach the CyberShield server. Check that uvicorn is running on port 8000, then retry.");
    }

    let data = null;
    const contentType = res.headers.get("content-type") || "";
    if (contentType.includes("application/json")) {
      data = await res.json();
    } else if (!res.ok) {
      data = { detail: await res.text() };
    }

    if (!res.ok) {
      const msg = (data && (data.detail || data.message)) || `Request failed (${res.status})`;
      const text = Array.isArray(msg) ? msg.map((m) => String(m.msg || m).replace("Value error, ", "")).join(" ") : String(msg);
      throw new Error(text);
    }
    return data;
  }

  function esc(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function riskBadge(level) {
    const l = String(level || "Low").toLowerCase();
    const cls = l === "high" ? "risk-high" : (l === "medium" ? "risk-medium" : "risk-low");
    const icon = l === "high" ? "bi-shield-x" : (l === "medium" ? "bi-shield-exclamation" : "bi-shield-check");
    return `<span class="risk-badge ${cls}"><i class="bi ${icon}"></i>${esc(level)}</span>`;
  }

  function riskColor(level) {
    const l = String(level || "").toLowerCase();
    return l === "high" ? "#ef4444" : (l === "medium" ? "#f59e0b" : "#10b981");
  }

  function formatDate(iso) {
    if (!iso) return "—";
    try {
      const d = new Date(iso.endsWith("Z") ? iso : iso + "Z");
      return d.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
    } catch { return iso; }
  }

  function formatBytes(bytes) {
    if (!bytes && bytes !== 0) return "—";
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1048576) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / 1048576).toFixed(2)} MB`;
  }

  function showAlert(containerId, message, type = "danger") {
    const el = document.getElementById(containerId);
    if (!el) return;
    el.innerHTML = `<div class="alert alert-${type} alert-dismissible fade show py-2 px-3 small" role="alert">
      ${esc(message)}
      <button type="button" class="btn-close btn-close-white py-2" data-bs-dismiss="alert"></button>
    </div>`;
  }

  function clearAlert(containerId) {
    const el = document.getElementById(containerId);
    if (el) el.innerHTML = "";
  }

  function renderSimpleMarkdown(text) {
    // Safe HTML-escaped minimal markdown renderer for chatbot replies
    let html = esc(text);
    html = html.replace(/\*\*(.+?)\*\*/g, "<strong>$1</strong>");
    html = html.replace(/`([^`]+)`/g, '<code class="cs-mono text-info">$1</code>');
    html = html.replace(/(https:\/\/[^\s<]+)/g, '<a href="$1" target="_blank" rel="noopener noreferrer">$1</a>');
    html = html.replace(/\n---\n/g, '<hr class="border-secondary my-2">');
    html = html.replace(/\n/g, "<br>");
    return html;
  }

  function reportHtml(r) {
    const d = r.report || r;
    const list = (title, items, fmt) => items && items.length
      ? `<h3 class="h6 mt-3 text-white">${title}</h3><ul class="small ps-3 mb-0">${items.map((x) => `<li>${fmt(x)}</li>`).join("")}</ul>` : "";
    const facts = [["Analysed text", d.analyzed_text || d.extracted_text || d.original_text], ["Link", d.url], ["File", d.filename], ["Package", d.package_name], ["SHA-256", d.sha256_hash], ["Parser", d.analyzer_used]];
    const ask = `Explain this ${r.scan_type || "message"} scan result and what I should do. Risk ${r.risk_level}, score ${r.risk_score}/100. Signs: ${[...(d.indicators || []), ...(d.warnings || []), ...(d.dangerous_permissions || [])].map((x) => x.label || x.title || x.short_name).join(", ") || "none"}.`;
    return `<div class="cs-card mb-4">
      <div class="h4 text-white">${Number(r.risk_score)}/100 ${riskBadge(r.risk_level)}</div>
      ${d.summary ? `<p>${esc(d.summary)}</p>` : ""}
      ${facts.filter((f) => f[1]).map((f) => `<div class="small text-break"><span class="cs-muted">${f[0]}:</span> ${esc(f[1])}</div>`).join("")}
      ${list("Warning signs", d.indicators, (x) => `<strong>${esc(x.label || x.category)}</strong>: ${esc(x.evidence)}`)}
      ${list("Warning signs", d.warnings, (x) => `<strong>${esc(x.title)}</strong>: ${esc(x.detail)}`)}
      ${list("Sensitive permissions", d.dangerous_permissions, (x) => `<strong>${esc(x.short_name)}</strong>: ${esc(x.description)}`)}
      ${list("Permission combinations", d.suspicious_combos, (x) => `<strong>${esc(x.title)}</strong>: ${esc(x.description)}`)}
      ${list("Why it was flagged", d.reasons, esc)}
      ${list("What to do", d.recommendations, esc)}
      <p class="small cs-muted mt-3">Automated checks can miss scams. A low score does not prove something is safe.</p>
      <a class="btn btn-sm btn-outline-info" href="assistant.html?q=${encodeURIComponent(ask.slice(0, 900))}">Ask the assistant about this result</a>
    </div>`;
  }

  function bindMessageScan(formId, inputId, btnId, category) {
    document.getElementById(formId).addEventListener("submit", async (e) => {
      e.preventDefault();
      clearAlert("alertBox");
      const btn = document.getElementById(btnId);
      const label = btn.textContent;
      btn.disabled = true;
      btn.innerHTML = `<span class="spinner-border spinner-border-sm me-2"></span>Checking`;
      try {
        const res = await request("/api/scans/message", { method: "POST", body: { message: document.getElementById(inputId).value.trim(), category } });
        document.getElementById("resultArea").innerHTML = reportHtml(res);
      } catch (err) {
        showAlert("alertBox", err.message);
      } finally {
        btn.disabled = false;
        btn.textContent = label;
      }
    });
  }

  async function downloadWithAuth(path, filename) {
    const res = await fetch(`${API_BASE}${path}`);
    if (!res.ok) throw new Error("Failed to download attachment.");
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename || "evidence";
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  async function logout() {
    try { await request("/api/auth/logout", { method: "POST" }); } catch {}
    clearSession();
    window.location.href = "login.html";
  }

  return {
    API_BASE,
    getToken,
    getUser,
    saveSession,
    clearSession,
    requireAuth,
    request,
    esc,
    riskBadge,
    riskColor,
    formatDate,
    formatBytes,
    showAlert,
    clearAlert,
    renderSimpleMarkdown,
    downloadWithAuth,
    logout,
    reportHtml,
    bindMessageScan,
  };
})();
