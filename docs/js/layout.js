/* CyberShield 360 — Shared Responsive Sidebar & Topbar Layout */
function initAppLayout({ active, title }) {
  const navItems = [
    { id: "dashboard", label: "Dashboard", href: "dashboard.html", icon: "bi-speedometer2" },
    { group: "Detect" },
    { id: "phishing", label: "Phishing Detection", href: "phishing-scanner.html", icon: "bi-link-45deg" },
    { id: "emergency", label: "Digital Arrest Scams", href: "digital-arrest.html", icon: "bi-exclamation-octagon-fill", emergency: true },
    { id: "apk", label: "Malicious App / APK Scanner", href: "apk-inspector.html", icon: "bi-android2" },
    { id: "scam", label: "Scam Message Detective", href: "scam-detective.html", icon: "bi-chat-square-text" },
    { group: "Learn and respond" },
    { id: "assistant", label: "AI Assistant", href: "assistant.html", icon: "bi-robot" },
    { id: "awareness", label: "Awareness Quiz", href: "awareness.html", icon: "bi-mortarboard" },
    { id: "history", label: "Scan History", href: "history.html", icon: "bi-clock-history" },
    { id: "evidence", label: "Evidence Locker", href: "evidence-locker.html", icon: "bi-safe2" },
    { id: "safety", label: "Safety Guidelines", href: "safety.html", icon: "bi-shield-check" },
    { id: "about", label: "About", href: "about.html", icon: "bi-info-circle" },
  ];

  const navHtml = navItems.map(item => {
    if (item.group) return `<div class="cs-nav-label">${item.group}</div>`;
    const isActive = item.id === active ? "active" : "";
    const isEmerg = item.emergency ? "emergency" : "";
    return `<a class="cs-nav-link ${isActive} ${isEmerg}" href="${item.href}">
      <i class="bi ${item.icon}"></i><span>${item.label}</span>
    </a>`;
  }).join("");

  const userBlock = `<div class="cs-muted" style="font-size:0.75rem">No login needed. Saved records are visible to anyone who uses this installation.</div>`;

  const shell = document.getElementById("cs-shell");
  if (!shell) return;

  shell.insertAdjacentHTML("afterbegin", `
    <div class="cs-overlay" id="csOverlay"></div>
    <aside class="cs-sidebar" id="csSidebar">
      <a class="cs-brand" href="dashboard.html">
        <img src="assets/logo.svg" alt="CyberShield 360">
        <span>CyberShield <span class="accent">360</span></span>
      </a>
      <nav class="cs-nav">${navHtml}</nav>
      <div class="cs-sidebar-footer">${userBlock}</div>
    </aside>
  `);

  const topbarHost = document.getElementById("cs-topbar");
  if (topbarHost) {
    topbarHost.innerHTML = `
      <div class="d-flex align-items-center gap-3">
        <button class="btn btn-sm btn-outline-secondary d-lg-none" id="csMenuBtn" aria-label="Toggle Menu">
          <i class="bi bi-list fs-5"></i>
        </button>
        <h1 class="h5 mb-0 fw-semibold text-white">${CS.esc(title)}</h1>
      </div>
      <div class="d-flex align-items-center gap-2">
        <span id="csStatusPill" class="badge bg-dark border border-secondary text-secondary d-none d-md-inline-flex align-items-center gap-1">
          <span class="rounded-circle bg-success d-inline-block" style="width:7px;height:7px"></span> System Online
        </span>
        <a href="digital-arrest.html" class="btn btn-sm btn-danger fw-semibold">
          <i class="bi bi-telephone-fill me-1"></i>1930 SOS
        </a>
      </div>
    `;
  }

  const sidebar = document.getElementById("csSidebar");
  const overlay = document.getElementById("csOverlay");
  const menuBtn = document.getElementById("csMenuBtn");
  const toggleMenu = () => {
    sidebar.classList.toggle("open");
    overlay.classList.toggle("open");
  };
  if (menuBtn) menuBtn.addEventListener("click", toggleMenu);
  if (overlay) overlay.addEventListener("click", toggleMenu);

  // Non-blocking health check pill
  fetch(`${CS.API_BASE}/api/health`)
    .then(r => r.json())
    .then(info => {
      const pill = document.getElementById("csStatusPill");
      if (!pill) return;
      pill.innerHTML = `<span class="rounded-circle bg-success d-inline-block" style="width:7px;height:7px"></span>
        ${info.database_backend === "mysql" ? "MySQL" : "SQLite (development fallback)"}, ${info.gemini_configured ? "Gemini key set" : "built-in rules (no Gemini key)"}`;
      pill.classList.remove("text-secondary");
      pill.classList.add("text-light");
    })
    .catch(() => {
      const pill = document.getElementById("csStatusPill");
      if (pill) {
        pill.innerHTML = `<span class="rounded-circle bg-warning d-inline-block" style="width:7px;height:7px"></span> API Offline`;
      }
    });
}
