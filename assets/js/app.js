/* Orbital Ops Portal - app.js
   Common UI, navigation, querystring helpers.
   No dependencies.
*/
window.App = (() => {
  const NAV = [
    { href: "index.html", label: "Dashboard" },
    { href: "space_tasking_new.html", label: "Space: Tasking" },
    { href: "space_tasking_queue.html", label: "Space: Queue" },
    { href: "space_passes.html", label: "Space: Passes" },
    { href: "cyber_diag.html", label: "Cyber: Diagnostics" },
    { href: "cyber_download.html", label: "Cyber: Downloads" },
    { href: "intel_search.html", label: "Intel: Search" },
    { href: "intel_render.html", label: "Intel: Brief Viewer" },
    { href: "logistics_requisition.html", label: "Logistics: Requisition" },
    { href: "logistics_workorder.html", label: "Logistics: Work Orders" },
    { href: "status.html", label: "Status" },
  ];

  function escapeHtml(s) {
    return String(s ?? "")
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;")
      .replaceAll("'", "&#039;");
  }

  function qs(name, fallback = null) {
    const url = new URL(window.location.href);
    return url.searchParams.get(name) ?? fallback;
  }

  function qsa(selector, root = document) {
    return Array.from(root.querySelectorAll(selector));
  }

  function $(selector, root = document) {
    return root.querySelector(selector);
  }

  function setText(el, text) {
    if (!el) return;
    el.textContent = String(text ?? "");
  }

  function setHtml(el, html) {
    if (!el) return;
    el.innerHTML = String(html ?? "");
  }

  function formatTs(ts) {
    const d = new Date(ts);
    return d.toLocaleString();
  }

  function mkAlert(type, title, body) {
    const cls = type === "good" ? "good" : type === "warn" ? "warn" : "bad";
    return `
      <div class="alert ${cls}">
        <div style="display:flex; align-items:center; justify-content:space-between; gap:10px;">
          <strong>${escapeHtml(title)}</strong>
          <span class="badge ${cls}">${cls.toUpperCase()}</span>
        </div>
        <div class="small" style="margin-top:6px">${escapeHtml(body)}</div>
      </div>
    `;
  }

  function injectHeader(activeHref) {
    const hdr = document.getElementById("siteHeader");
    if (!hdr) return;

    const session = (window.Sim && typeof window.Sim.getSession === "function")
      ? window.Sim.getSession()
      : null;

    const navLinks = NAV.map(n => {
      const active = (activeHref || "").endsWith(n.href) ? "active" : "";
      return `<a class="${active}" href="${n.href}">${escapeHtml(n.label)}</a>`;
    }).join("");

    const userPill = session
      ? `<span class="pill">Operator: <span class="mono">${escapeHtml(session.username)}</span></span>
         <span class="pill">Station: <span class="mono">${escapeHtml(session.station)}</span></span>`
      : `<span class="pill">Not signed in</span>`;

    hdr.className = "site-header";
    hdr.innerHTML = `
      <div class="container">
        <div style="display:flex; align-items:center; gap:12px;">
          <div class="brand">
            <div class="mark" aria-hidden="true"></div>
            <div>
              <h1>ORBITAL OPS PORTAL</h1>
              <div class="sub">Mission Support Cell • training instance</div>
            </div>
          </div>
          <div class="right">
            ${userPill}
            <a class="pill" href="login.html">Sign in</a>
          </div>
        </div>
        <nav class="navbar" aria-label="Primary">
          ${navLinks}
        </nav>
      </div>
    `;
  }

  function injectFooter() {
    const f = document.getElementById("siteFooter");
    if (!f) return;
    f.className = "footer";
    f.innerHTML = `
      <div class="container">
        <div style="display:flex; justify-content:space-between; gap:12px; flex-wrap:wrap;">
          <div>© Training Portal • Build <span class="mono">OOP-0.9.3</span></div>
          <div class="small">Tip: Use DevTools <span class="kbd">F12</span> to inspect requests, parameters, and source.</div>
        </div>
      </div>
    `;
  }

  function boot({ pageKey }) {
    if (window.Sim && typeof window.Sim.init === "function") window.Sim.init();
    injectHeader(window.location.pathname.split("/").pop());
    injectFooter();

    if (window.Sim && window.Sim.pages && window.Sim.pages[pageKey] && typeof window.Sim.pages[pageKey].init === "function") {
      window.Sim.pages[pageKey].init();
    }
  }

  return { boot, escapeHtml, qs, qsa, $, setText, setHtml, mkAlert, formatTs };
})();
