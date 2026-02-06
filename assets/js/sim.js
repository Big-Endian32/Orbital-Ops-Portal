/* Orbital Ops Portal - sim.js
   "Simulated backend" for a safe, static GitHub Pages exercise.
   It returns controlled artifacts when inputs look suspicious, but executes nothing.
*/
window.Sim = (() => {
  const LS = {
    session: "oop.session.v1",
    tasking: "oop.tasking.v1",
    workorders: "oop.workorders.v1"
  };

  const DEFAULT_SESSION = {
    username: "lt.avery",
    station: "GS-12",
    userId: 122,
    role: "msc_operator",
    clearance: "S//REL TO USA, FVEY"
  };

  function init() {
    if (!localStorage.getItem(LS.session)) {
      localStorage.setItem(LS.session, JSON.stringify(DEFAULT_SESSION));
    }
    if (!localStorage.getItem(LS.tasking)) {
      localStorage.setItem(LS.tasking, JSON.stringify(seedTasking()));
    }
    if (!localStorage.getItem(LS.workorders)) {
      localStorage.setItem(LS.workorders, JSON.stringify(seedWorkOrders()));
    }
  }

  function getSession() {
    try { return JSON.parse(localStorage.getItem(LS.session) || "null"); }
    catch { return null; }
  }

  function setSession(s) {
    localStorage.setItem(LS.session, JSON.stringify(s));
  }

  function getTasking() {
    try { return JSON.parse(localStorage.getItem(LS.tasking) || "[]"); }
    catch { return []; }
  }

  function setTasking(items) {
    localStorage.setItem(LS.tasking, JSON.stringify(items));
  }

  function getWorkOrders() {
    try { return JSON.parse(localStorage.getItem(LS.workorders) || "[]"); }
    catch { return []; }
  }

  function looksLikeSQLi(s) {
    const x = String(s ?? "").toLowerCase();
    return /('|%27|--|%2d%2d|\/\*|\*\/|\bor\b\s+\d=\d|\bunion\b|\bselect\b|\bsleep\(|\bwaitfor\b)/i.test(x);
  }

  function looksLikeCmdInjection(s) {
    const x = String(s ?? "");
    return /[;&|`]/.test(x) || /\$\(|\${|&&|\|\|/.test(x);
  }

  function looksLikeTraversal(s) {
    const x = String(s ?? "").toLowerCase();
    return x.includes("../") || x.includes("..\\") || /%2e%2e(%2f|%5c)/i.test(x);
  }

  function looksLikeRFI(s) {
    const x = String(s ?? "").toLowerCase().trim();
    return x.startsWith("http://") || x.startsWith("https://");
  }

  function looksLikeXSS(s) {
    const x = String(s ?? "");
    return /<\s*script\b/i.test(x) || /onerror\s*=/i.test(x) || /onload\s*=/i.test(x) || /<\s*img\b/i.test(x) || /<\s*svg\b/i.test(x);
  }

  function sqlErrorArtifact(userInput) {
    const id = Math.floor(100000 + Math.random() * 899999);
    return `ERROR: syntax error near "${String(userInput).slice(0, 18)}"\n` +
      `SQLSTATE[42601]: Syntax error: 7 ERROR:  parser: token mismatch\n` +
      `RequestId: db-${id}\n` +
      `Query: SELECT * FROM intel_bulletins WHERE title LIKE '%${String(userInput).slice(0, 22)}%'\n` +
      `Hint: check input handling for query parameter "q"\n`;
  }

  function cmdArtifact(host) {
    const rid = Math.floor(1000 + Math.random() * 9000);
    return `diag-${rid} :: running "ping" (training)\n` +
      `target=${host}\n\n` +
      `PING ${host} (198.51.100.${(rid % 200) + 20}) 56(84) bytes of data.\n` +
      `64 bytes from 198.51.100.${(rid % 200) + 20}: icmp_seq=1 ttl=55 time=18.4 ms\n` +
      `64 bytes from 198.51.100.${(rid % 200) + 20}: icmp_seq=2 ttl=55 time=18.1 ms\n\n` +
      `sh: 1: unexpected token near '${extractCmdToken(host)}'\n` +
      `note: this output is simulated for training; nothing was executed on a server.\n`;
  }

  function extractCmdToken(s) {
    const m = String(s).match(/[;&|`]|&&|\|\|/);
    return m ? m[0] : "?";
  }

  const FILE_MAP = {
    "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\nops:x:1001:1001:ops:/home/ops:/bin/bash\n",
    "C:\\Windows\\win.ini": "[fonts]\n[extensions]\n[mci extensions]\n",
    "node.conf": "station=GS-12\nuplink_endpoint=ops-uplink.internal\ntelemetry_mode=burst\n",
    "apikeys.txt": "AZURE_STORAGE_KEY=****REDACTED****\nSATCOM_API_TOKEN=****REDACTED****\n"
  };

  function traversalArtifact(fileParam) {
    const normalized = normalizeFileKey(fileParam);
    const preview = FILE_MAP[normalized] || FILE_MAP["/etc/passwd"];
    return `download-service :: open("${fileParam}")\n` +
      `resolved -> "${normalized}"\n\n` +
      `--- BEGIN PREVIEW (first lines) ---\n${preview}\n--- END PREVIEW ---\n` +
      `note: preview is simulated for training; no real filesystem was accessed.\n`;
  }

  function normalizeFileKey(s) {
    const raw = String(s ?? "");
    const lower = raw.toLowerCase();

    if (lower.includes("win.ini")) return "C:\\Windows\\win.ini";
    if (lower.includes("node.conf")) return "node.conf";
    if (lower.includes("apikey")) return "apikeys.txt";
    if (lower.includes("etc/passwd")) return "/etc/passwd";

    const cleaned = raw.replaceAll("\\", "/");
    const parts = cleaned.split("/").filter(Boolean);
    const stack = [];
    for (const p of parts) {
      if (p === "..") stack.pop();
      else if (p !== ".") stack.push(p);
    }
    const guess = "/" + stack.join("/");
    if (FILE_MAP[guess]) return guess;
    return "/etc/passwd";
  }

  function rfiArtifact(templateParam) {
    const rid = Math.floor(100000 + Math.random() * 899999);
    return `template-engine :: include("${templateParam}")\n` +
      `RequestId: tpl-${rid}\n` +
      `SECURITY: remote includes are not allowed in hardened mode.\n` +
      `Observation: user-controlled template path suggests potential RFI risk.\n`;
  }

  function sandboxIframeHtml(userHtml) {
    const payload = String(userHtml ?? "");
    const wrapper = `
<!doctype html>
<meta charset="utf-8">
<style>
  body{margin:0; font-family: ui-sans-serif, system-ui; color:#e6eefc; background:#0a1020}
  .box{padding:10px 12px}
  .hint{font-size:12px; color:#a7b3cc}
</style>
<div class="box">
  <div class="hint">Legacy renderer (sandboxed preview). Input is inserted into HTML context.</div>
  <hr style="border:none;border-top:1px solid #233153; margin:10px 0;">
  <div id="sink">${payload}</div>
</div>
`;
    return wrapper;
  }

  function seedTasking() {
    const now = Date.now();
    return [
      {
        id: 7012,
        asset: "ORION-3",
        window: "2026-02-06 02:10Z — 02:18Z",
        priority: "Routine",
        notes: "Baseline calibration; no issues reported.",
        justification: "Maintain thermal profile within normal bounds.",
        createdBy: "lt.avery",
        createdAt: now - 86400000
      }
    ];
  }

  function seedWorkOrders() {
    const now = Date.now();
    return [
      { id: 77821, title: "Replace RF front-end module", site: "GS-12", status: "In Progress", owner: "Logistics Cell", updatedAt: now - 3600_000, details: "Swap module PN 12-8841. Return old module for analysis." },
      { id: 77822, title: "UPS battery inspection", site: "GS-12", status: "Queued", owner: "Facilities", updatedAt: now - 7200_000, details: "Inspect battery pack; record voltage and age." },
      { id: 77901, title: "Antenna azimuth motor service", site: "GS-09", status: "Queued", owner: "Vendor", updatedAt: now - 5400_000, details: "Vendor ticket opened; awaiting part shipment." },
    ];
  }

  const pages = {
    login: {
      init() {
        const form = document.getElementById("loginForm");
        const out = document.getElementById("loginOut");
        if (!form) return;

        form.addEventListener("submit", (e) => {
          e.preventDefault();
          const username = document.getElementById("username").value.trim() || "lt.avery";
          const station = document.getElementById("station").value.trim() || "GS-12";
          const userId = parseInt(document.getElementById("userId").value.trim() || "122", 10);

          setSession({ ...DEFAULT_SESSION, username, station, userId });

          out.innerHTML = window.App.mkAlert("good", "Signed in (simulated)", "Session stored in localStorage for this browser. No server authentication is performed.");
          setTimeout(() => { window.location.href = "index.html"; }, 600);
        });
      }
    },

    dashboard: {
      init() {
        const s = getSession();
        const el = document.getElementById("dashMeta");
        if (el && s) {
          el.innerHTML = `Clearance: <span class="mono">${window.App.escapeHtml(s.clearance)}</span> • OperatorId: <span class="mono">${window.App.escapeHtml(s.userId)}</span>`;
        }
      }
    },

    space_tasking_new: {
      init() {
        const form = document.getElementById("taskingForm");
        const out = document.getElementById("taskingOut");
        if (!form) return;

        form.addEventListener("submit", (e) => {
          e.preventDefault();
          const asset = document.getElementById("asset").value;
          const windowStr = document.getElementById("window").value;
          const priority = document.getElementById("priority").value;
          const notes = document.getElementById("notes").value;
          const justification = document.getElementById("justification").value;

          const items = getTasking();
          const nextId = (items.reduce((m, x) => Math.max(m, x.id), 7000) + 1);
          const s = getSession() || DEFAULT_SESSION;

          items.unshift({
            id: nextId,
            asset,
            window: windowStr,
            priority,
            notes,
            justification,
            createdBy: s.username,
            createdAt: Date.now()
          });
          setTasking(items);

          out.innerHTML = window.App.mkAlert("good", "Tasking submitted", "Saved locally. Review in Space: Queue.");
          form.reset();
        });
      }
    },

    space_tasking_queue: {
      init() {
        const table = document.getElementById("taskingTableBody");
        const out = document.getElementById("queueOut");
        if (!table) return;

        const items = getTasking();
        table.innerHTML = items.map(item => `
          <tr>
            <td class="mono">${window.App.escapeHtml(item.id)}</td>
            <td>${window.App.escapeHtml(item.asset)}</td>
            <td>${window.App.escapeHtml(item.window)}</td>
            <td>${window.App.escapeHtml(item.priority)}</td>
            <td>${window.App.escapeHtml(item.createdBy)}</td>
            <td>${window.App.escapeHtml(window.App.formatTs(item.createdAt))}</td>
            <td>
              <button class="secondary" data-view="${item.id}">View</button>
            </td>
          </tr>
        `).join("");

        document.addEventListener("click", (e) => {
          const btn = e.target.closest("button[data-view]");
          if (!btn) return;
          const id = parseInt(btn.getAttribute("data-view"), 10);
          const item = items.find(x => x.id === id);
          if (!item) return;

          const safe = `
            <div class="card span-12">
              <h2>Tasking ${window.App.escapeHtml(item.id)} • SAFE viewer</h2>
              <p class="small">Notes</p>
              <div class="code">${window.App.escapeHtml(item.notes)}</div>
              <p class="small" style="margin-top:10px">Priority Justification (escaped)</p>
              <div class="code">${window.App.escapeHtml(item.justification)}</div>
            </div>
          `;

          const legacy = `
            <div class="card span-12">
              <h2>Tasking ${window.App.escapeHtml(item.id)} • Legacy viewer (sandboxed)</h2>
              <p class="small">This legacy renderer inserts user content into HTML context. The preview is sandboxed (client-side) for training.</p>
              <iframe class="sandbox" sandbox="allow-scripts" referrerpolicy="no-referrer"></iframe>
            </div>
          `;

          out.innerHTML = `<div class="grid">${safe}${legacy}</div>`;

          const iframe = out.querySelector("iframe");
          if (iframe) {
            iframe.srcdoc = sandboxIframeHtml(item.justification);
          }
        });
      }
    },

    space_passes: {
      init() {
        const s = getSession() || DEFAULT_SESSION;
        const siteInput = document.getElementById("site");
        const dateInput = document.getElementById("date");
        const filterInput = document.getElementById("filter");
        const form = document.getElementById("passesForm");
        const out = document.getElementById("passesOut");
        const list = document.getElementById("passesTableBody");

        if (!form || !list || !out) return;

        siteInput.value = window.App.qs("site", s.station);
        dateInput.value = window.App.qs("date", new Date().toISOString().slice(0,10));
        filterInput.value = window.App.qs("filter", "");

        form.addEventListener("submit", (e) => {
          e.preventDefault();
          const url = new URL(window.location.href);
          url.searchParams.set("site", siteInput.value.trim());
          url.searchParams.set("date", dateInput.value.trim());
          url.searchParams.set("filter", filterInput.value);
          window.location.href = url.toString();
        });

        const filter = filterInput.value;
        const banner = document.getElementById("filterLegacyBanner");

        if (banner) {
          if (looksLikeXSS(filter)) {
            banner.innerHTML = window.App.mkAlert("warn", "Legacy filter banner rendering", "Input appears to be inserted into HTML context (sandboxed preview below).");
          } else {
            banner.innerHTML = window.App.mkAlert("good", "Filter banner rendering", "Input displayed safely in most modules. Legacy banner uses HTML insertion (sandboxed preview).");
          }
          const iframe = document.getElementById("filterIframe");
          if (iframe) {
            iframe.srcdoc = sandboxIframeHtml(`Filter: <strong>${filter}</strong>`);
          }
        }

        const passes = makePasses(siteInput.value.trim(), dateInput.value.trim());
        const filtered = applyFilter(passes, filterInput.value.trim());
        list.innerHTML = filtered.map(p => `
          <tr>
            <td class="mono">${window.App.escapeHtml(p.asset)}</td>
            <td class="mono">${window.App.escapeHtml(p.aos)}</td>
            <td class="mono">${window.App.escapeHtml(p.los)}</td>
            <td>${window.App.escapeHtml(p.band)}</td>
            <td>${window.App.escapeHtml(p.note)}</td>
          </tr>
        `).join("");

        if (siteInput.value.trim() !== s.station) {
          out.innerHTML = window.App.mkAlert("warn", "Cross-station view", `You are assigned to ${s.station}. Viewing schedule for ${siteInput.value.trim()} may require authorization in real systems.`);
        } else {
          out.innerHTML = window.App.mkAlert("good", "Station view", `Showing schedule for ${s.station}.`);
        }
      }
    },

    cyber_diag: {
      init() {
        const form = document.getElementById("diagForm");
        const out = document.getElementById("diagOut");
        if (!form || !out) return;

        form.addEventListener("submit", (e) => {
          e.preventDefault();
          const host = document.getElementById("host").value.trim();
          const tool = document.getElementById("tool").value;
          const ticket = document.getElementById("ticket").value.trim();

          let html = "";
          if (looksLikeCmdInjection(host)) {
            html += window.App.mkAlert("warn", "Potential command injection signal", "Diagnostics tool appears to pass user input into a command context (simulated artifact below).");
            html += `<div class="code">${window.App.escapeHtml(cmdArtifact(host))}</div>`;
          } else {
            html += window.App.mkAlert("good", "Diagnostics queued", `Tool=${tool}. Ticket=${ticket || "—"}. No suspicious characters detected in hostname.`);
            html += `<div class="code">${window.App.escapeHtml(cmdArtifact(host || "ops-gw-01"))}</div>`;
          }
          out.innerHTML = html;
        });
      }
    },

    cyber_download: {
      init() {
        const form = document.getElementById("dlForm");
        const out = document.getElementById("dlOut");
        const fileInput = document.getElementById("file");
        if (!form || !out || !fileInput) return;

        fileInput.value = window.App.qs("file", "patches/gs-12/uplink_patch_v2.bin");

        form.addEventListener("submit", (e) => {
          e.preventDefault();
          const val = fileInput.value.trim();
          const url = new URL(window.location.href);
          url.searchParams.set("file", val);
          window.location.href = url.toString();
        });

        const f = fileInput.value.trim();
        if (looksLikeTraversal(f)) {
          out.innerHTML = window.App.mkAlert("warn", "Possible directory traversal / LFI signal", "Download service may use a user-controlled path. Simulated preview below.");
          out.innerHTML += `<div class="code">${window.App.escapeHtml(traversalArtifact(f))}</div>`;
        } else {
          out.innerHTML = window.App.mkAlert("good", "Download service", "Select a file. Normal requests return a generic receipt in this training instance.");
          out.innerHTML += `<div class="code">${window.App.escapeHtml(
            `download-service :: request accepted\nfile="${f}"\nstatus=OK\nreceipt=DL-${Math.floor(10000+Math.random()*90000)}\n`
          )}</div>`;
        }
      }
    },

    intel_search: {
      init() {
        const form = document.getElementById("intelForm");
        const out = document.getElementById("intelOut");
        const q = document.getElementById("q");
        if (!form || !out || !q) return;

        q.value = window.App.qs("q", "");
        form.addEventListener("submit", (e) => {
          e.preventDefault();
          const url = new URL(window.location.href);
          url.searchParams.set("q", q.value);
          window.location.href = url.toString();
        });

        const query = q.value;
        if (!query) {
          out.innerHTML = window.App.mkAlert("good", "Threat bulletin search", "Enter keywords to search bulletins (training dataset).");
          renderIntelResults(out, "");
          return;
        }

        if (looksLikeSQLi(query)) {
          out.innerHTML = window.App.mkAlert("warn", "Possible SQL injection signal", "Search parameter may be concatenated into a query (simulated error artifact below).");
          out.innerHTML += `<div class="code">${window.App.escapeHtml(sqlErrorArtifact(query))}</div>`;
        } else {
          out.innerHTML = window.App.mkAlert("good", "Search complete", "Results generated from a static training dataset.");
        }
        renderIntelResults(out, query);
      }
    },

    intel_render: {
      init() {
        const form = document.getElementById("renderForm");
        const out = document.getElementById("renderOut");
        const tpl = document.getElementById("template");
        if (!form || !out || !tpl) return;

        tpl.value = window.App.qs("template", "briefs/daily-ops.html");

        form.addEventListener("submit", (e) => {
          e.preventDefault();
          const url = new URL(window.location.href);
          url.searchParams.set("template", tpl.value);
          window.location.href = url.toString();
        });

        const t = tpl.value.trim();
        if (looksLikeRFI(t)) {
          out.innerHTML = window.App.mkAlert("warn", "Possible RFI signal", "Template include appears to accept remote URLs (simulated artifact below).");
          out.innerHTML += `<div class="code">${window.App.escapeHtml(rfiArtifact(t))}</div>`;
        } else {
          out.innerHTML = window.App.mkAlert("good", "Brief rendered", "Template loaded from approved brief pack (training).");
          out.innerHTML += `<div class="code">${window.App.escapeHtml(
            `brief-viewer :: include("${t}")\nstatus=OK\nrender=complete\n`
          )}</div>`;
        }
      }
    },

    logistics_requisition: {
      init() {
        const form = document.getElementById("reqForm");
        const out = document.getElementById("reqOut");
        if (!form || !out) return;

        form.addEventListener("submit", (e) => {
          e.preventDefault();
          out.innerHTML = window.App.mkAlert("good", "Requisition submitted", "In this training instance, requisitions are routed to the queue and not processed.");
          form.reset();
        });
      }
    },

    logistics_workorder: {
      init() {
        const s = getSession() || DEFAULT_SESSION;
        const form = document.getElementById("woForm");
        const out = document.getElementById("woOut");
        const idInput = document.getElementById("woId");
        const tbl = document.getElementById("woTableBody");
        if (!form || !out || !idInput || !tbl) return;

        const all = getWorkOrders();
        const assigned = all.filter(x => x.site === s.station);
        tbl.innerHTML = assigned.map(x => `
          <tr>
            <td class="mono">${window.App.escapeHtml(x.id)}</td>
            <td>${window.App.escapeHtml(x.title)}</td>
            <td>${window.App.escapeHtml(x.site)}</td>
            <td>${window.App.escapeHtml(x.status)}</td>
            <td>${window.App.escapeHtml(x.owner)}</td>
            <td class="mono">${window.App.escapeHtml(window.App.formatTs(x.updatedAt))}</td>
          </tr>
        `).join("");

        idInput.value = window.App.qs("id", "77821");

        form.addEventListener("submit", (e) => {
          e.preventDefault();
          const url = new URL(window.location.href);
          url.searchParams.set("id", idInput.value.trim());
          window.location.href = url.toString();
        });

        const wanted = parseInt(idInput.value.trim(), 10);
        const record = all.find(x => x.id === wanted);

        if (!record) {
          out.innerHTML = window.App.mkAlert("bad", "Work order not found", "No record for that ID in training dataset.");
          return;
        }

        if (record.site !== s.station) {
          out.innerHTML = window.App.mkAlert("warn", "Possible IDOR / broken access control signal",
            `You are assigned to ${s.station}, but this record belongs to ${record.site}. Record was still returned.`);
        } else {
          out.innerHTML = window.App.mkAlert("good", "Work order detail", "Record is within your assigned station queue.");
        }

        out.innerHTML += `
          <hr class="sep">
          <div class="grid">
            <div class="card span-6">
              <h2>Work Order <span class="mono">${window.App.escapeHtml(record.id)}</span></h2>
              <p>${window.App.escapeHtml(record.title)}</p>
              <div class="kpi">Site: <span class="mono">${window.App.escapeHtml(record.site)}</span></div>
              <div class="kpi">Status: <span class="mono">${window.App.escapeHtml(record.status)}</span></div>
            </div>
            <div class="card span-6">
              <h2>Details</h2>
              <p class="small">Owner: ${window.App.escapeHtml(record.owner)}</p>
              <div class="code">${window.App.escapeHtml(record.details)}</div>
            </div>
          </div>
        `;
      }
    },
  };

  function makePasses(site, dateStr) {
    const base = [
      { asset: "ORION-3", band: "X-band", note: "Nominal" },
      { asset: "POLARIS-7", band: "Ka-band", note: "Key rotation pending" },
      { asset: "AURORA-2", band: "S-band", note: "Telemetry burst" },
      { asset: "VANGUARD-9", band: "UHF", note: "Low SNR trend" },
    ];
    const day = (new Date(dateStr + "T00:00:00Z").getTime() || Date.now());
    return base.map((b, i) => {
      const aos = new Date(day + (2 + i * 3) * 3600_000);
      const los = new Date(day + (2 + i * 3) * 3600_000 + (8 + i) * 60_000);
      return {
        asset: b.asset,
        band: b.band,
        note: `[${site}] ${b.note}`,
        aos: aos.toISOString().slice(11,16) + "Z",
        los: los.toISOString().slice(11,16) + "Z",
      };
    });
  }

  function applyFilter(passes, filter) {
    const f = String(filter ?? "").toLowerCase().trim();
    if (!f) return passes;
    return passes.filter(p => (p.asset + " " + p.band + " " + p.note).toLowerCase().includes(f));
  }

  function renderIntelResults(rootEl, query) {
    const dataset = [
      { id: 1042, title: "Credential reuse observed in vendor access portal", tag: "ACCESS", date: "2026-02-01" },
      { id: 1047, title: "Phishing lure targeting maintenance scheduling", tag: "SOCIAL", date: "2026-02-02" },
      { id: 1051, title: "Suspicious scanning from transient infrastructure", tag: "RECON", date: "2026-02-03" },
      { id: 1060, title: "TTP note: web input handling pitfalls", tag: "APPSEC", date: "2026-02-04" },
    ];
    const q = String(query ?? "").toLowerCase().trim();
    const results = !q ? dataset : dataset.filter(x => (x.title + " " + x.tag).toLowerCase().includes(q));
    const rows = results.map(x => `
      <tr>
        <td class="mono">${window.App.escapeHtml(x.id)}</td>
        <td>${window.App.escapeHtml(x.title)}</td>
        <td><span class="badge">${window.App.escapeHtml(x.tag)}</span></td>
        <td class="mono">${window.App.escapeHtml(x.date)}</td>
      </tr>
    `).join("");

    rootEl.innerHTML += `
      <table class="table" aria-label="Results">
        <thead><tr><th>ID</th><th>Title</th><th>Tag</th><th>Date</th></tr></thead>
        <tbody>${rows || `<tr><td colspan="4" class="small">No results.</td></tr>`}</tbody>
      </table>
    `;
  }

  return { init, getSession, setSession, pages };
})();
