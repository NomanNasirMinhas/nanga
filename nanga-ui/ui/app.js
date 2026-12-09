const { invoke } = window.__TAURI__.core;
const { listen } = window.__TAURI__.event;

const state = {
  health: null,
  captureActive: false,
  captureMode: "spawn",
  sessions: [],
  currentSessionDir: null,
  currentBundle: null,
  procsCache: [],
  drvsCache: [],
  epsHistory: [],
  liveAlerts: [],
  liveProcs: [],
  tlOffset: 0,
  tlLimit: 100,
  tlTotal: 0,
  tlRows: [],
  currentDump: null,
  dumpViewMode: "hex",
};

const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

let toastTimer = null;
function toast(msg, isErr = false) {
  const el = $("toast");
  el.textContent = msg;
  el.classList.remove("hidden", "err");
  if (isErr) el.classList.add("err");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.add("hidden"), 4500);
}

// ---------------------------------------------------------------------------
// Health Bar & Driver Controls
// ---------------------------------------------------------------------------
async function refreshHealth() {
  try {
    const h = await invoke("get_system_health");
    state.health = h;
    setPill("pill-admin", h.is_admin ? "Admin: OK" : "Admin: NO", h.is_admin ? "ok" : "err");
    setPill("pill-ts", h.testsigning ? "Test-Sign: ON" : "Test-Sign: OFF", h.testsigning ? "ok" : "warn");
    setPill("pill-core", `Core: ${h.core_driver}`, h.core_driver === "RUNNING" ? "ok" : h.core_driver === "STOPPED" ? "warn" : "err");
    setPill("pill-mini", `Minifilter: ${h.minifilter}`, h.minifilter === "RUNNING" ? "ok" : h.minifilter === "STOPPED" ? "warn" : "err");
    setPill("pill-disk", `Disk: ${h.free_disk_gb} GB`, h.free_disk_gb > 5 ? "ok" : "warn");

    const startBtn = $("btn-start-drv");
    const stopBtn = $("btn-stop-drv");
    const coreUp = h.core_driver === "RUNNING";
    const miniUp = h.minifilter === "RUNNING";
    startBtn.classList.remove("btn-active-on", "btn-active-partial");
    stopBtn.classList.remove("btn-active-off");
    if (coreUp && miniUp) {
      startBtn.classList.add("btn-active-on");
    } else if (coreUp || miniUp) {
      startBtn.classList.add("btn-active-partial");
    } else {
      stopBtn.classList.add("btn-active-off");
    }

    stopBtn.disabled = state.captureActive;
    const warn = $("launch-driver-warn");
    if (!coreUp) warn.classList.remove("hidden");
    else warn.classList.add("hidden");
  } catch (e) {
    toast("Health check failed: " + e, true);
  }
}

function setPill(id, text, cls) {
  const el = $(id);
  el.textContent = text;
  el.className = "pill " + cls;
}

// ---------------------------------------------------------------------------
// View Switching & Sidebar Sessions
// ---------------------------------------------------------------------------
function showView(name) {
  ["launcher", "live", "session"].forEach((v) => {
    $(`view-${v}`).classList.toggle("hidden", v !== name);
  });
}

async function refreshSessions() {
  try {
    state.sessions = await invoke("list_sessions");
    renderSessionList();
  } catch (e) {
    toast("Failed to scan sessions: " + e, true);
  }
}

function renderSessionList() {
  const q = $("session-search").value.trim().toLowerCase();
  const list = state.sessions.filter((s) => !q || s.name.toLowerCase().includes(q) || s.verdict.toLowerCase().includes(q));
  $("session-count").textContent = String(list.length);
  const box = $("session-list");
  if (!list.length) {
    box.innerHTML = `<div class="empty-hint">No sessions found in C:\\NangaData</div>`;
    return;
  }
  box.innerHTML = list.map((s) => `
    <div class="sess-item ${s.path === state.currentSessionDir ? "active" : ""}" data-path="${esc(s.path)}">
      <div class="sess-item-top">
        <span class="sess-item-name" title="${esc(s.name)}">${esc(s.name)}</span>
        <span class="vbadge v-${esc(s.verdict)}">${esc(s.verdict)} ${s.risk_score ? s.risk_score : ""}</span>
      </div>
      <div class="sess-item-meta">
        <span>${s.total_events.toLocaleString()} ev · ${s.process_count} proc</span>
        <span>${s.alert_count} alerts</span>
      </div>
    </div>
  `).join("");
  box.querySelectorAll(".sess-item").forEach((el) => {
    el.addEventListener("click", () => openSession(el.dataset.path));
  });
}

// ---------------------------------------------------------------------------
// Capture Launcher
// ---------------------------------------------------------------------------
function setCaptureMode(mode) {
  state.captureMode = mode;
  document.querySelectorAll(".mode-tab").forEach((b) => b.classList.toggle("active", b.dataset.mode === mode));
  ["spawn", "attach", "edr", "driver"].forEach((m) => {
    $(`mode-panel-${m}`).classList.toggle("hidden", m !== mode);
  });
  if (mode === "attach" && !state.procsCache.length) loadProcessPicker();
  if (mode === "driver" && !state.drvsCache.length) loadDriverPicker();
}

async function loadProcessPicker() {
  state.procsCache = await invoke("list_processes");
  renderProcessPicker();
}

function renderProcessPicker() {
  const q = $("proc-filter").value.trim().toLowerCase();
  const rows = state.procsCache.filter((p) => !q || p.name.toLowerCase().includes(q) || String(p.pid).includes(q) || p.path.toLowerCase().includes(q));
  const body = $("proc-picker-body");
  body.innerHTML = rows.slice(0, 200).map((p) => `
    <tr data-pid="${p.pid}" data-name="${esc(p.name)}">
      <td class="mono">${p.pid}</td>
      <td class="mono muted">${p.ppid}</td>
      <td><strong>${esc(p.name)}</strong></td>
      <td class="mono muted">${esc(p.path)}</td>
    </tr>
  `).join("");
  body.querySelectorAll("tr").forEach((tr) => {
    tr.addEventListener("click", () => {
      body.querySelectorAll("tr").forEach((r) => r.classList.remove("selected"));
      tr.classList.add("selected");
      $("attach-pid-input").value = tr.dataset.pid;
    });
  });
}

async function loadDriverPicker() {
  state.drvsCache = await invoke("list_drivers");
  renderDriverPicker();
}

function renderDriverPicker() {
  const q = $("drv-filter").value.trim().toLowerCase();
  const rows = state.drvsCache.filter((d) => !q || d.name.toLowerCase().includes(q));
  const body = $("drv-picker-body");
  body.innerHTML = rows.slice(0, 250).map((d) => `
    <tr data-name="${esc(d.name)}">
      <td class="mono"><strong>${esc(d.name)}</strong></td>
      <td class="mono muted">${esc(d.base)}</td>
    </tr>
  `).join("");
  body.querySelectorAll("tr").forEach((tr) => {
    tr.addEventListener("click", () => {
      body.querySelectorAll("tr").forEach((r) => r.classList.remove("selected"));
      tr.classList.add("selected");
      $("driver-name-input").value = tr.dataset.name;
    });
  });
}

function applyPreset(p) {
  if (p === "triage") {
    setCaptureMode("spawn");
    $("opt-de-elevate").checked = true;
    $("opt-inject").checked = true;
    $("opt-etw").checked = false;
    $("opt-low-layers").checked = false;
    $("opt-targeted").checked = false;
    $("opt-drop-noisy").checked = true;
    $("opt-stacks").checked = false;
    $("opt-pcap").checked = true;
    $("opt-analyze").checked = true;
  } else if (p === "evasion") {
    setCaptureMode("spawn");
    $("opt-de-elevate").checked = true;
    $("opt-inject").checked = true;
    $("opt-etw").checked = true;
    $("opt-stacks").checked = true;
    $("opt-drop-noisy").checked = true;
    $("opt-pcap").checked = true;
    $("opt-analyze").checked = true;
  } else if (p === "edr") {
    setCaptureMode("edr");
    $("opt-inject").checked = false;
    $("opt-drop-noisy").checked = true;
    $("opt-disk-mb").value = "256";
    $("opt-compress").checked = true;
    $("opt-analyze").checked = true;
  } else if (p === "driver") {
    setCaptureMode("driver");
    $("opt-inject").checked = false;
    $("opt-stacks").checked = true;
    $("opt-analyze").checked = true;
  }
  toast(`Applied preset: ${p}`);
}

async function launchCapture() {
  const categories = Array.from(document.querySelectorAll("#cat-chips input:checked")).map((c) => c.value);
  const excluded = $("opt-exclude").value.split(",").map((s) => s.trim()).filter(Boolean);
  const mode = state.captureMode;
  const drv = mode === "driver" ? $("driver-name-input").value.trim() : $("opt-extra-driver").value.trim();

  const config = {
    mode,
    target_pid: mode === "attach" ? Number($("attach-pid-input").value || 0) : null,
    spawn_exe: mode === "spawn" ? $("spawn-exe").value.trim() : null,
    spawn_args: mode === "spawn" ? $("spawn-args").value.trim() : null,
    de_elevate: $("opt-de-elevate").checked,
    driver_name: drv || null,
    user_injection: $("opt-inject").checked,
    etw_ti: $("opt-etw").checked,
    low_layers: $("opt-low-layers").checked,
    targeted_filter: $("opt-targeted").checked,
    drop_noisy_queries: $("opt-drop-noisy").checked,
    capture_stacks: $("opt-stacks").checked,
    categories,
    excluded_images: excluded,
    max_disk_mb: Number($("opt-disk-mb").value || 512),
    compress: $("opt-compress").checked,
    pcap: $("opt-pcap").checked,
    auto_analyze: $("opt-analyze").checked,
  };

  try {
    state.epsHistory = [];
    state.liveAlerts = [];
    state.liveProcs = [];
    renderLiveWidgets();
    await invoke("start_capture", { config });
    state.captureActive = true;
    $("btn-live-view").classList.remove("hidden");
    $("btn-stop-drv").disabled = true;
    $("btn-stop-capture").disabled = false;
    $("btn-force-kill").classList.add("hidden");
    showView("live");
  } catch (e) {
    toast(String(e), true);
  }
}

// ---------------------------------------------------------------------------
// Live Capture Telemetry Handlers
// ---------------------------------------------------------------------------
function renderLiveWidgets() {
  // Sparkline
  const pts = state.epsHistory.slice(-60);
  const maxVal = Math.max(10, ...pts);
  const coords = pts.map((v, i) => {
    const x = pts.length > 1 ? (i / (pts.length - 1)) * 600 : 600;
    const y = 84 - (v / maxVal) * 76;
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  }).join(" ");
  $("eps-poly").setAttribute("points", coords);

  // Live alerts
  $("live-alert-count").textContent = String(state.liveAlerts.length);
  $("live-alerts-box").innerHTML = state.liveAlerts.length
    ? state.liveAlerts.slice(-100).reverse().map((a) => `
        <div class="alert-card ${esc(a.severity)}">
          <div class="alert-card-top">
            <span>[${esc(a.severity)}] ${esc(a.rule)}</span>
            <span class="mono muted">pid=${a.pid} (${esc(a.image)})</span>
          </div>
          <div class="muted">${esc(a.detail)}</div>
        </div>
      `).join("")
    : `<div class="empty-hint">Waiting for behavioral triggers...</div>`;

  // Live processes
  $("live-proc-count").textContent = String(state.liveProcs.length);
  $("live-procs-box").innerHTML = state.liveProcs.length
    ? state.liveProcs.slice(-150).reverse().map((p) => `
        <div class="sess-item" style="cursor:default">
          <div class="sess-item-top">
            <span class="mono"><strong>${esc(p.image || "unknown")}</strong> (pid=${p.pid})</span>
            <span class="mono muted">ppid=${p.ppid}</span>
          </div>
        </div>
      `).join("")
    : `<div class="empty-hint">Waiting for process events...</div>`;
}

// ---------------------------------------------------------------------------
// Session Explorer
// ---------------------------------------------------------------------------
async function openSession(runDir) {
  try {
    const bundle = await invoke("load_session_bundle", { runDir });
    state.currentSessionDir = runDir;
    state.currentBundle = bundle;
    state.currentDump = null;
    state.tlOffset = 0;
    $("dump-viewer-title").textContent = "Hex & Strings Inspector";
    $("dump-viewer-body").textContent = "Select a dumped .bin file on the left to inspect its hex bytes and extracted strings.";
    renderSessionList();
    renderSessionExplorer(bundle);
    showView("session");
    switchSessionTab("overview");
  } catch (e) {
    toast("Failed to open session: " + e, true);
  }
}

function switchSessionTab(tab) {
  document.querySelectorAll("#session-tabs .tab").forEach((b) => b.classList.toggle("active", b.dataset.tab === tab));
  document.querySelectorAll(".tab-panel").forEach((p) => p.classList.add("hidden"));
  $(`tab-${tab}`).classList.remove("hidden");
  if (tab === "timeline" && state.currentSessionDir) loadTimelinePage();
}

function renderSessionExplorer(b) {
  const sum = b.summary || {};
  const verdict = sum.verdict || "UNANALYZED";
  const score = sum.risk_score ?? 0;
  const totalEvents = sum.total_events ?? sum.stats?.total_events ?? 0;
  const procCount = sum.process_count ?? sum.stats?.processes ?? (b.processes || []).length;
  const name = b.run_dir.split(/[\\/]/).pop();

  const vb = $("sess-verdict");
  vb.textContent = `${verdict} (${score}/100)`;
  vb.className = `verdict-badge v-${verdict}`;
  $("sess-name").textContent = name;
  $("sess-meta").textContent = b.run_dir;

  $("btn-open-report").disabled = !b.has_report;
  $("btn-open-wireshark").disabled = !b.has_pcap;
  $("btn-open-stix").disabled = !b.has_stix;

  // Overview KPIs
  $("ov-kpis").innerHTML = [
    ["Total Events", Number(totalEvents).toLocaleString()],
    ["Processes", procCount],
    ["Alerts", (b.alerts || []).length],
    ["MITRE Hits", Object.keys(sum.mitre_attack || {}).length],
    ["HTTP/TLS Streams", (b.http_streams || []).length],
    ["Forensic Dumps", (b.dumps || []).length],
  ].map(([l, v]) => `<div class="kpi"><div class="kpi-label">${l}</div><div class="kpi-val">${v}</div></div>`).join("");

  // MITRE Heatmap
  const mitre = sum.mitre_attack || {};
  const mKeys = Object.keys(mitre);
  $("ov-mitre").innerHTML = mKeys.length
    ? mKeys.map((tid) => {
        const m = mitre[tid];
        return `<div class="mitre-card" title="${esc((m.evidence || []).join("\n"))}">
          <div class="mitre-tid"><span>${esc(tid)}</span><span>×${m.count || 1}</span></div>
          <div class="mitre-tactic">${esc(m.tactic || "")}</div>
          <div class="mitre-name">${esc(m.name || "")}</div>
        </div>`;
      }).join("")
    : `<div class="empty-hint">No MITRE ATT&amp;CK detections recorded.</div>`;

  // Alerts Table
  const alerts = b.alerts || [];
  $("ov-alert-cnt").textContent = String(alerts.length);
  $("ov-alerts-body").innerHTML = alerts.length
    ? alerts.map((a) => `<tr>
        <td><span class="tag ${a.severity === "CRITICAL" ? "tag-red" : "tag-amber"}">${esc(a.severity)}</span></td>
        <td class="mono"><strong>${esc(a.rule)}</strong></td>
        <td class="mono cyan">${esc(a.mitre || "")}</td>
        <td class="mono">${a.pid || 0}</td>
        <td>${esc(a.image || "")}</td>
        <td>${esc(a.detail || "")}</td>
      </tr>`).join("")
    : `<tr><td colspan="6" class="empty-hint">No behavioral alerts.</td></tr>`;

  renderProcessesTab();
  renderDiffTab(sum.artifact_diff || {});
  renderNetworkTab(b.iocs || {}, b.http_streams || []);
  renderIocsTab(b.iocs || {});
  renderDumpsTab(b.dumps || []);
}

function renderProcessesTab() {
  const b = state.currentBundle;
  if (!b) return;
  const procs = (b.processes && b.processes.length ? b.processes : (b.summary && b.summary.processes) || []);
  const q = $("sess-proc-filter").value.trim().toLowerCase();
  const rows = procs.filter((p) => !q || JSON.stringify(p).toLowerCase().includes(q));
  $("sess-procs-body").innerHTML = rows.length
    ? rows.map((p) => {
        const sigCls = p.signed_status === "VALID" ? "tag-green" : p.signed_status === "UNSIGNED" ? "tag-amber" : "tag-red";
        const spoof = p.ppid_spoofed ? `<span class="tag tag-red">SPOOFED real=${p.real_creator_pid}</span>` : "";
        return `<tr>
          <td class="mono"><strong>${p.pid}</strong></td>
          <td class="mono">${p.ppid || 0} ${spoof}</td>
          <td><strong>${esc(p.image || "")}</strong>${p.is_wow64 ? ' <span class="tag tag-cyan">WoW64</span>' : ""}</td>
          <td><span class="tag ${sigCls}">${esc(p.signed_status || "UNKNOWN")}</span> ${esc(p.signer || "")}</td>
          <td>${esc(p.integrity || "Unknown")}</td>
          <td class="mono">${esc((p.privileges || []).join(", "))}</td>
          <td class="mono muted" title="${esc(p.sha256 || "")}">${esc((p.sha256 || "").slice(0, 16))}</td>
          <td class="mono">${esc(p.cmdline || p.full_path || "")}</td>
        </tr>`;
      }).join("")
    : `<tr><td colspan="8" class="empty-hint">No process identity records found.</td></tr>`;
}

async function loadTimelinePage() {
  if (!state.currentSessionDir) return;
  try {
    const page = await invoke("query_events", {
      query: {
        run_dir: state.currentSessionDir,
        category: $("tl-cat").value,
        pid: $("tl-pid").value ? Number($("tl-pid").value) : null,
        search: $("tl-search").value.trim() || null,
        evasion_only: $("tl-evasion").checked,
        remote_only: $("tl-remote").checked,
        limit: state.tlLimit,
        offset: state.tlOffset,
      },
    });
    state.tlTotal = page.total;
    state.tlRows = page.rows;
    const curPage = Math.floor(state.tlOffset / state.tlLimit) + 1;
    const maxPage = Math.max(1, Math.ceil(page.total / state.tlLimit));
    $("tl-status").textContent = `${page.total.toLocaleString()} matching events`;
    $("tl-page").textContent = `Page ${curPage} / ${maxPage}`;
    $("tl-prev").disabled = state.tlOffset <= 0;
    $("tl-next").disabled = state.tlOffset + state.tlLimit >= page.total;

    const body = $("tl-body");
    body.innerHTML = page.rows.length
      ? page.rows.map((r, idx) => {
          const flags = [];
          if (r.direct_syscall) flags.push('<span class="tag tag-red">DIRECT</span>');
          if (r.indirect_syscall) flags.push('<span class="tag tag-red">INDIRECT</span>');
          if (r.unbacked_caller) flags.push('<span class="tag tag-amber">UNBACKED</span>');
          if (r.ppid_spoofed) flags.push('<span class="tag tag-red">PPID_SPOOF</span>');
          if (r.driver_origin) flags.push('<span class="tag tag-cyan">DRV</span>');
          if (r.scope === "remote") flags.push('<span class="tag tag-amber">REMOTE</span>');
          return `<tr data-idx="${idx}">
            <td class="mono muted">${r.line_no}</td>
            <td class="mono">${r.pid}</td>
            <td>${esc(r.image)}</td>
            <td class="mono muted">${esc(r.category)}</td>
            <td class="mono"><strong>${esc(r.event)}</strong></td>
            <td class="mono">${r.target_pid ? `${esc(r.target_image)}(${r.target_pid})` : ""}</td>
            <td>${flags.join("")}</td>
            <td class="mono muted">${esc((r.payload || r.params_json || "").slice(0, 110))}</td>
            <td class="mono muted">${esc(r.status_name || "")}</td>
          </tr>`;
        }).join("")
      : `<tr><td colspan="9" class="empty-hint">No events match filter (or session.db not built).</td></tr>`;

    body.querySelectorAll("tr[data-idx]").forEach((tr) => {
      tr.addEventListener("click", () => {
        body.querySelectorAll("tr").forEach((x) => x.classList.remove("selected"));
        tr.classList.add("selected");
        const row = state.tlRows[Number(tr.dataset.idx)];
        let parsedParams = row.params_json;
        try { parsedParams = JSON.parse(row.params_json); } catch (_) {}
        $("tl-inspector").textContent = JSON.stringify({ ...row, params: parsedParams }, null, 2);
      });
    });
  } catch (e) {
    $("tl-status").textContent = String(e);
    $("tl-body").innerHTML = `<tr><td colspan="9" class="empty-hint">${esc(e)}</td></tr>`;
  }
}

function mapOrArrEntries(v) {
  if (!v) return [];
  if (Array.isArray(v)) return v.map((item) => [item.path || item.key || item.driver || "", item]);
  if (typeof v === "object") return Object.entries(v);
  return [];
}

function renderDiffTab(diff) {
  const d = diff && typeof diff === "object" ? diff : {};
  const namedList = [];
  if (d.named_objects && typeof d.named_objects === "object") {
    for (const [kind, names] of Object.entries(d.named_objects)) {
      if (Array.isArray(names)) {
        names.forEach((n) => namedList.push(`[${kind}] ${n}`));
      }
    }
  }
  const sections = [
    ["Files Created", mapOrArrEntries(d.files_created).map(([k, f]) => `${k}  (pid=${f.pid ?? 0} ${f.image || ""}${f.count ? ", x" + f.count : ""})`)],
    ["Files Written", mapOrArrEntries(d.files_written).map(([k, f]) => `${k}  [${f.bytes || 0} B, writes=${f.writes || 1}, pid=${f.pid ?? 0} ${f.image || ""}]`)],
    ["Files Deleted / Snapshotted", mapOrArrEntries(d.files_deleted).map(([k, f]) => `${k}  (pid=${f.pid ?? 0} ${f.image || ""}${f.snapshot ? ", snap=" + f.snapshot : ""})`)],
    ["Registry Values Set", mapOrArrEntries(d.registry_set).map(([k, r]) => `${k} = ${r.value || "(empty)"}  (pid=${r.pid ?? 0} ${r.image || ""})`)],
    ["Registry Keys/Values Deleted", mapOrArrEntries(d.registry_deleted).map(([k, r]) => `${k}  (pid=${r.pid ?? 0} ${r.image || ""})`)],
    ["Named Objects (Pipes / Mutants / Sections)", namedList],
    ["Loaded Drivers", (Array.isArray(d.drivers_loaded) ? d.drivers_loaded : []).map((x) => `${x.driver || ""}  (pid=${x.pid ?? 0} ${x.image || ""})`)],
  ];
  $("diff-grid").innerHTML = sections.map(([title, items]) => `
    <div class="card">
      <div class="card-head"><h3>${title}</h3><span class="muted">${items.length}</span></div>
      <pre class="code-box" style="max-height:220px">${items.length ? esc(items.join("\n")) : "(none)"}</pre>
    </div>
  `).join("");
}

function renderNetworkTab(iocs, streams) {
  const ips = iocs.ips || [];
  $("net-ips-body").innerHTML = ips.length
    ? ips.map((x) => `<tr>
        <td class="mono">${esc(x.defanged || `${x.ip}:${x.port}`)}</td>
        <td class="mono">${esc(x.proto || "")}</td>
        <td><span class="tag ${x.public ? "tag-red" : "tag-cyan"}">${x.public ? "PUBLIC" : "LAN"}</span></td>
        <td>${esc(x.image || "")} (${x.pid})</td>
        <td class="mono">${x.count || 1}</td>
      </tr>`).join("")
    : `<tr><td colspan="5" class="empty-hint">No network flows captured.</td></tr>`;

  const doms = iocs.domains || [];
  $("net-doms-body").innerHTML = doms.length
    ? doms.map((d) => `<tr>
        <td class="mono">${esc(d.defanged || d.value)}</td>
        <td class="mono">${d.count || 1}</td>
        <td class="mono muted">${esc((d.pids || []).join(", "))}</td>
      </tr>`).join("")
    : `<tr><td colspan="3" class="empty-hint">No DNS/TLS domains captured.</td></tr>`;

  $("net-streams-box").innerHTML = streams.length
    ? streams.map((s) => `
        <div class="stream-card">
          <div class="stream-head">
            <span><span class="tag ${s.direction === "OUT" ? "tag-amber" : "tag-green"}">${esc(s.direction)}</span>
              ${esc(s.family)} · ${esc(s.method || s.status || "")} ${esc(s.url || s.host || "")}</span>
            <span class="mono muted">pid=${s.pid} (${esc(s.image)}) · ${s.total_bytes} B</span>
          </div>
          <div class="stream-body">${esc(s.preview || "")}</div>
        </div>
      `).join("")
    : `<div class="empty-hint">No plaintext HTTP/TLS streams captured (enable -i Early-Bird Agent DLL).</div>`;
}

function renderIocsTab(iocs) {
  const lines = [];
  if ((iocs.domains || []).length) {
    lines.push("# DOMAINS");
    iocs.domains.forEach((d) => lines.push(d.defanged || d.value));
    lines.push("");
  }
  if ((iocs.ips || []).length) {
    lines.push("# IP ADDRESSES");
    iocs.ips.forEach((i) => lines.push(`${i.defanged}  [${i.public ? "PUBLIC" : "PRIVATE"} ${i.proto} ${i.image}]`));
    lines.push("");
  }
  if ((iocs.urls || []).length) {
    lines.push("# URLS");
    iocs.urls.forEach((u) => lines.push(`${u.method} ${u.defanged || u.value}`));
    lines.push("");
  }
  if ((iocs.hashes || []).length) {
    lines.push("# SHA-256 HASHES");
    iocs.hashes.forEach((h) => lines.push(`${h.sha256}  ${h.name} (${h.source}${h.signed ? ", " + h.signed : ""})`));
    lines.push("");
  }
  if ((iocs.persistence_keys || []).length) {
    lines.push("# PERSISTENCE KEYS");
    iocs.persistence_keys.forEach((p) => lines.push(`${p.key} = ${p.value}`));
  }
  $("iocs-text").textContent = lines.length ? lines.join("\n") : "No IOCs extracted for this session.";
}

function renderDumpsTab(dumps) {
  const body = $("dumps-body");
  body.innerHTML = dumps.length
    ? dumps.map((d) => `
        <tr data-fn="${esc(d.filename)}">
          <td class="mono"><strong>${esc(d.filename)}</strong></td>
          <td>${esc(d.kind || "")}</td>
          <td class="mono">${(d.size || 0).toLocaleString()} B</td>
          <td class="mono">${d.entropy !== undefined ? d.entropy : ""}</td>
          <td class="mono muted">${esc(d.magic || "")}</td>
        </tr>
      `).join("")
    : `<tr><td colspan="5" class="empty-hint">No dumped artifacts in this session.</td></tr>`;

  body.querySelectorAll("tr[data-fn]").forEach((tr) => {
    tr.addEventListener("click", async () => {
      body.querySelectorAll("tr").forEach((x) => x.classList.remove("selected"));
      tr.classList.add("selected");
      try {
        state.currentDump = await invoke("read_dump_preview", {
          runDir: state.currentSessionDir,
          filename: tr.dataset.fn,
          maxBytes: 4096,
        });
        renderDumpViewer();
      } catch (e) {
        toast("Dump preview error: " + e, true);
      }
    });
  });
}

function renderDumpViewer() {
  const d = state.currentDump;
  if (!d) return;
  $("dump-viewer-title").textContent = `${d.filename} (${d.total_size.toLocaleString()} bytes)`;
  $("dump-viewer-body").textContent =
    state.dumpViewMode === "hex"
      ? (d.hex_lines.join("\n") || "(empty)")
      : (d.strings.join("\n") || "(no printable strings >= 5 chars)");
}

async function executeSql() {
  if (!state.currentSessionDir) return;
  const sql = $("sql-input").value.trim();
  if (!sql) return;
  try {
    const res = await invoke("run_custom_sql", { runDir: state.currentSessionDir, sql });
    $("sql-meta").textContent = `${res.rows.length} row(s)${res.truncated ? " (truncated at 1000)" : ""}`;
    $("sql-res-head").innerHTML = `<tr>${res.columns.map((c) => `<th>${esc(c)}</th>`).join("")}</tr>`;
    $("sql-res-body").innerHTML = res.rows.length
      ? res.rows.map((r) => `<tr>${r.map((v) => `<td class="mono">${esc(v === null ? "NULL" : v)}</td>`).join("")}</tr>`).join("")
      : `<tr><td colspan="${Math.max(1, res.columns.length)}" class="empty-hint">Query returned 0 rows.</td></tr>`;
  } catch (e) {
    $("sql-meta").textContent = String(e);
    toast(String(e), true);
  }
}

// ---------------------------------------------------------------------------
// Wire All UI Events + Tauri Backend Listeners
// ---------------------------------------------------------------------------
async function init() {
  // Header controls
  $("btn-start-drv").addEventListener("click", async () => {
    const startBtn = $("btn-start-drv");
    const stopBtn = $("btn-stop-drv");
    startBtn.disabled = true;
    stopBtn.disabled = true;
    try {
      toast("Checking signatures/services & starting Nanga_Core → Nanga_Minifilter...");
      const msg = await invoke("start_drivers");
      toast(msg);
      await refreshHealth();
    } catch (e) {
      toast(String(e), true);
      await refreshHealth();
    } finally {
      startBtn.disabled = false;
      stopBtn.disabled = state.captureActive;
    }
  });
  $("btn-stop-drv").addEventListener("click", async () => {
    const startBtn = $("btn-start-drv");
    const stopBtn = $("btn-stop-drv");
    startBtn.disabled = true;
    stopBtn.disabled = true;
    try {
      toast("Stopping Nanga_Minifilter → Nanga_Core...");
      const msg = await invoke("stop_drivers");
      toast(msg);
      await refreshHealth();
    } catch (e) {
      toast(String(e), true);
      await refreshHealth();
    } finally {
      startBtn.disabled = false;
      stopBtn.disabled = state.captureActive;
    }
  });
  $("btn-sync-ssns").addEventListener("click", async () => {
    try {
      toast("Syncing live SSNs from ntdll.dll...");
      const out = await invoke("run_manager_action", { action: "ConfigureSsns" });
      toast(out.split("\n").pop() || "SSNs updated. Restart drivers to apply.");
    } catch (e) { toast(String(e), true); }
  });
  $("sel-mgr-more").addEventListener("change", async (ev) => {
    const action = ev.target.value;
    ev.target.value = "";
    if (!action) return;
    try {
      toast(`Running ${action}...`);
      const out = await invoke("run_manager_action", { action });
      toast(`${action} completed.`);
      console.log(out);
      await refreshHealth();
    } catch (e) { toast(`${action} failed: ${e}`, true); }
  });
  $("btn-refresh-all").addEventListener("click", () => { refreshHealth(); refreshSessions(); });

  // Sidebar
  $("btn-new-capture").addEventListener("click", () => showView("launcher"));
  $("btn-live-view").addEventListener("click", () => showView("live"));
  $("session-search").addEventListener("input", renderSessionList);

  // Launcher
  document.querySelectorAll(".mode-tab").forEach((b) => b.addEventListener("click", () => setCaptureMode(b.dataset.mode)));
  document.querySelectorAll("[data-preset]").forEach((b) => b.addEventListener("click", () => applyPreset(b.dataset.preset)));
  $("btn-browse-exe").addEventListener("click", async () => {
    const p = await invoke("pick_executable");
    if (p) $("spawn-exe").value = p;
  });
  $("btn-reload-procs").addEventListener("click", loadProcessPicker);
  $("proc-filter").addEventListener("input", renderProcessPicker);
  $("btn-reload-drvs").addEventListener("click", loadDriverPicker);
  $("drv-filter").addEventListener("input", renderDriverPicker);
  $("btn-launch-capture").addEventListener("click", launchCapture);

  // Live capture stop
  $("btn-stop-capture").addEventListener("click", async () => {
    try {
      $("btn-stop-capture").disabled = true;
      const msg = await invoke("stop_capture");
      toast(msg);
      setTimeout(() => {
        if (state.captureActive) $("btn-force-kill").classList.remove("hidden");
      }, 15000);
    } catch (e) {
      $("btn-stop-capture").disabled = false;
      toast(String(e), true);
    }
  });
  $("btn-force-kill").addEventListener("click", async () => {
    if (!confirm("Force killing skips replay & report generation. Continue?")) return;
    try { toast(await invoke("force_kill_capture")); } catch (e) { toast(String(e), true); }
  });

  // Session tabs & actions
  document.querySelectorAll("#session-tabs .tab").forEach((b) => b.addEventListener("click", () => switchSessionTab(b.dataset.tab)));
  $("sess-proc-filter").addEventListener("input", renderProcessesTab);
  $("tl-apply").addEventListener("click", () => { state.tlOffset = 0; loadTimelinePage(); });
  $("tl-search").addEventListener("keydown", (e) => { if (e.key === "Enter") { state.tlOffset = 0; loadTimelinePage(); } });
  $("tl-prev").addEventListener("click", () => { state.tlOffset = Math.max(0, state.tlOffset - state.tlLimit); loadTimelinePage(); });
  $("tl-next").addEventListener("click", () => { state.tlOffset += state.tlLimit; loadTimelinePage(); });

  $("btn-open-report").addEventListener("click", () => invoke("open_path", { target: `${state.currentSessionDir}\\report.html` }).catch((e) => toast(String(e), true)));
  $("btn-open-wireshark").addEventListener("click", () => invoke("open_in_wireshark", { pcapPath: `${state.currentSessionDir}\\capture.pcapng` }).catch((e) => toast(String(e), true)));
  $("btn-open-folder").addEventListener("click", () => invoke("open_path", { target: state.currentSessionDir }).catch((e) => toast(String(e), true)));
  $("btn-open-stix").addEventListener("click", () => invoke("open_path", { target: `${state.currentSessionDir}\\iocs_stix.json` }).catch((e) => toast(String(e), true)));
  $("btn-open-csv").addEventListener("click", () => invoke("open_path", { target: `${state.currentSessionDir}\\iocs.csv` }).catch((e) => toast(String(e), true)));
  $("btn-copy-iocs").addEventListener("click", () => {
    navigator.clipboard.writeText($("iocs-text").textContent);
    toast("Copied defanged IOCs to clipboard.");
  });
  $("btn-reanalyze").addEventListener("click", async () => {
    try {
      toast("Running nanga_analyze.py...");
      await invoke("reanalyze_session", { runDir: state.currentSessionDir });
      toast("Analysis refreshed.");
      await refreshSessions();
      await openSession(state.currentSessionDir);
    } catch (e) { toast("Re-analyze failed: " + e, true); }
  });
  $("btn-delete-session").addEventListener("click", async () => {
    if (!confirm(`Permanently delete ${state.currentSessionDir}?`)) return;
    try {
      await invoke("delete_session", { runDir: state.currentSessionDir });
      state.currentSessionDir = null;
      toast("Session deleted.");
      await refreshSessions();
      showView("launcher");
    } catch (e) { toast(String(e), true); }
  });

  // Dump hex/strings toggle
  $("btn-dump-hex").addEventListener("click", () => { state.dumpViewMode = "hex"; renderDumpViewer(); });
  $("btn-dump-str").addEventListener("click", () => { state.dumpViewMode = "strings"; renderDumpViewer(); });

  // SQL Console
  document.querySelectorAll("#sql-quick-views button").forEach((b) => {
    b.addEventListener("click", () => { $("sql-input").value = b.dataset.sql; executeSql(); });
  });
  $("btn-run-sql").addEventListener("click", executeSql);

  // Tauri live backend events
  await listen("nanga://stats", ({ payload: s }) => {
    $("kpi-eps").textContent = (s.eps || 0).toLocaleString();
    $("kpi-events").textContent = (s.events || 0).toLocaleString();
    const drops = $("kpi-drops");
    drops.textContent = String(s.dropped || 0);
    drops.className = "kpi-val " + ((s.dropped || 0) > 0 ? "red" : "");
    $("kpi-pids").textContent = String(s.tracked_pids || 0);
    $("kpi-alerts").textContent = String(s.alerts || 0);
    const mb = ((s.disk_bytes || 0) / (1024 * 1024)).toFixed(1);
    $("kpi-misc").textContent = `${s.agent_sessions || 0} / ${s.dumps || 0} / ${mb} MB`;
    state.epsHistory.push(s.eps || 0);
    if (state.epsHistory.length > 120) state.epsHistory.shift();
    renderLiveWidgets();
  });

  await listen("nanga://alert", ({ payload: a }) => {
    state.liveAlerts.push(a);
    renderLiveWidgets();
  });

  await listen("nanga://process", ({ payload: p }) => {
    if (!state.liveProcs.some((x) => x.pid === p.pid)) {
      state.liveProcs.push(p);
      renderLiveWidgets();
    }
  });

  await listen("nanga://phase", async ({ payload: ph }) => {
    $("live-phase-title").textContent = ph.phase || "CAPTURING";
    $("live-phase-detail").textContent = ph.detail || "";
    if (ph.run_dir) $("live-run-dir").textContent = ph.run_dir;

    if (ph.phase === "DONE" || ph.phase === "ERROR") {
      state.captureActive = false;
      $("btn-live-view").classList.add("hidden");
      $("btn-stop-drv").disabled = false;
      if (ph.phase === "ERROR") {
        toast(ph.detail || "Capture failed", true);
        showView("launcher");
      } else {
        toast("Capture complete! Opening analysis...");
        await refreshSessions();
        if (ph.run_dir) await openSession(ph.run_dir);
      }
    }
  });

  await listen("nanga://close-blocked", ({ payload: msg }) => {
    toast(String(msg), true);
    showView("live");
  });

  await refreshHealth();
  await refreshSessions();
  setInterval(refreshHealth, 8000);
}

window.addEventListener("DOMContentLoaded", init);
