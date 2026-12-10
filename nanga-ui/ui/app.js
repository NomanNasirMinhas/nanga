const { invoke } = window.__TAURI__.core;
const { listen } = window.__TAURI__.event;

const state = {
  health: null,
  driverBusy: false,
  captureActive: false,
  captureStartedAt: 0,
  captureMode: "spawn",
  sessions: [],
  currentSessionDir: null,
  currentBundle: null,
  procsCache: [],
  drvsCache: [],
  epsHistory: [],
  liveAlerts: [],
  liveProcsMap: new Map(), // pid -> { pid, ppid, image, cmdline, role, roles:Set, status, startedAt, exitedAt, ppidSpoofed, realPpid, relsIn:[], relsOut:[] }
  liveProcFilter: "all",
  excludedPids: new Set(),
  procRoleFilter: "all",
  selectedGraphPid: null,
  graphTransform: { x: 24, y: 24, scale: 1 },
  graphBounds: { w: 800, h: 400 },
  tlOffset: 0,
  tlLimit: 100,
  tlTotal: 0,
  tlRows: [],
  currentDump: null,
  dumpViewMode: "hex",
};

const $ = (id) => document.getElementById(id);
const esc = (s) =>
  String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

let toastTimer = null;
function toast(msg, isErr = false) {
  const el = $("toast");
  el.textContent = msg;
  el.classList.remove("hidden", "err");
  if (isErr) el.classList.add("err");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.add("hidden"), 4500);
}

function fmtDuration(ms) {
  const sec = Math.max(0, ms / 1000);
  if (sec < 60) return `${sec.toFixed(sec < 10 ? 1 : 0)}s`;
  const m = Math.floor(sec / 60);
  const s = Math.floor(sec % 60);
  return `${m}m ${String(s).padStart(2, "0")}s`;
}

function fmtClock(ms) {
  const sec = Math.max(0, Math.floor(ms / 1000));
  const m = Math.floor(sec / 60);
  const s = sec % 60;
  return `${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}`;
}

function fmtSessionTime(epoch) {
  if (!epoch) return "";
  try {
    const d = new Date(epoch * 1000);
    return d.toLocaleString(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
  } catch (_) {
    return "";
  }
}

function shortApi(api) {
  return String(api || "")
    .replace("NtWriteVirtualMemory", "WriteVM")
    .replace("NtReadVirtualMemory", "ReadVM")
    .replace("NtAllocateVirtualMemory", "AllocVM")
    .replace("NtProtectVirtualMemory", "ProtectVM")
    .replace("NtCreateThreadEx", "CreateThread")
    .replace("NtQueueApcThread", "QueueApc")
    .replace("NtSetContextThread", "SetCtx")
    .replace("NtMapViewOfSection", "MapSection")
    .replace("NtUnmapViewOfSection", "UnmapSection")
    .replace("NtOpenProcessTokenEx", "OpenTokenEx")
    .replace("NtOpenProcessToken", "OpenToken")
    .replace("NtQueryInformationProcess", "QueryProc")
    .replace("NtSetInformationProcess", "SetProc")
    .replace("NtTerminateProcess", "Terminate")
    .replace("NtDuplicateObject", "DupObj")
    .replace("NtOpenProcess", "OpenProc");
}

function roleBadgeHtml(role) {
  if (role === "root") return `<span class="tag tag-indigo">ROOT TARGET</span>`;
  if (role === "child") return `<span class="tag tag-cyan">CHILD</span>`;
  if (role === "injected") return `<span class="tag tag-red">INJECTED</span>`;
  if (role === "interacted") return `<span class="tag tag-amber">INTERACTED</span>`;
  return `<span class="tag tag-slate">PROCESS</span>`;
}

// ---------------------------------------------------------------------------
// Health Bar, Single Driver Toggle & Launch Gate
// ---------------------------------------------------------------------------
function driversRunning(h) {
  return Boolean(h && h.core_driver === "RUNNING" && h.minifilter === "RUNNING");
}

function updateDriverAndLaunchControls() {
  const h = state.health;
  const coreUp = h && h.core_driver === "RUNNING";
  const miniUp = h && h.minifilter === "RUNNING";
  const allUp = coreUp && miniUp;

  const toggleBtn = $("btn-toggle-drv");
  toggleBtn.classList.remove("btn-driver-running", "btn-driver-stopped");
  if (state.driverBusy) {
    toggleBtn.disabled = true;
  } else if (allUp) {
    toggleBtn.textContent = "■ Stop Drivers";
    toggleBtn.classList.add("btn-driver-running");
    toggleBtn.disabled = state.captureActive;
    toggleBtn.title = state.captureActive
      ? "Stop active capture before stopping kernel drivers"
      : "Stop Nanga_Minifilter then Nanga_Core";
  } else {
    toggleBtn.textContent = coreUp || miniUp ? "▶ Start Remaining" : "▶ Start Drivers";
    toggleBtn.classList.add("btn-driver-stopped");
    toggleBtn.disabled = false;
    toggleBtn.title = "Auto-sign, install if needed, and start Nanga_Core → Nanga_Minifilter";
  }

  const launchBtn = $("btn-launch-capture");
  const warn = $("launch-driver-warn");
  const warnTxt = $("launch-driver-warn-text");
  const inlineStart = $("btn-inline-start-drv");
  if (inlineStart) inlineStart.disabled = state.driverBusy;

  if (!allUp) {
    launchBtn.disabled = true;
    launchBtn.title = "Start Nanga_Core and Nanga_Minifilter drivers before launching capture";
    const missing = [!coreUp ? "Nanga_Core" : null, !miniUp ? "Nanga_Minifilter" : null].filter(Boolean).join(" & ");
    warnTxt.textContent = `⚠ ${missing} not running. Start drivers to enable capture.`;
    warn.classList.remove("hidden");
  } else if (state.captureActive) {
    launchBtn.disabled = true;
    launchBtn.title = "A capture session is already active";
    warn.classList.add("hidden");
  } else {
    launchBtn.disabled = false;
    launchBtn.title = "Start kernel + userland telemetry capture";
    warn.classList.add("hidden");
  }
}

async function refreshHealth() {
  try {
    const h = await invoke("get_system_health");
    state.health = h;
    setPill("pill-admin", h.is_admin ? "Admin: OK" : "Admin: NO", h.is_admin ? "ok" : "err");
    setPill("pill-ts", h.testsigning ? "Test-Sign: ON" : "Test-Sign: OFF", h.testsigning ? "ok" : "warn");
    setPill("pill-core", `Core: ${h.core_driver}`, h.core_driver === "RUNNING" ? "ok" : h.core_driver === "STOPPED" ? "warn" : "err");
    setPill("pill-mini", `Minifilter: ${h.minifilter}`, h.minifilter === "RUNNING" ? "ok" : h.minifilter === "STOPPED" ? "warn" : "err");
    setPill("pill-disk", `Disk: ${h.free_disk_gb} GB`, h.free_disk_gb > 5 ? "ok" : "warn");
    updateDriverAndLaunchControls();
  } catch (e) {
    toast("Health check failed: " + e, true);
  }
}

async function toggleDrivers() {
  if (state.driverBusy) return;
  const allUp = driversRunning(state.health);
  if (allUp && state.captureActive) {
    toast("Stop the active capture before stopping kernel drivers.", true);
    return;
  }
  state.driverBusy = true;
  const toggleBtn = $("btn-toggle-drv");
  toggleBtn.textContent = allUp ? "Stopping..." : "Starting...";
  updateDriverAndLaunchControls();
  try {
    if (allUp) {
      toast("Stopping Nanga_Minifilter → Nanga_Core...");
      const msg = await invoke("stop_drivers");
      toast(msg);
    } else {
      toast("Checking signatures/services & starting Nanga_Core → Nanga_Minifilter...");
      const msg = await invoke("start_drivers");
      toast(msg);
    }
  } catch (e) {
    toast(String(e), true);
  } finally {
    state.driverBusy = false;
    await refreshHealth();
  }
}

function setPill(id, text, cls) {
  const el = $(id);
  el.className = "pill " + cls;
  el.innerHTML = `<span class="dot"></span>${esc(text)}`;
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
    <div class="sess-item vb-${esc(s.verdict)} ${s.path === state.currentSessionDir ? "active" : ""}" data-path="${esc(s.path)}">
      <div class="sess-item-top">
        <span class="sess-item-name" title="${esc(s.name)}">${esc(s.name)}</span>
        <span class="vbadge v-${esc(s.verdict)}">${esc(s.verdict)}${s.risk_score ? " " + s.risk_score : ""}</span>
      </div>
      <div class="sess-item-meta">
        <span>${s.total_events.toLocaleString()} ev · ${s.process_count} proc</span>
        <span class="${s.alert_count > 0 ? "red" : ""}">${s.alert_count} alerts</span>
      </div>
      ${s.modified_epoch ? `<div class="sess-item-time">${esc(fmtSessionTime(s.modified_epoch))}</div>` : ""}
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
  document.querySelectorAll(".preset-btn").forEach((b) => b.classList.toggle("active", b.dataset.preset === p));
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
  if (!driversRunning(state.health)) {
    toast("Start Nanga_Core and Nanga_Minifilter drivers before launching capture.", true);
    updateDriverAndLaunchControls();
    return;
  }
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
    state.liveProcsMap = new Map();
    state.liveProcFilter = "all";
    document.querySelectorAll("#live-proc-filters .fpill").forEach((b) => b.classList.toggle("active", b.dataset.lfilter === "all"));
    state.captureStartedAt = Date.now();
    renderLiveWidgets();
    await invoke("start_capture", { config });
    state.captureActive = true;
    $("btn-live-view").classList.remove("hidden");
    $("btn-stop-capture").disabled = false;
    $("btn-force-kill").classList.add("hidden");
    updateDriverAndLaunchControls();
    showView("live");
  } catch (e) {
    toast(String(e), true);
  }
}

// ---------------------------------------------------------------------------
// Live Capture Telemetry & Real-Time Process Tree / Relations
// ---------------------------------------------------------------------------
function ensureLiveProc(pid, image = "", ppid = 0) {
  let p = state.liveProcsMap.get(pid);
  if (!p) {
    p = {
      pid,
      ppid: ppid || 0,
      image: image || `pid_${pid}`,
      cmdline: "",
      role: "child",
      roles: new Set(),
      status: "running",
      startedAt: Date.now(),
      exitedAt: null,
      ppidSpoofed: false,
      realPpid: 0,
      relsIn: [],  // { fromPid, fromImage, kind, apis: Set }
      relsOut: [], // { toPid, toImage, kind, apis: Set }
    };
    state.liveProcsMap.set(pid, p);
  } else {
    if ((!p.image || p.image.startsWith("pid_")) && image) p.image = image;
    if (!p.ppid && ppid) p.ppid = ppid;
  }
  return p;
}

function upsertLiveRelation(arr, keyField, otherPid, otherImage, kind, api) {
  let item = arr.find((x) => x[keyField] === otherPid && x.kind === kind);
  if (!item) {
    item = { [keyField]: otherPid, image: otherImage || `pid_${otherPid}`, kind, apis: new Set() };
    arr.push(item);
  } else if (otherImage && (!item.image || item.image.startsWith("pid_"))) {
    item.image = otherImage;
  }
  if (api) item.apis.add(api);
}

function primaryLiveRole(p) {
  if (p.roles.has("root")) return "root";
  if (p.roles.has("injected") && !p.roles.has("child")) return "injected";
  if (p.roles.has("child")) return "child";
  if (p.roles.has("injected")) return "injected";
  if (p.roles.has("interacted")) return "interacted";
  return p.role || "child";
}

function buildOrderedLiveProcs() {
  const all = Array.from(state.liveProcsMap.values());
  const byPid = state.liveProcsMap;

  // Separate parent-child tree nodes from external injected/interacted targets
  const treeNodes = all.filter((p) => p.roles.has("root") || p.roles.has("child"));
  const externalNodes = all.filter((p) => !p.roles.has("root") && !p.roles.has("child"));

  const childrenOf = new Map();
  const roots = [];
  for (const p of treeNodes) {
    const parentPid = p.ppidSpoofed && p.realPpid && byPid.has(p.realPpid) ? p.realPpid : p.ppid;
    if (parentPid && parentPid !== p.pid && byPid.has(parentPid) && (byPid.get(parentPid).roles.has("root") || byPid.get(parentPid).roles.has("child"))) {
      if (!childrenOf.has(parentPid)) childrenOf.set(parentPid, []);
      childrenOf.get(parentPid).push(p);
    } else {
      roots.push(p);
    }
  }
  roots.sort((a, b) => (b.roles.has("root") ? 1 : 0) - (a.roles.has("root") ? 1 : 0) || a.startedAt - b.startedAt);

  const ordered = [];
  const visited = new Set();
  function walk(node, depth) {
    if (visited.has(node.pid)) return;
    visited.add(node.pid);
    ordered.push({ proc: node, depth });
    const kids = (childrenOf.get(node.pid) || []).sort((a, b) => a.startedAt - b.startedAt);
    for (const k of kids) walk(k, depth + 1);
  }
  for (const r of roots) walk(r, 0);
  for (const p of treeNodes) {
    if (!visited.has(p.pid)) walk(p, 0);
  }

  // External targets: injected first, then interacted
  externalNodes.sort((a, b) => {
    const ai = a.roles.has("injected") ? 0 : 1;
    const bi = b.roles.has("injected") ? 0 : 1;
    if (ai !== bi) return ai - bi;
    return a.startedAt - b.startedAt;
  });
  for (const ext of externalNodes) ordered.push({ proc: ext, depth: 0 });
  return ordered;
}

function renderLiveWidgets() {
  // Elapsed clock
  if (state.captureActive && state.captureStartedAt) {
    $("live-elapsed").textContent = fmtClock(Date.now() - state.captureStartedAt);
  }

  // Sparkline
  const pts = state.epsHistory.slice(-60);
  const maxVal = Math.max(10, ...pts);
  const coords = pts.map((v, i) => {
    const x = pts.length > 1 ? (i / (pts.length - 1)) * 600 : 600;
    const y = 78 - (v / maxVal) * 70;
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

  // Live processes summary & tree
  const allProcs = Array.from(state.liveProcsMap.values());
  const runCnt = allProcs.filter((p) => p.status === "running").length;
  const exitCnt = allProcs.filter((p) => p.status === "exited").length;
  const childCnt = allProcs.filter((p) => p.roles.has("child")).length;
  const injCnt = allProcs.filter((p) => p.roles.has("injected")).length;
  const intCnt = allProcs.filter((p) => p.roles.has("interacted") && !p.roles.has("injected")).length;

  $("kpi-pids").innerHTML = `<span class="green">${runCnt}</span> <span class="muted">/</span> <span class="muted">${exitCnt}</span>`;
  $("live-proc-summary").innerHTML = `
    <span class="sp-pill ok">● Running: ${runCnt}</span>
    <span class="sp-pill">■ Exited: ${exitCnt}</span>
    <span class="sp-pill cyan">Children: ${childCnt}</span>
    <span class="sp-pill red">Injected: ${injCnt}</span>
    <span class="sp-pill amber">Interacted: ${intCnt}</span>
  `;

  const f = state.liveProcFilter;
  const ordered = buildOrderedLiveProcs().filter(({ proc: p }) => {
    if (f === "running") return p.status === "running";
    if (f === "exited") return p.status === "exited";
    if (f === "child") return p.roles.has("root") || p.roles.has("child");
    if (f === "injected") return p.roles.has("injected");
    if (f === "interacted") return p.roles.has("interacted");
    return true;
  });

  const now = Date.now();
  $("live-procs-box").innerHTML = ordered.length
    ? ordered.map(({ proc: p, depth }) => {
        const pRole = primaryLiveRole(p);
        const isRun = p.status === "running";
        const dur = fmtDuration((isRun ? now : (p.exitedAt || now)) - p.startedAt);
        const indentPx = Math.min(depth, 5) * 18;
        const treePrefix = depth > 0 ? `<span class="lproc-tree-pfx">└─</span>` : "";

        const roleBadges = Array.from(p.roles).map(roleBadgeHtml).join("");
        const spoofBadge = p.ppidSpoofed ? `<span class="tag tag-red">SPOOFED real=${p.realPpid}</span>` : "";
        const statusHtml = isRun
          ? `<span class="status-pill status-running"><span class="pulse-dot green-dot"></span>RUNNING · ${dur}</span>`
          : `<span class="status-pill status-exited">EXITED · ran ${dur}</span>`;

        const relChips = p.relsIn.map((r) => {
          const apis = Array.from(r.apis).map(shortApi).slice(0, 4).join(", ");
          const cls = r.kind === "injected" ? "tag-red" : "tag-amber";
          const verb = r.kind === "injected" ? "injected by" : "accessed by";
          return `<span class="tag ${cls}">${verb} ${esc(r.image)}(${r.fromPid}): ${esc(apis)}</span>`;
        }).join("");

        return `
          <div class="lproc-card role-${esc(pRole)} ${isRun ? "" : "is-exited"}" style="margin-left:${indentPx}px">
            <div class="lproc-top">
              <div class="lproc-left">
                ${treePrefix}
                <strong class="mono">${esc(p.image)}</strong>
                <span class="mono muted">PID ${p.pid}${p.ppid ? ` ← PPID ${p.ppid}` : ""}</span>
                ${roleBadges}${spoofBadge}
              </div>
              <div class="lproc-right">${statusHtml}</div>
            </div>
            ${p.cmdline ? `<div class="lproc-sub" title="${esc(p.cmdline)}">${esc(p.cmdline.slice(0, 140))}</div>` : ""}
            ${relChips ? `<div class="lproc-rels">${relChips}</div>` : ""}
          </div>
        `;
      }).join("")
    : `<div class="empty-hint">${allProcs.length ? "No processes match the selected filter." : "Waiting for process events..."}</div>`;
}

// ---------------------------------------------------------------------------
// Session Explorer & Global Process Exclusion
// ---------------------------------------------------------------------------
function getGraphData() {
  const b = state.currentBundle;
  if (!b) return { root_pid: 0, nodes: [], edges: [] };
  if (b.process_graph && Array.isArray(b.process_graph.nodes)) return b.process_graph;
  return { root_pid: 0, nodes: [], edges: [] };
}

function getProcNameByPid(pid) {
  const g = getGraphData();
  const n = g.nodes.find((x) => x.pid === pid);
  return n ? n.image : `pid_${pid}`;
}

function getDescendantPids(rootPid) {
  const g = getGraphData();
  const childEdges = g.edges.filter((e) => e.kind === "child");
  const res = new Set([rootPid]);
  const queue = [rootPid];
  while (queue.length) {
    const cur = queue.shift();
    for (const e of childEdges) {
      if (e.src === cur && !res.has(e.dst)) {
        res.add(e.dst);
        queue.push(e.dst);
      }
    }
  }
  return Array.from(res);
}

function toggleExcludePid(pid, includeSubtree = false) {
  const pids = includeSubtree ? getDescendantPids(pid) : [pid];
  const allAlreadyExcluded = pids.every((p) => state.excludedPids.has(p));
  if (allAlreadyExcluded) {
    pids.forEach((p) => state.excludedPids.delete(p));
  } else {
    pids.forEach((p) => state.excludedPids.add(p));
  }
  refreshSessionFilteredViews();
}

function clearAllExclusions() {
  state.excludedPids.clear();
  refreshSessionFilteredViews();
}

function renderExclusionBar() {
  const bar = $("excl-bar");
  const chips = $("excl-chips");
  if (!state.excludedPids.size) {
    bar.classList.add("hidden");
    chips.innerHTML = "";
    return;
  }
  bar.classList.remove("hidden");
  chips.innerHTML = Array.from(state.excludedPids).map((pid) => `
    <span class="excl-chip">
      ${esc(getProcNameByPid(pid))} (${pid})
      <button data-restore-pid="${pid}" title="Restore PID ${pid} to analysis">×</button>
    </span>
  `).join("");
  chips.querySelectorAll("button[data-restore-pid]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.excludedPids.delete(Number(btn.dataset.restorePid));
      refreshSessionFilteredViews();
    });
  });
}

function refreshSessionFilteredViews() {
  if (!state.currentBundle) return;
  renderExclusionBar();
  renderOverviewTab();
  renderProcessGraph();
  renderGraphInspector();
  renderProcessesTab();
  const sum = state.currentBundle.summary || {};
  renderDiffTab(sum.artifact_diff || {});
  renderNetworkTab(state.currentBundle.iocs || {}, state.currentBundle.http_streams || []);
  // If Timeline tab is active, reload page with updated excluded_pids
  if (!$("tab-timeline").classList.contains("hidden")) {
    state.tlOffset = 0;
    loadTimelinePage();
  }
}

function jumpToTimelinePid(pid) {
  $("tl-pid").value = String(pid);
  state.tlOffset = 0;
  switchSessionTab("timeline");
}

function jumpToGraphPid(pid) {
  state.selectedGraphPid = pid;
  switchSessionTab("processes");
  renderProcessGraph();
  renderGraphInspector();
}

async function openSession(runDir) {
  try {
    const bundle = await invoke("load_session_bundle", { runDir });
    state.currentSessionDir = runDir;
    state.currentBundle = bundle;
    state.excludedPids = new Set();
    state.procRoleFilter = "all";
    document.querySelectorAll("#sess-proc-role-filters .fpill").forEach((b) => b.classList.toggle("active", b.dataset.rfilter === "all"));
    state.selectedGraphPid = (bundle.process_graph && bundle.process_graph.root_pid) || null;
    state.currentDump = null;
    state.tlOffset = 0;
    $("tl-pid").value = "";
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
  if (tab === "processes" && state.currentBundle) {
    renderProcessGraph();
    fitGraphToView();
  }
}

function renderSessionExplorer(b) {
  const sum = b.summary || {};
  const verdict = sum.verdict || "UNANALYZED";
  const score = sum.risk_score ?? 0;
  const name = b.run_dir.split(/[\\/]/).pop();

  const vb = $("sess-verdict");
  vb.textContent = `${verdict} (${score}/100)`;
  vb.className = `verdict-badge v-${verdict}`;
  $("sess-name").textContent = name;
  $("sess-meta").textContent = b.run_dir;

  $("btn-open-report").disabled = !b.has_report;
  $("btn-open-wireshark").disabled = !b.has_pcap;
  $("btn-open-stix").disabled = !b.has_stix;

  renderExclusionBar();
  renderOverviewTab();
  renderProcessGraph();
  renderGraphInspector();
  renderProcessesTab();
  renderDiffTab(sum.artifact_diff || {});
  renderNetworkTab(b.iocs || {}, b.http_streams || []);
  renderIocsTab(b.iocs || {});
  renderDumpsTab(b.dumps || []);
}

function renderOverviewTab() {
  const b = state.currentBundle;
  if (!b) return;
  const sum = b.summary || {};
  const g = getGraphData();
  const visibleNodes = g.nodes.filter((n) => !state.excludedPids.has(n.pid));
  const rawTotalEvents = sum.total_events ?? sum.stats?.total_events ?? 0;
  const excludedEventSum = g.nodes
    .filter((n) => state.excludedPids.has(n.pid))
    .reduce((acc, n) => acc + (n.event_count || 0), 0);
  const totalEvents = Math.max(0, rawTotalEvents - excludedEventSum);

  const visibleAlerts = (b.alerts || []).filter((a) => !state.excludedPids.has(Number(a.pid || 0)));
  const visibleStreams = (b.http_streams || []).filter((s) => !state.excludedPids.has(Number(s.pid || 0)));
  const injCount = visibleNodes.filter((n) => (n.roles || []).includes("injected")).length;

  $("ov-kpis").innerHTML = [
    ["Visible Events", Number(totalEvents).toLocaleString(), ""],
    ["Processes", `${visibleNodes.length}${state.excludedPids.size ? ` (-${state.excludedPids.size})` : ""}`, "cyan"],
    ["Injected Targets", injCount, injCount > 0 ? "red" : ""],
    ["Alerts", visibleAlerts.length, visibleAlerts.length > 0 ? "red" : ""],
    ["MITRE Hits", Object.keys(sum.mitre_attack || {}).length, "amber"],
    ["Streams / Dumps", `${visibleStreams.length} / ${(b.dumps || []).length}`, ""],
  ].map(([l, v, cls]) => `<div class="kpi"><div class="kpi-label">${l}</div><div class="kpi-val ${cls}">${v}</div></div>`).join("");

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

  // Alerts Table (clickable PIDs!)
  $("ov-alert-cnt").textContent = `${visibleAlerts.length}${state.excludedPids.size ? ` (${(b.alerts || []).length - visibleAlerts.length} hidden)` : ""}`;
  $("ov-alerts-body").innerHTML = visibleAlerts.length
    ? visibleAlerts.map((a) => `<tr>
        <td><span class="tag ${a.severity === "CRITICAL" ? "tag-red" : "tag-amber"}">${esc(a.severity)}</span></td>
        <td class="mono"><strong>${esc(a.rule)}</strong></td>
        <td class="mono cyan">${esc(a.mitre || "")}</td>
        <td class="mono"><button class="pid-link" data-jump-graph="${a.pid || 0}" title="Inspect PID in Process Graph">${a.pid || 0}</button></td>
        <td>${esc(a.image || "")}</td>
        <td>${esc(a.detail || "")}</td>
      </tr>`).join("")
    : `<tr><td colspan="6" class="empty-hint">No behavioral alerts${state.excludedPids.size ? " for non-excluded processes" : ""}.</td></tr>`;

  $("ov-alerts-body").querySelectorAll("button[data-jump-graph]").forEach((btn) => {
    btn.addEventListener("click", (ev) => {
      ev.stopPropagation();
      const pid = Number(btn.dataset.jumpGraph);
      if (pid > 0) jumpToGraphPid(pid);
    });
  });
}

// ---------------------------------------------------------------------------
// Interactive SVG Process Relationship Graph
// ---------------------------------------------------------------------------
function applyGraphTransform() {
  const gEl = document.getElementById("proc-graph-root");
  if (!gEl) return;
  const { x, y, scale } = state.graphTransform;
  gEl.setAttribute("transform", `translate(${x.toFixed(1)}, ${y.toFixed(1)}) scale(${scale.toFixed(3)})`);
  $("gr-zoom-label").textContent = `${Math.round(scale * 100)}%`;
}

function fitGraphToView() {
  const vp = $("graph-viewport");
  if (!vp) return;
  const vw = vp.clientWidth || 720;
  const vh = vp.clientHeight || 430;
  const bw = Math.max(260, state.graphBounds.w);
  const bh = Math.max(120, state.graphBounds.h);
  const pad = 28;
  const scale = Math.min(1.15, Math.max(0.35, Math.min((vw - pad * 2) / bw, (vh - pad * 2) / bh)));
  const x = Math.max(pad, (vw - bw * scale) / 2);
  const y = Math.max(pad, (vh - bh * scale) / 2);
  state.graphTransform = { x, y, scale };
  applyGraphTransform();
}

function renderProcessGraph() {
  const svg = $("proc-graph-svg");
  const empty = $("graph-empty");
  const g = getGraphData();

  const showChild = $("gr-show-child").checked;
  const showInjected = $("gr-show-injected").checked;
  const showInteracted = $("gr-show-interacted").checked;
  const hideExcluded = $("gr-hide-excluded").checked;

  const nodes = g.nodes.filter((n) => !(hideExcluded && state.excludedPids.has(n.pid)));
  const nodeMap = new Map(nodes.map((n) => [n.pid, n]));

  if (!nodes.length) {
    svg.innerHTML = "";
    empty.classList.remove("hidden");
    return;
  }
  empty.classList.add("hidden");

  const visibleEdges = g.edges.filter((e) => {
    if (!nodeMap.has(e.src) || !nodeMap.has(e.dst)) return false;
    if (e.kind === "child" && !showChild) return false;
    if (e.kind === "injected" && !showInjected) return false;
    if (e.kind === "interacted" && !showInteracted) return false;
    return true;
  });

  // Build parent-child hierarchy for left-to-right tree layout
  const childAdj = new Map();
  const hasParent = new Set();
  for (const e of g.edges) {
    if (e.kind === "child" && nodeMap.has(e.src) && nodeMap.has(e.dst)) {
      if (!childAdj.has(e.src)) childAdj.set(e.src, []);
      childAdj.get(e.src).push(e.dst);
      hasParent.add(e.dst);
    }
  }

  // Classify tree vs external targets (injected/interacted nodes not in parent-child chain)
  const treePids = new Set();
  const rootCandidates = [];
  if (g.root_pid && nodeMap.has(g.root_pid)) rootCandidates.push(g.root_pid);
  for (const n of nodes) {
    if (n.pid === g.root_pid) continue;
    const isExtOnly = !hasParent.has(n.pid) && !(childAdj.get(n.pid)?.length) &&
      ((n.roles || []).includes("injected") || (n.roles || []).includes("interacted")) &&
      n.role !== "root";
    if (!hasParent.has(n.pid) && !isExtOnly) {
      rootCandidates.push(n.pid);
    }
  }

  const NODE_W = 224;
  const NODE_H = 74;
  const COL_GAP = 104;
  const ROW_GAP = 22;

  const pos = new Map();
  let curY = 20;
  let maxDepth = 0;

  function layoutSubtree(pid, depth) {
    if (treePids.has(pid)) return { minY: curY, maxY: curY };
    treePids.add(pid);
    if (depth > maxDepth) maxDepth = depth;
    const kids = (childAdj.get(pid) || []).filter((k) => !treePids.has(k));
    if (!kids.length) {
      const y = curY;
      curY += NODE_H + ROW_GAP;
      pos.set(pid, { x: 20 + depth * (NODE_W + COL_GAP), y });
      return { minY: y, maxY: y };
    }
    const ranges = kids.map((k) => layoutSubtree(k, depth + 1));
    const midY = (ranges[0].minY + ranges[ranges.length - 1].maxY) / 2;
    pos.set(pid, { x: 20 + depth * (NODE_W + COL_GAP), y: midY });
    return { minY: ranges[0].minY, maxY: ranges[ranges.length - 1].maxY };
  }

  for (const r of rootCandidates) {
    layoutSubtree(r, 0);
    curY += 10;
  }
  // Catch any cycle/orphan tree nodes
  for (const n of nodes) {
    if (!treePids.has(n.pid) && (hasParent.has(n.pid) || (childAdj.get(n.pid)?.length))) {
      layoutSubtree(n.pid, 0);
    }
  }

  // Place external injected/interacted targets neatly in a right-hand column
  const externals = nodes.filter((n) => !treePids.has(n.pid));
  externals.sort((a, b) => {
    const ai = (a.roles || []).includes("injected") ? 0 : 1;
    const bi = (b.roles || []).includes("injected") ? 0 : 1;
    if (ai !== bi) return ai - bi;
    return (b.event_count || 0) - (a.event_count || 0);
  });

  if (externals.length) {
    const extColX = 20 + (maxDepth + 1) * (NODE_W + COL_GAP) + 30;
    let extY = 20;
    for (const ext of externals) {
      pos.set(ext.pid, { x: extColX, y: extY });
      extY += NODE_H + ROW_GAP;
    }
    if (extY > curY) curY = extY;
  }

  let maxX = 260;
  let maxY = Math.max(140, curY + 16);
  for (const p of pos.values()) {
    if (p.x + NODE_W + 30 > maxX) maxX = p.x + NODE_W + 30;
    if (p.y + NODE_H + 30 > maxY) maxY = p.y + NODE_H + 30;
  }
  state.graphBounds = { w: maxX, h: maxY };

  const sel = state.selectedGraphPid;
  const connectedPids = new Set();
  if (sel) {
    connectedPids.add(sel);
    for (const e of visibleEdges) {
      if (e.src === sel || e.dst === sel) {
        connectedPids.add(e.src);
        connectedPids.add(e.dst);
      }
    }
  }

  const edgeColor = { child: "#38bdf8", injected: "#ef4444", interacted: "#f59e0b" };
  const roleStripe = { root: "#6366f1", child: "#38bdf8", injected: "#ef4444", interacted: "#f59e0b", other: "#64748b" };

  // Build SVG edges
  const edgesSvg = visibleEdges.map((e) => {
    const p1 = pos.get(e.src);
    const p2 = pos.get(e.dst);
    if (!p1 || !p2) return "";
    const isHi = sel && (e.src === sel || e.dst === sel);
    const isDim = sel && !isHi;
    const x1 = p1.x + NODE_W;
    const y1 = p1.y + NODE_H / 2 + (e.kind === "injected" ? -8 : e.kind === "interacted" ? 8 : 0);
    const x2 = p2.x;
    const y2 = p2.y + NODE_H / 2 + (e.kind === "injected" ? -8 : e.kind === "interacted" ? 8 : 0);

    let d;
    let lx, ly;
    if (x2 >= x1 - 10) {
      const dx = Math.max(40, (x2 - x1) * 0.48);
      d = `M ${x1} ${y1} C ${x1 + dx} ${y1}, ${x2 - dx} ${y2}, ${x2} ${y2}`;
      lx = (x1 + x2) / 2;
      ly = (y1 + y2) / 2 - 5;
    } else {
      // Back-edge or same-column arc
      const arcX = Math.max(p1.x, p2.x) + NODE_W + 46;
      d = `M ${x1} ${y1} C ${arcX} ${y1}, ${arcX} ${y2}, ${p2.x + NODE_W} ${y2}`;
      lx = arcX - 8;
      ly = (y1 + y2) / 2;
    }

    const dash = e.kind === "injected" ? `stroke-dasharray="6 3"` : e.kind === "interacted" ? `stroke-dasharray="2 3"` : "";
    const strokeW = e.kind === "injected" ? 2.3 : e.kind === "child" ? 2 : 1.7;
    const marker = `url(#arrow-${e.kind})`;
    const labelText = e.kind === "child"
      ? (e.spoofed ? "SPOOFED SPAWN" : "")
      : `${(e.apis || []).slice(0, 2).map(shortApi).join("+")}${e.count > 1 ? ` ×${e.count}` : ""}`;

    return `
      <g class="g-edge-group">
        <path class="g-edge ${isDim ? "dimmed" : ""} ${isHi ? "hi" : ""}"
              d="${d}" stroke="${edgeColor[e.kind] || "#64748b"}" stroke-width="${strokeW}"
              ${dash} marker-end="${marker}" opacity="${isDim ? 0.12 : 0.85}" />
        ${labelText ? `
          <g opacity="${isDim ? 0.12 : 0.95}">
            <rect x="${lx - Math.min(82, labelText.length * 3.4 + 8)}" y="${ly - 9}"
                  width="${Math.min(164, labelText.length * 6.8 + 16)}" height="16" rx="4"
                  fill="#0b1222" stroke="${edgeColor[e.kind]}" stroke-width="0.9" />
            <text x="${lx}" y="${ly + 2.5}" text-anchor="middle" fill="${edgeColor[e.kind]}"
                  font-family="Cascadia Code, Consolas, monospace" font-size="9.5" font-weight="700">${esc(labelText.slice(0, 24))}</text>
          </g>
        ` : ""}
      </g>
    `;
  }).join("");

  // Build SVG nodes
  const nodesSvg = nodes.map((n) => {
    const p = pos.get(n.pid);
    if (!p) return "";
    const isSel = sel === n.pid;
    const isDim = sel && !connectedPids.has(n.pid);
    const isExcl = state.excludedPids.has(n.pid);
    const stripe = roleStripe[n.role] || "#64748b";
    const title = n.image.length > 22 ? n.image.slice(0, 21) + "…" : n.image;
    const roles = (n.roles || [n.role]).slice(0, 2).map((r) => r.toUpperCase()).join(" · ");
    const stateDot = n.exited ? "#64748b" : "#10b981";
    const stateTxt = n.exited ? "EXITED" : "ACTIVE";
    const bgFill = isExcl ? "#0c111d" : (n.alert_count > 0 ? "#1e1220" : "#111a2e");
    const borderCol = isSel ? "#38bdf8" : (n.alert_count > 0 ? "#991b1b" : "#253552");

    return `
      <g class="g-node ${isSel ? "selected" : ""} ${isDim ? "dimmed" : ""} ${isExcl ? "excluded" : ""}"
         data-node-pid="${n.pid}" transform="translate(${p.x}, ${p.y})">
        <rect class="g-node-box" width="${NODE_W}" height="${NODE_H}" rx="7" fill="${bgFill}" stroke="${borderCol}" stroke-width="1.3" />
        <rect x="0" y="0" width="5" height="${NODE_H}" rx="2.5" fill="${stripe}" />
        <circle cx="${NODE_W - 14}" cy="15" r="4" fill="${stateDot}" />
        <text x="14" y="20" fill="#f1f5f9" font-family="Segoe UI, sans-serif" font-size="12" font-weight="700"
              ${isExcl ? 'text-decoration="line-through"' : ""}>${esc(title)}</text>
        <text x="14" y="36" fill="#94a3b8" font-family="Cascadia Code, Consolas, monospace" font-size="10">
          PID ${n.pid}${n.ppid ? ` · PPID ${n.ppid}` : ""}
        </text>
        <text x="14" y="52" fill="${stripe}" font-family="Cascadia Code, Consolas, monospace" font-size="9.5" font-weight="700">
          ${esc(roles)}${isExcl ? " · EXCLUDED" : ""}
        </text>
        <text x="14" y="66" fill="#64748b" font-family="Cascadia Code, Consolas, monospace" font-size="9.5">
          ${(n.event_count || 0).toLocaleString()} ev · ${stateTxt}
        </text>
        ${n.alert_count > 0 ? `
          <rect x="${NODE_W - 56}" y="49" width="46" height="16" rx="4" fill="rgba(239,68,68,0.25)" stroke="#ef4444" stroke-width="0.9" />
          <text x="${NODE_W - 33}" y="60.5" text-anchor="middle" fill="#fca5a5" font-family="Cascadia Code, Consolas, monospace" font-size="9.5" font-weight="700">${n.alert_count} ALRT</text>
        ` : ""}
      </g>
    `;
  }).join("");

  svg.innerHTML = `
    <defs>
      <marker id="arrow-child" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
        <path d="M 0 1 L 10 5 L 0 9 z" fill="#38bdf8" />
      </marker>
      <marker id="arrow-injected" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
        <path d="M 0 1 L 10 5 L 0 9 z" fill="#ef4444" />
      </marker>
      <marker id="arrow-interacted" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
        <path d="M 0 1 L 10 5 L 0 9 z" fill="#f59e0b" />
      </marker>
    </defs>
    <g id="proc-graph-root">
      ${edgesSvg}
      ${nodesSvg}
    </g>
  `;

  applyGraphTransform();

  svg.querySelectorAll(".g-node[data-node-pid]").forEach((el) => {
    el.addEventListener("click", (ev) => {
      ev.stopPropagation();
      state.selectedGraphPid = Number(el.dataset.nodePid);
      renderProcessGraph();
      renderGraphInspector();
    });
  });
}

function renderGraphInspector() {
  const box = $("graph-inspector");
  const g = getGraphData();
  const node = g.nodes.find((n) => n.pid === state.selectedGraphPid);
  if (!node) {
    box.innerHTML = `<div class="empty-hint">Click any process node to inspect its identity, relationships (children, injections, interactions), filter the timeline, or exclude it from analysis.</div>`;
    return;
  }

  const isExcl = state.excludedPids.has(node.pid);
  const children = g.edges.filter((e) => e.kind === "child" && e.src === node.pid);
  const injectedOut = g.edges.filter((e) => e.kind === "injected" && e.src === node.pid);
  const injectedIn = g.edges.filter((e) => e.kind === "injected" && e.dst === node.pid);
  const interactedOut = g.edges.filter((e) => e.kind === "interacted" && e.src === node.pid);
  const interactedIn = g.edges.filter((e) => e.kind === "interacted" && e.dst === node.pid);

  const renderRelList = (edges, targetField, badgeCls) =>
    edges.map((e) => {
      const otherPid = e[targetField];
      const apis = (e.apis || []).map(shortApi).join(", ");
      return `<div class="gi-rel-item" data-focus-pid="${otherPid}">
        <strong>${esc(getProcNameByPid(otherPid))}</strong> <span class="mono muted">(PID ${otherPid})</span>
        ${apis ? `<div class="mono" style="margin-top:2px"><span class="tag ${badgeCls}">${esc(apis)}</span> <span class="muted">×${e.count}</span></div>` : ""}
      </div>`;
    }).join("");

  const sigCls = node.signed_status === "VALID" ? "tag-green" : node.signed_status === "UNSIGNED" ? "tag-amber" : "tag-slate";

  box.innerHTML = `
    <div>
      <div class="gi-title">${esc(node.image)}</div>
      <div style="margin-top:5px">
        ${(node.roles || [node.role]).map(roleBadgeHtml).join("")}
        <span class="tag ${node.exited ? "tag-slate" : "tag-green"}">${node.exited ? "EXITED" : "ACTIVE"}</span>
        ${node.ppid_spoofed ? `<span class="tag tag-red">PPID SPOOFED</span>` : ""}
        ${isExcl ? `<span class="tag tag-amber">EXCLUDED</span>` : ""}
      </div>
    </div>

    <div class="gi-actions">
      <button class="btn btn-xs btn-primary" id="gi-btn-tl">Filter Timeline</button>
      <button class="btn btn-xs ${isExcl ? "btn-success" : "btn-danger"}" id="gi-btn-excl">
        ${isExcl ? "Restore to Data" : "Exclude Process"}
      </button>
      ${children.length ? `<button class="btn btn-xs" id="gi-btn-excl-tree">${isExcl ? "Restore Subtree" : "Exclude + Children"}</button>` : ""}
    </div>

    <div class="gi-section">
      <div class="gi-sec-title">Identity</div>
      <div class="gi-kv">
        <span class="gi-k">PID / PPID</span><span class="gi-v">${node.pid} / ${node.ppid || 0}</span>
        <span class="gi-k">Events</span><span class="gi-v">${(node.event_count || 0).toLocaleString()} (${node.alert_count || 0} alerts)</span>
        <span class="gi-k">Signature</span><span class="gi-v"><span class="tag ${sigCls}">${esc(node.signed_status || "UNKNOWN")}</span> ${esc(node.signer || "")}</span>
        <span class="gi-k">Integrity</span><span class="gi-v">${esc(node.integrity || "Unknown")}${node.is_wow64 ? " (WoW64)" : ""}</span>
        ${node.sha256 ? `<span class="gi-k">SHA-256</span><span class="gi-v" title="${esc(node.sha256)}">${esc(node.sha256.slice(0, 24))}…</span>` : ""}
        ${node.cmdline || node.full_path ? `<span class="gi-k">Command</span><span class="gi-v">${esc(node.cmdline || node.full_path)}</span>` : ""}
      </div>
    </div>

    ${children.length ? `<div class="gi-section"><div class="gi-sec-title">Spawned Children (${children.length})</div>${renderRelList(children, "dst", "tag-cyan")}</div>` : ""}
    ${injectedOut.length ? `<div class="gi-section"><div class="gi-sec-title">Injected Into (${injectedOut.length})</div>${renderRelList(injectedOut, "dst", "tag-red")}</div>` : ""}
    ${injectedIn.length ? `<div class="gi-section"><div class="gi-sec-title">Injected By (${injectedIn.length})</div>${renderRelList(injectedIn, "src", "tag-red")}</div>` : ""}
    ${interactedOut.length ? `<div class="gi-section"><div class="gi-sec-title">Interacted With (${interactedOut.length})</div>${renderRelList(interactedOut, "dst", "tag-amber")}</div>` : ""}
    ${interactedIn.length ? `<div class="gi-section"><div class="gi-sec-title">Interacted By (${interactedIn.length})</div>${renderRelList(interactedIn, "src", "tag-amber")}</div>` : ""}
  `;

  $("gi-btn-tl").addEventListener("click", () => jumpToTimelinePid(node.pid));
  $("gi-btn-excl").addEventListener("click", () => toggleExcludePid(node.pid, false));
  const subBtn = $("gi-btn-excl-tree");
  if (subBtn) subBtn.addEventListener("click", () => toggleExcludePid(node.pid, true));

  box.querySelectorAll(".gi-rel-item[data-focus-pid]").forEach((el) => {
    el.addEventListener("click", () => {
      state.selectedGraphPid = Number(el.dataset.focusPid);
      renderProcessGraph();
      renderGraphInspector();
    });
  });
}

function renderProcessesTab() {
  const b = state.currentBundle;
  if (!b) return;
  const g = getGraphData();
  const procs = g.nodes.length ? g.nodes : (b.processes && b.processes.length ? b.processes : (b.summary && b.summary.processes) || []);
  const q = $("sess-proc-filter").value.trim().toLowerCase();
  const rf = state.procRoleFilter;

  const rows = procs.filter((p) => {
    if (rf !== "all") {
      const roles = p.roles || [p.role || "other"];
      if (!roles.includes(rf)) return false;
    }
    if (!q) return true;
    return JSON.stringify(p).toLowerCase().includes(q);
  });

  const body = $("sess-procs-body");
  body.innerHTML = rows.length
    ? rows.map((p) => {
        const isExcl = state.excludedPids.has(p.pid);
        const sigCls = p.signed_status === "VALID" ? "tag-green" : p.signed_status === "UNSIGNED" ? "tag-amber" : "tag-slate";
        const spoof = p.ppid_spoofed ? `<span class="tag tag-red">SPOOF real=${p.real_creator_pid}</span>` : "";
        const roles = (p.roles || [p.role || "other"]).map(roleBadgeHtml).join("");
        const stateBadge = p.exited ? `<span class="tag tag-slate">EXITED</span>` : `<span class="tag tag-green">ACTIVE</span>`;
        return `<tr class="${isExcl ? "row-excluded" : ""} ${state.selectedGraphPid === p.pid ? "selected" : ""}" data-proc-pid="${p.pid}">
          <td class="mono"><strong>${p.pid}</strong></td>
          <td class="mono muted">${p.ppid || 0} ${spoof}</td>
          <td><strong>${esc(p.image || "")}</strong>${p.is_wow64 ? ' <span class="tag tag-cyan">WoW64</span>' : ""}</td>
          <td>${roles}</td>
          <td>${stateBadge}</td>
          <td class="mono">${(p.event_count || 0).toLocaleString()}${p.alert_count ? ` / <span class="red">${p.alert_count}</span>` : ""}</td>
          <td><span class="tag ${sigCls}">${esc(p.signed_status || "UNKNOWN")}</span> <span class="muted">${esc(p.signer || "")}</span></td>
          <td>${esc(p.integrity || "Unknown")}</td>
          <td class="mono muted" title="${esc(p.cmdline || p.full_path || "")}">${esc((p.cmdline || p.full_path || "").slice(0, 90))}</td>
          <td style="white-space:nowrap">
            <button class="btn btn-xs" data-act-tl="${p.pid}" title="View events in Timeline">Timeline</button>
            <button class="btn btn-xs ${isExcl ? "btn-success" : "btn-danger"}" data-act-excl="${p.pid}" title="${isExcl ? "Restore process to analysis" : "Exclude process from analysis data"}">${isExcl ? "Include" : "Exclude"}</button>
          </td>
        </tr>`;
      }).join("")
    : `<tr><td colspan="10" class="empty-hint">No process identity records match filter.</td></tr>`;

  body.querySelectorAll("tr[data-proc-pid]").forEach((tr) => {
    tr.addEventListener("click", () => {
      state.selectedGraphPid = Number(tr.dataset.procPid);
      renderProcessGraph();
      renderGraphInspector();
      renderProcessesTab();
    });
  });
  body.querySelectorAll("button[data-act-tl]").forEach((btn) => {
    btn.addEventListener("click", (ev) => {
      ev.stopPropagation();
      jumpToTimelinePid(Number(btn.dataset.actTl));
    });
  });
  body.querySelectorAll("button[data-act-excl]").forEach((btn) => {
    btn.addEventListener("click", (ev) => {
      ev.stopPropagation();
      toggleExcludePid(Number(btn.dataset.actExcl), false);
    });
  });
}

// ---------------------------------------------------------------------------
// Timeline (SQLite Paginated with Excluded PIDs)
// ---------------------------------------------------------------------------
async function loadTimelinePage() {
  if (!state.currentSessionDir) return;
  try {
    const excludedArr = Array.from(state.excludedPids);
    const page = await invoke("query_events", {
      query: {
        run_dir: state.currentSessionDir,
        category: $("tl-cat").value,
        pid: $("tl-pid").value ? Number($("tl-pid").value) : null,
        excluded_pids: excludedArr.length ? excludedArr : null,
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
    $("tl-status").textContent = `${page.total.toLocaleString()} matching events${excludedArr.length ? ` (${excludedArr.length} PIDs excluded)` : ""}`;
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
        const insp = $("tl-inspector");
        insp.innerHTML = `
          <div style="display:flex;gap:6px;margin-bottom:8px;flex-wrap:wrap">
            <button class="btn btn-xs" id="tl-insp-graph">Show PID ${row.pid} in Graph</button>
            <button class="btn btn-xs btn-danger" id="tl-insp-excl">Exclude PID ${row.pid}</button>
          </div>
          <div>${esc(JSON.stringify({ ...row, params: parsedParams }, null, 2))}</div>
        `;
        $("tl-insp-graph").addEventListener("click", () => jumpToGraphPid(row.pid));
        $("tl-insp-excl").addEventListener("click", () => toggleExcludePid(row.pid, false));
      });
    });
  } catch (e) {
    $("tl-status").textContent = String(e);
    $("tl-body").innerHTML = `<tr><td colspan="9" class="empty-hint">${esc(e)}</td></tr>`;
  }
}

// ---------------------------------------------------------------------------
// Artifact Diff, Network, IOCs, Dumps, SQL
// ---------------------------------------------------------------------------
function mapOrArrEntries(v) {
  if (!v) return [];
  if (Array.isArray(v)) return v.map((item) => [item.path || item.key || item.driver || "", item]);
  if (typeof v === "object") return Object.entries(v);
  return [];
}

function notExcludedItem(item) {
  const pid = Number(item && item.pid ? item.pid : 0);
  return !pid || !state.excludedPids.has(pid);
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
    ["Files Created", mapOrArrEntries(d.files_created).filter(([, f]) => notExcludedItem(f)).map(([k, f]) => `${k}  (pid=${f.pid ?? 0} ${f.image || ""}${f.count ? ", x" + f.count : ""})`)],
    ["Files Written", mapOrArrEntries(d.files_written).filter(([, f]) => notExcludedItem(f)).map(([k, f]) => `${k}  [${f.bytes || 0} B, writes=${f.writes || 1}, pid=${f.pid ?? 0} ${f.image || ""}]`)],
    ["Files Deleted / Snapshotted", mapOrArrEntries(d.files_deleted).filter(([, f]) => notExcludedItem(f)).map(([k, f]) => `${k}  (pid=${f.pid ?? 0} ${f.image || ""}${f.snapshot ? ", snap=" + f.snapshot : ""})`)],
    ["Registry Values Set", mapOrArrEntries(d.registry_set).filter(([, r]) => notExcludedItem(r)).map(([k, r]) => `${k} = ${r.value || "(empty)"}  (pid=${r.pid ?? 0} ${r.image || ""})`)],
    ["Registry Keys/Values Deleted", mapOrArrEntries(d.registry_deleted).filter(([, r]) => notExcludedItem(r)).map(([k, r]) => `${k}  (pid=${r.pid ?? 0} ${r.image || ""})`)],
    ["Named Objects (Pipes / Mutants / Sections)", namedList],
    ["Loaded Drivers", (Array.isArray(d.drivers_loaded) ? d.drivers_loaded : []).filter(notExcludedItem).map((x) => `${x.driver || ""}  (pid=${x.pid ?? 0} ${x.image || ""})`)],
  ];
  $("diff-grid").innerHTML = sections.map(([title, items]) => `
    <div class="card">
      <div class="card-head"><h3>${title}</h3><span class="count-badge">${items.length}</span></div>
      <pre class="code-box" style="max-height:220px">${items.length ? esc(items.join("\n")) : "(none)"}</pre>
    </div>
  `).join("");
}

function renderNetworkTab(iocs, streams) {
  const ips = (iocs.ips || []).filter((x) => !state.excludedPids.has(Number(x.pid || 0)));
  $("net-ips-body").innerHTML = ips.length
    ? ips.map((x) => `<tr>
        <td class="mono">${esc(x.defanged || `${x.ip}:${x.port}`)}</td>
        <td class="mono">${esc(x.proto || "")}</td>
        <td><span class="tag ${x.public ? "tag-red" : "tag-cyan"}">${x.public ? "PUBLIC" : "LAN"}</span></td>
        <td>${esc(x.image || "")} (${x.pid})</td>
        <td class="mono">${x.count || 1}</td>
      </tr>`).join("")
    : `<tr><td colspan="5" class="empty-hint">No network flows captured.</td></tr>`;

  const doms = (iocs.domains || []).filter((d) => {
    const pids = d.pids || [];
    if (!pids.length) return true;
    return pids.some((p) => !state.excludedPids.has(Number(p)));
  });
  $("net-doms-body").innerHTML = doms.length
    ? doms.map((d) => `<tr>
        <td class="mono">${esc(d.defanged || d.value)}</td>
        <td class="mono">${d.count || 1}</td>
        <td class="mono muted">${esc((d.pids || []).join(", "))}</td>
      </tr>`).join("")
    : `<tr><td colspan="3" class="empty-hint">No DNS/TLS domains captured.</td></tr>`;

  const visStreams = streams.filter((s) => !state.excludedPids.has(Number(s.pid || 0)));
  $("net-streams-box").innerHTML = visStreams.length
    ? visStreams.map((s) => `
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
  $("btn-dump-hex").classList.toggle("active", state.dumpViewMode === "hex");
  $("btn-dump-str").classList.toggle("active", state.dumpViewMode === "strings");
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
// Wire All UI Events + Graph Pan/Zoom + Tauri Backend Listeners
// ---------------------------------------------------------------------------
function initGraphInteractions() {
  const vp = $("graph-viewport");
  let dragging = false;
  let startX = 0, startY = 0, origX = 0, origY = 0;

  vp.addEventListener("mousedown", (e) => {
    if (e.target.closest(".g-node")) return;
    dragging = true;
    vp.classList.add("dragging");
    startX = e.clientX;
    startY = e.clientY;
    origX = state.graphTransform.x;
    origY = state.graphTransform.y;
  });
  window.addEventListener("mousemove", (e) => {
    if (!dragging) return;
    state.graphTransform.x = origX + (e.clientX - startX);
    state.graphTransform.y = origY + (e.clientY - startY);
    applyGraphTransform();
  });
  window.addEventListener("mouseup", () => {
    if (!dragging) return;
    dragging = false;
    vp.classList.remove("dragging");
  });
  vp.addEventListener("wheel", (e) => {
    e.preventDefault();
    const factor = e.deltaY < 0 ? 1.12 : 0.89;
    const rect = vp.getBoundingClientRect();
    const mx = e.clientX - rect.left;
    const my = e.clientY - rect.top;
    const oldScale = state.graphTransform.scale;
    const newScale = Math.min(2.4, Math.max(0.25, oldScale * factor));
    state.graphTransform.x = mx - (mx - state.graphTransform.x) * (newScale / oldScale);
    state.graphTransform.y = my - (my - state.graphTransform.y) * (newScale / oldScale);
    state.graphTransform.scale = newScale;
    applyGraphTransform();
  }, { passive: false });

  $("gr-zoom-in").addEventListener("click", () => {
    state.graphTransform.scale = Math.min(2.4, state.graphTransform.scale * 1.2);
    applyGraphTransform();
  });
  $("gr-zoom-out").addEventListener("click", () => {
    state.graphTransform.scale = Math.max(0.25, state.graphTransform.scale / 1.2);
    applyGraphTransform();
  });
  $("gr-fit").addEventListener("click", fitGraphToView);

  ["gr-show-child", "gr-show-injected", "gr-show-interacted", "gr-hide-excluded"].forEach((id) => {
    $(id).addEventListener("change", renderProcessGraph);
  });
}

async function init() {
  // Header controls — single Start/Stop Drivers toggle
  $("btn-toggle-drv").addEventListener("click", toggleDrivers);
  $("btn-inline-start-drv").addEventListener("click", toggleDrivers);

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

  // Live capture filters & stop
  document.querySelectorAll("#live-proc-filters .fpill").forEach((b) => {
    b.addEventListener("click", () => {
      state.liveProcFilter = b.dataset.lfilter;
      document.querySelectorAll("#live-proc-filters .fpill").forEach((x) => x.classList.toggle("active", x === b));
      renderLiveWidgets();
    });
  });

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

  // Session tabs, exclusion bar, process filters & timeline
  document.querySelectorAll("#session-tabs .tab").forEach((b) => b.addEventListener("click", () => switchSessionTab(b.dataset.tab)));
  $("btn-clear-exclusions").addEventListener("click", clearAllExclusions);
  $("sess-proc-filter").addEventListener("input", renderProcessesTab);
  document.querySelectorAll("#sess-proc-role-filters .fpill").forEach((b) => {
    b.addEventListener("click", () => {
      state.procRoleFilter = b.dataset.rfilter;
      document.querySelectorAll("#sess-proc-role-filters .fpill").forEach((x) => x.classList.toggle("active", x === b));
      renderProcessesTab();
    });
  });

  $("tl-apply").addEventListener("click", () => { state.tlOffset = 0; loadTimelinePage(); });
  $("tl-reset").addEventListener("click", () => {
    $("tl-cat").value = "ALL";
    $("tl-pid").value = "";
    $("tl-search").value = "";
    $("tl-evasion").checked = false;
    $("tl-remote").checked = false;
    state.tlOffset = 0;
    loadTimelinePage();
  });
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

  initGraphInteractions();

  // Tauri live backend events
  await listen("nanga://stats", ({ payload: s }) => {
    $("kpi-eps").textContent = (s.eps || 0).toLocaleString();
    $("kpi-events").textContent = (s.events || 0).toLocaleString();
    const drops = $("kpi-drops");
    drops.textContent = String(s.dropped || 0);
    drops.className = "kpi-val " + ((s.dropped || 0) > 0 ? "red" : "");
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
    const pid = Number(p.pid || 0);
    if (!pid) return;
    const entry = ensureLiveProc(pid, p.image || "", Number(p.ppid || 0));
    const role = p.role === "root" ? "root" : "child";
    entry.roles.add(role);
    if (role === "root") entry.role = "root";
    if (p.cmdline) entry.cmdline = p.cmdline;
    if (p.ppid_spoofed) {
      entry.ppidSpoofed = true;
      entry.realPpid = Number(p.real_ppid || 0);
    }
    renderLiveWidgets();
  });

  await listen("nanga://process-exit", ({ payload: p }) => {
    const pid = Number(p.pid || 0);
    if (!pid) return;
    const entry = state.liveProcsMap.get(pid);
    if (entry) {
      entry.status = "exited";
      if (!entry.exitedAt) entry.exitedAt = Date.now();
      if (p.image && (!entry.image || entry.image.startsWith("pid_"))) entry.image = p.image;
      renderLiveWidgets();
    }
  });

  await listen("nanga://relation", ({ payload: r }) => {
    const srcPid = Number(r.src_pid || 0);
    const dstPid = Number(r.dst_pid || 0);
    if (!srcPid || !dstPid || srcPid === dstPid) return;
    const kind = r.kind === "injected" ? "injected" : "interacted";
    const src = ensureLiveProc(srcPid, r.src_image || "");
    const dst = ensureLiveProc(dstPid, r.dst_image || "");
    dst.roles.add(kind);
    upsertLiveRelation(src.relsOut, "toPid", dstPid, dst.image, kind, r.api || "");
    upsertLiveRelation(dst.relsIn, "fromPid", srcPid, src.image, kind, r.api || "");
    renderLiveWidgets();
  });

  await listen("nanga://phase", async ({ payload: ph }) => {
    $("live-phase-title").textContent = ph.phase || "CAPTURING";
    $("live-phase-detail").textContent = ph.detail || "";
    if (ph.run_dir) $("live-run-dir").textContent = ph.run_dir;

    if (ph.phase === "DONE" || ph.phase === "ERROR") {
      state.captureActive = false;
      $("btn-live-view").classList.add("hidden");
      updateDriverAndLaunchControls();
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
  setInterval(() => {
    if (state.captureActive) renderLiveWidgets();
  }, 1000);
}

window.addEventListener("DOMContentLoaded", init);
