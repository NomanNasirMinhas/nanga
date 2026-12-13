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
  liveEvents: [],
  liveTailPaused: false,
  liveGraphMode: false,
  liveProcsMap: new Map(), // pid -> { pid, ppid, image, cmdline, role, roles:Set, status, startedAt, exitedAt, ppidSpoofed, realPpid, relsIn:[], relsOut:[] }
  liveProcFilter: "all",
  excludedPids: new Set(),
  procRoleFilter: "all",
  selectedGraphPid: null,
  graphSelection: null, // { type: 'process', pid } | { type: 'edge', edge } | { type: 'resource', id }
  graphInspTab: "overview", // 'overview' | 'ops'
  graphInspCat: "ALL",
  graphInspDataOnly: false,
  graphExpandedClusters: new Set(), // `${pid}:${kind}`
  graphExpandAll: false,
  graphSearch: "",
  graphScrubPct: 100,
  graphPlayTimer: null,
  graphTransform: { x: 24, y: 24, scale: 1 },
  graphBounds: { w: 800, h: 400 },
  currentNotes: { session_note: "", bookmarks: [] },
  tlOffset: 0,
  tlLimit: 100,
  tlTotal: 0,
  tlRows: [],
  tlPairSrcPid: null,
  tlPairDstPid: null,
  tlResourceTarget: null,
  tlContextLabel: "",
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
  if (role === "indirect_spawn") return `<span class="tag tag-pink">INDIRECT SPAWN</span>`;
  if (role === "injected") return `<span class="tag tag-red">INJECTED</span>`;
  if (role === "interacted") return `<span class="tag tag-amber">INTERACTED</span>`;
  if (role === "file") return `<span class="tag tag-green">FILE</span>`;
  if (role === "registry") return `<span class="tag tag-purple">REGISTRY</span>`;
  if (role === "network") return `<span class="tag tag-cyan">NETWORK</span>`;
  if (role === "driver") return `<span class="tag tag-orange">DRIVER</span>`;
  return `<span class="tag tag-slate">PROCESS</span>`;
}

function fmtEventTs(ts) {
  const n = Number(ts || 0);
  if (!n) return "-";
  // Windows FILETIME (100ns ticks since 1601-01-01): > 1e17
  if (n > 100000000000000000) {
    const ms = Math.floor(n / 10000) - 11644473600000;
    const d = new Date(ms);
    if (!Number.isNaN(d.getTime())) {
      const iso = d.toISOString();
      return iso.slice(11, 23) + "Z";
    }
  }
  return String(n);
}

function hexToDumpText(hexStr, maxBytes = 1024) {
  if (!hexStr) return "";
  const clean = String(hexStr).trim();
  if (clean.length < 2 || clean.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(clean.slice(0, 64))) {
    return clean;
  }
  const totalBytes = clean.length / 2;
  const viewBytes = Math.min(totalBytes, maxBytes);
  const lines = [];
  for (let off = 0; off < viewBytes; off += 16) {
    let hexPart = "";
    let ascPart = "";
    for (let j = 0; j < 16; j++) {
      if (off + j < viewBytes) {
        const b = parseInt(clean.substr((off + j) * 2, 2), 16);
        hexPart += b.toString(16).toUpperCase().padStart(2, "0") + " ";
        ascPart += b >= 0x20 && b < 0x7f ? String.fromCharCode(b) : ".";
      } else {
        hexPart += "   ";
      }
    }
    lines.push(`${off.toString(16).toUpperCase().padStart(8, "0")}  ${hexPart} ${ascPart}`);
  }
  if (totalBytes > viewBytes) {
    lines.push(`... (${totalBytes - viewBytes} more bytes truncated in preview; copy full hex or inspect raw JSONL)`);
  }
  return lines.join("\n");
}

function renderKvTableHtml(obj) {
  if (!obj || typeof obj !== "object") return "";
  const entries = Object.entries(obj);
  if (!entries.length) return "";
  return `<table class="ev-kv-tbl"><tbody>${entries.map(([k, v]) =>
    `<tr><td>${esc(k)}</td><td>${esc(typeof v === "object" ? JSON.stringify(v) : v)}</td></tr>`
  ).join("")}</tbody></table>`;
}

async function openDumpByFilename(filename) {
  if (!filename || !state.currentSessionDir) return;
  const base = String(filename).split(/[\\/]/).pop();
  switchSessionTab("dumps");
  try {
    state.currentDump = await invoke("read_dump_preview", {
      runDir: state.currentSessionDir,
      filename: base,
      maxBytes: 4096,
    });
    renderDumpViewer();
  } catch (e) {
    toast("Dump preview error: " + e, true);
  }
}

function renderFullEventInspector(container, row, opts = {}) {
  let paramsObj = null;
  let returnsObj = null;
  let stackArr = null;
  try { if (row.params_json) paramsObj = JSON.parse(row.params_json); } catch (_) {}
  try { if (row.returns_json) returnsObj = JSON.parse(row.returns_json); } catch (_) {}
  try { if (row.call_stack_json) stackArr = JSON.parse(row.call_stack_json); } catch (_) {}

  const flags = [];
  if (row.direct_syscall) flags.push('<span class="tag tag-red">DIRECT SYSCALL</span>');
  if (row.indirect_syscall) flags.push('<span class="tag tag-red">INDIRECT SYSCALL</span>');
  if (row.unbacked_caller) flags.push('<span class="tag tag-amber">UNBACKED CALLER</span>');
  if (row.ppid_spoofed) flags.push(`<span class="tag tag-red">PPID SPOOFED (real=${row.real_creator_pid || 0})</span>`);
  if (row.driver_origin) flags.push('<span class="tag tag-orange">DRIVER ORIGIN</span>');
  if (row.direct) flags.push('<span class="tag tag-red">DIRECT CROSS-PROC</span>');
  if (row.scope === "remote") flags.push('<span class="tag tag-amber">REMOTE</span>');
  if (row.wow64) flags.push('<span class="tag tag-cyan">WoW64</span>');

  const rawHex = row.written_data || row.agent_data || "";
  const decodedTxt = row.written_data_text || "";
  const dumpBase = row.dump_file ? String(row.dump_file).split(/[\\/]/).pop() : "";
  const uid = `ev_${row.line_no}_${Math.floor(Math.random() * 1e6)}`;

  const stCls = (row.status_name || "").includes("SUCCESS") ? "tag-green" : row.status_name ? "tag-amber" : "tag-slate";

  container.innerHTML = `
    <div class="ev-insp">
      <div class="ev-insp-head">
        <div class="ev-insp-title">#${row.line_no} · ${esc(row.event)} <span class="tag tag-slate">${esc(row.category)}</span></div>
        <div style="display:flex;gap:4px;flex-wrap:wrap;align-items:center">
          ${row.status_name || row.status ? `<span class="tag ${stCls}">${esc(row.status_name || row.status)}${row.status && row.status_name ? ` (${esc(row.status)})` : ""}</span>` : ""}
          ${row.bytes_len ? `<span class="tag tag-purple">DATA ${Number(row.bytes_len).toLocaleString()} B</span>` : ""}
          ${dumpBase ? `<span class="tag tag-red">DUMP</span>` : ""}
          ${flags.join("")}
        </div>
        ${opts.compact ? "" : `
        <div style="display:flex;gap:6px;flex-wrap:wrap;margin-top:3px">
          ${row.pid ? `<button class="btn btn-xs" id="${uid}-graph">Show PID ${row.pid} in Graph</button>` : ""}
          ${row.pid ? `<button class="btn btn-xs btn-danger" id="${uid}-excl">Exclude PID ${row.pid}</button>` : ""}
          ${dumpBase ? `<button class="btn btn-xs btn-primary" id="${uid}-dump">Inspect Dump (${esc(dumpBase)})</button>` : ""}
          <button class="btn btn-xs" id="${uid}-bm">★ Bookmark</button>
          <button class="btn btn-xs" id="${uid}-copy">Copy Raw JSONL</button>
        </div>`}
      </div>

      <table class="ev-kv-tbl"><tbody>
        <tr><td>Timestamp</td><td>${esc(fmtEventTs(row.timestamp))} <span class="muted">(${row.timestamp || 0})</span></td></tr>
        <tr><td>Process</td><td><strong>${esc(row.image || "")}</strong> (PID ${row.pid || 0}${row.tid ? `, TID ${row.tid}` : ""})</td></tr>
        ${row.ppid ? `<tr><td>Parent</td><td>${esc(row.parent_image || "")} (PPID ${row.ppid})</td></tr>` : ""}
        ${row.target_pid ? `<tr><td>Target</td><td><strong>${esc(row.target_image || "")}</strong> (PID ${row.target_pid})</td></tr>` : ""}
        ${row.ssn ? `<tr><td>SSN</td><td>${row.ssn} (0x${Number(row.ssn).toString(16).toUpperCase()})</td></tr>` : ""}
        ${row.user_rip ? `<tr><td>User RIP</td><td>${esc(row.user_rip)}</td></tr>` : ""}
        ${row.host ? `<tr><td>Host / SNI</td><td>${esc(row.host)}${row.stream_id ? ` · stream ${esc(row.stream_id)}` : ""}</td></tr>` : ""}
        ${row.dump_file ? `<tr><td>Dump File</td><td><button class="pid-link" id="${uid}-dump2">${esc(row.dump_file)}</button></td></tr>` : ""}
      </tbody></table>

      ${row.payload ? `
        <div class="ev-insp-sec">
          <div class="ev-insp-sec-head"><span class="ev-insp-sec-title">Payload / Target Object</span></div>
          <pre class="ev-pre">${esc(row.payload)}</pre>
        </div>` : ""}

      ${paramsObj && Object.keys(paramsObj).length ? `
        <div class="ev-insp-sec">
          <div class="ev-insp-sec-head"><span class="ev-insp-sec-title">Decoded Parameters (${Object.keys(paramsObj).length})</span></div>
          ${renderKvTableHtml(paramsObj)}
        </div>` : (row.params_json ? `
        <div class="ev-insp-sec">
          <div class="ev-insp-sec-head"><span class="ev-insp-sec-title">Parameters</span></div>
          <pre class="ev-pre">${esc(row.params_json)}</pre>
        </div>` : "")}

      ${returnsObj && Object.keys(returnsObj).length ? `
        <div class="ev-insp-sec">
          <div class="ev-insp-sec-head"><span class="ev-insp-sec-title">Return Values</span></div>
          ${renderKvTableHtml(returnsObj)}
        </div>` : ""}

      ${rawHex || decodedTxt ? `
        <div class="ev-insp-sec">
          <div class="ev-insp-sec-head">
            <span class="ev-insp-sec-title">Captured Data Payload (${Number(row.bytes_len || Math.floor(rawHex.length / 2)).toLocaleString()} B)</span>
            <div style="display:flex;gap:4px">
              ${decodedTxt ? `<button class="btn btn-xs active" id="${uid}-mode-txt">Decoded</button>` : ""}
              ${rawHex ? `<button class="btn btn-xs ${decodedTxt ? "" : "active"}" id="${uid}-mode-hex">Hex Dump</button>` : ""}
              ${rawHex ? `<button class="btn btn-xs" id="${uid}-copy-hex">Copy Hex</button>` : ""}
            </div>
          </div>
          <pre class="ev-pre" id="${uid}-data-pre">${esc(decodedTxt || hexToDumpText(rawHex))}</pre>
        </div>` : ""}

      ${stackArr && stackArr.length ? `
        <div class="ev-insp-sec">
          <div class="ev-insp-sec-head"><span class="ev-insp-sec-title">User Call Stack (${stackArr.length} frames)</span></div>
          <pre class="ev-pre">${esc(stackArr.map((f, i) => `#${i}  ${f}`).join("\n"))}</pre>
        </div>` : ""}

      <details class="ev-insp-sec">
        <summary class="ev-insp-sec-title" style="cursor:pointer">Verbatim JSONL Record</summary>
        <pre class="ev-pre" style="margin-top:5px">${esc(row.raw_json || JSON.stringify(row, null, 2))}</pre>
      </details>
    </div>
  `;

  const bindClick = (id, fn) => { const el = $(id); if (el) el.addEventListener("click", fn); };
  bindClick(`${uid}-graph`, () => jumpToGraphPid(row.pid));
  bindClick(`${uid}-excl`, () => toggleExcludePid(row.pid, false));
  bindClick(`${uid}-dump`, () => openDumpByFilename(row.dump_file));
  bindClick(`${uid}-dump2`, () => openDumpByFilename(row.dump_file));
  bindClick(`${uid}-copy`, () => {
    navigator.clipboard.writeText(row.raw_json || JSON.stringify(row));
    toast("Copied raw JSONL record.");
  });
  bindClick(`${uid}-bm`, () => {
    addBookmark({
      kind: "event",
      ref_id: String(row.line_no),
      pid: row.pid || 0,
      title: `#${row.line_no} ${row.event} (${row.image || "pid_" + row.pid})`,
      tag: row.category || "EVENT",
      note: (row.written_data_text || row.payload || row.params_json || "").slice(0, 180),
    });
  });
  bindClick(`${uid}-copy-hex`, () => {
    navigator.clipboard.writeText(rawHex);
    toast("Copied hex payload.");
  });
  bindClick(`${uid}-mode-txt`, () => {
    const pre = $(`${uid}-data-pre`);
    if (pre) pre.textContent = decodedTxt || "(no text decoded)";
    $(`${uid}-mode-txt`)?.classList.add("active");
    $(`${uid}-mode-hex`)?.classList.remove("active");
  });
  bindClick(`${uid}-mode-hex`, () => {
    const pre = $(`${uid}-data-pre`);
    if (pre) pre.textContent = hexToDumpText(rawHex);
    $(`${uid}-mode-hex`)?.classList.add("active");
    $(`${uid}-mode-txt`)?.classList.remove("active");
  });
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
    if (h.core_driver === "RUNNING") {
      const ssdtEl = $("pill-ssdt");
      if (h.wire_version >= 3 && h.expected_ssdt_hooks > 0) {
        const ok = h.active_ssdt_hooks > 0;
        setPill("pill-ssdt", `SSDT: ${h.active_ssdt_hooks}/${h.expected_ssdt_hooks}`, ok ? "ok" : "err");
        const fl = h.driver_health_flags || 0;
        ssdtEl.title = `Wire v${h.wire_version} | SSDT: ${h.active_ssdt_hooks}/${h.expected_ssdt_hooks} | WFP:${(fl & 16) ? "OK" : "OFF"} | Reg:${(fl & 2) ? "OK" : "OFF"} | Proc:${(fl & 4) ? "OK" : "OFF"} | Mini:${(fl & 32) ? "OK" : "OFF"} | WoW64 Agent:${h.agent32_found ? "OK" : "NO"}`;
      } else {
        setPill("pill-ssdt", h.wire_version ? `Wire v${h.wire_version}` : "SSDT: N/A", "warn");
        ssdtEl.title = "Rebuild & reload drivers for Wire v3 live SSDT health reporting";
      }
    } else {
      setPill("pill-ssdt", h.ssns_configured ? "SSDT: Ready" : "SSDT: Unsynced", h.ssns_configured ? "warn" : "err");
      $("pill-ssdt").title = h.ssns_configured
        ? "SSNs synced for current Windows build (drivers stopped)"
        : "SSNs will auto-sync when you click Start Drivers";
    }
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
    state.liveEvents = [];
    state.liveTailPaused = false;
    if ($("btn-live-tail-pause")) $("btn-live-tail-pause").textContent = "Pause";
    state.liveProcsMap = new Map();
    state.liveProcFilter = "all";
    document.querySelectorAll("#live-proc-filters .fpill[data-lfilter]").forEach((b) => b.classList.toggle("active", b.dataset.lfilter === "all"));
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

  if (state.liveGraphMode) renderLiveGraph();
  renderLiveEventTail();
}

function renderLiveGraph() {
  const svg = $("live-graph-svg");
  if (!svg) return;
  const ordered = buildOrderedLiveProcs();
  if (!ordered.length) {
    svg.innerHTML = `<text x="20" y="30" fill="#64748b" font-size="12">Waiting for live processes...</text>`;
    return;
  }
  const NW = 195, NH = 56, CG = 70, RG = 16;
  const pos = new Map();
  let y = 16;
  for (const { proc: p, depth } of ordered) {
    pos.set(p.pid, { x: 16 + Math.min(depth, 4) * (NW + CG), y });
    y += NH + RG;
  }
  let maxX = 460;
  for (const pt of pos.values()) if (pt.x + NW + 24 > maxX) maxX = pt.x + NW + 24;
  svg.setAttribute("viewBox", `0 0 ${maxX} ${Math.max(200, y + 16)}`);

  const edges = [];
  for (const { proc: p } of ordered) {
    const pp = p.ppidSpoofed && p.realPpid ? p.realPpid : p.ppid;
    if (pp && pos.has(pp) && pos.has(p.pid) && pp !== p.pid) {
      edges.push({ s: pp, d: p.pid, col: "#38bdf8", dash: "" });
    }
    for (const r of p.relsOut || []) {
      if (pos.has(r.toPid)) {
        edges.push({ s: p.pid, d: r.toPid, col: r.kind === "injected" ? "#ef4444" : "#f59e0b", dash: 'stroke-dasharray="5 3"' });
      }
    }
  }
  const edgeSvg = edges.map((e) => {
    const p1 = pos.get(e.s), p2 = pos.get(e.d);
    const x1 = p1.x + NW, y1 = p1.y + NH / 2, x2 = p2.x, y2 = p2.y + NH / 2;
    const dx = Math.max(30, Math.abs(x2 - x1) * 0.45);
    return `<path d="M ${x1} ${y1} C ${x1 + dx} ${y1}, ${x2 - dx} ${y2}, ${x2} ${y2}" fill="none" stroke="${e.col}" stroke-width="1.8" ${e.dash} opacity="0.85" />`;
  }).join("");
  const roleCol = { root: "#6366f1", child: "#38bdf8", injected: "#ef4444", interacted: "#f59e0b" };
  const nodeSvg = ordered.map(({ proc: p }) => {
    const pt = pos.get(p.pid);
    const r = primaryLiveRole(p);
    const col = roleCol[r] || "#64748b";
    const dot = p.status === "running" ? "#10b981" : "#64748b";
    const nm = p.image.length > 20 ? p.image.slice(0, 19) + "…" : p.image;
    return `<g transform="translate(${pt.x}, ${pt.y})">
      <rect width="${NW}" height="${NH}" rx="6" fill="#111a2e" stroke="${col}" stroke-width="1.2" opacity="${p.status === "running" ? "1" : "0.62"}" />
      <rect width="4" height="${NH}" rx="2" fill="${col}" />
      <circle cx="${NW - 12}" cy="14" r="3.8" fill="${dot}" />
      <text x="12" y="19" fill="#f1f5f9" font-size="11.5" font-weight="700" font-family="Segoe UI, sans-serif">${esc(nm)}</text>
      <text x="12" y="34" fill="#94a3b8" font-size="9.5" font-family="Cascadia Code, monospace">PID ${p.pid} · ${r.toUpperCase()}</text>
      <text x="12" y="47" fill="${dot}" font-size="9" font-family="Cascadia Code, monospace">${p.status.toUpperCase()}</text>
    </g>`;
  }).join("");
  svg.innerHTML = `${edgeSvg}${nodeSvg}`;
}

function renderLiveEventTail() {
  const body = $("live-tail-body");
  if (!body) return;
  $("live-tail-count").textContent = String(state.liveEvents.length);
  const q = ($("live-tail-filter")?.value || "").trim().toLowerCase();
  const list = state.liveEvents
    .filter((ev) => !q || `${ev.pid} ${ev.image} ${ev.category} ${ev.event} ${ev.target_image} ${ev.payload}`.toLowerCase().includes(q))
    .slice(-120)
    .reverse();
  body.innerHTML = list.length
    ? list.map((ev) => `<tr>
        <td class="mono muted">${esc(fmtEventTs(ev.timestamp))}</td>
        <td class="mono">${ev.pid}</td>
        <td>${esc(ev.image)}</td>
        <td class="mono muted">${esc(ev.category)}</td>
        <td class="mono"><strong>${esc(ev.event)}</strong>${ev.has_data ? ' <span class="tag tag-purple">DATA</span>' : ""}</td>
        <td class="mono">${ev.target_pid ? `${esc(ev.target_image)}(${ev.target_pid})` : ""}</td>
        <td class="mono muted">${esc((ev.payload || "").slice(0, 110))}</td>
      </tr>`).join("")
    : `<tr><td colspan="7" class="empty-hint">${state.liveEvents.length ? "No live events match filter." : "Waiting for live telemetry events..."}</td></tr>`;
}

// ---------------------------------------------------------------------------
// Session Explorer & Global Process Exclusion
// ---------------------------------------------------------------------------
function getGraphData() {
  const b = state.currentBundle;
  if (!b) return { root_pid: 0, nodes: [], edges: [], resource_nodes: [], resource_edges: [] };
  if (b.process_graph && Array.isArray(b.process_graph.nodes)) {
    return {
      resource_nodes: [],
      resource_edges: [],
      ...b.process_graph,
    };
  }
  return { root_pid: 0, nodes: [], edges: [], resource_nodes: [], resource_edges: [] };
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

function clearTimelineScope() {
  state.tlPairSrcPid = null;
  state.tlPairDstPid = null;
  state.tlResourceTarget = null;
  state.tlContextLabel = "";
  updateTimelineContextBar();
}

function updateTimelineContextBar() {
  const bar = $("tl-context-bar");
  const lbl = $("tl-context-label");
  if (!bar || !lbl) return;
  if (state.tlContextLabel) {
    lbl.textContent = state.tlContextLabel;
    bar.classList.remove("hidden");
  } else {
    bar.classList.add("hidden");
    lbl.textContent = "";
  }
}

function jumpToTimelinePid(pid, category = "ALL") {
  clearTimelineScope();
  $("tl-pid").value = String(pid);
  $("tl-cat").value = category || "ALL";
  $("tl-data-only").checked = false;
  state.tlOffset = 0;
  switchSessionTab("timeline");
}

function jumpToTimelineEdge(edge) {
  clearTimelineScope();
  $("tl-cat").value = "ALL";
  $("tl-search").value = "";
  $("tl-data-only").checked = false;
  $("tl-evasion").checked = false;
  $("tl-remote").checked = false;
  if (edge.dst_resource) {
    const g = getGraphData();
    const rn = (g.resource_nodes || []).find((r) => r.id === edge.dst_resource);
    const full = rn ? rn.full : edge.dst_resource;
    $("tl-pid").value = String(edge.src || "");
    state.tlResourceTarget = full;
    state.tlContextLabel = `Edge Ops: ${getProcNameByPid(edge.src)}(${edge.src}) → [${edge.kind.toUpperCase()}] ${full}`;
  } else {
    $("tl-pid").value = "";
    state.tlPairSrcPid = edge.src;
    state.tlPairDstPid = edge.dst;
    state.tlContextLabel = `Edge Ops: ${getProcNameByPid(edge.src)}(${edge.src}) → ${getProcNameByPid(edge.dst)}(${edge.dst}) [${edge.kind.toUpperCase()}]`;
  }
  updateTimelineContextBar();
  state.tlOffset = 0;
  switchSessionTab("timeline");
}

function jumpToTimelineResource(rn) {
  clearTimelineScope();
  $("tl-pid").value = "";
  $("tl-cat").value = "ALL";
  $("tl-search").value = "";
  state.tlResourceTarget = rn.full;
  state.tlContextLabel = `Resource Ops [${rn.kind.toUpperCase()}]: ${rn.full}`;
  updateTimelineContextBar();
  state.tlOffset = 0;
  switchSessionTab("timeline");
}

function jumpToGraphPid(pid) {
  state.selectedGraphPid = pid;
  state.graphSelection = { type: "process", pid };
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
    const rootPid = (bundle.process_graph && bundle.process_graph.root_pid) || null;
    state.selectedGraphPid = rootPid;
    state.graphSelection = rootPid ? { type: "process", pid: rootPid } : null;
    state.graphInspTab = "overview";
    state.graphInspCat = "ALL";
    state.graphInspDataOnly = false;
    state.graphExpandedClusters = new Set();
    state.graphExpandAll = false;
    state.graphSearch = "";
    state.graphScrubPct = 100;
    if (state.graphPlayTimer) { clearInterval(state.graphPlayTimer); state.graphPlayTimer = null; }
    if ($("gr-search")) $("gr-search").value = "";
    if ($("gr-scrubber")) $("gr-scrubber").value = "100";
    if ($("gr-play")) $("gr-play").textContent = "▶ Play";
    if ($("gr-toggle-clusters")) $("gr-toggle-clusters").textContent = "Expand All";
    state.currentNotes = bundle.notes && typeof bundle.notes === "object"
      ? { session_note: bundle.notes.session_note || "", bookmarks: Array.isArray(bundle.notes.bookmarks) ? bundle.notes.bookmarks : [] }
      : { session_note: "", bookmarks: [] };
    state.currentDump = null;
    state.tlOffset = 0;
    clearTimelineScope();
    $("tl-pid").value = "";
    $("tl-cat").value = "ALL";
    $("tl-search").value = "";
    $("tl-data-only").checked = false;
    $("tl-evasion").checked = false;
    $("tl-remote").checked = false;
    $("tl-use-raw").checked = false;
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
  $("btn-open-raw-jsonl").disabled = !(b.has_raw_jsonl || b.jsonl_path);
  $("btn-open-raw-jsonl").title = b.has_raw_jsonl
    ? `Open unfiltered raw JSONL (${b.raw_jsonl_path})`
    : (b.jsonl_path ? `Open session JSONL (${b.jsonl_path})` : "No JSONL log found");
  if ($("btn-replay-nbin")) $("btn-replay-nbin").disabled = !b.has_nbin;
  $("tl-use-raw").disabled = !b.has_raw_jsonl;
  $("tl-raw-wrap").style.opacity = b.has_raw_jsonl ? "1" : "0.45";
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
  renderNotesTab();
  renderCompareTab();
}

function renderOverviewTab() {
  const b = state.currentBundle;
  if (!b) return;
  const sum = b.summary || {};
  const g = getGraphData();
  const visibleNodes = g.nodes.filter((n) => !state.excludedPids.has(n.pid));
  const rawTotalEvents = sum.total_events ?? sum.stats?.total_events ?? g.total_events ?? 0;
  const excludedEventSum = g.nodes
    .filter((n) => state.excludedPids.has(n.pid))
    .reduce((acc, n) => acc + (n.event_count || 0), 0);
  const totalEvents = Math.max(0, rawTotalEvents - excludedEventSum);

  const visibleAlerts = (b.alerts || []).filter((a) => !state.excludedPids.has(Number(a.pid || 0)));
  const visibleStreams = (b.http_streams || []).filter((s) => !state.excludedPids.has(Number(s.pid || 0)));
  const injCount = visibleNodes.filter((n) => (n.roles || []).includes("injected")).length;
  const dataPayloadEvents = sum.payload_events ?? g.payload_events ?? 0;

  $("ov-kpis").innerHTML = [
    ["Visible Events", Number(totalEvents).toLocaleString(), ""],
    ["Processes", `${visibleNodes.length}${state.excludedPids.size ? ` (-${state.excludedPids.size})` : ""}`, "cyan"],
    ["Data Payloads", Number(dataPayloadEvents).toLocaleString(), dataPayloadEvents > 0 ? "cyan" : ""],
    ["Injected Targets", injCount, injCount > 0 ? "red" : ""],
    ["Alerts / MITRE", `${visibleAlerts.length} / ${Object.keys(sum.mitre_attack || {}).length}`, visibleAlerts.length > 0 ? "red" : "amber"],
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
  const showFile = $("gr-show-file").checked;
  const showRegistry = $("gr-show-registry").checked;
  const showNetwork = $("gr-show-network").checked;
  const showDriver = $("gr-show-driver").checked;
  const hideExcluded = $("gr-hide-excluded").checked;

  // Timeline Scrubber bounds
  let minTs = Infinity, maxTs = 0;
  for (const n of g.nodes || []) {
    if (n.first_ts && n.first_ts > 0) {
      if (n.first_ts < minTs) minTs = n.first_ts;
      if (n.first_ts > maxTs) maxTs = n.first_ts;
    }
    if (n.last_ts && n.last_ts > maxTs) maxTs = n.last_ts;
  }
  for (const e of [...(g.edges || []), ...(g.resource_edges || [])]) {
    if (e.first_ts && e.first_ts > 0) {
      if (e.first_ts < minTs) minTs = e.first_ts;
      if (e.first_ts > maxTs) maxTs = e.first_ts;
    }
    if (e.last_ts && e.last_ts > maxTs) maxTs = e.last_ts;
  }
  const hasTimeWindow = Number.isFinite(minTs) && maxTs > minTs;
  const scrubPct = Math.max(0, Math.min(100, Number(state.graphScrubPct ?? 100)));
  const cutoffTs = (hasTimeWindow && scrubPct < 100)
    ? minTs + ((maxTs - minTs) * scrubPct) / 100
    : 0;
  const scrubLbl = $("gr-scrubber-label");
  if (scrubLbl) {
    scrubLbl.textContent = cutoffTs
      ? `${scrubPct}% (≤ ${fmtEventTs(cutoffTs)})`
      : "100% (All)";
  }

  const nodes = (g.nodes || []).filter((n) => {
    if (hideExcluded && state.excludedPids.has(n.pid)) return false;
    if (cutoffTs && n.first_ts && n.first_ts > cutoffTs && n.pid !== g.root_pid) return false;
    return true;
  });
  const nodeMap = new Map(nodes.map((n) => [n.pid, n]));

  const statsEl = $("gr-stats");
  if (statsEl) {
    const rCnt = (g.resource_nodes || []).length;
    const pCnt = g.payload_events || 0;
    const src = g.source ? ` · src: ${g.source}` : "";
    statsEl.textContent = `${nodes.length} procs · ${(g.edges || []).length} proc edges · ${rCnt} resources · ${pCnt.toLocaleString()} data payloads${src} — Click any node, cluster, or edge`;
  }

  if (!nodes.length) {
    svg.innerHTML = "";
    empty.classList.remove("hidden");
    return;
  }
  empty.classList.add("hidden");

  const visibleEdges = (g.edges || []).filter((e) => {
    if (!nodeMap.has(e.src) || !nodeMap.has(e.dst)) return false;
    if (cutoffTs && e.first_ts && e.first_ts > cutoffTs) return false;
    if ((e.kind === "child" || e.kind === "indirect_spawn") && !showChild) return false;
    if (e.kind === "injected" && !showInjected) return false;
    if (e.kind === "interacted" && !showInteracted) return false;
    return true;
  });

  // Resource edges & nodes filtered by layer checkboxes + visible processes + scrubber
  const resKindAllowed = (k) =>
    (k === "file" && showFile) ||
    (k === "registry" && showRegistry) ||
    (k === "network" && showNetwork) ||
    (k === "driver" && showDriver);

  const resNodeById = new Map((g.resource_nodes || []).map((r) => [r.id, r]));
  const rawVisibleResEdges = (g.resource_edges || []).filter((e) => {
    if (!nodeMap.has(e.src) || !resNodeById.has(e.dst_resource)) return false;
    if (hideExcluded && state.excludedPids.has(e.src)) return false;
    if (cutoffTs && e.first_ts && e.first_ts > cutoffTs) return false;
    return resKindAllowed(e.kind);
  });

  // Smart Collapsible Resource Clustering: group (src, kind) when >= 2 and not expanded
  const resGroups = new Map();
  for (const e of rawVisibleResEdges) {
    const ck = `${e.src}:${e.kind}`;
    if (!resGroups.has(ck)) resGroups.set(ck, []);
    resGroups.get(ck).push(e);
  }
  const visibleResEdges = [];
  const visibleResNodesMap = new Map();
  for (const [ck, list] of resGroups.entries()) {
    const shouldCollapse = !state.graphExpandAll && !state.graphExpandedClusters.has(ck) && list.length >= 2;
    if (shouldCollapse) {
      const sample = list[0];
      const cid = `cluster:${ck}`;
      const sumCnt = list.reduce((a, x) => a + (x.count || 0), 0);
      const sumPay = list.reduce((a, x) => a + (x.payload_count || 0), 0);
      const kindPlural = sample.kind === "registry" ? "registry keys" : `${sample.kind}s`;
      visibleResNodesMap.set(cid, {
        id: cid,
        kind: sample.kind,
        label: `+ ${list.length} ${kindPlural} (expand)`,
        full: `${list.length} clustered ${kindPlural} for PID ${sample.src}`,
        count: sumCnt,
        payload_count: sumPay,
        pids: [sample.src],
        isCluster: true,
        clusterKey: ck,
        memberCount: list.length,
      });
      visibleResEdges.push({
        src: sample.src,
        dst_resource: cid,
        kind: sample.kind,
        count: sumCnt,
        payload_count: sumPay,
        isCluster: true,
        clusterKey: ck,
      });
    } else {
      for (const e of list) {
        visibleResEdges.push(e);
        const rn = resNodeById.get(e.dst_resource);
        if (rn && !visibleResNodesMap.has(rn.id)) visibleResNodesMap.set(rn.id, rn);
      }
    }
  }
  const visibleResNodes = Array.from(visibleResNodesMap.values());

  // Build parent-child hierarchy for left-to-right tree layout (direct child + indirect_spawn fallback)
  const childAdj = new Map();
  const hasParent = new Set();
  for (const e of visibleEdges) {
    if (e.kind === "child" && nodeMap.has(e.src) && nodeMap.has(e.dst)) {
      if (!childAdj.has(e.src)) childAdj.set(e.src, []);
      childAdj.get(e.src).push(e.dst);
      hasParent.add(e.dst);
    }
  }
  for (const e of visibleEdges) {
    if (e.kind === "indirect_spawn" && nodeMap.has(e.src) && nodeMap.has(e.dst) && !hasParent.has(e.dst)) {
      if (!childAdj.has(e.src)) childAdj.set(e.src, []);
      childAdj.get(e.src).push(e.dst);
      hasParent.add(e.dst);
    }
  }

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

  const NODE_W = 228;
  const NODE_H = 76;
  const RES_W = 220;
  const RES_H = 52;
  const COL_GAP = 108;
  const ROW_GAP = 22;

  const pos = new Map();
  const resPos = new Map();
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
  for (const n of nodes) {
    if (!treePids.has(n.pid) && (hasParent.has(n.pid) || (childAdj.get(n.pid)?.length))) {
      layoutSubtree(n.pid, 0);
    }
  }

  const externals = nodes.filter((n) => !treePids.has(n.pid));
  externals.sort((a, b) => {
    const ai = (a.roles || []).includes("injected") ? 0 : 1;
    const bi = (b.roles || []).includes("injected") ? 0 : 1;
    if (ai !== bi) return ai - bi;
    return (b.event_count || 0) - (a.event_count || 0);
  });

  let nextColIdx = maxDepth + 1;
  if (externals.length) {
    const extColX = 20 + nextColIdx * (NODE_W + COL_GAP) + 20;
    let extY = 20;
    for (const ext of externals) {
      pos.set(ext.pid, { x: extColX, y: extY });
      extY += NODE_H + ROW_GAP;
    }
    if (extY > curY) curY = extY;
    nextColIdx += 1;
  }

  // Place resource nodes cleanly in right-hand column(s), sorted by kind & activity
  if (visibleResNodes.length) {
    const kindOrder = { network: 0, driver: 1, file: 2, registry: 3 };
    const sortedRes = [...visibleResNodes].sort((a, b) => {
      const ka = kindOrder[a.kind] ?? 9;
      const kb = kindOrder[b.kind] ?? 9;
      if (ka !== kb) return ka - kb;
      return (b.payload_count - a.payload_count) || (b.count - a.count);
    });
    const resColX = 20 + nextColIdx * (NODE_W + COL_GAP) + 34;
    let ry = 20;
    for (const rn of sortedRes) {
      resPos.set(rn.id, { x: resColX, y: ry });
      ry += RES_H + 14;
    }
    if (ry > curY) curY = ry;
  }

  let maxX = 280;
  let maxY = Math.max(160, curY + 20);
  for (const p of pos.values()) {
    if (p.x + NODE_W + 30 > maxX) maxX = p.x + NODE_W + 30;
    if (p.y + NODE_H + 30 > maxY) maxY = p.y + NODE_H + 30;
  }
  for (const p of resPos.values()) {
    if (p.x + RES_W + 30 > maxX) maxX = p.x + RES_W + 30;
    if (p.y + RES_H + 30 > maxY) maxY = p.y + RES_H + 30;
  }
  state.graphBounds = { w: maxX, h: maxY };

  // Graph search match set
  const sq = (state.graphSearch || "").trim().toLowerCase();
  const searchPids = new Set();
  const searchRes = new Set();
  if (sq) {
    for (const n of nodes) {
      const hay = `${n.pid} ${n.ppid || ""} ${n.image || ""} ${n.cmdline || ""} ${n.signer || ""} ${(n.roles || []).join(" ")}`.toLowerCase();
      if (hay.includes(sq)) searchPids.add(n.pid);
    }
    for (const rn of visibleResNodes) {
      const hay = `${rn.kind} ${rn.label} ${rn.full}`.toLowerCase();
      if (hay.includes(sq)) searchRes.add(rn.id);
    }
  }

  const sel = state.graphSelection;
  const selPid = sel?.type === "process" ? sel.pid : null;
  const selResId = sel?.type === "resource" ? sel.id : null;
  const selEdgeKey = sel?.type === "edge"
    ? (sel.edge.dst_resource ? `r:${sel.edge.src}:${sel.edge.dst_resource}:${sel.edge.kind}` : `p:${sel.edge.src}:${sel.edge.dst}:${sel.edge.kind}`)
    : null;

  const connectedPids = new Set();
  const connectedRes = new Set();
  if (selPid) {
    connectedPids.add(selPid);
    for (const e of visibleEdges) {
      if (e.src === selPid || e.dst === selPid) { connectedPids.add(e.src); connectedPids.add(e.dst); }
    }
    for (const e of visibleResEdges) {
      if (e.src === selPid) connectedRes.add(e.dst_resource);
    }
  } else if (selResId) {
    connectedRes.add(selResId);
    for (const e of visibleResEdges) {
      if (e.dst_resource === selResId) connectedPids.add(e.src);
    }
  } else if (sel?.type === "edge") {
    connectedPids.add(sel.edge.src);
    if (sel.edge.dst) connectedPids.add(sel.edge.dst);
    if (sel.edge.dst_resource) connectedRes.add(sel.edge.dst_resource);
  }
  const hasSel = Boolean(sel);

  const edgeColor = {
    child: "#38bdf8",
    indirect_spawn: "#ec4899",
    injected: "#ef4444",
    interacted: "#f59e0b",
    file: "#10b981",
    registry: "#a855f7",
    network: "#60a5fa",
    driver: "#fb923c",
  };
  const roleStripe = { root: "#6366f1", child: "#38bdf8", indirect_spawn: "#ec4899", injected: "#ef4444", interacted: "#f59e0b", other: "#64748b" };

  // Build Process-to-Process SVG edges (clickable!)
  const procEdgesSvg = visibleEdges.map((e, idx) => {
    const p1 = pos.get(e.src);
    const p2 = pos.get(e.dst);
    if (!p1 || !p2) return "";
    const ek = `p:${e.src}:${e.dst}:${e.kind}`;
    const isExactSel = selEdgeKey === ek;
    const isHi = isExactSel || (selPid && (e.src === selPid || e.dst === selPid));
    const isDim = (hasSel && !isHi) || (sq && !searchPids.has(e.src) && !searchPids.has(e.dst));
    const x1 = p1.x + NODE_W;
    const y1 = p1.y + NODE_H / 2 + (e.kind === "injected" ? -8 : e.kind === "interacted" ? 8 : 0);
    const x2 = p2.x;
    const y2 = p2.y + NODE_H / 2 + (e.kind === "injected" ? -8 : e.kind === "interacted" ? 8 : 0);

    let d, lx, ly;
    if (x2 >= x1 - 10) {
      const dx = Math.max(40, (x2 - x1) * 0.48);
      d = `M ${x1} ${y1} C ${x1 + dx} ${y1}, ${x2 - dx} ${y2}, ${x2} ${y2}`;
      lx = (x1 + x2) / 2;
      ly = (y1 + y2) / 2 - 5;
    } else {
      const arcX = Math.max(p1.x, p2.x) + NODE_W + 46;
      d = `M ${x1} ${y1} C ${arcX} ${y1}, ${arcX} ${y2}, ${p2.x + NODE_W} ${y2}`;
      lx = arcX - 8;
      ly = (y1 + y2) / 2;
    }

    const dash = e.kind === "injected"
      ? `stroke-dasharray="6 3"`
      : e.kind === "indirect_spawn"
        ? `stroke-dasharray="5 3"`
        : e.kind === "interacted"
          ? `stroke-dasharray="2 3"`
          : "";
    const strokeW = e.kind === "injected" ? 2.3 : (e.kind === "child" || e.kind === "indirect_spawn") ? 2 : 1.7;
    const labelText = e.kind === "child"
      ? (e.spoofed ? "SPOOFED SPAWN" : (e.count > 1 ? `SPAWN ×${e.count}` : "SPAWN"))
      : e.kind === "indirect_spawn"
        ? (e.reason ? String(e.reason).slice(0, 22) : "INDIRECT SPAWN")
        : `${(e.apis || []).slice(0, 2).map(shortApi).join("+")}${e.count > 1 ? ` ×${e.count}` : ""}`;
    const col = edgeColor[e.kind] || "#64748b";

    return `
      <g class="g-edge-group" data-proc-edge-idx="${idx}">
        <path class="g-edge-hit" d="${d}" />
        <path class="g-edge ${isDim ? "dimmed" : ""} ${isHi ? "hi" : ""} ${isExactSel ? "selected" : ""}"
              d="${d}" stroke="${col}" stroke-width="${strokeW}"
              ${dash} marker-end="url(#arrow-${e.kind})" opacity="${isDim ? 0.12 : 0.88}" />
        ${labelText ? `
          <g opacity="${isDim ? 0.14 : 0.96}">
            <rect x="${lx - Math.min(86, labelText.length * 3.4 + 8)}" y="${ly - 9}"
                  width="${Math.min(172, labelText.length * 6.8 + 16)}" height="16" rx="4"
                  fill="#0b1222" stroke="${isExactSel ? "#f8fafc" : col}" stroke-width="${isExactSel ? "1.4" : "0.9"}" />
            <text x="${lx}" y="${ly + 2.5}" text-anchor="middle" fill="${col}"
                  font-family="Cascadia Code, Consolas, monospace" font-size="9.5" font-weight="700">${esc(labelText.slice(0, 25))}</text>
          </g>
        ` : ""}
      </g>
    `;
  }).join("");

  // Build Process-to-Resource SVG edges (clickable!)
  const resEdgesSvg = visibleResEdges.map((e, idx) => {
    const p1 = pos.get(e.src);
    const p2 = resPos.get(e.dst_resource);
    if (!p1 || !p2) return "";
    const ek = `r:${e.src}:${e.dst_resource}:${e.kind}`;
    const isExactSel = selEdgeKey === ek;
    const isHi = isExactSel || (selPid && e.src === selPid) || (selResId && e.dst_resource === selResId);
    const isDim = (hasSel && !isHi) || (sq && !searchPids.has(e.src) && !searchRes.has(e.dst_resource));
    const x1 = p1.x + NODE_W;
    const y1 = p1.y + NODE_H / 2;
    const x2 = p2.x;
    const y2 = p2.y + RES_H / 2;
    const dx = Math.max(44, (x2 - x1) * 0.44);
    const d = `M ${x1} ${y1} C ${x1 + dx} ${y1}, ${x2 - dx} ${y2}, ${x2} ${y2}`;
    const col = edgeColor[e.kind] || "#64748b";
    const dash = (e.kind === "registry" || e.kind === "driver") ? `stroke-dasharray="4 3"` : "";
    const attr = e.isCluster ? `data-cluster-key="${esc(e.clusterKey)}"` : `data-res-edge-idx="${idx}"`;
    return `
      <g class="g-edge-group" ${attr}>
        <path class="g-edge-hit" d="${d}" />
        <path class="g-edge ${isDim ? "dimmed" : ""} ${isHi ? "hi" : ""} ${isExactSel ? "selected" : ""}"
              d="${d}" stroke="${col}" stroke-width="${e.payload_count ? 2 : 1.35}"
              ${dash} marker-end="url(#arrow-${e.kind})" opacity="${isDim ? 0.1 : 0.72}" />
      </g>
    `;
  }).join("");

  // Build Process SVG nodes
  const nodesSvg = nodes.map((n) => {
    const p = pos.get(n.pid);
    if (!p) return "";
    const isSel = selPid === n.pid;
    const isSearchHit = sq && searchPids.has(n.pid);
    const isDim = (hasSel && !connectedPids.has(n.pid)) || (sq && !isSearchHit);
    const isExcl = state.excludedPids.has(n.pid);
    const stripe = roleStripe[n.role] || "#64748b";
    const title = n.image.length > 22 ? n.image.slice(0, 21) + "…" : n.image;
    const roles = (n.roles || [n.role]).slice(0, 2).map((r) => r.toUpperCase()).join(" · ");
    const stateDot = n.exited ? "#64748b" : "#10b981";
    const stateTxt = n.exited ? "EXITED" : "ACTIVE";
    const bgFill = isExcl ? "#0c111d" : (n.alert_count > 0 ? "#1e1220" : "#111a2e");
    const borderCol = isSel ? "#38bdf8" : (isSearchHit ? "#fbbf24" : (n.alert_count > 0 ? "#991b1b" : "#253552"));
    const payloadTag = n.payload_count > 0 ? ` · ${n.payload_count} data` : "";

    return `
      <g class="g-node ${isSel ? "selected" : ""} ${isDim ? "dimmed" : ""} ${isExcl ? "excluded" : ""}"
         data-node-pid="${n.pid}" transform="translate(${p.x}, ${p.y})">
        <rect class="g-node-box" width="${NODE_W}" height="${NODE_H}" rx="7" fill="${bgFill}" stroke="${borderCol}" stroke-width="${isSearchHit ? "2.2" : "1.3"}" />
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
        <text x="14" y="67" fill="#64748b" font-family="Cascadia Code, Consolas, monospace" font-size="9.5">
          ${(n.event_count || 0).toLocaleString()} ev${payloadTag} · ${stateTxt}
        </text>
        ${n.alert_count > 0 ? `
          <rect x="${NODE_W - 56}" y="50" width="46" height="16" rx="4" fill="rgba(239,68,68,0.25)" stroke="#ef4444" stroke-width="0.9" />
          <text x="${NODE_W - 33}" y="61.5" text-anchor="middle" fill="#fca5a5" font-family="Cascadia Code, Consolas, monospace" font-size="9.5" font-weight="700">${n.alert_count} ALRT</text>
        ` : ""}
      </g>
    `;
  }).join("");

  // Build Resource & Cluster SVG nodes
  const resNodesSvg = visibleResNodes.map((rn) => {
    const p = resPos.get(rn.id);
    if (!p) return "";
    const isSel = selResId === rn.id;
    const isSearchHit = sq && searchRes.has(rn.id);
    const isDim = (hasSel && !connectedRes.has(rn.id)) || (sq && !isSearchHit);
    const col = edgeColor[rn.kind] || "#64748b";
    const lbl = rn.label.length > 26 ? rn.label.slice(0, 25) + "…" : rn.label;
    const dataAttr = rn.isCluster ? `data-cluster-key="${esc(rn.clusterKey)}"` : `data-res-id="${esc(rn.id)}"`;
    const strokeStyle = rn.isCluster ? `stroke-dasharray="5 2"` : "";
    const fillBg = rn.isCluster ? "#101b30" : "#0d1525";
    return `
      <g class="g-node ${isSel ? "selected" : ""} ${isDim ? "dimmed" : ""}"
         ${dataAttr} transform="translate(${p.x}, ${p.y})">
        <rect class="g-node-box" width="${RES_W}" height="${RES_H}" rx="6" fill="${fillBg}" stroke="${isSel ? "#38bdf8" : (isSearchHit ? "#fbbf24" : col)}" stroke-width="${isSel || isSearchHit ? "2" : "1.1"}" ${strokeStyle} stroke-opacity="0.85" />
        <rect x="0" y="0" width="4" height="${RES_H}" rx="2" fill="${col}" />
        <text x="12" y="18" fill="${col}" font-family="Cascadia Code, Consolas, monospace" font-size="9" font-weight="800">${rn.isCluster ? "CLUSTER · " : ""}${esc(rn.kind.toUpperCase())}${rn.payload_count ? ` · ${rn.payload_count} DATA` : ""}</text>
        <text x="12" y="34" fill="#e2e8f0" font-family="Cascadia Code, Consolas, monospace" font-size="10.5" font-weight="600">${esc(lbl)}</text>
        <text x="12" y="46" fill="#64748b" font-family="Cascadia Code, Consolas, monospace" font-size="9">${rn.isCluster ? `Click to expand ${rn.memberCount} items · ${rn.count} ops` : `${rn.count} op(s) · ${(rn.pids || []).length} proc`}</text>
      </g>
    `;
  }).join("");

  svg.innerHTML = `
    <defs>
      ${Object.entries(edgeColor).map(([k, col]) => `
        <marker id="arrow-${k}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
          <path d="M 0 1 L 10 5 L 0 9 z" fill="${col}" />
        </marker>`).join("")}
    </defs>
    <g id="proc-graph-root">
      ${resEdgesSvg}
      ${procEdgesSvg}
      ${nodesSvg}
      ${resNodesSvg}
    </g>
  `;

  applyGraphTransform();

  svg.querySelectorAll(".g-node[data-node-pid]").forEach((el) => {
    el.addEventListener("click", (ev) => {
      ev.stopPropagation();
      const pid = Number(el.dataset.nodePid);
      state.selectedGraphPid = pid;
      state.graphSelection = { type: "process", pid };
      renderProcessGraph();
      renderGraphInspector();
    });
  });

  svg.querySelectorAll(".g-node[data-res-id]").forEach((el) => {
    el.addEventListener("click", (ev) => {
      ev.stopPropagation();
      state.graphSelection = { type: "resource", id: el.dataset.resId };
      renderProcessGraph();
      renderGraphInspector();
    });
  });

  svg.querySelectorAll("[data-cluster-key]").forEach((el) => {
    el.addEventListener("click", (ev) => {
      ev.stopPropagation();
      const ck = el.dataset.clusterKey;
      if (state.graphExpandedClusters.has(ck)) state.graphExpandedClusters.delete(ck);
      else state.graphExpandedClusters.add(ck);
      renderProcessGraph();
    });
  });

  svg.querySelectorAll(".g-edge-group[data-proc-edge-idx]").forEach((el) => {
    el.addEventListener("click", (ev) => {
      ev.stopPropagation();
      const edge = visibleEdges[Number(el.dataset.procEdgeIdx)];
      if (edge) {
        state.graphSelection = { type: "edge", edge };
        renderProcessGraph();
        renderGraphInspector();
      }
    });
  });

  svg.querySelectorAll(".g-edge-group[data-res-edge-idx]").forEach((el) => {
    el.addEventListener("click", (ev) => {
      ev.stopPropagation();
      const edge = visibleResEdges[Number(el.dataset.resEdgeIdx)];
      if (edge && !edge.isCluster) {
        state.graphSelection = { type: "edge", edge };
        renderProcessGraph();
        renderGraphInspector();
      }
    });
  });
}

function downloadBlobFile(filename, content, mime) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function exportGraphSvg() {
  const svg = $("proc-graph-svg");
  if (!svg || !svg.innerHTML.trim()) return toast("No graph to export.", true);
  const { w, h } = state.graphBounds;
  const clone = svg.cloneNode(true);
  clone.setAttribute("xmlns", "http://www.w3.org/2000/svg");
  clone.setAttribute("width", String(Math.ceil(w)));
  clone.setAttribute("height", String(Math.ceil(h)));
  clone.setAttribute("viewBox", `0 0 ${Math.ceil(w)} ${Math.ceil(h)}`);
  const rootG = clone.querySelector("#proc-graph-root");
  if (rootG) rootG.setAttribute("transform", "translate(0,0) scale(1)");
  const bg = `<rect width="100%" height="100%" fill="#070b14"/>`;
  const markup = `<?xml version="1.0" encoding="UTF-8"?>\n<svg xmlns="http://www.w3.org/2000/svg" width="${Math.ceil(w)}" height="${Math.ceil(h)}" viewBox="0 0 ${Math.ceil(w)} ${Math.ceil(h)}">${bg}${clone.innerHTML}</svg>`;
  const base = (state.currentSessionDir || "nanga_graph").split(/[\\/]/).pop();
  downloadBlobFile(`${base}_graph.svg`, markup, "image/svg+xml;charset=utf-8");
  toast(`Exported ${base}_graph.svg`);
}

function exportGraphJson() {
  const g = getGraphData();
  const base = (state.currentSessionDir || "nanga_graph").split(/[\\/]/).pop();
  downloadBlobFile(`${base}_graph.json`, JSON.stringify(g, null, 2), "application/json;charset=utf-8");
  toast(`Exported ${base}_graph.json`);
}

function renderOpCardsInto(container, rows, emptyMsg = "No operations recorded.") {
  if (!rows || !rows.length) {
    container.innerHTML = `<div class="empty-hint">${esc(emptyMsg)}</div>`;
    return;
  }
  container.innerHTML = `<div class="op-list">${rows.map((r, i) => {
    const dataTag = (r.has_data || r.bytes_len > 0) ? `<span class="tag tag-purple">DATA ${r.bytes_len || 0}B</span>` : "";
    const dumpTag = r.dump_file ? `<span class="tag tag-red">DUMP</span>` : "";
    const stTag = r.status_name ? `<span class="tag ${r.status_name.includes("SUCCESS") ? "tag-green" : "tag-amber"}">${esc(r.status_name)}</span>` : "";
    const sub = r.written_data_text || r.written_preview || r.payload || r.params_json || r.params || "";
    return `
      <div class="op-card" data-op-idx="${i}">
        <div class="op-head">
          <span class="mono"><strong>#${r.line_no}</strong> ${esc(r.event)}</span>
          <span>${dataTag}${dumpTag}${stTag}</span>
        </div>
        <div class="op-sub">${esc(fmtEventTs(r.timestamp))} · ${esc(String(sub).slice(0, 120))}</div>
        <div class="op-detail hidden" data-op-detail="${i}"></div>
      </div>
    `;
  }).join("")}</div>`;

  container.querySelectorAll(".op-card[data-op-idx]").forEach((card) => {
    card.addEventListener("click", (ev) => {
      if (ev.target.closest(".op-detail")) return;
      const idx = Number(card.dataset.opIdx);
      const det = card.querySelector(`[data-op-detail="${idx}"]`);
      const opening = det.classList.contains("hidden");
      det.classList.toggle("hidden", !opening);
      card.classList.toggle("open", opening);
      if (opening && !det.dataset.rendered) {
        det.dataset.rendered = "1";
        renderFullEventInspector(det, rows[idx], { compact: true });
      }
    });
  });
}

async function loadInspectorOps(container, queryObj) {
  container.innerHTML = `<div class="empty-hint">Loading op-by-op events &amp; payloads...</div>`;
  try {
    const page = await invoke("query_events", {
      query: {
        run_dir: state.currentSessionDir,
        category: queryObj.category || "ALL",
        pid: queryObj.pid || null,
        pair_src_pid: queryObj.pair_src_pid || null,
        pair_dst_pid: queryObj.pair_dst_pid || null,
        resource_target: queryObj.resource_target || null,
        event_name: queryObj.event_name || null,
        excluded_pids: null,
        search: null,
        evasion_only: false,
        remote_only: false,
        data_only: Boolean(queryObj.data_only),
        limit: queryObj.limit || 80,
        offset: 0,
      },
    });
    const note = page.total > page.rows.length
      ? `<div class="muted mono" style="font-size:10.5px;margin-bottom:5px">Showing first ${page.rows.length} of ${page.total.toLocaleString()} op(s) (${page.source}). Click any op for full payload.</div>`
      : `<div class="muted mono" style="font-size:10.5px;margin-bottom:5px">${page.total.toLocaleString()} op(s) (${page.source}). Click any op to expand full params, returns &amp; payload.</div>`;
    const listWrap = document.createElement("div");
    container.innerHTML = note;
    container.appendChild(listWrap);
    renderOpCardsInto(listWrap, page.rows, "No matching operations found.");
  } catch (e) {
    container.innerHTML = `<div class="empty-hint">${esc(e)}</div>`;
  }
}

function renderGraphInspector() {
  const box = $("graph-inspector");
  const g = getGraphData();
  const sel = state.graphSelection || (state.selectedGraphPid ? { type: "process", pid: state.selectedGraphPid } : null);
  if (!sel) {
    box.innerHTML = `<div class="empty-hint">Click any process node, resource node, or edge to inspect its op-by-op event sequence, payloads, and relationships.</div>`;
    return;
  }

  // --- CASE 1: EDGE SELECTED (Process→Process or Process→Resource) ---
  if (sel.type === "edge" && sel.edge) {
    const e = sel.edge;
    const isRes = Boolean(e.dst_resource);
    const rn = isRes ? (g.resource_nodes || []).find((r) => r.id === e.dst_resource) : null;
    const dstLabel = isRes ? (rn ? rn.full : e.dst_resource) : `${getProcNameByPid(e.dst)} (PID ${e.dst})`;
    box.innerHTML = `
      <div>
        <div class="gi-title">${esc(getProcNameByPid(e.src))} (${e.src}) → ${esc(isRes ? (rn ? rn.label : e.dst_resource) : getProcNameByPid(e.dst))}</div>
        <div style="margin-top:5px">
          ${roleBadgeHtml(e.kind)}
          <span class="tag tag-slate">${(e.count || 0).toLocaleString()} op(s)</span>
          ${e.payload_count ? `<span class="tag tag-purple">${e.payload_count} w/ data</span>` : ""}
          ${e.spoofed ? `<span class="tag tag-red">PPID SPOOFED</span>` : ""}
        </div>
      </div>
      <div class="gi-actions">
        <button class="btn btn-xs btn-primary" id="gi-edge-open-tl">Open All in Events Tab</button>
        <button class="btn btn-xs" id="gi-edge-focus-src">Focus ${esc(getProcNameByPid(e.src))}</button>
        ${!isRes ? `<button class="btn btn-xs" id="gi-edge-focus-dst">Focus ${esc(getProcNameByPid(e.dst))}</button>` : ""}
      </div>
      <div class="gi-section">
        <div class="gi-kv">
          <span class="gi-k">Target</span><span class="gi-v">${esc(dstLabel)}</span>
          <span class="gi-k">APIs</span><span class="gi-v">${esc((e.apis || []).join(", "))}</span>
          ${e.first_ts ? `<span class="gi-k">Window</span><span class="gi-v">${esc(fmtEventTs(e.first_ts))} → ${esc(fmtEventTs(e.last_ts || e.first_ts))}</span>` : ""}
        </div>
      </div>
      <div class="gi-section">
        <div class="gi-sec-title">Op-by-Op Event Sequence</div>
        <div id="gi-edge-ops"></div>
      </div>
    `;
    $("gi-edge-open-tl").addEventListener("click", () => jumpToTimelineEdge(e));
    $("gi-edge-focus-src").addEventListener("click", () => {
      state.selectedGraphPid = e.src;
      state.graphSelection = { type: "process", pid: e.src };
      renderProcessGraph();
      renderGraphInspector();
    });
    const dstBtn = $("gi-edge-focus-dst");
    if (dstBtn) dstBtn.addEventListener("click", () => {
      state.selectedGraphPid = e.dst;
      state.graphSelection = { type: "process", pid: e.dst };
      renderProcessGraph();
      renderGraphInspector();
    });

    if (isRes) {
      loadInspectorOps($("gi-edge-ops"), { pid: e.src, resource_target: rn ? rn.full : e.dst_resource, limit: 80 });
    } else {
      loadInspectorOps($("gi-edge-ops"), { pair_src_pid: e.src, pair_dst_pid: e.dst, limit: 80 });
    }
    return;
  }

  // --- CASE 2: RESOURCE NODE SELECTED (File / Registry / Network / Driver) ---
  if (sel.type === "resource") {
    const rn = (g.resource_nodes || []).find((r) => r.id === sel.id);
    if (!rn) {
      box.innerHTML = `<div class="empty-hint">Resource not found.</div>`;
      return;
    }
    box.innerHTML = `
      <div>
        <div class="gi-title">${esc(rn.label)}</div>
        <div style="margin-top:5px">
          ${roleBadgeHtml(rn.kind)}
          <span class="tag tag-slate">${(rn.count || 0).toLocaleString()} op(s)</span>
          ${rn.payload_count ? `<span class="tag tag-purple">${rn.payload_count} w/ data</span>` : ""}
        </div>
      </div>
      <div class="gi-actions">
        <button class="btn btn-xs btn-primary" id="gi-res-open-tl">Open All in Events Tab</button>
      </div>
      <div class="gi-section">
        <div class="gi-kv">
          <span class="gi-k">Full Target</span><span class="gi-v">${esc(rn.full)}</span>
          <span class="gi-k">Processes</span><span class="gi-v">${(rn.pids || []).map((p) => `${getProcNameByPid(p)}(${p})`).join(", ")}</span>
        </div>
      </div>
      <div class="gi-section">
        <div class="gi-sec-title">Op-by-Op Activity on Resource</div>
        <div id="gi-res-ops"></div>
      </div>
    `;
    $("gi-res-open-tl").addEventListener("click", () => jumpToTimelineResource(rn));
    loadInspectorOps($("gi-res-ops"), { resource_target: rn.full, limit: 80 });
    return;
  }

  // --- CASE 3: PROCESS NODE SELECTED ---
  const node = (g.nodes || []).find((n) => n.pid === sel.pid);
  if (!node) {
    box.innerHTML = `<div class="empty-hint">Click any process node, resource node, or edge to inspect op-by-op events &amp; payloads.</div>`;
    return;
  }

  const isExcl = state.excludedPids.has(node.pid);
  const children = (g.edges || []).filter((e) => e.kind === "child" && e.src === node.pid);
  const indirectOut = (g.edges || []).filter((e) => e.kind === "indirect_spawn" && e.src === node.pid);
  const indirectIn = (g.edges || []).filter((e) => e.kind === "indirect_spawn" && e.dst === node.pid);
  const injectedOut = (g.edges || []).filter((e) => e.kind === "injected" && e.src === node.pid);
  const injectedIn = (g.edges || []).filter((e) => e.kind === "injected" && e.dst === node.pid);
  const interactedOut = (g.edges || []).filter((e) => e.kind === "interacted" && e.src === node.pid);
  const interactedIn = (g.edges || []).filter((e) => e.kind === "interacted" && e.dst === node.pid);
  const resOut = (g.resource_edges || []).filter((e) => e.src === node.pid).slice(0, 12);
  const resNodeMap = new Map((g.resource_nodes || []).map((r) => [r.id, r]));

  const renderRelList = (edges, targetField, badgeCls) =>
    edges.map((e, i) => {
      const otherPid = e[targetField];
      const apis = (e.apis || []).map(shortApi).join(", ");
      return `<div class="gi-rel-item" data-rel-edge-src="${e.src}" data-rel-edge-dst="${e.dst}" data-rel-edge-kind="${esc(e.kind)}" data-focus-pid="${otherPid}">
        <strong>${esc(getProcNameByPid(otherPid))}</strong> <span class="mono muted">(PID ${otherPid})</span>
        ${apis ? `<div class="mono" style="margin-top:2px"><span class="tag ${badgeCls}">${esc(apis)}</span> <span class="muted">×${e.count}${e.payload_count ? ` · ${e.payload_count} data` : ""}</span></div>` : ""}
      </div>`;
    }).join("");

  const catEntries = Object.entries(node.category_counts || {}).sort((a, b) => b[1] - a[1]);
  const sigCls = node.signed_status === "VALID" ? "tag-green" : node.signed_status === "UNSIGNED" ? "tag-amber" : "tag-slate";

  box.innerHTML = `
    <div>
      <div class="gi-title">${esc(node.image)}</div>
      <div style="margin-top:5px">
        ${(node.roles || [node.role]).map(roleBadgeHtml).join("")}
        <span class="tag ${node.exited ? "tag-slate" : "tag-green"}">${node.exited ? "EXITED" : "ACTIVE"}</span>
        ${node.payload_count ? `<span class="tag tag-purple">${node.payload_count} DATA</span>` : ""}
        ${node.ppid_spoofed ? `<span class="tag tag-red">PPID SPOOFED</span>` : ""}
        ${isExcl ? `<span class="tag tag-amber">EXCLUDED</span>` : ""}
      </div>
    </div>

    <div class="gi-actions">
      <button class="btn btn-xs btn-primary" id="gi-btn-tl">All Events</button>
      <button class="btn btn-xs" id="gi-btn-bm">★ Bookmark</button>
      <button class="btn btn-xs ${isExcl ? "btn-success" : "btn-danger"}" id="gi-btn-excl">
        ${isExcl ? "Restore to Data" : "Exclude Process"}
      </button>
      ${children.length ? `<button class="btn btn-xs" id="gi-btn-excl-tree">${isExcl ? "Restore Subtree" : "Exclude + Children"}</button>` : ""}
    </div>

    <div class="gi-tabs">
      <button class="gi-tab ${state.graphInspTab === "overview" ? "active" : ""}" id="gi-tab-overview">Overview &amp; Links</button>
      <button class="gi-tab ${state.graphInspTab === "ops" ? "active" : ""}" id="gi-tab-ops">Op-by-Op (${(node.event_count || 0).toLocaleString()})</button>
    </div>

    ${state.graphInspTab === "overview" ? `
      <div class="gi-section" style="border-top:none;padding-top:2px">
        <div class="gi-sec-title">Identity</div>
        <div class="gi-kv">
          <span class="gi-k">PID / PPID</span><span class="gi-v">${node.pid} / ${node.ppid || 0}</span>
          <span class="gi-k">Events</span><span class="gi-v">${(node.event_count || 0).toLocaleString()} (${node.payload_count || 0} w/ data · ${node.alert_count || 0} alerts)</span>
          <span class="gi-k">Signature</span><span class="gi-v"><span class="tag ${sigCls}">${esc(node.signed_status || "UNKNOWN")}</span> ${esc(node.signer || "")}</span>
          <span class="gi-k">Integrity</span><span class="gi-v">${esc(node.integrity || "Unknown")}${node.is_wow64 ? " (WoW64)" : ""}</span>
          ${node.sha256 ? `<span class="gi-k">SHA-256</span><span class="gi-v" title="${esc(node.sha256)}">${esc(node.sha256.slice(0, 24))}…</span>` : ""}
          ${node.cmdline || node.full_path ? `<span class="gi-k">Command</span><span class="gi-v">${esc(node.cmdline || node.full_path)}</span>` : ""}
        </div>
      </div>

      ${catEntries.length ? `
        <div class="gi-section">
          <div class="gi-sec-title">Recorded Event Breakdown (click to filter)</div>
          <div class="cat-chips-row">
            ${catEntries.map(([c, n]) => `<button class="cat-chip-btn" data-jump-cat="${esc(c)}">${esc(c)}: ${Number(n).toLocaleString()}</button>`).join("")}
          </div>
        </div>` : ""}

      ${children.length ? `<div class="gi-section"><div class="gi-sec-title">Spawned Children (${children.length})</div>${renderRelList(children, "dst", "tag-cyan")}</div>` : ""}
      ${indirectOut.length ? `<div class="gi-section"><div class="gi-sec-title">Indirect Spawns (${indirectOut.length})</div>${renderRelList(indirectOut, "dst", "tag-pink")}</div>` : ""}
      ${indirectIn.length ? `<div class="gi-section"><div class="gi-sec-title">Indirectly Spawned By (${indirectIn.length})</div>${renderRelList(indirectIn, "src", "tag-pink")}</div>` : ""}
      ${injectedOut.length ? `<div class="gi-section"><div class="gi-sec-title">Injected Into (${injectedOut.length})</div>${renderRelList(injectedOut, "dst", "tag-red")}</div>` : ""}
      ${injectedIn.length ? `<div class="gi-section"><div class="gi-sec-title">Injected By (${injectedIn.length})</div>${renderRelList(injectedIn, "src", "tag-red")}</div>` : ""}
      ${interactedOut.length ? `<div class="gi-section"><div class="gi-sec-title">Interacted With (${interactedOut.length})</div>${renderRelList(interactedOut, "dst", "tag-amber")}</div>` : ""}
      ${interactedIn.length ? `<div class="gi-section"><div class="gi-sec-title">Interacted By (${interactedIn.length})</div>${renderRelList(interactedIn, "src", "tag-amber")}</div>` : ""}
      ${resOut.length ? `
        <div class="gi-section">
          <div class="gi-sec-title">Top Resources Touched (${resOut.length})</div>
          ${resOut.map((re, idx) => {
            const rn = resNodeMap.get(re.dst_resource);
            return `<div class="gi-rel-item" data-res-edge-local="${idx}">
              ${roleBadgeHtml(re.kind)} <strong class="mono">${esc(rn ? rn.label : re.dst_resource)}</strong>
              <div class="mono muted" style="margin-top:2px">${esc((re.apis || []).slice(0, 3).join(", "))} ×${re.count}${re.payload_count ? ` · ${re.payload_count} data` : ""}</div>
            </div>`;
          }).join("")}
        </div>` : ""}
    ` : `
      <div class="form-row compact" style="flex-wrap:wrap">
        <select id="gi-ops-cat" class="select-sm">
          <option value="ALL">All Categories</option>
          ${catEntries.map(([c]) => `<option value="${esc(c)}" ${state.graphInspCat === c ? "selected" : ""}>${esc(c)}</option>`).join("")}
        </select>
        <label class="chk-inline" style="font-size:11px"><input type="checkbox" id="gi-ops-data" ${state.graphInspDataOnly ? "checked" : ""} /> Data Only</label>
      </div>
      <div id="gi-proc-ops"></div>
    `}
  `;

  $("gi-btn-tl").addEventListener("click", () => jumpToTimelinePid(node.pid));
  $("gi-btn-bm").addEventListener("click", () => {
    addBookmark({
      kind: "process",
      ref_id: String(node.pid),
      pid: node.pid,
      title: `${node.image} (PID ${node.pid})`,
      tag: (node.role || "PROCESS").toUpperCase(),
      note: (node.cmdline || node.full_path || `${node.event_count || 0} events`).slice(0, 180),
    });
  });
  $("gi-btn-excl").addEventListener("click", () => toggleExcludePid(node.pid, false));
  const subBtn = $("gi-btn-excl-tree");
  if (subBtn) subBtn.addEventListener("click", () => toggleExcludePid(node.pid, true));

  $("gi-tab-overview").addEventListener("click", () => {
    state.graphInspTab = "overview";
    renderGraphInspector();
  });
  $("gi-tab-ops").addEventListener("click", () => {
    state.graphInspTab = "ops";
    renderGraphInspector();
  });

  if (state.graphInspTab === "overview") {
    box.querySelectorAll(".cat-chip-btn[data-jump-cat]").forEach((btn) => {
      btn.addEventListener("click", () => jumpToTimelinePid(node.pid, btn.dataset.jumpCat));
    });
    box.querySelectorAll(".gi-rel-item[data-rel-edge-kind]").forEach((el) => {
      el.addEventListener("click", () => {
        const s = Number(el.dataset.relEdgeSrc);
        const d = Number(el.dataset.relEdgeDst);
        const k = el.dataset.relEdgeKind;
        const edge = (g.edges || []).find((x) => x.src === s && x.dst === d && x.kind === k);
        if (edge) {
          state.graphSelection = { type: "edge", edge };
        } else {
          const fp = Number(el.dataset.focusPid);
          state.selectedGraphPid = fp;
          state.graphSelection = { type: "process", pid: fp };
        }
        renderProcessGraph();
        renderGraphInspector();
      });
    });
    box.querySelectorAll(".gi-rel-item[data-res-edge-local]").forEach((el) => {
      el.addEventListener("click", () => {
        const edge = resOut[Number(el.dataset.resEdgeLocal)];
        if (edge) {
          state.graphSelection = { type: "edge", edge };
          renderProcessGraph();
          renderGraphInspector();
        }
      });
    });
  } else {
    const refreshProcOps = () => loadInspectorOps($("gi-proc-ops"), {
      pid: node.pid,
      category: state.graphInspCat,
      data_only: state.graphInspDataOnly,
      limit: 80,
    });
    $("gi-ops-cat").addEventListener("change", (ev) => {
      state.graphInspCat = ev.target.value;
      refreshProcOps();
    });
    $("gi-ops-data").addEventListener("change", (ev) => {
      state.graphInspDataOnly = ev.target.checked;
      refreshProcOps();
    });
    refreshProcOps();
  }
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
      const pid = Number(tr.dataset.procPid);
      state.selectedGraphPid = pid;
      state.graphSelection = { type: "process", pid };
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
// Events & Payloads (Lossless SQLite v2 / Direct JSONL Paginated)
// ---------------------------------------------------------------------------
async function loadTimelinePage() {
  if (!state.currentSessionDir) return;
  try {
    updateTimelineContextBar();
    const excludedArr = Array.from(state.excludedPids);
    const page = await invoke("query_events", {
      query: {
        run_dir: state.currentSessionDir,
        category: $("tl-cat").value,
        pid: $("tl-pid").value ? Number($("tl-pid").value) : null,
        pair_src_pid: state.tlPairSrcPid,
        pair_dst_pid: state.tlPairDstPid,
        resource_target: state.tlResourceTarget,
        event_name: null,
        excluded_pids: excludedArr.length ? excludedArr : null,
        search: $("tl-search").value.trim() || null,
        evasion_only: $("tl-evasion").checked,
        remote_only: $("tl-remote").checked,
        data_only: $("tl-data-only").checked,
        use_raw: $("tl-use-raw").checked,
        limit: state.tlLimit,
        offset: state.tlOffset,
      },
    });
    state.tlTotal = page.total;
    state.tlRows = page.rows;
    const curPage = Math.floor(state.tlOffset / state.tlLimit) + 1;
    const maxPage = Math.max(1, Math.ceil(page.total / state.tlLimit));
    const srcTag = page.source ? ` · src: ${page.source}` : "";
    $("tl-status").textContent = `${page.total.toLocaleString()} matching events${excludedArr.length ? ` (${excludedArr.length} PIDs excluded)` : ""}${srcTag}`;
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
          if (r.driver_origin) flags.push('<span class="tag tag-orange">DRV</span>');
          if (r.scope === "remote") flags.push('<span class="tag tag-amber">REMOTE</span>');
          if (r.has_data || r.bytes_len > 0) flags.push(`<span class="tag tag-purple">DATA ${r.bytes_len || 0}B</span>`);
          if (r.dump_file) flags.push('<span class="tag tag-red">DUMP</span>');
          if (r.call_stack_json) flags.push('<span class="tag tag-cyan">STACK</span>');
          const summaryTxt = r.written_data_text
            ? `${r.payload ? r.payload + " | " : ""}${r.written_data_text}`
            : (r.payload || r.host || r.params_json || "");
          return `<tr data-idx="${idx}">
            <td class="mono muted">${r.line_no}</td>
            <td class="mono">${r.pid}${r.tid ? `<span class="muted">/${r.tid}</span>` : ""}</td>
            <td>${esc(r.image)}</td>
            <td class="mono muted">${esc(r.category)}</td>
            <td class="mono"><strong>${esc(r.event)}</strong></td>
            <td class="mono">${r.target_pid ? `${esc(r.target_image)}(${r.target_pid})` : ""}</td>
            <td>${flags.join("")}</td>
            <td class="mono muted" title="${esc(summaryTxt)}">${esc(summaryTxt.slice(0, 120))}</td>
            <td class="mono muted">${esc(r.status_name || r.status || "")}</td>
          </tr>`;
        }).join("")
      : `<tr><td colspan="9" class="empty-hint">No events match filter.</td></tr>`;

    body.querySelectorAll("tr[data-idx]").forEach((tr) => {
      tr.addEventListener("click", () => {
        body.querySelectorAll("tr").forEach((x) => x.classList.remove("selected"));
        tr.classList.add("selected");
        const row = state.tlRows[Number(tr.dataset.idx)];
        renderFullEventInspector($("tl-inspector"), row, { compact: false });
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

// ---------------------------------------------------------------------------
// Analyst Notes, Bookmarks & Session Comparison
// ---------------------------------------------------------------------------
async function addBookmark(bm) {
  if (!state.currentSessionDir) return;
  const entry = {
    id: `bm_${Date.now()}_${Math.floor(Math.random() * 10000)}`,
    created_at: new Date().toISOString(),
    ...bm,
  };
  if (!state.currentNotes || typeof state.currentNotes !== "object") {
    state.currentNotes = { session_note: "", bookmarks: [] };
  }
  if (!Array.isArray(state.currentNotes.bookmarks)) state.currentNotes.bookmarks = [];
  state.currentNotes.bookmarks.unshift(entry);
  try {
    await invoke("save_session_notes", { runDir: state.currentSessionDir, notes: state.currentNotes });
    renderNotesTab();
    toast(`Bookmarked: ${entry.title}`);
  } catch (e) {
    toast("Failed to save bookmark: " + e, true);
  }
}

async function saveNotes() {
  if (!state.currentSessionDir) return;
  if (!state.currentNotes || typeof state.currentNotes !== "object") {
    state.currentNotes = { session_note: "", bookmarks: [] };
  }
  state.currentNotes.session_note = $("notes-session-text")?.value || "";
  try {
    await invoke("save_session_notes", { runDir: state.currentSessionDir, notes: state.currentNotes });
    toast("Session notes saved to notes.json.");
  } catch (e) {
    toast("Failed to save notes: " + e, true);
  }
}

function renderNotesTab() {
  const notes = state.currentNotes || { session_note: "", bookmarks: [] };
  const ta = $("notes-session-text");
  if (ta) ta.value = notes.session_note || "";
  const bms = Array.isArray(notes.bookmarks) ? notes.bookmarks : [];
  if ($("notes-bm-count")) $("notes-bm-count").textContent = String(bms.length);
  const box = $("notes-bm-list");
  if (!box) return;
  if (!bms.length) {
    box.innerHTML = `<div class="empty-hint">Click ★ Bookmark on any event or process to pin key evidence here.</div>`;
    return;
  }
  box.innerHTML = bms.map((bm, idx) => `
    <div class="bm-card">
      <div class="bm-head">
        <div>
          <span class="tag tag-cyan">${esc((bm.kind || "item").toUpperCase())}</span>
          ${bm.tag ? `<span class="tag tag-slate">${esc(bm.tag)}</span>` : ""}
          <strong class="mono">${esc(bm.title || bm.ref_id || "")}</strong>
        </div>
        <div style="display:flex;gap:4px">
          ${bm.pid ? `<button class="btn btn-xs" data-bm-jump="${idx}">Inspect</button>` : ""}
          <button class="btn btn-xs btn-danger" data-bm-del="${idx}" title="Remove bookmark">×</button>
        </div>
      </div>
      ${bm.note ? `<div class="mono muted" style="margin-top:4px;word-break:break-all">${esc(bm.note)}</div>` : ""}
    </div>
  `).join("");

  box.querySelectorAll("button[data-bm-jump]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const bm = bms[Number(btn.dataset.bmJump)];
      if (!bm) return;
      if (bm.kind === "process" && bm.pid) {
        jumpToGraphPid(Number(bm.pid));
      } else if (bm.pid) {
        jumpToTimelinePid(Number(bm.pid));
      }
    });
  });

  box.querySelectorAll("button[data-bm-del]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const idx = Number(btn.dataset.bmDel);
      state.currentNotes.bookmarks.splice(idx, 1);
      try {
        await invoke("save_session_notes", { runDir: state.currentSessionDir, notes: state.currentNotes });
        renderNotesTab();
      } catch (e) {
        toast("Failed to remove bookmark: " + e, true);
      }
    });
  });
}

function renderCompareTab() {
  const sel = $("cmp-target-select");
  if (!sel) return;
  const others = (state.sessions || []).filter((s) => s.run_dir !== state.currentSessionDir);
  if (!others.length) {
    sel.innerHTML = `<option value="">(No other sessions available)</option>`;
  } else {
    sel.innerHTML = others.map((s) =>
      `<option value="${esc(s.run_dir)}">${esc(s.name)} [${esc(s.verdict)} · ${s.risk_score}/100]</option>`
    ).join("");
  }
  const box = $("cmp-results");
  if (box) {
    box.innerHTML = `<div class="empty-hint">Select another session above and click Compare Runs to view side-by-side diffs of processes, files, registry keys, network IOCs, MITRE hits, and alerts.</div>`;
  }
}

async function runSessionCompare() {
  const dirA = state.currentSessionDir;
  const dirB = $("cmp-target-select")?.value;
  if (!dirA || !dirB) return toast("Select another session to compare.", true);
  const box = $("cmp-results");
  box.innerHTML = `<div class="empty-hint">Computing cross-session diff...</div>`;
  try {
    const diff = await invoke("compare_sessions", { runDirA: dirA, runDirB: dirB });
    const a = diff.session_a || {};
    const b = diff.session_b || {};
    const sections = [
      ["Processes", diff.processes],
      ["Behavioral Alerts", diff.alerts],
      ["MITRE ATT&CK Techniques", diff.mitre],
      ["Files Written", diff.files_written],
      ["Files Deleted", diff.files_deleted],
      ["Registry Values Set", diff.registry_set],
      ["DNS / TLS Domains", diff.domains],
      ["Network IPs / Flows", diff.ips],
    ];
    const renderList = (arr) => (arr && arr.length)
      ? arr.map((x) => `<div>${esc(x)}</div>`).join("")
      : `<div class="muted">(none)</div>`;

    box.innerHTML = `
      <div class="kpi-grid" style="margin-bottom:12px">
        <div class="kpi"><div class="kpi-label">Session A (Current)</div><div class="kpi-val sm cyan">${esc(a.name || "")}</div><div class="muted mono">${esc(a.verdict || "")} (${a.risk_score ?? 0}) · ${a.process_count ?? 0} procs · ${a.alert_count ?? 0} alerts</div></div>
        <div class="kpi"><div class="kpi-label">Session B (Target)</div><div class="kpi-val sm amber">${esc(b.name || "")}</div><div class="muted mono">${esc(b.verdict || "")} (${b.risk_score ?? 0}) · ${b.process_count ?? 0} procs · ${b.alert_count ?? 0} alerts</div></div>
      </div>
      ${sections.map(([title, sec]) => {
        const oa = sec?.only_a || [];
        const ob = sec?.only_b || [];
        const cm = sec?.common || [];
        return `
          <div style="margin-bottom:14px">
            <h3 style="margin:0 0 4px;font-size:12.5px">${title} <span class="muted mono">(+${oa.length} only A · +${ob.length} only B · ${cm.length} shared)</span></h3>
            <div class="cmp-grid">
              <div class="cmp-col only-a"><h4>Only in A (${oa.length})</h4><div class="cmp-list">${renderList(oa)}</div></div>
              <div class="cmp-col only-b"><h4>Only in B (${ob.length})</h4><div class="cmp-list">${renderList(ob)}</div></div>
              <div class="cmp-col common"><h4>Shared (${cm.length})</h4><div class="cmp-list">${renderList(cm)}</div></div>
            </div>
          </div>
        `;
      }).join("")}
    `;
  } catch (e) {
    box.innerHTML = `<div class="empty-hint">${esc(e)}</div>`;
    toast("Compare failed: " + e, true);
  }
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
    if (e.target.closest(".g-node") || e.target.closest(".g-edge-group")) return;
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

  ["gr-show-child", "gr-show-injected", "gr-show-interacted", "gr-show-file", "gr-show-registry", "gr-show-network", "gr-show-driver", "gr-hide-excluded"].forEach((id) => {
    const el = $(id);
    if (el) el.addEventListener("change", () => { renderProcessGraph(); fitGraphToView(); });
  });

  if ($("gr-search")) {
    $("gr-search").addEventListener("input", (e) => {
      state.graphSearch = e.target.value;
      renderProcessGraph();
    });
  }
  if ($("gr-toggle-clusters")) {
    $("gr-toggle-clusters").addEventListener("click", () => {
      state.graphExpandAll = !state.graphExpandAll;
      if (!state.graphExpandAll) state.graphExpandedClusters.clear();
      $("gr-toggle-clusters").textContent = state.graphExpandAll ? "Collapse All" : "Expand All";
      renderProcessGraph();
      fitGraphToView();
    });
  }
  if ($("gr-export-svg")) $("gr-export-svg").addEventListener("click", exportGraphSvg);
  if ($("gr-export-json")) $("gr-export-json").addEventListener("click", exportGraphJson);
  if ($("gr-scrubber")) {
    $("gr-scrubber").addEventListener("input", (e) => {
      state.graphScrubPct = Number(e.target.value);
      renderProcessGraph();
    });
  }
  if ($("gr-play")) {
    $("gr-play").addEventListener("click", () => {
      if (state.graphPlayTimer) {
        clearInterval(state.graphPlayTimer);
        state.graphPlayTimer = null;
        $("gr-play").textContent = "▶ Play";
        return;
      }
      if (state.graphScrubPct >= 100) state.graphScrubPct = 0;
      $("gr-play").textContent = "⏸ Pause";
      state.graphPlayTimer = setInterval(() => {
        state.graphScrubPct = Math.min(100, state.graphScrubPct + 4);
        if ($("gr-scrubber")) $("gr-scrubber").value = String(state.graphScrubPct);
        renderProcessGraph();
        if (state.graphScrubPct >= 100) {
          clearInterval(state.graphPlayTimer);
          state.graphPlayTimer = null;
          $("gr-play").textContent = "▶ Play";
        }
      }, 220);
    });
  }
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

  // Live capture filters, graph toggle, event tail & stop
  document.querySelectorAll("#live-proc-filters .fpill[data-lfilter]").forEach((b) => {
    b.addEventListener("click", () => {
      state.liveProcFilter = b.dataset.lfilter;
      document.querySelectorAll("#live-proc-filters .fpill[data-lfilter]").forEach((x) => x.classList.toggle("active", x === b));
      renderLiveWidgets();
    });
  });
  if ($("btn-live-graph-toggle")) {
    $("btn-live-graph-toggle").addEventListener("click", () => {
      state.liveGraphMode = !state.liveGraphMode;
      $("btn-live-graph-toggle").classList.toggle("active", state.liveGraphMode);
      $("live-graph-wrap")?.classList.toggle("hidden", !state.liveGraphMode);
      $("live-procs-box")?.classList.toggle("hidden", state.liveGraphMode);
      if (state.liveGraphMode) renderLiveGraph();
    });
  }
  if ($("live-tail-filter")) $("live-tail-filter").addEventListener("input", renderLiveEventTail);
  if ($("btn-live-tail-pause")) {
    $("btn-live-tail-pause").addEventListener("click", () => {
      state.liveTailPaused = !state.liveTailPaused;
      $("btn-live-tail-pause").textContent = state.liveTailPaused ? "Resume" : "Pause";
    });
  }
  if ($("btn-live-tail-clear")) {
    $("btn-live-tail-clear").addEventListener("click", () => {
      state.liveEvents = [];
      renderLiveEventTail();
    });
  }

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
    clearTimelineScope();
    $("tl-cat").value = "ALL";
    $("tl-pid").value = "";
    $("tl-search").value = "";
    $("tl-data-only").checked = false;
    $("tl-evasion").checked = false;
    $("tl-remote").checked = false;
    $("tl-use-raw").checked = false;
    state.tlOffset = 0;
    loadTimelinePage();
  });
  $("tl-context-clear").addEventListener("click", () => {
    clearTimelineScope();
    state.tlOffset = 0;
    loadTimelinePage();
  });
  $("tl-data-only").addEventListener("change", () => { state.tlOffset = 0; loadTimelinePage(); });
  $("tl-use-raw").addEventListener("change", () => { state.tlOffset = 0; loadTimelinePage(); });
  $("tl-search").addEventListener("keydown", (e) => { if (e.key === "Enter") { state.tlOffset = 0; loadTimelinePage(); } });
  $("tl-prev").addEventListener("click", () => { state.tlOffset = Math.max(0, state.tlOffset - state.tlLimit); loadTimelinePage(); });
  $("tl-next").addEventListener("click", () => { state.tlOffset += state.tlLimit; loadTimelinePage(); });

  $("btn-open-report").addEventListener("click", () => invoke("open_path", { target: `${state.currentSessionDir}\\report.html` }).catch((e) => toast(String(e), true)));
  $("btn-open-raw-jsonl").addEventListener("click", () => {
    const b = state.currentBundle || {};
    const target = b.raw_jsonl_path || b.jsonl_path;
    if (!target) return toast("No JSONL file found in this session.", true);
    invoke("open_path", { target }).catch((e) => toast(String(e), true));
  });
  if ($("btn-replay-nbin")) {
    $("btn-replay-nbin").addEventListener("click", async () => {
      if (!state.currentSessionDir) return;
      try {
        toast("Replaying compressed .nbin archive to *_raw.jsonl...");
        const out = await invoke("replay_nbin_session", { runDir: state.currentSessionDir, filterPids: null });
        const lastLine = out.split("\n").filter(Boolean).pop() || "Replay complete.";
        toast(lastLine);
        await openSession(state.currentSessionDir);
      } catch (e) { toast("Replay .nbin failed: " + e, true); }
    });
  }
  if ($("btn-save-notes")) $("btn-save-notes").addEventListener("click", saveNotes);
  if ($("btn-run-compare")) $("btn-run-compare").addEventListener("click", runSessionCompare);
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

  let liveTailRaf = null;
  await listen("nanga://event", ({ payload: ev }) => {
    if (state.liveTailPaused) return;
    state.liveEvents.push(ev);
    if (state.liveEvents.length > 500) state.liveEvents.splice(0, state.liveEvents.length - 500);
    if (!liveTailRaf) {
      liveTailRaf = setTimeout(() => {
        liveTailRaf = null;
        renderLiveEventTail();
      }, 140);
    }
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
