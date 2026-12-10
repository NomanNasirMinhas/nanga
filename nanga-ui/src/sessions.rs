use crate::win_ops::find_repo_and_bin;
use rusqlite::{params_from_iter, types::Value as SqlVal, Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const NANGA_DATA_ROOT: &str = r"C:\NangaData";

#[derive(Serialize, Clone)]
pub struct SessionListItem {
    pub name: String,
    pub path: String,
    pub modified_epoch: u64,
    pub verdict: String,
    pub risk_score: i64,
    pub total_events: i64,
    pub process_count: i64,
    pub alert_count: i64,
    pub has_db: bool,
    pub has_pcap: bool,
    pub has_report: bool,
}

#[derive(Deserialize)]
pub struct EventQuery {
    pub run_dir: String,
    pub category: Option<String>,
    pub pid: Option<i64>,
    pub excluded_pids: Option<Vec<i64>>,
    pub search: Option<String>,
    pub evasion_only: bool,
    pub remote_only: bool,
    pub limit: i64,
    pub offset: i64,
}

#[derive(Serialize)]
pub struct EventPage {
    pub total: i64,
    pub rows: Vec<Value>,
}

#[derive(Serialize)]
pub struct SqlResult {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<Value>>,
    pub truncated: bool,
}

#[derive(Serialize)]
pub struct DumpPreview {
    pub filename: String,
    pub total_size: u64,
    pub hex_lines: Vec<String>,
    pub strings: Vec<String>,
}

fn read_json_file(p: &Path) -> Option<Value> {
    let txt = fs::read_to_string(p).ok()?;
    serde_json::from_str(&txt).ok()
}

pub fn list_sessions() -> Vec<SessionListItem> {
    let root = Path::new(NANGA_DATA_ROOT);
    let mut items = Vec::new();
    let entries = match fs::read_dir(root) {
        Ok(e) => e,
        Err(_) => return items,
    };

    for ent in entries.flatten() {
        let p = ent.path();
        if !p.is_dir() {
            continue;
        }
        let name = ent.file_name().to_string_lossy().to_string();
        if name.starts_with('.') {
            continue;
        }
        let modified_epoch = ent
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let sum = read_json_file(&p.join("summary.json"));
        let verdict = sum
            .as_ref()
            .and_then(|v| v.get("verdict"))
            .and_then(|v| v.as_str())
            .unwrap_or("UNANALYZED")
            .to_string();
        let risk_score = sum
            .as_ref()
            .and_then(|v| v.get("risk_score"))
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        let total_events = sum
            .as_ref()
            .and_then(|v| v.get("total_events").or_else(|| v.pointer("/stats/total_events")))
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        let process_count = sum
            .as_ref()
            .and_then(|v| v.get("process_count").or_else(|| v.pointer("/stats/processes")))
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        let alert_count = sum
            .as_ref()
            .and_then(|v| v.get("alert_count").or_else(|| v.pointer("/stats/alerts")))
            .and_then(|v| v.as_i64())
            .unwrap_or(0);

        items.push(SessionListItem {
            name,
            path: p.to_string_lossy().to_string(),
            modified_epoch,
            verdict,
            risk_score,
            total_events,
            process_count,
            alert_count,
            has_db: p.join("session.db").is_file(),
            has_pcap: p.join("capture.pcapng").is_file(),
            has_report: p.join("report.html").is_file(),
        });
    }

    items.sort_by(|a, b| b.modified_epoch.cmp(&a.modified_epoch));
    items
}

pub fn load_session_bundle(run_dir: &str) -> Result<Value, String> {
    let dir = Path::new(run_dir);
    if !dir.is_dir() {
        return Err(format!("Session directory does not exist: {}", run_dir));
    }

    let summary = read_json_file(&dir.join("summary.json")).unwrap_or(Value::Null);
    let processes = read_json_file(&dir.join("processes.json")).unwrap_or_else(|| json!([]));
    let iocs = read_json_file(&dir.join("iocs.json")).unwrap_or(Value::Null);
    let http_streams = read_json_file(&dir.join("http_streams.json")).unwrap_or_else(|| json!([]));

    let mut alerts = Vec::new();
    if let Ok(txt) = fs::read_to_string(dir.join("alerts.jsonl")) {
        for line in txt.lines() {
            if let Ok(v) = serde_json::from_str::<Value>(line) {
                alerts.push(v);
            }
        }
    }

    let mut dumps = Vec::new();
    if let Some(arr) = summary
        .pointer("/artifact_diff/dumped_artifacts")
        .or_else(|| summary.get("dumped_artifacts"))
        .and_then(|v| v.as_array())
    {
        dumps = arr.clone();
    } else if let Ok(rd) = fs::read_dir(dir) {
        for e in rd.flatten() {
            let fnm = e.file_name().to_string_lossy().to_string();
            let kind = if fnm.starts_with("writevm_") {
                "WRITEVM"
            } else if fnm.starts_with("unpacked_") {
                "UNPACKED"
            } else if fnm.starts_with("deleted_") {
                "DELETED_FILE"
            } else {
                continue;
            };
            let sz = e.metadata().map(|m| m.len()).unwrap_or(0);
            dumps.push(json!({"filename": fnm, "kind": kind, "size": sz}));
        }
    }

    let process_graph = build_process_graph(run_dir, &processes, &alerts);

    Ok(json!({
        "run_dir": run_dir,
        "summary": summary,
        "processes": processes,
        "process_graph": process_graph,
        "iocs": iocs,
        "http_streams": http_streams,
        "alerts": alerts,
        "dumps": dumps,
        "has_db": dir.join("session.db").is_file(),
        "has_pcap": dir.join("capture.pcapng").is_file(),
        "has_report": dir.join("report.html").is_file(),
        "has_stix": dir.join("iocs_stix.json").is_file(),
    }))
}

fn is_injection_event(ev: &str) -> bool {
    matches!(
        ev,
        "NtWriteVirtualMemory"
            | "NtCreateThreadEx"
            | "NtQueueApcThread"
            | "NtSetContextThread"
            | "NtMapViewOfSection"
            | "NtAllocateVirtualMemory"
            | "NtProtectVirtualMemory"
            | "NtUnmapViewOfSection"
    )
}

fn parse_root_pid_from_dir(run_dir: &str) -> Option<i64> {
    let base = Path::new(run_dir).file_name()?.to_str()?;
    let prefix = base.split('-').next()?;
    let pid: i64 = prefix.parse().ok()?;
    if pid > 4 { Some(pid) } else { None }
}

fn build_process_graph(run_dir: &str, processes_json: &Value, alerts: &[Value]) -> Value {
    struct NodeAcc {
        pid: i64,
        ppid: i64,
        real_creator_pid: i64,
        ppid_spoofed: bool,
        is_wow64: bool,
        image: String,
        full_path: String,
        cmdline: String,
        sha256: String,
        signed_status: String,
        signer: String,
        integrity: String,
        privileges: Vec<String>,
        event_count: i64,
        alert_count: i64,
        exited: bool,
        has_spawned_children: bool,
    }

    let mut nodes: BTreeMap<i64, NodeAcc> = BTreeMap::new();
    let ensure_node = |map: &mut BTreeMap<i64, NodeAcc>, pid: i64, image: &str| {
        let entry = map.entry(pid).or_insert_with(|| NodeAcc {
            pid,
            ppid: 0,
            real_creator_pid: 0,
            ppid_spoofed: false,
            is_wow64: false,
            image: String::new(),
            full_path: String::new(),
            cmdline: String::new(),
            sha256: String::new(),
            signed_status: "UNKNOWN".into(),
            signer: String::new(),
            integrity: "Unknown".into(),
            privileges: Vec::new(),
            event_count: 0,
            alert_count: 0,
            exited: false,
            has_spawned_children: false,
        });
        if entry.image.is_empty() && !image.is_empty() {
            entry.image = image.to_string();
        }
    };

    // 1. Seed from processes.json
    if let Some(arr) = processes_json.as_array() {
        for p in arr {
            let pid = p.get("pid").and_then(|v| v.as_i64()).unwrap_or(0);
            if pid <= 0 {
                continue;
            }
            let image = p.get("image").and_then(|v| v.as_str()).unwrap_or("");
            ensure_node(&mut nodes, pid, image);
            if let Some(n) = nodes.get_mut(&pid) {
                n.ppid = p.get("ppid").and_then(|v| v.as_i64()).unwrap_or(n.ppid);
                n.real_creator_pid = p.get("real_creator_pid").and_then(|v| v.as_i64()).unwrap_or(n.real_creator_pid);
                n.ppid_spoofed = p.get("ppid_spoofed").and_then(|v| v.as_bool()).unwrap_or(n.ppid_spoofed);
                n.is_wow64 = p.get("is_wow64").and_then(|v| v.as_bool()).unwrap_or(n.is_wow64);
                if let Some(s) = p.get("full_path").and_then(|v| v.as_str()) { if !s.is_empty() { n.full_path = s.into(); } }
                if let Some(s) = p.get("cmdline").and_then(|v| v.as_str()) { if !s.is_empty() { n.cmdline = s.into(); } }
                if let Some(s) = p.get("sha256").and_then(|v| v.as_str()) { if !s.is_empty() { n.sha256 = s.into(); } }
                if let Some(s) = p.get("signed_status").and_then(|v| v.as_str()) { if !s.is_empty() { n.signed_status = s.into(); } }
                if let Some(s) = p.get("signer").and_then(|v| v.as_str()) { if !s.is_empty() { n.signer = s.into(); } }
                if let Some(s) = p.get("integrity").and_then(|v| v.as_str()) { if !s.is_empty() { n.integrity = s.into(); } }
                if let Some(privs) = p.get("privileges").and_then(|v| v.as_array()) {
                    n.privileges = privs.iter().filter_map(|v| v.as_str().map(|s| s.to_string())).collect();
                }
            }
        }
    }

    // Count alerts per PID
    for a in alerts {
        if let Some(pid) = a.get("pid").and_then(|v| v.as_i64()) {
            if pid > 0 {
                let img = a.get("image").and_then(|v| v.as_str()).unwrap_or("");
                ensure_node(&mut nodes, pid, img);
                if let Some(n) = nodes.get_mut(&pid) {
                    n.alert_count += 1;
                }
            }
        }
    }

    // (src, dst, kind) -> (apis set, count)
    let mut rel_edges: BTreeMap<(i64, i64, String), (BTreeSet<String>, i64)> = BTreeMap::new();
    let mut spawn_edges: BTreeSet<(i64, i64)> = BTreeSet::new();

    // 2. Enrich from session.db (processes table + events table)
    if let Ok(conn) = open_readonly_db(run_dir) {
        if let Ok(mut stmt) = conn.prepare(
            "SELECT pid, ppid, real_creator_pid, ppid_spoofed, is_wow64, image, full_path, cmdline, sha256, signed_status, signer, integrity, privileges, event_count FROM processes",
        ) {
            if let Ok(rows) = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1).unwrap_or(0),
                    r.get::<_, i64>(2).unwrap_or(0),
                    r.get::<_, i64>(3).unwrap_or(0) != 0,
                    r.get::<_, i64>(4).unwrap_or(0) != 0,
                    r.get::<_, String>(5).unwrap_or_default(),
                    r.get::<_, String>(6).unwrap_or_default(),
                    r.get::<_, String>(7).unwrap_or_default(),
                    r.get::<_, String>(8).unwrap_or_default(),
                    r.get::<_, String>(9).unwrap_or_default(),
                    r.get::<_, String>(10).unwrap_or_default(),
                    r.get::<_, String>(11).unwrap_or_default(),
                    r.get::<_, String>(12).unwrap_or_default(),
                    r.get::<_, i64>(13).unwrap_or(0),
                ))
            }) {
                for row in rows.flatten() {
                    let (pid, ppid, real_cpid, spoofed, wow, img, fp, cmd, sha, sig, signer, integ, privs, evc) = row;
                    if pid <= 0 { continue; }
                    ensure_node(&mut nodes, pid, &img);
                    if let Some(n) = nodes.get_mut(&pid) {
                        if n.ppid == 0 && ppid > 0 { n.ppid = ppid; }
                        if n.real_creator_pid == 0 && real_cpid > 0 { n.real_creator_pid = real_cpid; }
                        n.ppid_spoofed = n.ppid_spoofed || spoofed;
                        n.is_wow64 = n.is_wow64 || wow;
                        if n.full_path.is_empty() && !fp.is_empty() { n.full_path = fp; }
                        if n.cmdline.is_empty() && !cmd.is_empty() { n.cmdline = cmd; }
                        if n.sha256.is_empty() && !sha.is_empty() { n.sha256 = sha; }
                        if (n.signed_status.is_empty() || n.signed_status == "UNKNOWN") && !sig.is_empty() { n.signed_status = sig; }
                        if n.signer.is_empty() && !signer.is_empty() { n.signer = signer; }
                        if (n.integrity.is_empty() || n.integrity == "Unknown") && !integ.is_empty() { n.integrity = integ; }
                        if n.privileges.is_empty() && !privs.is_empty() {
                            n.privileges = privs.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
                        }
                        if evc > n.event_count { n.event_count = evc; }
                    }
                }
            }
        }

        // Event counts & image names from events table
        if let Ok(mut stmt) = conn.prepare(
            "SELECT pid, MAX(ppid), MAX(image), COUNT(*) FROM events WHERE pid > 0 GROUP BY pid",
        ) {
            if let Ok(rows) = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1).unwrap_or(0),
                    r.get::<_, String>(2).unwrap_or_default(),
                    r.get::<_, i64>(3).unwrap_or(0),
                ))
            }) {
                for (pid, ppid, img, cnt) in rows.flatten() {
                    ensure_node(&mut nodes, pid, &img);
                    if let Some(n) = nodes.get_mut(&pid) {
                        if n.ppid == 0 && ppid > 0 { n.ppid = ppid; }
                        if cnt > n.event_count { n.event_count = cnt; }
                    }
                }
            }
        }

        // ProcessExit detection
        if let Ok(mut stmt) = conn.prepare(
            "SELECT DISTINCT pid, target_pid FROM events WHERE event IN ('ProcessExit','ProcessTerminate') OR ssn = 2185",
        ) {
            if let Ok(rows) = stmt.query_map([], |r| Ok((r.get::<_, i64>(0).unwrap_or(0), r.get::<_, i64>(1).unwrap_or(0)))) {
                for (p1, p2) in rows.flatten() {
                    for p in [p1, p2] {
                        if p > 0 {
                            if let Some(n) = nodes.get_mut(&p) {
                                n.exited = true;
                            }
                        }
                    }
                }
            }
        }

        // ProcessCreate edges (explicit parent -> child)
        if let Ok(mut stmt) = conn.prepare(
            "SELECT pid, target_pid, MAX(image), MAX(target_image) FROM events WHERE (event = 'ProcessCreate' OR ssn = 2184) AND target_pid > 0 GROUP BY pid, target_pid",
        ) {
            if let Ok(rows) = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0).unwrap_or(0),
                    r.get::<_, i64>(1).unwrap_or(0),
                    r.get::<_, String>(2).unwrap_or_default(),
                    r.get::<_, String>(3).unwrap_or_default(),
                ))
            }) {
                for (parent, child, pimg, cimg) in rows.flatten() {
                    if parent > 0 { ensure_node(&mut nodes, parent, &pimg); }
                    if child > 0 {
                        ensure_node(&mut nodes, child, &cimg);
                        if let Some(n) = nodes.get_mut(&child) {
                            if n.ppid == 0 && parent > 0 { n.ppid = parent; }
                        }
                    }
                    if parent > 0 && child > 0 && parent != child {
                        spawn_edges.insert((parent, child));
                    }
                }
            }
        }

        // Cross-process injection & interaction edges
        if let Ok(mut stmt) = conn.prepare(
            "SELECT pid, target_pid, event, MAX(image), MAX(target_image), COUNT(*) \
             FROM events \
             WHERE pid > 0 AND target_pid > 0 AND pid != target_pid \
               AND event NOT IN ('ProcessCreate','ProcessExit','ThreadCreate') \
             GROUP BY pid, target_pid, event",
        ) {
            if let Ok(rows) = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0).unwrap_or(0),
                    r.get::<_, i64>(1).unwrap_or(0),
                    r.get::<_, String>(2).unwrap_or_default(),
                    r.get::<_, String>(3).unwrap_or_default(),
                    r.get::<_, String>(4).unwrap_or_default(),
                    r.get::<_, i64>(5).unwrap_or(1),
                ))
            }) {
                for (src, dst, ev, simg, dimg, cnt) in rows.flatten() {
                    ensure_node(&mut nodes, src, &simg);
                    ensure_node(&mut nodes, dst, &dimg);
                    let kind = if is_injection_event(&ev) { "injected" } else { "interacted" };
                    let entry = rel_edges
                        .entry((src, dst, kind.to_string()))
                        .or_insert_with(|| (BTreeSet::new(), 0));
                    entry.0.insert(ev);
                    entry.1 += cnt;
                }
            }
        }
    }

    // Add parent-child edges from node.ppid whenever both parent & child exist in nodes
    let all_pids: HashSet<i64> = nodes.keys().copied().collect();
    for n in nodes.values() {
        let parent = if n.ppid_spoofed && n.real_creator_pid > 0 && all_pids.contains(&n.real_creator_pid) {
            n.real_creator_pid
        } else {
            n.ppid
        };
        if parent > 0 && parent != n.pid && all_pids.contains(&parent) {
            spawn_edges.insert((parent, n.pid));
        }
    }
    for &(parent, _) in &spawn_edges {
        if let Some(pn) = nodes.get_mut(&parent) {
            pn.has_spawned_children = true;
        }
    }

    // Identify root PID (from directory name, else highest-activity top-level node)
    let dir_root = parse_root_pid_from_dir(run_dir).filter(|p| all_pids.contains(p));
    let children_set: HashSet<i64> = spawn_edges.iter().map(|&(_, c)| c).collect();
    let root_pid = dir_root.or_else(|| {
        nodes
            .values()
            .filter(|n| !children_set.contains(&n.pid))
            .max_by_key(|n| (n.has_spawned_children as i64 * 1_000_000) + n.event_count)
            .map(|n| n.pid)
    }).unwrap_or(0);

    // Compute descendants of root via BFS along spawn_edges
    let mut child_adj: HashMap<i64, Vec<i64>> = HashMap::new();
    for &(p, c) in &spawn_edges {
        child_adj.entry(p).or_default().push(c);
    }
    let mut tree_descendants: HashSet<i64> = HashSet::new();
    if root_pid > 0 {
        let mut queue = std::collections::VecDeque::new();
        queue.push_back(root_pid);
        while let Some(cur) = queue.pop_front() {
            if let Some(kids) = child_adj.get(&cur) {
                for &k in kids {
                    if tree_descendants.insert(k) {
                        queue.push_back(k);
                    }
                }
            }
        }
    }

    let injected_targets: HashSet<i64> = rel_edges
        .keys()
        .filter(|(_, _, k)| k == "injected")
        .map(|(_, d, _)| *d)
        .collect();
    let interacted_targets: HashSet<i64> = rel_edges
        .keys()
        .filter(|(_, _, k)| k == "interacted")
        .map(|(_, d, _)| *d)
        .collect();

    let mut out_nodes = Vec::with_capacity(nodes.len());
    for n in nodes.values() {
        let mut roles: Vec<&str> = Vec::new();
        if n.pid == root_pid {
            roles.push("root");
        } else if tree_descendants.contains(&n.pid) || children_set.contains(&n.pid) {
            roles.push("child");
        }
        if injected_targets.contains(&n.pid) {
            roles.push("injected");
        }
        if interacted_targets.contains(&n.pid) {
            roles.push("interacted");
        }
        if roles.is_empty() {
            roles.push("other");
        }
        let primary_role = if n.pid == root_pid {
            "root"
        } else if injected_targets.contains(&n.pid) && !tree_descendants.contains(&n.pid) {
            "injected"
        } else if tree_descendants.contains(&n.pid) || children_set.contains(&n.pid) {
            "child"
        } else if interacted_targets.contains(&n.pid) {
            "interacted"
        } else {
            "other"
        };

        out_nodes.push(json!({
            "pid": n.pid,
            "ppid": n.ppid,
            "real_creator_pid": n.real_creator_pid,
            "ppid_spoofed": n.ppid_spoofed,
            "is_wow64": n.is_wow64,
            "image": if n.image.is_empty() { format!("pid_{}", n.pid) } else { n.image.clone() },
            "full_path": n.full_path,
            "cmdline": n.cmdline,
            "sha256": n.sha256,
            "signed_status": n.signed_status,
            "signer": n.signer,
            "integrity": n.integrity,
            "privileges": n.privileges,
            "event_count": n.event_count,
            "alert_count": n.alert_count,
            "exited": n.exited,
            "role": primary_role,
            "roles": roles,
        }));
    }

    let mut out_edges = Vec::new();
    for &(src, dst) in &spawn_edges {
        let spoofed = nodes.get(&dst).map(|n| n.ppid_spoofed).unwrap_or(false);
        out_edges.push(json!({
            "src": src,
            "dst": dst,
            "kind": "child",
            "apis": ["ProcessCreate"],
            "count": 1,
            "spoofed": spoofed,
        }));
    }
    for ((src, dst, kind), (apis, count)) in rel_edges {
        let api_list: Vec<String> = apis.into_iter().collect();
        out_edges.push(json!({
            "src": src,
            "dst": dst,
            "kind": kind,
            "apis": api_list,
            "count": count,
            "spoofed": false,
        }));
    }

    json!({
        "root_pid": root_pid,
        "nodes": out_nodes,
        "edges": out_edges,
    })
}

fn open_readonly_db(run_dir: &str) -> Result<Connection, String> {
    let db = Path::new(run_dir).join("session.db");
    if !db.is_file() {
        return Err("session.db not found. Click 'Re-Analyze' to index this session.".into());
    }
    Connection::open_with_flags(&db, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|e| format!("Failed to open session.db: {}", e))
}

pub fn query_events(q: EventQuery) -> Result<EventPage, String> {
    let conn = open_readonly_db(&q.run_dir)?;
    let mut clauses: Vec<String> = Vec::new();
    let mut vals: Vec<SqlVal> = Vec::new();

    if let Some(ref cat) = q.category {
        let c = cat.trim();
        if !c.is_empty() && c != "ALL" {
            clauses.push("category = ?".into());
            vals.push(SqlVal::Text(c.to_string()));
        }
    }
    if let Some(pid) = q.pid {
        if pid > 0 {
            clauses.push("(pid = ? OR target_pid = ?)".into());
            vals.push(SqlVal::Integer(pid));
            vals.push(SqlVal::Integer(pid));
        }
    }
    if let Some(ref ex_pids) = q.excluded_pids {
        let clean: Vec<i64> = ex_pids.iter().copied().filter(|&p| p > 0).collect();
        if !clean.is_empty() {
            let ph = vec!["?"; clean.len()].join(",");
            clauses.push(format!("pid NOT IN ({})", ph));
            for p in clean {
                vals.push(SqlVal::Integer(p));
            }
        }
    }
    if q.evasion_only {
        clauses.push("(direct_syscall=1 OR indirect_syscall=1 OR unbacked_caller=1 OR ppid_spoofed=1)".into());
    }
    if q.remote_only {
        clauses.push("scope = 'remote'".into());
    }
    if let Some(ref s) = q.search {
        let s = s.trim();
        if !s.is_empty() {
            let pat = format!("%{}%", s);
            clauses.push("(event LIKE ? OR image LIKE ? OR target_image LIKE ? OR payload LIKE ? OR params_json LIKE ?)".into());
            for _ in 0..5 {
                vals.push(SqlVal::Text(pat.clone()));
            }
        }
    }

    let where_sql = if clauses.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", clauses.join(" AND "))
    };

    let count_sql = format!("SELECT COUNT(*) FROM events {}", where_sql);
    let total: i64 = conn
        .query_row(&count_sql, params_from_iter(vals.iter()), |r| r.get(0))
        .map_err(|e| format!("Count query failed: {}", e))?;

    let lim = q.limit.clamp(1, 500);
    let off = q.offset.max(0);
    let mut page_vals = vals;
    page_vals.push(SqlVal::Integer(lim));
    page_vals.push(SqlVal::Integer(off));

    let sel_sql = format!(
        "SELECT line_no, timestamp, pid, ppid, target_pid, image, target_image, category, event, ssn, scope, \
         direct_syscall, indirect_syscall, unbacked_caller, driver_origin, ppid_spoofed, user_rip, payload, params_json, status_name \
         FROM events {} ORDER BY line_no ASC LIMIT ? OFFSET ?",
        where_sql
    );

    let mut stmt = conn.prepare(&sel_sql).map_err(|e| format!("Prepare failed: {}", e))?;
    let iter = stmt
        .query_map(params_from_iter(page_vals.iter()), |r| {
            Ok(json!({
                "line_no": r.get::<_, i64>(0)?,
                "timestamp": r.get::<_, i64>(1)?,
                "pid": r.get::<_, i64>(2)?,
                "ppid": r.get::<_, i64>(3)?,
                "target_pid": r.get::<_, i64>(4)?,
                "image": r.get::<_, String>(5)?,
                "target_image": r.get::<_, String>(6)?,
                "category": r.get::<_, String>(7)?,
                "event": r.get::<_, String>(8)?,
                "ssn": r.get::<_, i64>(9)?,
                "scope": r.get::<_, String>(10)?,
                "direct_syscall": r.get::<_, i64>(11)? != 0,
                "indirect_syscall": r.get::<_, i64>(12)? != 0,
                "unbacked_caller": r.get::<_, i64>(13)? != 0,
                "driver_origin": r.get::<_, i64>(14)? != 0,
                "ppid_spoofed": r.get::<_, i64>(15)? != 0,
                "user_rip": r.get::<_, String>(16)?,
                "payload": r.get::<_, String>(17)?,
                "params_json": r.get::<_, String>(18)?,
                "status_name": r.get::<_, String>(19)?,
            }))
        })
        .map_err(|e| format!("Query failed: {}", e))?;

    let mut rows = Vec::new();
    for item in iter.flatten() {
        rows.push(item);
    }
    Ok(EventPage { total, rows })
}

pub fn run_custom_sql(run_dir: &str, sql: &str) -> Result<SqlResult, String> {
    let conn = open_readonly_db(run_dir)?;
    let mut stmt = conn.prepare(sql).map_err(|e| format!("SQL error: {}", e))?;
    let columns: Vec<String> = stmt.column_names().iter().map(|s| s.to_string()).collect();
    let col_count = columns.len();

    let mut raw_rows = stmt.query([]).map_err(|e| format!("Query error: {}", e))?;
    let mut rows = Vec::new();
    let mut truncated = false;
    while let Some(r) = raw_rows.next().map_err(|e| format!("Row error: {}", e))? {
        if rows.len() >= 1000 {
            truncated = true;
            break;
        }
        let mut row = Vec::with_capacity(col_count);
        for i in 0..col_count {
            let v = r.get_ref(i).map_err(|e| format!("Col error: {}", e))?;
            let jv = match v {
                rusqlite::types::ValueRef::Null => Value::Null,
                rusqlite::types::ValueRef::Integer(n) => json!(n),
                rusqlite::types::ValueRef::Real(f) => json!(f),
                rusqlite::types::ValueRef::Text(t) => json!(String::from_utf8_lossy(t)),
                rusqlite::types::ValueRef::Blob(b) => json!(format!("<blob {} bytes>", b.len())),
            };
            row.push(jv);
        }
        rows.push(row);
    }

    Ok(SqlResult {
        columns,
        rows,
        truncated,
    })
}

pub fn read_dump_preview(run_dir: &str, filename: &str, max_bytes: usize) -> Result<DumpPreview, String> {
    // Prevent directory traversal
    if filename.contains("..") || filename.contains('\\') || filename.contains('/') {
        return Err("Invalid dump filename.".into());
    }
    let path = Path::new(run_dir).join(filename);
    let data = fs::read(&path).map_err(|e| format!("Cannot read dump: {}", e))?;
    let total_size = data.len() as u64;
    let view_len = data.len().min(max_bytes.clamp(256, 16384));

    let mut hex_lines = Vec::new();
    for (idx, chunk) in data[..view_len].chunks(16).enumerate() {
        let mut hex = String::with_capacity(48);
        let mut asc = String::with_capacity(16);
        for &b in chunk {
            hex.push_str(&format!("{:02X} ", b));
            asc.push(if (0x20..0x7F).contains(&b) { b as char } else { '.' });
        }
        hex_lines.push(format!("{:08X}  {:<48}  {}", idx * 16, hex, asc));
    }

    // Extract printable ASCII strings >= 5 chars (cap 250 strings)
    let mut strings = Vec::new();
    let mut cur = String::new();
    for &b in data.iter().take(262_144) {
        if (0x20..0x7F).contains(&b) {
            cur.push(b as char);
        } else {
            if cur.len() >= 5 {
                strings.push(cur.clone());
                if strings.len() >= 250 {
                    break;
                }
            }
            cur.clear();
        }
    }
    if cur.len() >= 5 && strings.len() < 250 {
        strings.push(cur);
    }

    Ok(DumpPreview {
        filename: filename.to_string(),
        total_size,
        hex_lines,
        strings,
    })
}

pub fn reanalyze_session(run_dir: &str) -> Result<String, String> {
    let script = find_repo_and_bin("nanga_analyze.py")
        .ok_or_else(|| "nanga_analyze.py not found.".to_string())?;
    let out = Command::new("python")
        .args([&script.to_string_lossy(), run_dir])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("Failed to invoke python: {}", e))?;
    let text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    if out.status.success() {
        Ok(text.trim().to_string())
    } else {
        Err(text.trim().to_string())
    }
}

pub fn delete_session(run_dir: &str) -> Result<(), String> {
    let canon_root = PathBuf::from(NANGA_DATA_ROOT)
        .canonicalize()
        .map_err(|e| format!("Invalid NangaData root: {}", e))?;
    let canon_target = PathBuf::from(run_dir)
        .canonicalize()
        .map_err(|e| format!("Invalid session path: {}", e))?;
    if !canon_target.starts_with(&canon_root) || canon_target == canon_root {
        return Err("Refusing to delete path outside C:\\NangaData.".into());
    }
    fs::remove_dir_all(&canon_target).map_err(|e| format!("Delete failed: {}", e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::win_ops;

    #[test]
    fn test_live_win_ops_enumeration() {
        let h = win_ops::get_system_health();
        assert!(h.free_disk_gb > 0.0);
        let procs = win_ops::list_processes();
        assert!(!procs.is_empty(), "Expected non-empty process list");
        let drvs = win_ops::list_drivers();
        assert!(!drvs.is_empty(), "Expected non-empty loaded kernel driver list");
    }

    #[test]
    fn test_dump_traversal_blocked() {
        let err = read_dump_preview(r"C:\NangaData", r"..\Windows\win.ini", 256);
        assert!(err.is_err());
    }

    #[test]
    fn test_sqlite_queries_and_dump_preview_on_synth_run() {
        let synth = r"C:\Users\Hacker\.gemini\antigravity\brain\8a96480c-c6fa-4d79-a7e5-fe0a3c1e905c\scratch\synth_run";
        if !Path::new(synth).join("session.db").is_file() {
            return;
        }
        let bundle = load_session_bundle(synth).expect("load_session_bundle failed");
        assert_eq!(bundle["summary"]["verdict"], "MALICIOUS");
        assert_eq!(bundle["has_db"], true);

        let all_page = query_events(EventQuery {
            run_dir: synth.to_string(),
            category: Some("ALL".into()),
            pid: None,
            excluded_pids: None,
            search: None,
            evasion_only: false,
            remote_only: false,
            limit: 50,
            offset: 0,
        })
        .expect("query_events failed");
        assert_eq!(all_page.total, 16);
        assert_eq!(all_page.rows.len(), 16);

        let ev_page = query_events(EventQuery {
            run_dir: synth.to_string(),
            category: None,
            pid: None,
            excluded_pids: None,
            search: None,
            evasion_only: true,
            remote_only: false,
            limit: 50,
            offset: 0,
        })
        .expect("evasion query failed");
        assert_eq!(ev_page.total, 2);

        let sql_res = run_custom_sql(synth, "SELECT * FROM v_unsigned_processes")
            .expect("custom sql failed");
        assert_eq!(sql_res.rows.len(), 1);

        let dump = read_dump_preview(synth, "writevm_3000_to_4000_0001.bin", 1024)
            .expect("dump preview failed");
        assert!(dump.hex_lines[0].contains("4D 5A"));
        assert!(dump.strings.iter().any(|s| s.contains("evil-c2.example")));
    }
}
