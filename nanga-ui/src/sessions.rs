use crate::win_ops::find_repo_and_bin;
use rusqlite::{params_from_iter, types::Value as SqlVal, Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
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
    #[serde(default)]
    pub pair_src_pid: Option<i64>,
    #[serde(default)]
    pub pair_dst_pid: Option<i64>,
    #[serde(default)]
    pub resource_target: Option<String>,
    #[serde(default)]
    pub event_name: Option<String>,
    pub excluded_pids: Option<Vec<i64>>,
    pub search: Option<String>,
    #[serde(default)]
    pub evasion_only: bool,
    #[serde(default)]
    pub remote_only: bool,
    #[serde(default)]
    pub data_only: bool,
    #[serde(default)]
    pub use_raw: bool,
    #[serde(default)]
    pub ts_min: Option<i64>,
    #[serde(default)]
    pub ts_max: Option<i64>,
    pub limit: i64,
    pub offset: i64,
}

#[derive(Serialize)]
pub struct EventPage {
    pub total: i64,
    pub rows: Vec<Value>,
    pub source: String,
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
    let jsonl_paths = find_session_jsonls(run_dir);
    let raw_jsonl_paths = find_raw_jsonls(run_dir);
    let jsonl_files: Vec<String> = jsonl_paths
        .iter()
        .filter_map(|p| p.file_name().map(|n| n.to_string_lossy().to_string()))
        .collect();
    let jsonl_path = jsonl_paths
        .first()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_default();
    let raw_jsonl_path = raw_jsonl_paths
        .first()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_default();

    let has_nbin = fs::read_dir(dir)
        .ok()
        .map(|rd| {
            rd.flatten().any(|e| {
                e.file_name()
                    .to_string_lossy()
                    .to_ascii_lowercase()
                    .ends_with(".nbin")
            })
        })
        .unwrap_or(false);

    let notes = load_session_notes(run_dir).unwrap_or_else(|_| json!({"session_note": "", "bookmarks": []}));

    Ok(json!({
        "run_dir": run_dir,
        "summary": summary,
        "processes": processes,
        "process_graph": process_graph,
        "iocs": iocs,
        "http_streams": http_streams,
        "alerts": alerts,
        "dumps": dumps,
        "notes": notes,
        "jsonl_files": jsonl_files,
        "jsonl_path": jsonl_path,
        "raw_jsonl_path": raw_jsonl_path,
        "has_raw_jsonl": !raw_jsonl_path.is_empty(),
        "has_nbin": has_nbin,
        "has_db": dir.join("session.db").is_file(),
        "has_pcap": dir.join("capture.pcapng").is_file(),
        "has_report": dir.join("report.html").is_file(),
        "has_stix": dir.join("iocs_stix.json").is_file(),
    }))
}

fn find_session_jsonls(run_dir: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(rd) = fs::read_dir(run_dir) {
        for ent in rd.flatten() {
            let p = ent.path();
            if !p.is_file() {
                continue;
            }
            let name = ent.file_name().to_string_lossy().to_string();
            if name.ends_with(".jsonl") && name != "alerts.jsonl" && !name.ends_with("_raw.jsonl") {
                out.push(p);
            }
        }
    }
    out.sort();
    out
}

fn find_raw_jsonls(run_dir: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(rd) = fs::read_dir(run_dir) {
        for ent in rd.flatten() {
            let p = ent.path();
            if !p.is_file() {
                continue;
            }
            let name = ent.file_name().to_string_lossy().to_string();
            if name.ends_with("_raw.jsonl") {
                out.push(p);
            }
        }
    }
    out.sort();
    out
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

fn is_spawn_event(ev: &str) -> bool {
    matches!(ev, "ProcessCreate" | "NtCreateUserProcess" | "NtCreateProcessEx")
}

fn decode_hex_bytes(hex: &str) -> Option<Vec<u8>> {
    let h = hex.trim();
    if h.is_empty() || h.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(h.len() / 2);
    let bytes = h.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let hi = (bytes[i] as char).to_digit(16)?;
        let lo = (bytes[i + 1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Some(out)
}

fn decode_payload_hex_preview(hex: &str) -> String {
    if hex.is_empty() {
        return String::new();
    }
    let raw = match decode_hex_bytes(hex) {
        Some(b) if !b.is_empty() => b,
        _ => return hex.chars().take(256).collect(),
    };
    if raw.len() >= 2 && raw[0] == b'M' && raw[1] == b'Z' {
        return format!("[PE/MZ Executable, {} B]", raw.len());
    }
    // UTF-16LE heuristic
    if raw.len() >= 4 && raw.len() % 2 == 0 {
        let sample_len = raw.len().min(128);
        let pairs = sample_len / 2;
        let nul_odd = (1..sample_len).step_by(2).filter(|&i| raw[i] == 0).count();
        let asc_even = (0..sample_len)
            .step_by(2)
            .filter(|&i| (0x20..0x7F).contains(&raw[i]) || matches!(raw[i], b'\t' | b'\r' | b'\n'))
            .count();
        if pairs >= 2 && nul_odd * 10 >= pairs * 7 && asc_even * 10 >= pairs * 6 {
            let u16s: Vec<u16> = raw
                .chunks_exact(2)
                .take(512)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            let s = String::from_utf16_lossy(&u16s)
                .trim_end_matches('\0')
                .replace('\0', " ");
            if !s.trim().is_empty() {
                return s;
            }
        }
    }
    let sample = &raw[..raw.len().min(1024)];
    let printable = sample
        .iter()
        .filter(|&&b| (0x20..0x7F).contains(&b) || matches!(b, b'\t' | b'\r' | b'\n'))
        .count();
    if !sample.is_empty() && printable * 4 >= sample.len() * 3 {
        return String::from_utf8_lossy(sample).to_string();
    }
    let preview: String = hex.chars().take(96).collect();
    format!(
        "[Binary {} B] hex:{}{}",
        raw.len(),
        preview,
        if hex.len() > 96 { "..." } else { "" }
    )
}

fn short_resource_label(kind: &str, full: &str) -> String {
    if kind == "file" {
        let parts: Vec<&str> = full.trim_end_matches(['\\', '/']).split(['\\', '/']).collect();
        if parts.len() >= 2 {
            return format!("{}\\{}", parts[parts.len() - 2], parts[parts.len() - 1]);
        }
        return parts.last().copied().unwrap_or(full).to_string();
    }
    if kind == "registry" {
        let parts: Vec<&str> = full.trim_end_matches('\\').split('\\').collect();
        if parts.len() >= 3 {
            return parts[parts.len() - 3..].join("\\");
        }
    }
    full.to_string()
}

fn json_i64(v: Option<&Value>) -> i64 {
    match v {
        Some(Value::Number(n)) => n.as_i64().or_else(|| n.as_u64().map(|u| u as i64)).unwrap_or(0),
        Some(Value::String(s)) => {
            let t = s.trim();
            if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
                i64::from_str_radix(hex, 16).unwrap_or(0)
            } else {
                t.parse::<i64>().unwrap_or(0)
            }
        }
        _ => 0,
    }
}

fn json_str(v: Option<&Value>) -> String {
    match v {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Bool(b)) => b.to_string(),
        _ => String::new(),
    }
}

fn normalize_jsonl_record(line_no: i64, raw_line: &str) -> Option<Value> {
    let rec: Value = serde_json::from_str(raw_line).ok()?;
    let cat = {
        let s = json_str(rec.get("category"));
        if s.is_empty() { "UNKNOWN".to_string() } else { s }
    };
    let ev = {
        let s = json_str(rec.get("event"));
        if s.is_empty() { "Unknown".to_string() } else { s }
    };
    let pid = json_i64(rec.get("pid"));
    let ppid = json_i64(rec.get("ppid"));
    let tid = json_i64(rec.get("tid"));
    let tpid = json_i64(rec.get("target_pid"));
    let ts = json_i64(rec.get("timestamp"));
    let ssn = json_i64(rec.get("ssn"));
    let img = json_str(rec.get("image"));
    let pimg = json_str(rec.get("parent_image"));
    let timg = json_str(rec.get("target_image"));
    let scope = {
        let s = json_str(rec.get("scope"));
        if s.is_empty() { "local".to_string() } else { s }
    };
    let params = rec.get("params").filter(|v| v.is_object());
    let returns = rec.get("returns").filter(|v| v.is_object());
    let host = {
        let h = json_str(rec.get("host"));
        if !h.is_empty() { h } else { json_str(params.and_then(|p| p.get("host"))) }
    };
    let stream_id = {
        let s = json_str(rec.get("stream_id"));
        if !s.is_empty() { s } else { json_str(params.and_then(|p| p.get("stream_id"))) }
    };
    let agent_data = {
        let d = json_str(rec.get("data"));
        if !d.is_empty() { d } else { json_str(params.and_then(|p| p.get("data"))) }
    };
    let mut payload = json_str(rec.get("payload"));
    if payload.is_empty() && matches!(cat.as_str(), "AGENT" | "TLS" | "HTTP" | "USER_AGENT") {
        if !host.is_empty() {
            payload = host.clone();
        } else if matches!(ev.as_str(), "DLL_LOAD" | "PROC_SPAWN" | "DNS_QUERY" | "TLS_HOST") && !agent_data.is_empty() {
            payload = agent_data.clone();
        }
    }
    let written_data = json_str(rec.get("written_data"));
    let written_data_text = if !written_data.is_empty() {
        decode_payload_hex_preview(&written_data)
    } else if !agent_data.is_empty() && !matches!(ev.as_str(), "DLL_LOAD" | "PROC_SPAWN" | "DNS_QUERY" | "TLS_HOST") {
        decode_payload_hex_preview(&agent_data)
    } else {
        String::new()
    };
    let dump_file = json_str(rec.get("dump_file"));
    let mut bytes_len = json_i64(rec.get("bytes_len"));
    if bytes_len == 0 {
        if !written_data.is_empty() {
            bytes_len = (written_data.len() / 2) as i64;
        } else if !agent_data.is_empty() {
            bytes_len = if decode_hex_bytes(&agent_data[..agent_data.len().min(64)]).is_some() && agent_data.len() % 2 == 0 {
                (agent_data.len() / 2) as i64
            } else {
                agent_data.len() as i64
            };
        }
    }
    let status = json_str(returns.and_then(|r| r.get("status")));
    let status_name = json_str(returns.and_then(|r| r.get("status_name")));
    let params_json = params.map(|p| p.to_string()).unwrap_or_default();
    let returns_json = returns.map(|r| r.to_string()).unwrap_or_default();
    let call_stack_json = rec
        .get("call_stack")
        .filter(|v| v.is_array())
        .map(|v| v.to_string())
        .unwrap_or_default();
    let has_data = !written_data.is_empty() || !agent_data.is_empty() || !dump_file.is_empty();
    let has_payload = has_data || !payload.is_empty();

    Some(json!({
        "line_no": line_no,
        "timestamp": ts,
        "pid": pid,
        "ppid": ppid,
        "tid": tid,
        "target_pid": tpid,
        "image": img,
        "parent_image": pimg,
        "target_image": timg,
        "category": cat,
        "event": ev,
        "ssn": ssn,
        "scope": scope,
        "direct": rec.get("direct").and_then(|v| v.as_bool()).unwrap_or(false),
        "direct_syscall": rec.get("direct_syscall").and_then(|v| v.as_bool()).unwrap_or(false),
        "indirect_syscall": rec.get("indirect_syscall").and_then(|v| v.as_bool()).unwrap_or(false),
        "unbacked_caller": rec.get("unbacked_caller").and_then(|v| v.as_bool()).unwrap_or(false),
        "driver_origin": rec.get("driver_origin").and_then(|v| v.as_bool()).unwrap_or(false),
        "ppid_spoofed": rec.get("ppid_spoofed").and_then(|v| v.as_bool()).unwrap_or(false),
        "real_creator_pid": json_i64(rec.get("real_creator_pid")),
        "wow64": rec.get("wow64").and_then(|v| v.as_bool()).unwrap_or(false),
        "user_rip": json_str(rec.get("user_rip")),
        "payload": payload,
        "params_json": params_json,
        "returns_json": returns_json,
        "status": status,
        "status_name": status_name,
        "written_data": written_data,
        "written_data_text": written_data_text,
        "agent_data": agent_data,
        "stream_id": stream_id,
        "host": host,
        "bytes_len": bytes_len,
        "dump_file": dump_file,
        "call_stack_json": call_stack_json,
        "has_payload": has_payload,
        "has_data": has_data,
        "raw_json": raw_line,
    }))
}

fn parse_root_pid_from_dir(run_dir: &str) -> Option<i64> {
    let base = Path::new(run_dir).file_name()?.to_str()?;
    let prefix = base.split('-').next()?;
    let pid: i64 = prefix.parse().ok()?;
    if pid > 4 { Some(pid) } else { None }
}

fn build_process_graph(run_dir: &str, processes_json: &Value, alerts: &[Value]) -> Value {
    // Fast path: if nanga_analyze.py already produced the v2 process_graph.json
    // (which includes full op-by-op edges + resource nodes built from all JSONL events),
    // return it directly.
    if let Some(mut g) = read_json_file(&Path::new(run_dir).join("process_graph.json")) {
        if g.get("nodes").and_then(|v| v.as_array()).is_some()
            && g.get("resource_nodes").and_then(|v| v.as_array()).is_some()
        {
            if g.get("source").is_none() {
                g["source"] = json!("process_graph.json");
            }
            return g;
        }
    }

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
        payload_count: i64,
        category_counts: BTreeMap<String, i64>,
        alert_count: i64,
        exited: bool,
        first_ts: i64,
        last_ts: i64,
        has_spawned_children: bool,
    }

    struct EdgeAcc {
        apis: BTreeSet<String>,
        count: i64,
        payload_count: i64,
        first_ts: i64,
        last_ts: i64,
        ops: Vec<Value>,
    }

    struct ResNodeAcc {
        id: String,
        kind: String,
        label: String,
        full: String,
        count: i64,
        payload_count: i64,
        pids: BTreeSet<i64>,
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
            payload_count: 0,
            category_counts: BTreeMap::new(),
            alert_count: 0,
            exited: false,
            first_ts: 0,
            last_ts: 0,
            has_spawned_children: false,
        });
        if (entry.image.is_empty() || entry.image.len() < image.len()) && !image.is_empty() {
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

    let mut spawn_edges: BTreeMap<(i64, i64), EdgeAcc> = BTreeMap::new();
    let mut rel_edges: BTreeMap<(i64, i64, String), EdgeAcc> = BTreeMap::new();
    let mut resource_nodes: HashMap<String, ResNodeAcc> = HashMap::new();
    let mut resource_edges: BTreeMap<(i64, String, String), EdgeAcc> = BTreeMap::new();
    let mut total_events: i64 = 0;
    let mut payload_events: i64 = 0;
    let mut graph_source = "empty";

    let record_edge = |map: &mut EdgeAcc, ev: &str, ts: i64, has_data: bool, op: Value| {
        map.apis.insert(ev.to_string());
        map.count += 1;
        if has_data {
            map.payload_count += 1;
        }
        if ts > 0 && (map.first_ts == 0 || ts < map.first_ts) {
            map.first_ts = ts;
        }
        if ts > map.last_ts {
            map.last_ts = ts;
        }
        if map.ops.len() < 60 {
            map.ops.push(op);
        }
    };

    // 2. Build directly from session JSONL files (authoritative lossless source, works even without session.db!)
    let jsonls = find_session_jsonls(run_dir);
    if !jsonls.is_empty() {
        graph_source = "jsonl";
        let mut line_no: i64 = 0;
        'outer: for jp in &jsonls {
            let f = match File::open(jp) {
                Ok(f) => f,
                Err(_) => continue,
            };
            let reader = BufReader::with_capacity(256 * 1024, f);
            for line_res in reader.lines() {
                let raw = match line_res {
                    Ok(l) => l,
                    Err(_) => continue,
                };
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    continue;
                }
                line_no += 1;
                if line_no > 250_000 {
                    break 'outer;
                }
                let row = match normalize_jsonl_record(line_no, trimmed) {
                    Some(v) => v,
                    None => continue,
                };
                total_events += 1;
                let pid = row["pid"].as_i64().unwrap_or(0);
                let ppid = row["ppid"].as_i64().unwrap_or(0);
                let tid = row["tid"].as_i64().unwrap_or(0);
                let tpid = row["target_pid"].as_i64().unwrap_or(0);
                let ts = row["timestamp"].as_i64().unwrap_or(0);
                let ssn = row["ssn"].as_i64().unwrap_or(0);
                let img = row["image"].as_str().unwrap_or("");
                let timg = row["target_image"].as_str().unwrap_or("");
                let cat = row["category"].as_str().unwrap_or("UNKNOWN");
                let ev = row["event"].as_str().unwrap_or("Unknown");
                let payload = row["payload"].as_str().unwrap_or("");
                let params_json = row["params_json"].as_str().unwrap_or("");
                let returns_json = row["returns_json"].as_str().unwrap_or("");
                let status_name = row["status_name"].as_str().unwrap_or("");
                let written_preview = row["written_data_text"].as_str().unwrap_or("");
                let bytes_len = row["bytes_len"].as_i64().unwrap_or(0);
                let dump_file = row["dump_file"].as_str().unwrap_or("");
                let host = row["host"].as_str().unwrap_or("");
                let has_data = row["has_data"].as_bool().unwrap_or(false);
                if has_data {
                    payload_events += 1;
                }

                if pid > 0 {
                    ensure_node(&mut nodes, pid, img);
                    if let Some(n) = nodes.get_mut(&pid) {
                        if n.ppid == 0 && ppid > 0 { n.ppid = ppid; }
                        n.event_count += 1;
                        if has_data { n.payload_count += 1; }
                        *n.category_counts.entry(cat.to_string()).or_insert(0) += 1;
                        if ts > 0 && (n.first_ts == 0 || ts < n.first_ts) { n.first_ts = ts; }
                        if ts > n.last_ts { n.last_ts = ts; }
                        if row["wow64"].as_bool().unwrap_or(false) { n.is_wow64 = true; }
                    }
                }
                if tpid > 0 {
                    ensure_node(&mut nodes, tpid, timg);
                    if (ev == "ProcessCreate" || ssn == 2184) && !payload.is_empty() {
                        if let Some(n) = nodes.get_mut(&tpid) {
                            if n.cmdline.is_empty() { n.cmdline = payload.to_string(); }
                            if n.ppid == 0 && pid > 0 { n.ppid = pid; }
                            if row["ppid_spoofed"].as_bool().unwrap_or(false) {
                                n.ppid_spoofed = true;
                                n.real_creator_pid = row["real_creator_pid"].as_i64().unwrap_or(0);
                            }
                        }
                    }
                }
                if matches!(ev, "ProcessExit" | "ProcessTerminate") || ssn == 2185 {
                    for p in [pid, tpid] {
                        if p > 0 {
                            if let Some(n) = nodes.get_mut(&p) {
                                n.exited = true;
                            }
                        }
                    }
                }

                let make_op = || {
                    json!({
                        "line_no": line_no,
                        "timestamp": ts,
                        "pid": pid,
                        "tid": tid,
                        "target_pid": tpid,
                        "category": cat,
                        "event": ev,
                        "status_name": status_name,
                        "payload": payload.chars().take(280).collect::<String>(),
                        "params": params_json.chars().take(320).collect::<String>(),
                        "returns": returns_json.chars().take(240).collect::<String>(),
                        "written_preview": written_preview.chars().take(200).collect::<String>(),
                        "bytes_len": bytes_len,
                        "dump_file": dump_file,
                        "has_data": has_data,
                    })
                };

                // Cross-process edges
                if pid > 0 && tpid > 0 && pid != tpid {
                    if is_spawn_event(ev) || ssn == 2184 {
                        let e = spawn_edges.entry((pid, tpid)).or_insert_with(|| EdgeAcc {
                            apis: BTreeSet::new(), count: 0, payload_count: 0, first_ts: 0, last_ts: 0, ops: Vec::new(),
                        });
                        record_edge(e, ev, ts, has_data, make_op());
                    } else {
                        let kind = if is_injection_event(ev) { "injected" } else { "interacted" };
                        let e = rel_edges.entry((pid, tpid, kind.to_string())).or_insert_with(|| EdgeAcc {
                            apis: BTreeSet::new(), count: 0, payload_count: 0, first_ts: 0, last_ts: 0, ops: Vec::new(),
                        });
                        record_edge(e, ev, ts, has_data, make_op());
                    }
                }

                // Resource activity edges
                let mut add_res = |res_kind: &str, full_target: &str| {
                    let norm = full_target.trim();
                    if pid <= 0 || norm.is_empty() || norm == "<Unknown File>" {
                        return;
                    }
                    let res_id = format!("{}:{}", res_kind, norm.to_lowercase());
                    let rn = resource_nodes.entry(res_id.clone()).or_insert_with(|| ResNodeAcc {
                        id: res_id.clone(),
                        kind: res_kind.to_string(),
                        label: short_resource_label(res_kind, norm),
                        full: norm.to_string(),
                        count: 0,
                        payload_count: 0,
                        pids: BTreeSet::new(),
                    });
                    rn.count += 1;
                    if has_data { rn.payload_count += 1; }
                    rn.pids.insert(pid);

                    let re = resource_edges.entry((pid, res_id, res_kind.to_string())).or_insert_with(|| EdgeAcc {
                        apis: BTreeSet::new(), count: 0, payload_count: 0, first_ts: 0, last_ts: 0, ops: Vec::new(),
                    });
                    record_edge(re, ev, ts, has_data, make_op());
                };

                if cat == "FILE_SYSTEM" && !payload.is_empty() && payload != "<Unknown File>" {
                    let low = payload.to_lowercase();
                    let is_interesting = matches!(
                        ev,
                        "NtWriteFile" | "NtSetInformationFile" | "FileDeleteSnapshot" | "NtDeviceIoControlFile" | "NtFsControlFile"
                    ) || has_data
                        || params_json.contains("CREATE")
                        || params_json.contains("OVERWRITE")
                        || params_json.contains("SUPERSEDE")
                        || (ev == "NtCreateFile" && !low.contains("\\windows\\system32\\") && !low.contains("\\windows\\syswow64\\"));
                    if is_interesting {
                        let rk = if low.starts_with("\\device\\") && ev == "NtDeviceIoControlFile" { "driver" } else { "file" };
                        add_res(rk, payload);
                    }
                } else if cat == "REGISTRY" && !payload.is_empty() {
                    let low = payload.to_lowercase();
                    if ev.contains("SetValue") || ev.contains("Delete") || ev.contains("CreateKey") || has_data
                        || low.contains("\\services\\")
                        || low.contains("\\currentversion\\run")
                        || low.contains("\\winlogon\\")
                        || low.contains("\\image file execution options\\")
                        || low.contains("\\policies\\")
                    {
                        add_res("registry", payload);
                    }
                } else if cat == "NETWORK" {
                    if let Ok(pv) = serde_json::from_str::<Value>(params_json) {
                        let rip = json_str(pv.get("RemoteAddress").or_else(|| pv.get("RemoteIP")));
                        let rport = json_str(pv.get("RemotePort"));
                        let proto = {
                            let p = json_str(pv.get("Protocol"));
                            if p.is_empty() { "IP".to_string() } else { p }
                        };
                        if !rip.is_empty() && rip != "0.0.0.0" && rip != "::" {
                            add_res("network", &format!("{} {}:{}", proto, rip, rport));
                        }
                    }
                } else if cat == "DRIVER" {
                    let t = if !payload.is_empty() { payload } else { ev };
                    add_res("driver", t);
                } else if cat == "KERNEL" && matches!(ev, "NtLoadDriver" | "NtCreateNamedPipeFile") && !payload.is_empty() {
                    add_res("driver", payload);
                } else if matches!(cat, "AGENT" | "TLS" | "HTTP" | "USER_AGENT") {
                    if matches!(ev, "DNS_QUERY" | "TLS_HOST") {
                        let t = if !payload.is_empty() { payload } else { host };
                        if !t.is_empty() { add_res("network", t); }
                    } else if !host.is_empty() && has_data {
                        add_res("network", host);
                    }
                }
            }
        }
    }

    // 3. Enrich process metadata (and fallback edges if no JSONL was present) from session.db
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

        // If no JSONL existed (e.g. DB-only synthetic session), build edges from session.db events
        if jsonls.is_empty() {
            graph_source = "sqlite";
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
                        total_events += cnt;
                    }
                }
            }
            if let Ok(mut stmt) = conn.prepare(
                "SELECT DISTINCT pid, target_pid FROM events WHERE event IN ('ProcessExit','ProcessTerminate') OR ssn = 2185",
            ) {
                if let Ok(rows) = stmt.query_map([], |r| Ok((r.get::<_, i64>(0).unwrap_or(0), r.get::<_, i64>(1).unwrap_or(0)))) {
                    for (p1, p2) in rows.flatten() {
                        for p in [p1, p2] {
                            if p > 0 {
                                if let Some(n) = nodes.get_mut(&p) { n.exited = true; }
                            }
                        }
                    }
                }
            }
            if let Ok(mut stmt) = conn.prepare(
                "SELECT line_no, timestamp, pid, target_pid, image, target_image, category, event, payload, params_json, status_name \
                 FROM events WHERE pid > 0 AND target_pid > 0 AND pid != target_pid ORDER BY line_no ASC LIMIT 50000",
            ) {
                if let Ok(rows) = stmt.query_map([], |r| {
                    Ok((
                        r.get::<_, i64>(0).unwrap_or(0),
                        r.get::<_, i64>(1).unwrap_or(0),
                        r.get::<_, i64>(2).unwrap_or(0),
                        r.get::<_, i64>(3).unwrap_or(0),
                        r.get::<_, String>(4).unwrap_or_default(),
                        r.get::<_, String>(5).unwrap_or_default(),
                        r.get::<_, String>(6).unwrap_or_default(),
                        r.get::<_, String>(7).unwrap_or_default(),
                        r.get::<_, String>(8).unwrap_or_default(),
                        r.get::<_, String>(9).unwrap_or_default(),
                        r.get::<_, String>(10).unwrap_or_default(),
                    ))
                }) {
                    for (lno, ts, src, dst, simg, dimg, cat, ev, pl, pj, st) in rows.flatten() {
                        ensure_node(&mut nodes, src, &simg);
                        ensure_node(&mut nodes, dst, &dimg);
                        let op = json!({
                            "line_no": lno, "timestamp": ts, "pid": src, "target_pid": dst,
                            "category": cat, "event": ev, "status_name": st, "payload": pl, "params": pj,
                        });
                        if is_spawn_event(&ev) {
                            let e = spawn_edges.entry((src, dst)).or_insert_with(|| EdgeAcc {
                                apis: BTreeSet::new(), count: 0, payload_count: 0, first_ts: 0, last_ts: 0, ops: Vec::new(),
                            });
                            record_edge(e, &ev, ts, false, op);
                        } else if ev != "ProcessExit" {
                            let kind = if is_injection_event(&ev) { "injected" } else { "interacted" };
                            let e = rel_edges.entry((src, dst, kind.to_string())).or_insert_with(|| EdgeAcc {
                                apis: BTreeSet::new(), count: 0, payload_count: 0, first_ts: 0, last_ts: 0, ops: Vec::new(),
                            });
                            record_edge(e, &ev, ts, false, op);
                        }
                    }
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
            spawn_edges.entry((parent, n.pid)).or_insert_with(|| EdgeAcc {
                apis: BTreeSet::from(["ProcessCreate".to_string()]),
                count: 1,
                payload_count: 0,
                first_ts: n.first_ts,
                last_ts: n.first_ts,
                ops: Vec::new(),
            });
        }
    }
    for &(parent, _) in spawn_edges.keys() {
        if let Some(pn) = nodes.get_mut(&parent) {
            pn.has_spawned_children = true;
        }
    }

    // Identify root PID (from directory name, else highest-activity top-level node)
    let dir_root = parse_root_pid_from_dir(run_dir).filter(|p| all_pids.contains(p));
    let children_set: HashSet<i64> = spawn_edges.keys().map(|&(_, c)| c).collect();
    let root_pid = dir_root
        .or_else(|| {
            nodes
                .values()
                .filter(|n| !children_set.contains(&n.pid))
                .max_by_key(|n| (n.has_spawned_children as i64 * 1_000_000) + n.event_count)
                .map(|n| n.pid)
        })
        .unwrap_or(0);

    // Compute descendants of root via BFS along spawn_edges
    let mut child_adj: HashMap<i64, Vec<i64>> = HashMap::new();
    for &(p, c) in spawn_edges.keys() {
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
            "payload_count": n.payload_count,
            "category_counts": n.category_counts,
            "alert_count": n.alert_count,
            "exited": n.exited,
            "first_ts": n.first_ts,
            "last_ts": n.last_ts,
            "role": primary_role,
            "roles": roles,
        }));
    }

    let mut out_edges = Vec::new();
    for ((src, dst), ed) in spawn_edges {
        let spoofed = nodes.get(&dst).map(|n| n.ppid_spoofed).unwrap_or(false);
        let api_list: Vec<String> = ed.apis.into_iter().collect();
        out_edges.push(json!({
            "src": src,
            "dst": dst,
            "kind": "child",
            "apis": api_list,
            "count": ed.count,
            "payload_count": ed.payload_count,
            "first_ts": ed.first_ts,
            "last_ts": ed.last_ts,
            "spoofed": spoofed,
            "ops": ed.ops,
        }));
    }
    for ((src, dst, kind), ed) in rel_edges {
        let api_list: Vec<String> = ed.apis.into_iter().collect();
        out_edges.push(json!({
            "src": src,
            "dst": dst,
            "kind": kind,
            "apis": api_list,
            "count": ed.count,
            "payload_count": ed.payload_count,
            "first_ts": ed.first_ts,
            "last_ts": ed.last_ts,
            "spoofed": false,
            "ops": ed.ops,
        }));
    }

    // Cap resource nodes cleanly per kind
    let mut by_kind: HashMap<String, Vec<&ResNodeAcc>> = HashMap::new();
    for rn in resource_nodes.values() {
        by_kind.entry(rn.kind.clone()).or_default().push(rn);
    }
    let mut kept_res: HashSet<String> = HashSet::new();
    let mut out_res_nodes = Vec::new();
    for (rk, cap) in [("network", 40usize), ("driver", 30), ("file", 45), ("registry", 40)] {
        if let Some(mut list) = by_kind.remove(rk) {
            list.sort_by(|a, b| (b.payload_count, b.count).cmp(&(a.payload_count, a.count)));
            for rn in list.into_iter().take(cap) {
                kept_res.insert(rn.id.clone());
                let pids: Vec<i64> = rn.pids.iter().copied().collect();
                out_res_nodes.push(json!({
                    "id": rn.id,
                    "kind": rn.kind,
                    "label": rn.label,
                    "full": rn.full,
                    "count": rn.count,
                    "payload_count": rn.payload_count,
                    "pids": pids,
                }));
            }
        }
    }
    let mut out_res_edges = Vec::new();
    for ((src, res_id, kind), ed) in resource_edges {
        if !kept_res.contains(&res_id) {
            continue;
        }
        let api_list: Vec<String> = ed.apis.into_iter().collect();
        out_res_edges.push(json!({
            "src": src,
            "dst_resource": res_id,
            "kind": kind,
            "apis": api_list,
            "count": ed.count,
            "payload_count": ed.payload_count,
            "first_ts": ed.first_ts,
            "last_ts": ed.last_ts,
            "ops": ed.ops,
        }));
    }

    json!({
        "root_pid": root_pid,
        "total_events": total_events,
        "payload_events": payload_events,
        "source": graph_source,
        "nodes": out_nodes,
        "edges": out_edges,
        "resource_nodes": out_res_nodes,
        "resource_edges": out_res_edges,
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

fn db_has_v2_events_schema(conn: &Connection) -> bool {
    let mut stmt = match conn.prepare("PRAGMA table_info(events)") {
        Ok(s) => s,
        Err(_) => return false,
    };
    let cols: Vec<String> = stmt
        .query_map([], |r| r.get::<_, String>(1))
        .ok()
        .map(|it| it.flatten().collect())
        .unwrap_or_default();
    cols.iter().any(|c| c == "raw_json") && cols.iter().any(|c| c == "written_data")
}

fn db_has_fts5(conn: &Connection) -> bool {
    conn.query_row(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='events_fts' LIMIT 1",
        [],
        |_| Ok(true),
    )
    .unwrap_or(false)
}

/// Convert a clean user search string into an FTS5 prefix-match expression if safe,
/// or return None to fall back to LIKE (for paths with backslashes, hex strings, etc.).
fn build_fts5_query(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() || s.contains('\\') || s.contains('/') || s.contains(':') || s.contains('"') || s.contains('*') {
        return None;
    }
    let tokens: Vec<String> = s
        .split_whitespace()
        .filter(|t| t.len() >= 2 && t.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '-'))
        .map(|t| format!("\"{}\"*", t))
        .collect();
    if tokens.is_empty() {
        None
    } else {
        Some(tokens.join(" AND "))
    }
}

/// Lazily build (or reuse) an indexed SQLite + FTS5 cache `<run_dir>/raw_session.db`
/// from `*_raw.jsonl` so subsequent Raw (All Captured) queries run in milliseconds.
fn ensure_raw_session_db(run_dir: &str, raw_jsonls: &[PathBuf]) -> Result<Connection, String> {
    let db_path = Path::new(run_dir).join("raw_session.db");
    let newest_raw = raw_jsonls
        .iter()
        .filter_map(|p| fs::metadata(p).ok().and_then(|m| m.modified().ok()))
        .max();
    let db_fresh = if db_path.is_file() {
        match (fs::metadata(&db_path).ok().and_then(|m| m.modified().ok()), newest_raw) {
            (Some(dm), Some(rm)) => dm >= rm,
            (Some(_), None) => true,
            _ => false,
        }
    } else {
        false
    };

    if db_fresh {
        if let Ok(c) = Connection::open_with_flags(&db_path, OpenFlags::SQLITE_OPEN_READ_ONLY) {
            if db_has_v2_events_schema(&c) {
                return Ok(c);
            }
        }
    }

    let tmp_path = Path::new(run_dir).join("raw_session.db.tmp");
    let _ = fs::remove_file(&tmp_path);
    let mut conn = Connection::open(&tmp_path)
        .map_err(|e| format!("Failed to create raw_session.db: {}", e))?;
    conn.execute_batch(
        "PRAGMA journal_mode = OFF;
         PRAGMA synchronous = OFF;
         CREATE TABLE events (
            line_no INTEGER PRIMARY KEY, timestamp INTEGER, pid INTEGER, ppid INTEGER, tid INTEGER,
            target_pid INTEGER, image TEXT, parent_image TEXT, target_image TEXT, category TEXT,
            event TEXT, ssn INTEGER, scope TEXT, direct INTEGER, direct_syscall INTEGER,
            indirect_syscall INTEGER, unbacked_caller INTEGER, driver_origin INTEGER, ppid_spoofed INTEGER,
            real_creator_pid INTEGER, wow64 INTEGER, user_rip TEXT, payload TEXT, params_json TEXT,
            returns_json TEXT, status TEXT, status_name TEXT, written_data TEXT, written_data_text TEXT,
            agent_data TEXT, stream_id TEXT, host TEXT, bytes_len INTEGER, dump_file TEXT,
            call_stack_json TEXT, has_payload INTEGER, raw_json TEXT
         );",
    )
    .map_err(|e| format!("raw_session.db schema error: {}", e))?;

    {
        let tx = conn.transaction().map_err(|e| format!("tx error: {}", e))?;
        {
            let mut stmt = tx
                .prepare(
                    "INSERT INTO events VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                )
                .map_err(|e| format!("prepare error: {}", e))?;
            let mut line_no: i64 = 0;
            for jp in raw_jsonls {
                let f = match File::open(jp) {
                    Ok(f) => f,
                    Err(_) => continue,
                };
                let reader = BufReader::with_capacity(512 * 1024, f);
                for line_res in reader.lines() {
                    let raw = match line_res {
                        Ok(l) => l,
                        Err(_) => continue,
                    };
                    let trimmed = raw.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    line_no += 1;
                    let row = match normalize_jsonl_record(line_no, trimmed) {
                        Some(v) => v,
                        None => continue,
                    };
                    let _ = stmt.execute(rusqlite::params![
                        line_no,
                        row["timestamp"].as_i64().unwrap_or(0),
                        row["pid"].as_i64().unwrap_or(0),
                        row["ppid"].as_i64().unwrap_or(0),
                        row["tid"].as_i64().unwrap_or(0),
                        row["target_pid"].as_i64().unwrap_or(0),
                        row["image"].as_str().unwrap_or(""),
                        row["parent_image"].as_str().unwrap_or(""),
                        row["target_image"].as_str().unwrap_or(""),
                        row["category"].as_str().unwrap_or(""),
                        row["event"].as_str().unwrap_or(""),
                        row["ssn"].as_i64().unwrap_or(0),
                        row["scope"].as_str().unwrap_or("local"),
                        row["direct"].as_bool().unwrap_or(false) as i64,
                        row["direct_syscall"].as_bool().unwrap_or(false) as i64,
                        row["indirect_syscall"].as_bool().unwrap_or(false) as i64,
                        row["unbacked_caller"].as_bool().unwrap_or(false) as i64,
                        row["driver_origin"].as_bool().unwrap_or(false) as i64,
                        row["ppid_spoofed"].as_bool().unwrap_or(false) as i64,
                        row["real_creator_pid"].as_i64().unwrap_or(0),
                        row["wow64"].as_bool().unwrap_or(false) as i64,
                        row["user_rip"].as_str().unwrap_or(""),
                        row["payload"].as_str().unwrap_or(""),
                        row["params_json"].as_str().unwrap_or(""),
                        row["returns_json"].as_str().unwrap_or(""),
                        row["status"].as_str().unwrap_or(""),
                        row["status_name"].as_str().unwrap_or(""),
                        row["written_data"].as_str().unwrap_or(""),
                        row["written_data_text"].as_str().unwrap_or(""),
                        row["agent_data"].as_str().unwrap_or(""),
                        row["stream_id"].as_str().unwrap_or(""),
                        row["host"].as_str().unwrap_or(""),
                        row["bytes_len"].as_i64().unwrap_or(0),
                        row["dump_file"].as_str().unwrap_or(""),
                        row["call_stack_json"].as_str().unwrap_or(""),
                        row["has_payload"].as_bool().unwrap_or(false) as i64,
                        trimmed,
                    ]);
                }
            }
        }
        tx.commit().map_err(|e| format!("commit error: {}", e))?;
    }

    let _ = conn.execute_batch(
        "CREATE INDEX idx_raw_pid ON events(pid);
         CREATE INDEX idx_raw_cat ON events(category);
         CREATE INDEX idx_raw_ev ON events(event);
         CREATE INDEX idx_raw_tpid ON events(target_pid);
         CREATE INDEX idx_raw_ts ON events(timestamp);
         CREATE VIRTUAL TABLE events_fts USING fts5(
            event, image, target_image, payload, params_json, returns_json,
            written_data_text, host, dump_file,
            content='events', content_rowid='line_no'
         );
         INSERT INTO events_fts(events_fts) VALUES('rebuild');",
    );
    drop(conn);
    let _ = fs::remove_file(&db_path);
    fs::rename(&tmp_path, &db_path).map_err(|e| format!("rename raw_session.db failed: {}", e))?;
    Connection::open_with_flags(&db_path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|e| format!("Failed to open raw_session.db: {}", e))
}

fn query_events_from_jsonl(q: &EventQuery, jsonls: &[PathBuf], source_label: &str) -> Result<EventPage, String> {
    let cat_filter = q
        .category
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "ALL");
    let pid_filter = q.pid.filter(|&p| p > 0);
    let pair_src = q.pair_src_pid.filter(|&p| p > 0);
    let pair_dst = q.pair_dst_pid.filter(|&p| p > 0);
    let res_target = q
        .resource_target
        .as_deref()
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty());
    let ev_filter = q
        .event_name
        .as_deref()
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty());
    let excluded: HashSet<i64> = q
        .excluded_pids
        .as_ref()
        .map(|v| v.iter().copied().filter(|&p| p > 0).collect())
        .unwrap_or_default();
    let search_lc = q
        .search
        .as_deref()
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty());

    let lim = q.limit.clamp(1, 500) as usize;
    let off = q.offset.max(0) as usize;

    let mut total: i64 = 0;
    let mut rows: Vec<Value> = Vec::with_capacity(lim);
    let mut line_no: i64 = 0;

    for jp in jsonls {
        let f = File::open(jp).map_err(|e| format!("Failed to open {}: {}", jp.display(), e))?;
        let reader = BufReader::with_capacity(256 * 1024, f);
        for line_res in reader.lines() {
            let raw = match line_res {
                Ok(l) => l,
                Err(_) => continue,
            };
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            line_no += 1;
            let row = match normalize_jsonl_record(line_no, trimmed) {
                Some(v) => v,
                None => continue,
            };
            let pid = row["pid"].as_i64().unwrap_or(0);
            let tpid = row["target_pid"].as_i64().unwrap_or(0);

            if !excluded.is_empty() && excluded.contains(&pid) {
                continue;
            }
            if let Some(cf) = cat_filter {
                if row["category"].as_str().unwrap_or("") != cf {
                    continue;
                }
            }
            if let Some(pf) = pid_filter {
                if pid != pf && tpid != pf {
                    continue;
                }
            }
            if let (Some(ps), Some(pd)) = (pair_src, pair_dst) {
                if pid != ps || tpid != pd {
                    continue;
                }
            }
            if let Some(ref rt) = res_target {
                let pl = row["payload"].as_str().unwrap_or("").to_lowercase();
                let hst = row["host"].as_str().unwrap_or("").to_lowercase();
                let pj = row["params_json"].as_str().unwrap_or("").to_lowercase();
                // Network resource format is "TCP 1.2.3.4:443" -> also match IP token
                let ip_tok = rt.split_whitespace().last().unwrap_or(rt).split(':').next().unwrap_or(rt);
                if pl != *rt && hst != *rt && !pl.contains(rt.as_str()) && !pj.contains(ip_tok) {
                    continue;
                }
            }
            if let Some(ref ef) = ev_filter {
                if !row["event"].as_str().unwrap_or("").to_lowercase().contains(ef.as_str()) {
                    continue;
                }
            }
            if q.evasion_only {
                let ev_flag = row["direct_syscall"].as_bool().unwrap_or(false)
                    || row["indirect_syscall"].as_bool().unwrap_or(false)
                    || row["unbacked_caller"].as_bool().unwrap_or(false)
                    || row["ppid_spoofed"].as_bool().unwrap_or(false);
                if !ev_flag {
                    continue;
                }
            }
            if q.remote_only && row["scope"].as_str().unwrap_or("") != "remote" {
                continue;
            }
            if q.data_only && !row["has_data"].as_bool().unwrap_or(false) {
                continue;
            }
            if let Some(tmin) = q.ts_min {
                if row["timestamp"].as_i64().unwrap_or(0) < tmin {
                    continue;
                }
            }
            if let Some(tmax) = q.ts_max {
                if row["timestamp"].as_i64().unwrap_or(0) > tmax {
                    continue;
                }
            }
            if let Some(ref slc) = search_lc {
                let hay = row["raw_json"].as_str().unwrap_or("").to_lowercase();
                let wtxt = row["written_data_text"].as_str().unwrap_or("").to_lowercase();
                if !hay.contains(slc.as_str()) && !wtxt.contains(slc.as_str()) {
                    continue;
                }
            }

            let idx = total as usize;
            total += 1;
            if idx >= off && rows.len() < lim {
                rows.push(row);
            }
        }
    }

    Ok(EventPage {
        total,
        rows,
        source: source_label.into(),
    })
}

pub fn query_events(q: EventQuery) -> Result<EventPage, String> {
    let mut source_tag = "sqlite";
    let conn = if q.use_raw {
        let raw_jsonls = find_raw_jsonls(&q.run_dir);
        if !raw_jsonls.is_empty() {
            source_tag = "raw_sqlite";
            match ensure_raw_session_db(&q.run_dir, &raw_jsonls) {
                Ok(c) => c,
                Err(_) => return query_events_from_jsonl(&q, &raw_jsonls, "raw_jsonl"),
            }
        } else {
            let fallback = find_session_jsonls(&q.run_dir);
            if !fallback.is_empty() {
                return query_events_from_jsonl(&q, &fallback, "jsonl");
            }
            return Err("No *_raw.jsonl or .jsonl file found in this session.".into());
        }
    } else {
        let jsonls = find_session_jsonls(&q.run_dir);
        let conn_opt = open_readonly_db(&q.run_dir).ok();
        let use_v2 = conn_opt.as_ref().map(db_has_v2_events_schema).unwrap_or(false);
        if !use_v2 && !jsonls.is_empty() {
            return query_events_from_jsonl(&q, &jsonls, "jsonl");
        }
        match conn_opt {
            Some(c) => c,
            None => return Err("No session.db or .jsonl event log found in this session.".into()),
        }
    };

    let use_v2_sqlite = db_has_v2_events_schema(&conn);
    let has_fts = use_v2_sqlite && db_has_fts5(&conn);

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
    if let (Some(ps), Some(pd)) = (q.pair_src_pid.filter(|&p| p > 0), q.pair_dst_pid.filter(|&p| p > 0)) {
        clauses.push("(pid = ? AND target_pid = ?)".into());
        vals.push(SqlVal::Integer(ps));
        vals.push(SqlVal::Integer(pd));
    }
    if let Some(ref rt) = q.resource_target {
        let rt_t = rt.trim();
        if !rt_t.is_empty() {
            let pat = format!("%{}%", rt_t);
            let ip_tok = rt_t.split_whitespace().last().unwrap_or(rt_t).split(':').next().unwrap_or(rt_t);
            let ip_pat = format!("%{}%", ip_tok);
            if use_v2_sqlite {
                clauses.push("(LOWER(payload) = LOWER(?) OR LOWER(host) = LOWER(?) OR payload LIKE ? OR params_json LIKE ?)".into());
                vals.push(SqlVal::Text(rt_t.to_string()));
                vals.push(SqlVal::Text(rt_t.to_string()));
                vals.push(SqlVal::Text(pat));
                vals.push(SqlVal::Text(ip_pat));
            } else {
                clauses.push("(payload LIKE ? OR params_json LIKE ?)".into());
                vals.push(SqlVal::Text(pat));
                vals.push(SqlVal::Text(ip_pat));
            }
        }
    }
    if let Some(ref evn) = q.event_name {
        let e = evn.trim();
        if !e.is_empty() {
            clauses.push("event LIKE ?".into());
            vals.push(SqlVal::Text(format!("%{}%", e)));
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
    if q.data_only && use_v2_sqlite {
        clauses.push("(written_data != '' OR agent_data != '' OR dump_file != '')".into());
    }
    if let Some(tmin) = q.ts_min {
        clauses.push("timestamp >= ?".into());
        vals.push(SqlVal::Integer(tmin));
    }
    if let Some(tmax) = q.ts_max {
        clauses.push("timestamp <= ?".into());
        vals.push(SqlVal::Integer(tmax));
    }
    if let Some(ref s) = q.search {
        let s = s.trim();
        if !s.is_empty() {
            if has_fts {
                if let Some(fts_q) = build_fts5_query(s) {
                    clauses.push("line_no IN (SELECT rowid FROM events_fts WHERE events_fts MATCH ?)".into());
                    vals.push(SqlVal::Text(fts_q));
                } else {
                    let pat = format!("%{}%", s);
                    clauses.push("(event LIKE ? OR image LIKE ? OR target_image LIKE ? OR payload LIKE ? OR params_json LIKE ? OR returns_json LIKE ? OR written_data LIKE ? OR written_data_text LIKE ? OR dump_file LIKE ? OR host LIKE ? OR raw_json LIKE ?)".into());
                    for _ in 0..11 {
                        vals.push(SqlVal::Text(pat.clone()));
                    }
                }
            } else if use_v2_sqlite {
                let pat = format!("%{}%", s);
                clauses.push("(event LIKE ? OR image LIKE ? OR target_image LIKE ? OR payload LIKE ? OR params_json LIKE ? OR returns_json LIKE ? OR written_data LIKE ? OR written_data_text LIKE ? OR dump_file LIKE ? OR host LIKE ? OR raw_json LIKE ?)".into());
                for _ in 0..11 {
                    vals.push(SqlVal::Text(pat.clone()));
                }
            } else {
                let pat = format!("%{}%", s);
                clauses.push("(event LIKE ? OR image LIKE ? OR target_image LIKE ? OR payload LIKE ? OR params_json LIKE ?)".into());
                for _ in 0..5 {
                    vals.push(SqlVal::Text(pat.clone()));
                }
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

    let mut rows = Vec::new();
    if use_v2_sqlite {
        let sel_sql = format!(
            "SELECT line_no, timestamp, pid, ppid, tid, target_pid, image, parent_image, target_image, \
             category, event, ssn, scope, direct, direct_syscall, indirect_syscall, unbacked_caller, \
             driver_origin, ppid_spoofed, real_creator_pid, wow64, user_rip, payload, params_json, \
             returns_json, status, status_name, written_data, written_data_text, agent_data, stream_id, \
             host, bytes_len, dump_file, call_stack_json, has_payload, raw_json \
             FROM events {} ORDER BY line_no ASC LIMIT ? OFFSET ?",
            where_sql
        );
        let mut stmt = conn.prepare(&sel_sql).map_err(|e| format!("Prepare failed: {}", e))?;
        let iter = stmt
            .query_map(params_from_iter(page_vals.iter()), |r| {
                let wd = r.get::<_, String>(27).unwrap_or_default();
                let ad = r.get::<_, String>(29).unwrap_or_default();
                let df = r.get::<_, String>(33).unwrap_or_default();
                let has_data = !wd.is_empty() || !ad.is_empty() || !df.is_empty();
                Ok(json!({
                    "line_no": r.get::<_, i64>(0)?,
                    "timestamp": r.get::<_, i64>(1)?,
                    "pid": r.get::<_, i64>(2)?,
                    "ppid": r.get::<_, i64>(3)?,
                    "tid": r.get::<_, i64>(4).unwrap_or(0),
                    "target_pid": r.get::<_, i64>(5)?,
                    "image": r.get::<_, String>(6).unwrap_or_default(),
                    "parent_image": r.get::<_, String>(7).unwrap_or_default(),
                    "target_image": r.get::<_, String>(8).unwrap_or_default(),
                    "category": r.get::<_, String>(9).unwrap_or_default(),
                    "event": r.get::<_, String>(10).unwrap_or_default(),
                    "ssn": r.get::<_, i64>(11).unwrap_or(0),
                    "scope": r.get::<_, String>(12).unwrap_or_default(),
                    "direct": r.get::<_, i64>(13).unwrap_or(0) != 0,
                    "direct_syscall": r.get::<_, i64>(14).unwrap_or(0) != 0,
                    "indirect_syscall": r.get::<_, i64>(15).unwrap_or(0) != 0,
                    "unbacked_caller": r.get::<_, i64>(16).unwrap_or(0) != 0,
                    "driver_origin": r.get::<_, i64>(17).unwrap_or(0) != 0,
                    "ppid_spoofed": r.get::<_, i64>(18).unwrap_or(0) != 0,
                    "real_creator_pid": r.get::<_, i64>(19).unwrap_or(0),
                    "wow64": r.get::<_, i64>(20).unwrap_or(0) != 0,
                    "user_rip": r.get::<_, String>(21).unwrap_or_default(),
                    "payload": r.get::<_, String>(22).unwrap_or_default(),
                    "params_json": r.get::<_, String>(23).unwrap_or_default(),
                    "returns_json": r.get::<_, String>(24).unwrap_or_default(),
                    "status": r.get::<_, String>(25).unwrap_or_default(),
                    "status_name": r.get::<_, String>(26).unwrap_or_default(),
                    "written_data": wd,
                    "written_data_text": r.get::<_, String>(28).unwrap_or_default(),
                    "agent_data": ad,
                    "stream_id": r.get::<_, String>(30).unwrap_or_default(),
                    "host": r.get::<_, String>(31).unwrap_or_default(),
                    "bytes_len": r.get::<_, i64>(32).unwrap_or(0),
                    "dump_file": df,
                    "call_stack_json": r.get::<_, String>(34).unwrap_or_default(),
                    "has_payload": r.get::<_, i64>(35).unwrap_or(0) != 0,
                    "has_data": has_data,
                    "raw_json": r.get::<_, String>(36).unwrap_or_default(),
                }))
            })
            .map_err(|e| format!("Query failed: {}", e))?;
        for item in iter.flatten() {
            rows.push(item);
        }
        return Ok(EventPage {
            total,
            rows,
            source: source_tag.into(),
        });
    }

    // Legacy v1 SQLite fallback (when no JSONL exists)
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
                "tid": 0,
                "target_pid": r.get::<_, i64>(4)?,
                "image": r.get::<_, String>(5)?,
                "parent_image": "",
                "target_image": r.get::<_, String>(6)?,
                "category": r.get::<_, String>(7)?,
                "event": r.get::<_, String>(8)?,
                "ssn": r.get::<_, i64>(9)?,
                "scope": r.get::<_, String>(10)?,
                "direct": false,
                "direct_syscall": r.get::<_, i64>(11)? != 0,
                "indirect_syscall": r.get::<_, i64>(12)? != 0,
                "unbacked_caller": r.get::<_, i64>(13)? != 0,
                "driver_origin": r.get::<_, i64>(14)? != 0,
                "ppid_spoofed": r.get::<_, i64>(15)? != 0,
                "real_creator_pid": 0,
                "wow64": false,
                "user_rip": r.get::<_, String>(16)?,
                "payload": r.get::<_, String>(17)?,
                "params_json": r.get::<_, String>(18)?,
                "returns_json": "",
                "status": "",
                "status_name": r.get::<_, String>(19)?,
                "written_data": "",
                "written_data_text": "",
                "agent_data": "",
                "stream_id": "",
                "host": "",
                "bytes_len": 0,
                "dump_file": "",
                "call_stack_json": "",
                "has_payload": false,
                "has_data": false,
                "raw_json": "",
            }))
        })
        .map_err(|e| format!("Query failed: {}", e))?;

    for item in iter.flatten() {
        rows.push(item);
    }
    Ok(EventPage {
        total,
        rows,
        source: "sqlite-v1".into(),
    })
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

pub fn replay_nbin_session(run_dir: &str, filter_pids: Option<Vec<u32>>) -> Result<String, String> {
    let reader = find_repo_and_bin("reader.exe")
        .ok_or_else(|| "reader.exe not found.".to_string())?;
    let mut args = vec!["--replay-nbin".to_string(), run_dir.to_string()];
    if let Some(pids) = filter_pids {
        let clean: Vec<String> = pids.into_iter().filter(|&p| p > 0).map(|p| p.to_string()).collect();
        if !clean.is_empty() {
            args.push("--filter-pids".into());
            args.push(clean.join(","));
        }
    }
    let out = Command::new(&reader)
        .args(&args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("Failed to invoke reader.exe: {}", e))?;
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

pub fn load_session_notes(run_dir: &str) -> Result<Value, String> {
    let p = Path::new(run_dir).join("notes.json");
    if !p.is_file() {
        return Ok(json!({ "session_note": "", "bookmarks": [] }));
    }
    let txt = fs::read_to_string(&p).map_err(|e| format!("Failed to read notes.json: {}", e))?;
    serde_json::from_str(&txt).map_err(|e| format!("Invalid notes.json: {}", e))
}

pub fn save_session_notes(run_dir: &str, notes: Value) -> Result<(), String> {
    let dir = Path::new(run_dir);
    if !dir.is_dir() {
        return Err(format!("Session directory does not exist: {}", run_dir));
    }
    let pretty = serde_json::to_string_pretty(&notes).map_err(|e| format!("Serialize error: {}", e))?;
    fs::write(dir.join("notes.json"), pretty).map_err(|e| format!("Failed to write notes.json: {}", e))
}

fn diff_sets(a: &BTreeSet<String>, b: &BTreeSet<String>) -> Value {
    let only_a: Vec<String> = a.difference(b).cloned().collect();
    let only_b: Vec<String> = b.difference(a).cloned().collect();
    let common: Vec<String> = a.intersection(b).cloned().collect();
    json!({ "only_a": only_a, "only_b": only_b, "common": common })
}

fn collect_session_sets(run_dir: &str) -> Result<(Value, BTreeSet<String>, BTreeSet<String>, BTreeSet<String>, BTreeSet<String>, BTreeSet<String>, BTreeSet<String>, BTreeSet<String>, BTreeSet<String>), String> {
    let b = load_session_bundle(run_dir)?;
    let sum = &b["summary"];
    let g = &b["process_graph"];
    let name = Path::new(run_dir)
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| run_dir.to_string());
    let meta = json!({
        "name": name,
        "run_dir": run_dir,
        "verdict": sum.get("verdict").and_then(|v| v.as_str()).unwrap_or("UNANALYZED"),
        "risk_score": sum.get("risk_score").and_then(|v| v.as_i64()).unwrap_or(0),
        "total_events": sum.get("total_events").or_else(|| g.get("total_events")).and_then(|v| v.as_i64()).unwrap_or(0),
        "process_count": g.get("nodes").and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0),
        "alert_count": b.get("alerts").and_then(|v| v.as_array()).map(|a| a.len()).unwrap_or(0),
    });

    let mut procs = BTreeSet::new();
    if let Some(arr) = g.get("nodes").and_then(|v| v.as_array()) {
        for n in arr {
            let img = n.get("image").and_then(|v| v.as_str()).unwrap_or("");
            let role = n.get("role").and_then(|v| v.as_str()).unwrap_or("");
            if !img.is_empty() {
                procs.insert(format!("{} [{}]", img, role));
            }
        }
    }

    let mut files_w = BTreeSet::new();
    let mut files_d = BTreeSet::new();
    let mut reg_set = BTreeSet::new();
    if let Some(ad) = sum.get("artifact_diff") {
        if let Some(obj) = ad.get("files_written").and_then(|v| v.as_object()) {
            for k in obj.keys() { files_w.insert(k.clone()); }
        }
        if let Some(obj) = ad.get("files_deleted").and_then(|v| v.as_object()) {
            for k in obj.keys() { files_d.insert(k.clone()); }
        }
        if let Some(obj) = ad.get("registry_set").and_then(|v| v.as_object()) {
            for k in obj.keys() { reg_set.insert(k.clone()); }
        }
    }

    let mut domains = BTreeSet::new();
    let mut ips = BTreeSet::new();
    if let Some(iocs) = b.get("iocs") {
        if let Some(arr) = iocs.get("domains").and_then(|v| v.as_array()) {
            for d in arr {
                if let Some(val) = d.get("value").and_then(|v| v.as_str()) { domains.insert(val.to_string()); }
            }
        }
        if let Some(arr) = iocs.get("ips").and_then(|v| v.as_array()) {
            for ip in arr {
                let addr = ip.get("ip").and_then(|v| v.as_str()).unwrap_or("");
                let port = ip.get("port").and_then(|v| v.as_i64()).unwrap_or(0);
                let proto = ip.get("proto").and_then(|v| v.as_str()).unwrap_or("");
                if !addr.is_empty() { ips.insert(format!("{}:{} ({})", addr, port, proto)); }
            }
        }
    }

    let mut mitre = BTreeSet::new();
    if let Some(obj) = sum.get("mitre_attack").and_then(|v| v.as_object()) {
        for (tid, info) in obj {
            let nm = info.get("name").and_then(|v| v.as_str()).unwrap_or("");
            mitre.insert(format!("{} — {}", tid, nm));
        }
    }

    let mut alerts = BTreeSet::new();
    if let Some(arr) = b.get("alerts").and_then(|v| v.as_array()) {
        for a in arr {
            let sev = a.get("severity").and_then(|v| v.as_str()).unwrap_or("");
            let rule = a.get("rule").and_then(|v| v.as_str()).unwrap_or("");
            let img = a.get("image").and_then(|v| v.as_str()).unwrap_or("");
            if !rule.is_empty() { alerts.insert(format!("[{}] {} ({})", sev, rule, img)); }
        }
    }

    Ok((meta, procs, files_w, files_d, reg_set, domains, ips, mitre, alerts))
}

pub fn compare_sessions(run_dir_a: &str, run_dir_b: &str) -> Result<Value, String> {
    let (ma, pa, fwa, fda, ra, da, ia, mta, aa) = collect_session_sets(run_dir_a)?;
    let (mb, pb, fwb, fdb, rb, db, ib, mtb, ab) = collect_session_sets(run_dir_b)?;
    Ok(json!({
        "session_a": ma,
        "session_b": mb,
        "processes": diff_sets(&pa, &pb),
        "files_written": diff_sets(&fwa, &fwb),
        "files_deleted": diff_sets(&fda, &fdb),
        "registry_set": diff_sets(&ra, &rb),
        "domains": diff_sets(&da, &db),
        "ips": diff_sets(&ia, &ib),
        "mitre": diff_sets(&mta, &mtb),
        "alerts": diff_sets(&aa, &ab),
    }))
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
            pair_src_pid: None,
            pair_dst_pid: None,
            resource_target: None,
            event_name: None,
            excluded_pids: None,
            search: None,
            evasion_only: false,
            remote_only: false,
            data_only: false,
            use_raw: false,
            ts_min: None,
            ts_max: None,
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
            pair_src_pid: None,
            pair_dst_pid: None,
            resource_target: None,
            event_name: None,
            excluded_pids: None,
            search: None,
            evasion_only: true,
            remote_only: false,
            data_only: false,
            use_raw: false,
            ts_min: None,
            ts_max: None,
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

    #[test]
    fn test_jsonl_op_by_op_payloads_and_graph() {
        let dir = std::env::temp_dir().join(format!("nanga_jsonl_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let jsonl = dir.join("1000_test.jsonl");
        let lines = [
            r#"{"timestamp":100,"pid":1000,"image":"loader.exe","ppid":500,"parent_image":"explorer.exe","tid":1001,"target_pid":2000,"target_image":"child.exe","category":"PROCESS","event":"ProcessCreate","ssn":2184,"scope":"remote","params":{"NewPid":"0x7D0","ParentPid":"0x3E8"},"returns":{"status":"0x0","status_name":"STATUS_SUCCESS"},"payload":"C:\\Temp\\child.exe --run","direct":true}"#,
            r#"{"timestamp":110,"pid":1000,"image":"loader.exe","ppid":500,"parent_image":"explorer.exe","tid":1001,"target_pid":3000,"target_image":"notepad.exe","category":"KERNEL","event":"NtWriteVirtualMemory","ssn":58,"scope":"remote","params":{"BaseAddress":"0x140000000","NumberOfBytesToWrite":"0x10"},"returns":{"status":"0x0","status_name":"STATUS_SUCCESS","NumberOfBytesWritten":"0x10"},"payload":"","written_data":"48656c6c6f205061796c6f616421","dump_file":"writevm_1000_to_3000.bin","direct":true}"#,
            r#"{"timestamp":120,"pid":2000,"image":"child.exe","ppid":1000,"parent_image":"loader.exe","tid":2001,"target_pid":0,"target_image":"","category":"FILE_SYSTEM","event":"NtWriteFile","ssn":3842,"scope":"local","params":{"Length":"0xB"},"returns":{"status":"0x0","status_name":"STATUS_SUCCESS"},"payload":"C:\\Users\\Public\\drop.txt","written_data":"44726f7070656446696c65","direct":false}"#,
            r#"{"timestamp":130,"pid":2000,"image":"child.exe","ppid":1000,"parent_image":"loader.exe","tid":2001,"target_pid":0,"target_image":"","category":"NETWORK","event":"ConnectV4","ssn":19969,"scope":"local","params":{"RemoteAddress":"198.51.100.10","RemotePort":"443","Protocol":"TCP"},"returns":{"status":"0x0","status_name":"STATUS_SUCCESS"},"payload":"","direct":false}"#,
        ];
        fs::write(&jsonl, lines.join("\n") + "\n").unwrap();
        let raw_jsonl = dir.join("1000_test_raw.jsonl");
        let extra_raw = r#"{"timestamp":140,"pid":9999,"image":"services.exe","ppid":500,"parent_image":"wininit.exe","tid":9991,"target_pid":0,"target_image":"","category":"REGISTRY","event":"RegNtPreSetValueKey","ssn":2457,"scope":"local","params":{"Type":"4"},"returns":{"status":"0x0","status_name":"STATUS_SUCCESS"},"payload":"\\REGISTRY\\MACHINE\\SYSTEM\\CurrentControlSet\\Services\\TestSvc\\Start","written_data":"04000000","direct":false}"#;
        fs::write(&raw_jsonl, lines.join("\n") + "\n" + extra_raw + "\n").unwrap();

        let dir_s = dir.to_string_lossy().to_string();
        let bundle = load_session_bundle(&dir_s).expect("load_session_bundle on JSONL-only dir failed");
        assert_eq!(bundle["has_raw_jsonl"], true);
        let g = &bundle["process_graph"];
        assert_eq!(g["source"], "jsonl");
        assert_eq!(g["nodes"].as_array().unwrap().len(), 3);
        assert_eq!(g["edges"].as_array().unwrap().len(), 2);
        assert_eq!(g["resource_nodes"].as_array().unwrap().len(), 2);

        // Verify op-by-op payload preservation with data_only=true
        let data_page = query_events(EventQuery {
            run_dir: dir_s.clone(),
            category: None,
            pid: None,
            pair_src_pid: None,
            pair_dst_pid: None,
            resource_target: None,
            event_name: None,
            excluded_pids: None,
            search: None,
            evasion_only: false,
            remote_only: false,
            data_only: true,
            use_raw: false,
            ts_min: None,
            ts_max: None,
            limit: 50,
            offset: 0,
        })
        .expect("jsonl data_only query failed");
        assert_eq!(data_page.source, "jsonl");
        assert_eq!(data_page.total, 2);
        assert_eq!(data_page.rows[0]["written_data_text"], "Hello Payload!");
        assert_eq!(data_page.rows[0]["dump_file"], "writevm_1000_to_3000.bin");
        assert!(data_page.rows[0]["returns_json"].as_str().unwrap().contains("NumberOfBytesWritten"));
        assert!(data_page.rows[0]["raw_json"].as_str().unwrap().contains("48656c6c6f205061796c6f616421"));

        // Verify lazy cached raw_session.db + FTS5 search on *_raw.jsonl
        let raw_page = query_events(EventQuery {
            run_dir: dir_s.clone(),
            category: None,
            pid: None,
            pair_src_pid: None,
            pair_dst_pid: None,
            resource_target: None,
            event_name: None,
            excluded_pids: None,
            search: Some("TestSvc".into()),
            evasion_only: false,
            remote_only: false,
            data_only: false,
            use_raw: true,
            ts_min: None,
            ts_max: None,
            limit: 50,
            offset: 0,
        })
        .expect("raw_sqlite FTS5 query failed");
        assert_eq!(raw_page.source, "raw_sqlite");
        assert!(dir.join("raw_session.db").is_file());
        assert_eq!(raw_page.total, 1);
        assert_eq!(raw_page.rows[0]["image"], "services.exe");

        // Verify exact pair edge query (1000 -> 3000)
        let edge_page = query_events(EventQuery {
            run_dir: dir_s.clone(),
            category: None,
            pid: None,
            pair_src_pid: Some(1000),
            pair_dst_pid: Some(3000),
            resource_target: None,
            event_name: None,
            excluded_pids: None,
            search: None,
            evasion_only: false,
            remote_only: false,
            data_only: false,
            use_raw: false,
            ts_min: None,
            ts_max: None,
            limit: 50,
            offset: 0,
        })
        .expect("pair query failed");
        assert_eq!(edge_page.total, 1);
        assert_eq!(edge_page.rows[0]["event"], "NtWriteVirtualMemory");

        // Verify notes.json persistence & session compare
        save_session_notes(&dir_s, json!({
            "session_note": "Confirmed loader injection",
            "bookmarks": [{"id": "b1", "kind": "event", "ref_id": "2", "title": "WriteVM", "tag": "injection", "note": "shellcode"}]
        })).expect("save_session_notes failed");
        let loaded_notes = load_session_notes(&dir_s).expect("load_session_notes failed");
        assert_eq!(loaded_notes["session_note"], "Confirmed loader injection");
        assert_eq!(loaded_notes["bookmarks"].as_array().unwrap().len(), 1);

        let cmp = compare_sessions(&dir_s, &dir_s).expect("compare_sessions failed");
        assert_eq!(cmp["processes"]["only_a"].as_array().unwrap().len(), 0);
        assert_eq!(cmp["processes"]["common"].as_array().unwrap().len(), 3);

        let _ = fs::remove_dir_all(&dir);
    }
}
