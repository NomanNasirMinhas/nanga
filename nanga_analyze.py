#!/usr/bin/env python3
"""
Nanga Post-Capture & Offline Process Analyzer (zero third-party dependencies).

Consumes a Nanga run directory (or single .jsonl file) and generates:
  1. summary.json       — System Artifact Diff (files, decoded registry, named objects, process tree, dumps)
  2. iocs.json / .csv   — Deduplicated raw + defanged IOCs (domains, IPs, URLs, hashes, pipes, persistence)
  3. iocs_stix.json     — Valid STIX 2.1 Indicator Bundle (MISP / OpenCTI / SIEM ready)
  4. http_streams.json  — Reconstructed HTTP/TLS/WinHTTP/WinINet/OpenSSL conversations
  5. session.db         — Indexed SQLite database with prebuilt analyst views
  6. report.html        — Self-contained offline interactive HTML triage dashboard

Usage:
  python nanga_analyze.py <run_dir_or_jsonl>
  python nanga_analyze.py <run_dir> --pivots
  python nanga_analyze.py <run_dir> --sql "SELECT * FROM v_injections LIMIT 20"
"""

import argparse
import collections
import csv
import datetime
import hashlib
import html
import ipaddress
import json
import math
import os
import re
import sqlite3
import struct
import sys
import uuid

STIX_NS = uuid.UUID("6e1a4f2a-1b5d-4e5c-9a1b-1c2d3e4f5061")

# ---------------------------------------------------------------------------
# MITRE ATT&CK Rule & Technique Catalog
# ---------------------------------------------------------------------------
MITRE_CATALOG = {
    "T1055.001": ("Defense Evasion", "DLL / Remote Memory Injection", 25),
    "T1055.003": ("Defense Evasion", "Thread Execution Hijacking", 25),
    "T1055.004": ("Defense Evasion", "Asynchronous Procedure Call (APC) Injection", 25),
    "T1055.012": ("Defense Evasion", "Process Hollowing", 35),
    "T1106":     ("Execution",       "Native API / Direct & Indirect Syscalls", 30),
    "T1134.004": ("Defense Evasion", "Parent PID Spoofing", 30),
    "T1134.001": ("Privilege Escalation", "Token Impersonation / Privilege Manipulation", 18),
    "T1003.001": ("Credential Access", "LSASS Memory Access", 40),
    "T1003.002": ("Credential Access", "SAM / Security Hive / NTDS Access", 40),
    "T1547.001": ("Persistence",     "Registry Run Keys / Startup Folder", 22),
    "T1543.003": ("Persistence",     "Windows Service Creation / Modification", 20),
    "T1546.012": ("Persistence",     "Image File Execution Options Injection", 25),
    "T1053.005": ("Persistence",     "Scheduled Task / Job Creation", 20),
    "T1059.001": ("Execution",       "PowerShell Encoded / Download Cradle", 22),
    "T1047":     ("Execution",       "Windows Management Instrumentation (WMI)", 18),
    "T1218":     ("Defense Evasion", "System Binary Proxy Execution (LOLBin)", 20),
    "T1068":     ("Privilege Escalation", "BYOVD / Kernel Driver Exploitation Primitive", 35),
    "T1027":     ("Defense Evasion", "Obfuscated / Packed Payload (RWX / High Entropy)", 20),
    "T1622":     ("Defense Evasion", "Debugger Evasion (ThreadHideFromDebugger)", 18),
    "T1070.004": ("Defense Evasion", "Indicator Removal: File Deletion", 10),
    "T1071":     ("Command and Control", "Application Layer / Named Pipe C2", 18),
    "T1071.001": ("Command and Control", "Web Protocols (HTTP/HTTPS/TLS)", 12),
    "T1057":     ("Discovery",       "Process / System Information Discovery", 6),
    "T1562.001": ("Defense Evasion", "Impair Defenses / AV-EDR Kill / Tampering", 30),
    "T1489":     ("Impact",          "Service Stop / Disruption", 25),
    "T1490":     ("Impact",          "Inhibit System Recovery (Shadow Copy Delete)", 35),
}

ALERT_TO_MITRE = {
    "DIRECT_SYSCALL":          "T1106",
    "INDIRECT_SYSCALL":        "T1106",
    "UNBACKED_CALLER_MEMORY":  "T1027",
    "PPID_SPOOFING":           "T1134.004",
    "LSASS_CREDENTIAL_ACCESS": "T1003.001",
    "CREDENTIAL_HIVE_ACCESS":  "T1003.002",
    "PROCESS_HOLLOWING":       "T1055.012",
    "REMOTE_INJECTION_CHAIN":  "T1055.001",
    "RWX_MEMORY_PROTECTION":   "T1027",
    "KERNEL_DRIVER_LOAD":      "T1068",
    "BYOVD_DRIVER_ABUSE":      "T1068",
    "PHYSICAL_MEMORY_OPEN":    "T1068",
    "TOKEN_PRIVILEGE_ABUSE":   "T1134.001",
    "ANTI_DEBUG_HIDE_THREAD":  "T1622",
    "CRITICAL_PROCESS_FLAG":   "T1562.001",
    "AV_EDR_KILL_ATTEMPT":     "T1562.001",
    "AMSI_ETW_TAMPERING":      "T1562.001",
    "SERVICE_TAMPERING":       "T1543.003",
    "SERVICE_STOP_COMMAND":    "T1489",
    "SHADOW_COPY_DELETION":    "T1490",
    "WMI_OR_SCHTASK_EXEC":     "T1053.005",
    "SCHTASK_PERSISTENCE":     "T1053.005",
    "NAMED_PIPE_C2":           "T1071",
    "REGISTRY_PERSISTENCE":    "T1547.001",
    "DUMPED_PE_PAYLOAD":       "T1027",
    "HIGH_ENTROPY_PAYLOAD":    "T1027",
}

TACTIC_ORDER = [
    "Execution", "Persistence", "Privilege Escalation",
    "Defense Evasion", "Credential Access", "Discovery",
    "Command and Control", "Impact",
]

SECURITY_PROC_TOKENS = (
    "msmpeng", "mpdefendercore", "nissrv", "mssense", "senseir", "securityhealth",
    "csfalcon", "sentinelagent", "sentinelone", "cb.exe", "carbonblack", "cylancesvc",
    "ekrn.exe", "avp.exe", "mcshield", "sophos", "sysmon", "windefend", "crowdstrike",
)

INDIRECT_SPAWN_HOSTS = {
    "services.exe", "wmiprvse.exe", "svchost.exe", "dllhost.exe", "taskeng.exe", "taskhostw.exe",
}

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def defang_domain(d: str) -> str:
    return d.replace(".", "[.]") if d else ""

def defang_url(u: str) -> str:
    u = re.sub(r"^https://", "hxxps://", u, flags=re.I)
    u = re.sub(r"^http://", "hxxp://", u, flags=re.I)
    return u.replace(".", "[.]")

def is_public_ip(ip_str: str) -> bool:
    if not ip_str:
        return False
    try:
        ip = ipaddress.ip_address(ip_str)
        return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified)
    except ValueError:
        return False

def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = collections.Counter(data)
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())

def detect_magic(data: bytes) -> str:
    if len(data) >= 2 and data[:2] == b"MZ":
        return "PE/MZ Executable"
    if len(data) >= 4 and data[:4] == b"\x7fELF":
        return "ELF Binary"
    if len(data) >= 4 and data[:4] == b"PK\x03\x04":
        return "ZIP/Office Archive"
    if len(data) >= 4 and data[:4] == b"%PDF":
        return "PDF Document"
    if len(data) >= 2 and data[:2] in (b"#!", b"@e", b"<h", b"<?", b"{\n"):
        return "Text/Script"
    printable = sum(1 for b in data[:256] if 32 <= b < 127 or b in (9, 10, 13))
    if data[:256] and printable / len(data[:256]) > 0.85:
        return "ASCII Text"
    return "Binary / Shellcode"

def extract_interesting_strings(data: bytes, limit: int = 20) -> list:
    found = []
    seen = set()
    # ASCII strings >= 6 chars
    for m in re.finditer(rb"[\x20-\x7e]{6,120}", data[:262144]):
        s = m.group(0).decode("ascii", errors="ignore").strip()
        if s and s not in seen:
            seen.add(s)
            found.append(s)
            if len(found) >= limit:
                return found
    # UTF-16LE strings >= 6 chars
    for m in re.finditer(rb"(?:[\x20-\x7e]\x00){6,80}", data[:262144]):
        s = m.group(0).decode("utf-16le", errors="ignore").strip()
        if s and s not in seen:
            seen.add(s)
            found.append(s)
            if len(found) >= limit:
                return found
    return found

def decode_reg_value(reg_type, written_hex: str) -> str:
    if not written_hex:
        return ""
    try:
        raw = bytes.fromhex(written_hex)
    except ValueError:
        return written_hex[:120]
    t = 0
    try:
        t = int(str(reg_type), 0)
    except Exception:
        pass
    if t in (1, 2, 7):  # REG_SZ, REG_EXPAND_SZ, REG_MULTI_SZ
        try:
            txt = raw.decode("utf-16le", errors="replace").rstrip("\x00").replace("\x00", " | ")
            return txt[:200]
        except Exception:
            pass
    if t == 4 and len(raw) >= 4:  # REG_DWORD
        val = struct.unpack("<I", raw[:4])[0]
        return f"0x{val:08X} ({val})"
    if t == 11 and len(raw) >= 8:  # REG_QWORD
        val = struct.unpack("<Q", raw[:8])[0]
        return f"0x{val:016X} ({val})"
    return "hex:" + written_hex[:80] + ("..." if len(written_hex) > 80 else "")

def decode_payload_hex(hex_str: str, reg_type=None) -> str:
    """Decode hex-encoded written_data / agent data into a readable text preview."""
    if not hex_str:
        return ""
    if reg_type is not None:
        return decode_reg_value(reg_type, hex_str)
    try:
        raw = bytes.fromhex(hex_str)
    except ValueError:
        return hex_str[:512]
    if not raw:
        return ""
    if len(raw) >= 2 and raw[:2] == b"MZ":
        return f"[PE/MZ Executable, {len(raw)} B]"
    # Detect UTF-16LE text (alternating ASCII + NUL)
    if len(raw) >= 4 and len(raw) % 2 == 0:
        nul_odd = sum(1 for i in range(1, min(len(raw), 128), 2) if raw[i] == 0)
        asc_even = sum(1 for i in range(0, min(len(raw), 128), 2) if 32 <= raw[i] < 127 or raw[i] in (9, 10, 13))
        pairs = min(len(raw), 128) // 2
        if pairs >= 2 and nul_odd >= pairs * 0.7 and asc_even >= pairs * 0.6:
            txt = raw.decode("utf-16le", errors="replace").rstrip("\x00").replace("\x00", " ")
            if txt.strip():
                return txt[:1024]
    # Printable UTF-8 / ASCII
    sample = raw[:1024]
    printable = sum(1 for b in sample if 32 <= b < 127 or b in (9, 10, 13))
    if sample and printable / len(sample) >= 0.75:
        return sample.decode("utf-8", errors="replace")
    # Fallback: show any embedded printable strings or hex preview
    strs = extract_interesting_strings(raw, limit=4)
    if strs:
        return f"[Binary {len(raw)} B] " + " | ".join(strs)[:512]
    return f"[Binary {len(raw)} B] hex:{hex_str[:96]}" + ("..." if len(hex_str) > 96 else "")


INJECTION_EVENTS = {
    "NtWriteVirtualMemory", "NtCreateThreadEx", "NtQueueApcThread",
    "NtSetContextThread", "NtMapViewOfSection", "NtAllocateVirtualMemory",
    "NtProtectVirtualMemory", "NtUnmapViewOfSection",
}

SPAWN_EVENTS = {
    "ProcessCreate", "NtCreateUserProcess", "NtCreateProcessEx",
}


def short_resource_label(kind: str, full: str) -> str:
    if not full:
        return kind
    if kind == "file":
        parts = full.replace("/", "\\").rstrip("\\").split("\\")
        return "\\".join(parts[-2:]) if len(parts) >= 2 else parts[-1]
    if kind == "registry":
        parts = full.rstrip("\\").split("\\")
        return "\\".join(parts[-3:]) if len(parts) >= 3 else full
    return full


def safe_int(v, default=0) -> int:
    if v is None:
        return default
    if isinstance(v, int):
        return v
    try:
        return int(str(v), 0)
    except Exception:
        return default

def parse_ip_port_from_params(params: dict):
    """Extract (local_ip, local_port, remote_ip, remote_port, proto) from reader NETWORK params."""
    def clean_ip(val):
        if not val:
            return ""
        s = str(val)
        # Format may be "10.0.0.2" or "10.0.0.2:443"
        if ":" in s and s.count(":") == 1:
            return s.split(":")[0]
        return s.strip("[]")

    lip = clean_ip(params.get("LocalAddress") or params.get("LocalIP") or params.get("local_ip") or "")
    rip = clean_ip(params.get("RemoteAddress") or params.get("RemoteIP") or params.get("remote_ip") or "")
    lport = safe_int(params.get("LocalPort") or params.get("local_port"), 0)
    rport = safe_int(params.get("RemotePort") or params.get("remote_port"), 0)
    proto = str(params.get("Protocol") or params.get("proto") or "")

    # Fallback: parse "TCP 10.0.0.2:54321 -> 1.2.3.4:443" if stored in Flow/Endpoint
    flow = str(params.get("Flow") or params.get("Connection") or "")
    if not rip and "->" in flow:
        m = re.search(r"(\w+)\s+([\d\.a-fA-F:]+):(\d+)\s*->\s*([\d\.a-fA-F:]+):(\d+)", flow)
        if m:
            proto, lip, lport, rip, rport = m.group(1), m.group(2), int(m.group(3)), m.group(4), int(m.group(5))
    return lip, lport, rip, rport, proto


# ---------------------------------------------------------------------------
# Core Analyzer
# ---------------------------------------------------------------------------
class NangaAnalyzer:
    def __init__(self, target_path: str, use_raw: bool = False):
        if os.path.isdir(target_path):
            self.run_dir = os.path.abspath(target_path)
            self.raw_jsonl_paths = self._find_raw_jsonls(self.run_dir)
            self.raw_jsonl_path = self.raw_jsonl_paths[0] if self.raw_jsonl_paths else ""
            if use_raw and self.raw_jsonl_paths:
                self.jsonl_paths = self.raw_jsonl_paths
            else:
                self.jsonl_paths = self._find_all_jsonls(self.run_dir)
            self.jsonl_path = self.jsonl_paths[0] if self.jsonl_paths else ""
        else:
            self.jsonl_path = os.path.abspath(target_path)
            self.jsonl_paths = [self.jsonl_path]
            self.run_dir = os.path.dirname(self.jsonl_path)
            self.raw_jsonl_paths = self._find_raw_jsonls(self.run_dir)
            self.raw_jsonl_path = self.raw_jsonl_paths[0] if self.raw_jsonl_paths else ""

        self.alerts_path = os.path.join(self.run_dir, "alerts.jsonl")
        self.procs_path  = os.path.join(self.run_dir, "processes.json")
        self.pcap_path   = os.path.join(self.run_dir, "capture.pcapng")

        self.processes = {}       # pid -> dict
        self.alerts = []          # list of alert dicts
        self._alert_dedupe = set()
        self.custom_rules = []
        self.mitre_hits = collections.defaultdict(lambda: {"count": 0, "pids": set(), "evidence": []})

        # Artifact diff accumulators
        self.files_created  = {}  # path -> {pid, image, count}
        self.files_written  = {}  # path -> {pid, image, bytes, writes}
        self.files_deleted  = {}  # path -> {pid, image, snapshot}
        self.reg_set        = {}  # key_val -> {pid, image, type, value, count}
        self.reg_deleted    = {}  # key_val -> {pid, image}
        self.named_objects  = collections.defaultdict(set)  # kind -> set(names)
        self.dlls_loaded    = collections.defaultdict(set)  # pid -> set(dlls)
        self.drivers_loaded = []

        # Network & Agent stream accumulators
        self.dns_queries    = collections.OrderedDict()  # domain -> {pids, count}
        self.tls_hosts      = collections.OrderedDict()  # host -> {pids, count}
        self.net_flows      = {}  # (pid, rip, rport, proto) -> {image, count, directions}
        self.agent_chunks   = collections.defaultdict(list)  # (pid, stream_id, dir, family) -> [(seq, bytes, host)]
        self.stream_hosts   = {}  # (pid, stream_id) -> host
        self.http_streams   = []
        self.dumped_files   = []

        # Event stats & timeline sample
        self.total_events = 0
        self.payload_event_count = 0
        self.cat_counts   = collections.Counter()
        self.event_counts = collections.Counter()
        self.pid_event_counts = collections.Counter()
        self.pid_cat_counts   = collections.defaultdict(collections.Counter)
        self.pid_payload_counts = collections.Counter()
        self.pid_first_ts = {}
        self.pid_last_ts  = {}
        self.exited_pids  = set()
        self.timeline_highlights = []
        self.html_events  = []  # Full op-by-op event sample for report.html

        # Op-by-op graph accumulators built from ALL JSONL events
        self.spawn_edges = {}      # (src_pid, dst_pid) -> {apis, count, first_ts, last_ts, payload_count, ops}
        self.proc_edges  = {}      # (src_pid, dst_pid, kind) -> {apis, count, first_ts, last_ts, payload_count, ops}
        self.resource_nodes = {}   # res_id -> {id, kind, label, full, count, payload_count, pids}
        self.resource_edges = {}   # (pid, res_id, kind) -> {apis, count, first_ts, last_ts, payload_count, ops}

        # SQLite streaming handle (avoids high RAM on 500k+ line EDR captures)
        self._db_conn = None
        self._db_cur  = None
        self._db_batch = []

    @staticmethod
    def _find_all_jsonls(run_dir: str) -> list:
        cands = []
        for fn in sorted(os.listdir(run_dir)):
            if fn.endswith(".jsonl") and fn != "alerts.jsonl" and not fn.endswith("_raw.jsonl"):
                full = os.path.join(run_dir, fn)
                if os.path.isfile(full):
                    cands.append(full)
        return cands

    @staticmethod
    def _find_raw_jsonls(run_dir: str) -> list:
        cands = []
        if not os.path.isdir(run_dir):
            return cands
        for fn in sorted(os.listdir(run_dir)):
            if fn.endswith("_raw.jsonl"):
                full = os.path.join(run_dir, fn)
                if os.path.isfile(full):
                    cands.append(full)
        return cands

    def _add_mitre(self, tech_id: str, pid: int, evidence: str):
        if tech_id not in MITRE_CATALOG:
            return
        m = self.mitre_hits[tech_id]
        m["count"] += 1
        if pid:
            m["pids"].add(pid)
        if len(m["evidence"]) < 8 and evidence not in m["evidence"]:
            m["evidence"].append(evidence)

    def _load_processes_json(self):
        if not os.path.isfile(self.procs_path):
            return
        try:
            with open(self.procs_path, "r", encoding="utf-8", errors="replace") as f:
                arr = json.load(f)
            for p in arr:
                pid = int(p.get("pid", 0))
                if pid:
                    self.processes[pid] = p
        except Exception:
            pass

    def _load_alerts_jsonl(self):
        if not os.path.isfile(self.alerts_path):
            return
        with open(self.alerts_path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    a = json.loads(line)
                except Exception:
                    continue
                rule = a.get("rule", "")
                mitre = ALERT_TO_MITRE.get(rule, "")
                a["mitre"] = mitre
                self._alert_dedupe.add((rule, safe_int(a.get("pid"), 0), safe_int(a.get("target_pid"), 0)))
                self.alerts.append(a)
                if mitre:
                    self._add_mitre(mitre, int(a.get("pid", 0)), f"{rule}: {a.get('detail', '')}")

    def _emit_offline_alert(self, ts: int, severity: str, rule: str, mitre: str, pid: int, tpid: int, image: str, detail: str):
        key = (rule, pid, tpid)
        if key in self._alert_dedupe:
            return
        self._alert_dedupe.add(key)
        self.alerts.append({
            "timestamp": ts,
            "severity": severity,
            "rule": rule,
            "mitre": mitre,
            "pid": pid,
            "target_pid": tpid,
            "image": image,
            "detail": detail[:260],
        })
        if mitre:
            self._add_mitre(mitre, pid, f"{rule}: {detail[:180]}")

    def _load_custom_rules(self):
        script_dir = os.path.dirname(os.path.abspath(__file__))
        candidates = [
            os.path.join(self.run_dir, "rules.json"),
            os.path.join(script_dir, "rules.json"),
            os.path.join(script_dir, "..", "..", "..", "rules.json"),
        ]
        loaded = []
        seen_ids = set()
        for cp in candidates:
            if not os.path.isfile(cp):
                continue
            try:
                with open(cp, "r", encoding="utf-8", errors="replace") as f:
                    arr = json.load(f)
                if not isinstance(arr, list):
                    continue
                for r in arr:
                    rid = str(r.get("id") or "")
                    if not rid or rid in seen_ids:
                        continue
                    seen_ids.add(rid)
                    loaded.append({
                        "id": rid,
                        "severity": str(r.get("severity") or "MEDIUM").upper(),
                        "mitre": str(r.get("mitre") or ""),
                        "category": str(r.get("category") or "").upper(),
                        "event_re": re.compile(r["event_regex"]) if r.get("event_regex") else None,
                        "payload_re": re.compile(r["payload_regex"]) if r.get("payload_regex") else None,
                        "params_re": re.compile(r["params_regex"]) if r.get("params_regex") else None,
                        "description": str(r.get("description") or rid),
                    })
            except Exception:
                continue
        self.custom_rules = loaded

    def _eval_offline_and_custom_rules(self, ts: int, pid: int, tpid: int, img: str, timg: str, cat: str, ev: str, payload: str, params_json: str, written_text: str):
        # Built-in offline behavioral checks (backfills detections even on older captures without alerts.jsonl)
        if ev in ("NtTerminateProcess", "NtOpenProcess") and tpid > 4 and tpid != pid and timg:
            low_t = timg.lower()
            if any(tok in low_t for tok in SECURITY_PROC_TOKENS):
                if ev == "NtTerminateProcess" or "TERMINATE" in params_json.upper() or "ALL_ACCESS" in params_json.upper():
                    self._emit_offline_alert(ts, "CRITICAL", "AV_EDR_KILL_ATTEMPT", "T1562.001", pid, tpid, img,
                        f"{ev} targeting security process {timg}({tpid})")
        if ev in ("NtProtectVirtualMemory", "NtWriteVirtualMemory") and ("amsi.dll" in payload.lower() or "etweventwrite" in written_text.lower()):
            self._emit_offline_alert(ts, "CRITICAL", "AMSI_ETW_TAMPERING", "T1562.001", pid, tpid, img,
                f"Potential AMSI/ETW memory tampering via {ev} ({payload})")

        # User-defined rules from rules.json
        if not self.custom_rules:
            return
        cat_u = cat.upper()
        hay_pl = payload if not written_text else f"{payload} {written_text}"
        for rule in self.custom_rules:
            if rule["category"] and rule["category"] != cat_u:
                continue
            if rule["event_re"] and not rule["event_re"].search(ev):
                continue
            if rule["payload_re"] and not rule["payload_re"].search(hay_pl):
                continue
            if rule["params_re"] and not rule["params_re"].search(params_json):
                continue
            detail = f"{rule['description']} ({ev}: {(payload or params_json)[:160]})"
            self._emit_offline_alert(ts, rule["severity"], rule["id"], rule["mitre"], pid, tpid, img, detail)

    def _correlate_indirect_spawns(self):
        """Correlate indirect spawns (SCM/WMI/Task Scheduler/COM) from *_raw.jsonl within +/- 3s of target activity."""
        if not self.raw_jsonl_paths or not self.processes:
            return
        target_pids = set(self.processes.keys())
        root_pid = self._parse_root_pid() or (next(iter(sorted(target_pids)), 0))
        if not root_pid:
            return
        # Determine capture time window of tracked processes (FILETIME 100ns ticks; 3s = 30_000_000)
        ts_vals = [t for t in list(self.pid_first_ts.values()) + list(self.pid_last_ts.values()) if t > 10**16]
        if not ts_vals:
            return
        win_start = min(ts_vals) - 10_000_000
        win_end   = max(ts_vals) + 30_000_000

        seen_indirect = set()
        for rjp in self.raw_jsonl_paths:
            if not os.path.isfile(rjp):
                continue
            try:
                with open(rjp, "r", encoding="utf-8", errors="replace") as f:
                    for line_no, line in enumerate(f, 1):
                        if line_no > 400_000:
                            break
                        if '"ProcessCreate"' not in line:
                            continue
                        try:
                            rec = json.loads(line)
                        except Exception:
                            continue
                        if rec.get("event") != "ProcessCreate":
                            continue
                        host_pid = safe_int(rec.get("pid"), 0)
                        child_pid = safe_int(rec.get("target_pid"), 0)
                        host_img = str(rec.get("image") or "")
                        child_img = str(rec.get("target_image") or "")
                        ts = safe_int(rec.get("timestamp"), 0)
                        if child_pid <= 4 or child_pid in target_pids or child_pid in seen_indirect:
                            continue
                        if host_img.lower() not in INDIRECT_SPAWN_HOSTS:
                            continue
                        if ts and (ts < win_start or ts > win_end):
                            continue
                        seen_indirect.add(child_pid)
                        payload = str(rec.get("payload") or "")
                        self.processes.setdefault(child_pid, {
                            "pid": child_pid, "ppid": host_pid, "real_creator_pid": 0,
                            "ppid_spoofed": False, "is_wow64": False,
                            "image": child_img or f"pid_{child_pid}", "full_path": "",
                            "cmdline": payload, "sha256": "", "signed_status": "UNKNOWN",
                            "signer": "", "integrity": "Unknown", "privileges": [],
                        })
                        op_rec = {
                            "line_no": line_no, "timestamp": ts, "pid": root_pid, "tid": 0,
                            "target_pid": child_pid, "category": "PROCESS",
                            "event": f"IndirectSpawn({host_img})", "status_name": "CORRELATED",
                            "payload": payload[:280], "params": "", "returns": "",
                            "written_preview": "", "bytes_len": 0, "dump_file": "", "has_data": False,
                        }
                        self._record_edge_op(self.proc_edges, (root_pid, child_pid, "indirect_spawn"), ts, f"via {host_img}", op_rec, False)
            except Exception:
                continue

    def _scan_dumped_files(self):
        if not os.path.isdir(self.run_dir):
            return
        for fn in sorted(os.listdir(self.run_dir)):
            if not (fn.startswith("writevm_") or fn.startswith("unpacked_") or fn.startswith("deleted_")):
                continue
            full = os.path.join(self.run_dir, fn)
            if not os.path.isfile(full):
                continue
            try:
                with open(full, "rb") as f:
                    data = f.read(16 * 1024 * 1024)
            except Exception:
                continue
            sha = hashlib.sha256(data).hexdigest()
            ent = round(shannon_entropy(data[:65536]), 2)
            magic = detect_magic(data)
            kind = "WRITEVM" if fn.startswith("writevm_") else ("UNPACKED" if fn.startswith("unpacked_") else "DELETED_FILE")
            m_pid = re.search(r"pid(\d+)", fn)
            pid = int(m_pid.group(1)) if m_pid else 0
            strings = extract_interesting_strings(data, limit=12)
            rec = {
                "filename": fn,
                "path": full,
                "kind": kind,
                "pid": pid,
                "size": len(data),
                "sha256": sha,
                "entropy": ent,
                "magic": magic,
                "strings": strings,
            }
            self.dumped_files.append(rec)
            if magic == "PE/MZ Executable" or ent >= 7.2:
                self._add_mitre("T1027", pid, f"Dumped {kind} ({fn}): {magic}, entropy={ent}")

    def _init_sqlite_events(self, db_path: str):
        if os.path.exists(db_path):
            os.remove(db_path)
        self._db_conn = sqlite3.connect(db_path)
        self._db_cur = self._db_conn.cursor()
        self._db_cur.executescript("""
            PRAGMA journal_mode = OFF;
            PRAGMA synchronous = OFF;
            CREATE TABLE events (
                line_no INTEGER PRIMARY KEY,
                timestamp INTEGER,
                pid INTEGER,
                ppid INTEGER,
                tid INTEGER,
                target_pid INTEGER,
                image TEXT,
                parent_image TEXT,
                target_image TEXT,
                category TEXT,
                event TEXT,
                ssn INTEGER,
                scope TEXT,
                direct INTEGER,
                direct_syscall INTEGER,
                indirect_syscall INTEGER,
                unbacked_caller INTEGER,
                driver_origin INTEGER,
                ppid_spoofed INTEGER,
                real_creator_pid INTEGER,
                wow64 INTEGER,
                user_rip TEXT,
                payload TEXT,
                params_json TEXT,
                returns_json TEXT,
                status TEXT,
                status_name TEXT,
                written_data TEXT,
                written_data_text TEXT,
                agent_data TEXT,
                stream_id TEXT,
                host TEXT,
                bytes_len INTEGER,
                dump_file TEXT,
                call_stack_json TEXT,
                has_payload INTEGER,
                raw_json TEXT
            );
            CREATE TABLE processes (
                pid INTEGER PRIMARY KEY,
                ppid INTEGER,
                real_creator_pid INTEGER,
                ppid_spoofed INTEGER,
                is_wow64 INTEGER,
                image TEXT,
                full_path TEXT,
                cmdline TEXT,
                sha256 TEXT,
                signed_status TEXT,
                signer TEXT,
                integrity TEXT,
                privileges TEXT,
                event_count INTEGER
            );
            CREATE TABLE alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp INTEGER,
                severity TEXT,
                rule TEXT,
                mitre_id TEXT,
                pid INTEGER,
                target_pid INTEGER,
                image TEXT,
                detail TEXT
            );
            CREATE TABLE iocs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                type TEXT,
                value TEXT,
                defanged TEXT,
                context TEXT
            );
            CREATE TABLE http_streams (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                pid INTEGER,
                image TEXT,
                stream_id TEXT,
                family TEXT,
                direction TEXT,
                host TEXT,
                method TEXT,
                url TEXT,
                user_agent TEXT,
                status TEXT,
                total_bytes INTEGER,
                preview TEXT
            );
            CREATE TABLE dumped_artifacts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                filename TEXT,
                kind TEXT,
                pid INTEGER,
                size INTEGER,
                sha256 TEXT,
                entropy REAL,
                magic TEXT
            );
            CREATE TABLE graph_nodes (
                node_id TEXT PRIMARY KEY,
                node_type TEXT,
                pid INTEGER,
                label TEXT,
                full_name TEXT,
                role TEXT,
                event_count INTEGER,
                payload_count INTEGER,
                exited INTEGER,
                meta_json TEXT
            );
            CREATE TABLE graph_edges (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                src_id TEXT,
                dst_id TEXT,
                kind TEXT,
                apis_json TEXT,
                count INTEGER,
                payload_count INTEGER,
                first_ts INTEGER,
                last_ts INTEGER,
                ops_json TEXT
            );
        """)

    def _flush_event_batch(self):
        if not self._db_batch or self._db_cur is None:
            return
        self._db_cur.executemany(
            "INSERT INTO events VALUES (" + ",".join(["?"] * 37) + ")",
            self._db_batch,
        )
        self._db_batch.clear()

    def _record_edge_op(self, store: dict, key, ts: int, ev: str, op_rec: dict, has_data: bool):
        edge = store.get(key)
        if edge is None:
            edge = {
                "apis": set(),
                "count": 0,
                "payload_count": 0,
                "first_ts": ts,
                "last_ts": ts,
                "ops": [],
            }
            store[key] = edge
        edge["apis"].add(ev)
        edge["count"] += 1
        if has_data:
            edge["payload_count"] += 1
        if ts and (edge["first_ts"] == 0 or ts < edge["first_ts"]):
            edge["first_ts"] = ts
        if ts > edge["last_ts"]:
            edge["last_ts"] = ts
        if len(edge["ops"]) < 60:
            edge["ops"].append(op_rec)

    def _record_resource(self, pid: int, res_kind: str, full_target: str, ts: int, ev: str, op_rec: dict, has_data: bool):
        if not pid or not full_target or full_target == "<Unknown File>":
            return
        norm = full_target.strip()
        if not norm:
            return
        res_id = f"{res_kind}:{norm.lower()}"
        rn = self.resource_nodes.get(res_id)
        if rn is None:
            rn = {
                "id": res_id,
                "kind": res_kind,
                "label": short_resource_label(res_kind, norm),
                "full": norm,
                "count": 0,
                "payload_count": 0,
                "pids": set(),
            }
            self.resource_nodes[res_id] = rn
        rn["count"] += 1
        if has_data:
            rn["payload_count"] += 1
        rn["pids"].add(pid)
        self._record_edge_op(self.resource_edges, (pid, res_id, res_kind), ts, ev, op_rec, has_data)

    def _ingest_jsonl(self):
        global_line = 0
        for jp in self.jsonl_paths:
            if not jp or not os.path.isfile(jp):
                continue
            with open(jp, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        rec = json.loads(line)
                    except Exception:
                        continue
                    global_line += 1
                    line_no = global_line
                    self._ingest_record(rec, line_no, line)
        self._flush_event_batch()

    def _ingest_record(self, rec: dict, line_no: int, raw_line: str = ""):
        if True:
            if True:

                self.total_events += 1
                cat   = str(rec.get("category") or "UNKNOWN")
                ev    = str(rec.get("event") or "Unknown")
                pid   = safe_int(rec.get("pid"), 0)
                ppid  = safe_int(rec.get("ppid"), 0)
                tid   = safe_int(rec.get("tid"), 0)
                tpid  = safe_int(rec.get("target_pid"), 0)
                img   = str(rec.get("image") or "")
                pimg  = str(rec.get("parent_image") or "")
                timg  = str(rec.get("target_image") or "")
                ts    = safe_int(rec.get("timestamp"), 0)
                ssn   = safe_int(rec.get("ssn"), 0)
                payload = str(rec.get("payload") or "")
                params  = rec.get("params") if isinstance(rec.get("params"), dict) else {}
                returns = rec.get("returns") if isinstance(rec.get("returns"), dict) else {}
                written = str(rec.get("written_data") or "")
                scope   = str(rec.get("scope") or "local")
                dump_file = str(rec.get("dump_file") or "")
                call_stack = rec.get("call_stack") if isinstance(rec.get("call_stack"), list) else []
                host    = str(rec.get("host") or params.get("host") or "")
                sid     = str(rec.get("stream_id") or params.get("stream_id") or "")
                agent_data = str(rec.get("data") or params.get("data") or "")

                # Normalize agent payload if legacy JSONL put it in data/host
                if not payload and cat in ("AGENT", "TLS", "HTTP", "USER_AGENT"):
                    if host:
                        payload = host
                    elif ev in ("DLL_LOAD", "PROC_SPAWN", "DNS_QUERY", "TLS_HOST") and agent_data:
                        payload = agent_data

                written_text = decode_payload_hex(
                    written,
                    params.get("Type") if cat == "REGISTRY" else None,
                ) if written else (
                    decode_payload_hex(agent_data)
                    if agent_data and ev not in ("DLL_LOAD", "PROC_SPAWN", "DNS_QUERY", "TLS_HOST")
                    else ""
                )

                bytes_len = safe_int(rec.get("bytes_len"), 0)
                if not bytes_len:
                    if written:
                        bytes_len = len(written) // 2
                    elif agent_data:
                        is_hex = len(agent_data) % 2 == 0 and all(c in "0123456789abcdefABCDEF" for c in agent_data[:64])
                        bytes_len = (len(agent_data) // 2) if is_hex else len(agent_data)

                has_data = bool(written or agent_data or dump_file)
                has_payload = 1 if (has_data or bool(payload)) else 0
                if has_data:
                    self.payload_event_count += 1

                status_hex  = str(returns.get("status") or "")
                status_name = str(returns.get("status_name") or "")
                params_json = json.dumps(params, ensure_ascii=False) if params else ""
                returns_json = json.dumps(returns, ensure_ascii=False) if returns else ""
                call_stack_json = json.dumps(call_stack, ensure_ascii=False) if call_stack else ""
                real_cpid = safe_int(rec.get("real_creator_pid"), 0)

                self.cat_counts[cat] += 1
                self.event_counts[ev] += 1
                if pid:
                    self.pid_event_counts[pid] += 1
                    self.pid_cat_counts[pid][cat] += 1
                    if has_data:
                        self.pid_payload_counts[pid] += 1
                    if ts:
                        if pid not in self.pid_first_ts or ts < self.pid_first_ts[pid]:
                            self.pid_first_ts[pid] = ts
                        if pid not in self.pid_last_ts or ts > self.pid_last_ts[pid]:
                            self.pid_last_ts[pid] = ts
                    p = self.processes.setdefault(pid, {
                        "pid": pid, "ppid": ppid, "real_creator_pid": 0,
                        "ppid_spoofed": False, "is_wow64": False,
                        "image": img, "full_path": "", "cmdline": "",
                        "sha256": "", "signed_status": "UNKNOWN",
                        "signer": "", "integrity": "Unknown", "privileges": [],
                    })
                    if img and (not p.get("image") or len(img) > len(p["image"])):
                        p["image"] = img
                    if ppid and not p.get("ppid"):
                        p["ppid"] = ppid
                    if rec.get("wow64"):
                        p["is_wow64"] = True

                # Ensure target process node exists if target_pid is populated
                if tpid and tpid > 0:
                    tp = self.processes.setdefault(tpid, {
                        "pid": tpid, "ppid": 0, "real_creator_pid": 0,
                        "ppid_spoofed": False, "is_wow64": False,
                        "image": timg, "full_path": "", "cmdline": "",
                        "sha256": "", "signed_status": "UNKNOWN",
                        "signer": "", "integrity": "Unknown", "privileges": [],
                    })
                    if timg and (not tp.get("image") or len(timg) > len(tp["image"])):
                        tp["image"] = timg

                # Store COMPLETE lossless row for SQLite (no truncation!)
                self._db_batch.append((
                    line_no, ts, pid, ppid, tid, tpid, img, pimg, timg, cat, ev, ssn, scope,
                    1 if rec.get("direct") else 0,
                    1 if rec.get("direct_syscall") else 0,
                    1 if rec.get("indirect_syscall") else 0,
                    1 if rec.get("unbacked_caller") else 0,
                    1 if rec.get("driver_origin") else 0,
                    1 if rec.get("ppid_spoofed") else 0,
                    real_cpid,
                    1 if rec.get("wow64") else 0,
                    str(rec.get("user_rip") or ""),
                    payload,
                    params_json,
                    returns_json,
                    status_hex,
                    status_name,
                    written,
                    written_text,
                    agent_data,
                    sid,
                    host,
                    bytes_len,
                    dump_file,
                    call_stack_json,
                    has_payload,
                    raw_line or json.dumps(rec, ensure_ascii=False),
                ))
                if len(self._db_batch) >= 10000:
                    self._flush_event_batch()

                # Compact op summary for graph edges & offline report.html
                op_rec = {
                    "line_no": line_no,
                    "timestamp": ts,
                    "pid": pid,
                    "tid": tid,
                    "target_pid": tpid,
                    "category": cat,
                    "event": ev,
                    "status_name": status_name,
                    "payload": payload[:280],
                    "params": params_json[:320],
                    "returns": returns_json[:240],
                    "written_preview": written_text[:200],
                    "bytes_len": bytes_len,
                    "dump_file": dump_file,
                    "has_data": has_data,
                }
                if len(self.html_events) < 2500 or (has_data and len(self.html_events) < 4000):
                    self.html_events.append({
                        **op_rec,
                        "image": img,
                        "target_image": timg,
                        "written_data": written[:1024] if written else "",
                        "agent_data": agent_data[:1024] if agent_data else "",
                    })

                # --- Process exit tracking ---
                if ev in ("ProcessExit", "ProcessTerminate") or ssn == 2185:
                    if pid:
                        self.exited_pids.add(pid)
                    if tpid:
                        self.exited_pids.add(tpid)

                # --- Cross-process graph edges from JSONL events ---
                if pid > 0 and tpid > 0 and pid != tpid:
                    if ev in SPAWN_EVENTS or ssn == 2184:
                        self._record_edge_op(self.spawn_edges, (pid, tpid), ts, ev, op_rec, has_data)
                    else:
                        kind = "injected" if ev in INJECTION_EVENTS else "interacted"
                        self._record_edge_op(self.proc_edges, (pid, tpid, kind), ts, ev, op_rec, has_data)

                # --- Resource graph edges from JSONL events ---
                if cat == "FILE_SYSTEM" and payload and payload != "<Unknown File>":
                    disp = str(params.get("CreateDisposition") or "")
                    is_write_or_mut = (
                        ev in ("NtWriteFile", "NtSetInformationFile", "FileDeleteSnapshot", "NtDeviceIoControlFile", "NtFsControlFile")
                        or any(k in disp for k in ("CREATE", "OVERWRITE", "SUPERSEDE"))
                        or has_data
                        or ("\\windows\\system32\\" not in payload.lower() and "\\windows\\syswow64\\" not in payload.lower() and ev == "NtCreateFile")
                    )
                    if is_write_or_mut:
                        res_kind = "driver" if payload.lower().startswith("\\device\\") and ev == "NtDeviceIoControlFile" else "file"
                        self._record_resource(pid, res_kind, payload, ts, ev, op_rec, has_data)
                elif cat == "REGISTRY" and payload:
                    low_reg = payload.lower()
                    if (
                        "SetValue" in ev or "Delete" in ev or "CreateKey" in ev or has_data
                        or any(k in low_reg for k in ("\\services\\", "\\currentversion\\run", "\\winlogon\\", "\\image file execution options\\", "\\policies\\"))
                    ):
                        self._record_resource(pid, "registry", payload, ts, ev, op_rec, has_data)
                elif cat == "NETWORK":
                    _, _, rip_g, rport_g, proto_g = parse_ip_port_from_params(params)
                    if rip_g and rip_g not in ("0.0.0.0", "::"):
                        ep = f"{proto_g or 'IP'} {rip_g}:{rport_g}"
                        self._record_resource(pid, "network", ep, ts, ev, op_rec, has_data)
                elif cat == "DRIVER":
                    drv_target = payload or str(params.get("DriverName") or params.get("DeviceName") or ev)
                    self._record_resource(pid, "driver", drv_target, ts, ev, op_rec, has_data)
                elif cat == "KERNEL" and ev in ("NtLoadDriver", "NtCreateNamedPipeFile") and payload:
                    self._record_resource(pid, "driver", payload, ts, ev, op_rec, has_data)
                elif cat in ("AGENT", "TLS", "HTTP", "USER_AGENT"):
                    if ev in ("DNS_QUERY", "TLS_HOST") and (payload or host):
                        self._record_resource(pid, "network", payload or host, ts, ev, op_rec, has_data)
                    elif host and has_data:
                        self._record_resource(pid, "network", host, ts, ev, op_rec, has_data)

                # --- Offline & custom rules.json evaluation ---
                self._eval_offline_and_custom_rules(ts, pid, tpid, img, timg, cat, ev, payload, params_json, written_text)

                # --- Process lifecycle ---
                if cat == "PROCESS" and ev == "ProcessCreate":
                    cpid = safe_int(params.get("NewPid") or tpid, 0)
                    cppid = safe_int(params.get("ParentPid") or pid, 0)
                    if cpid:
                        cp = self.processes.setdefault(cpid, {
                            "pid": cpid, "ppid": cppid, "real_creator_pid": 0,
                            "ppid_spoofed": False, "is_wow64": False,
                            "image": timg, "full_path": "", "cmdline": payload,
                            "sha256": "", "signed_status": "UNKNOWN",
                            "signer": "", "integrity": "Unknown", "privileges": [],
                        })
                        if payload and not cp.get("cmdline"):
                            cp["cmdline"] = payload
                        if timg and not cp.get("image"):
                            cp["image"] = timg
                        if rec.get("ppid_spoofed"):
                            cp["ppid_spoofed"] = True
                            cp["real_creator_pid"] = safe_int(rec.get("real_creator_pid"), 0)
                            self._add_mitre("T1134.004", cpid,
                                f"PPID spoofed: child={timg}({cpid}) declared ppid={cppid} real={cp['real_creator_pid']}")
                    self._add_highlight(ts, pid, img, cat, ev, f"{timg}({cpid}) {payload[:120]}")

                # --- Direct / Indirect / Unbacked Syscall flags ---
                if rec.get("direct_syscall"):
                    self._add_mitre("T1106", pid, f"Direct syscall {ev} (RIP={rec.get('user_rip','')})")
                    self._add_highlight(ts, pid, img, cat, ev, f"DIRECT_SYSCALL RIP={rec.get('user_rip','')}")
                if rec.get("indirect_syscall"):
                    self._add_mitre("T1106", pid, f"Indirect syscall {ev} (RIP={rec.get('user_rip','')})")
                    self._add_highlight(ts, pid, img, cat, ev, f"INDIRECT_SYSCALL RIP={rec.get('user_rip','')}")
                if rec.get("unbacked_caller"):
                    self._add_mitre("T1027", pid, f"Unbacked MEM_PRIVATE caller on {ev}")

                # --- File system artifact diff ---
                if cat == "FILE_SYSTEM":
                    if ev == "NtCreateFile" and payload:
                        disp = str(params.get("CreateDisposition") or "")
                        if any(k in disp for k in ("CREATE", "OVERWRITE", "SUPERSEDE")):
                            self.files_created.setdefault(payload, {"pid": pid, "image": img, "count": 0})["count"] += 1
                    elif ev == "NtWriteFile" and payload:
                        wlen = safe_int(params.get("Length"), 0)
                        fw = self.files_written.setdefault(payload, {"pid": pid, "image": img, "bytes": 0, "writes": 0})
                        fw["bytes"] += wlen
                        fw["writes"] += 1
                    elif ev == "FileDeleteSnapshot" or (ev == "NtSetInformationFile" and "Disposition" in str(params.get("FileInformationClass") or "")):
                        if payload:
                            self.files_deleted[payload] = {"pid": pid, "image": img, "snapshot": rec.get("dump_file", "")}
                            self._add_mitre("T1070.004", pid, f"File delete/overwrite: {payload}")
                            self._add_highlight(ts, pid, img, cat, ev, payload[:140])

                # --- Registry artifact diff ---
                if cat == "REGISTRY":
                    if "SetValue" in ev and payload:
                        rtype = params.get("Type") or params.get("p3") or 0
                        val_str = decode_reg_value(rtype, written)
                        rs = self.reg_set.setdefault(payload, {"pid": pid, "image": img, "type": str(rtype), "value": val_str, "count": 0})
                        rs["count"] += 1
                        if val_str:
                            rs["value"] = val_str
                        low = payload.lower()
                        if "\\currentversion\\run" in low or "\\winlogon\\" in low:
                            self._add_mitre("T1547.001", pid, f"Run/Winlogon key set: {payload} = {val_str[:80]}")
                            self._add_highlight(ts, pid, img, cat, ev, f"{payload} = {val_str[:80]}")
                        elif "\\image file execution options\\" in low:
                            self._add_mitre("T1546.012", pid, f"IFEO modified: {payload}")
                            self._add_highlight(ts, pid, img, cat, ev, payload[:140])
                        elif "\\currentcontrolset\\services\\" in low:
                            self._add_mitre("T1543.003", pid, f"Service key set: {payload}")
                    elif "Delete" in ev and payload:
                        self.reg_deleted[payload] = {"pid": pid, "image": img}

                # --- Kernel named objects & injection/discovery ---
                if cat == "KERNEL":
                    if ev == "NtCreateNamedPipeFile" and payload:
                        self.named_objects["NamedPipe"].add(payload)
                    elif ev == "NtCreateSymbolicLinkObject" and payload:
                        self.named_objects["SymLink"].add(payload)
                    elif ev in ("NtCreateEvent", "NtOpenEvent") and payload:
                        self.named_objects["Event"].add(payload)
                    elif ev == "NtLoadDriver" and payload:
                        self.drivers_loaded.append({"pid": pid, "image": img, "driver": payload})
                        self._add_mitre("T1068", pid, f"NtLoadDriver: {payload}")
                        self._add_highlight(ts, pid, img, cat, ev, payload)
                    elif ev == "NtQueueApcThread" and scope == "remote":
                        self._add_mitre("T1055.004", pid, f"Remote NtQueueApcThread -> {timg}({tpid})")
                        self._add_highlight(ts, pid, img, cat, ev, f"-> {timg}({tpid})")
                    elif ev == "NtSetContextThread" and scope == "remote":
                        self._add_mitre("T1055.003", pid, f"Remote NtSetContextThread -> {timg}({tpid})")
                        self._add_highlight(ts, pid, img, cat, ev, f"-> {timg}({tpid})")
                    elif ev in ("NtWriteVirtualMemory", "NtCreateThreadEx") and scope == "remote":
                        self._add_mitre("T1055.001", pid, f"Remote {ev} -> {timg}({tpid})")
                        self._add_highlight(ts, pid, img, cat, ev, f"-> {timg}({tpid}) {rec.get('dump_file','')}")
                    elif ev == "NtQuerySystemInformation":
                        scls = str(params.get("SystemInformationClass") or "")
                        if "Process" in scls or "Module" in scls:
                            self._add_mitre("T1057", pid, f"NtQuerySystemInformation({scls})")

                # --- Driver Audit events ---
                if cat == "DRIVER":
                    if ev == "DriverLoad" and payload:
                        self.drivers_loaded.append({"pid": pid, "image": img, "driver": payload})
                        self._add_mitre("T1068", pid, f"Audited driver loaded: {payload}")
                    if ev in ("MmMapIoSpace", "MmCopyVirtualMemory", "MmAllocateContiguousMemory"):
                        self._add_mitre("T1068", pid, f"Driver {img} called {ev}")
                    if ev in ("DriverIoctl", "DriverLoad", "MmMapIoSpace", "MmCopyVirtualMemory"):
                        self._add_highlight(ts, pid, img, cat, ev, payload or str(params))

                # --- Network (WFP) ---
                if cat == "NETWORK":
                    lip, lport, rip, rport, proto = parse_ip_port_from_params(params)
                    if rip and rip != "0.0.0.0" and rip != "::":
                        key = (pid, rip, rport, proto or "IP")
                        nf = self.net_flows.setdefault(key, {"image": img, "count": 0, "events": set()})
                        nf["count"] += 1
                        nf["events"].add(ev)
                        if is_public_ip(rip) and rport in (80, 443, 8080, 8443):
                            self._add_mitre("T1071.001", pid, f"{img} -> {rip}:{rport} ({proto})")
                        if ev in ("ConnectV4", "ConnectV6", "AcceptV4", "AcceptV6"):
                            self._add_highlight(ts, pid, img, cat, ev, f"{proto} {rip}:{rport}")

                # --- Agent DLL events (TLS/HTTP/DNS/DLL/OpenSSL) ---
                if cat in ("AGENT", "TLS", "HTTP", "USER_AGENT") or ev in (
                    "DLL_LOAD", "PROC_SPAWN", "TLS_OUT_PLAIN", "TLS_IN_PLAIN", "TLS_HOST",
                    "WINHTTP_OUT", "WINHTTP_IN", "WININET_OUT", "WININET_IN",
                    "SOCKET_OUT", "SOCKET_IN", "DNS_QUERY", "OPENSSL_OUT", "OPENSSL_IN"
                ):
                    seq  = safe_int(rec.get("seq") or params.get("seq"), line_no)
                    data_hex = agent_data

                    if ev == "DLL_LOAD" and (payload or agent_data):
                        self.dlls_loaded[pid].add(payload or agent_data)
                    elif ev == "DNS_QUERY" and (payload or agent_data):
                        dom = (payload or agent_data).lower()
                        dq = self.dns_queries.setdefault(dom, {"pids": set(), "count": 0})
                        dq["pids"].add(pid)
                        dq["count"] += 1
                        self._add_highlight(ts, pid, img, "DNS", ev, dom)
                    elif ev == "TLS_HOST" and (payload or host):
                        th_host = (payload or host).lower()
                        th = self.tls_hosts.setdefault(th_host, {"pids": set(), "count": 0})
                        th["pids"].add(pid)
                        th["count"] += 1
                        self.stream_hosts[(pid, sid or "0")] = th_host
                        self._add_mitre("T1071.001", pid, f"TLS SNI: {th_host}")
                    elif data_hex and ev not in ("DLL_LOAD", "PROC_SPAWN", "DNS_QUERY", "TLS_HOST", "AGENT_ONLINE"):
                        if host:
                            self.stream_hosts[(pid, sid or "0")] = host
                        try:
                            raw_bytes = bytes.fromhex(data_hex)
                        except ValueError:
                            raw_bytes = b""
                        if raw_bytes:
                            direction = "OUT" if "_OUT" in ev else "IN"
                            family = ev.split("_")[0]
                            self.agent_chunks[(pid, sid or "0", direction, family)].append((seq, raw_bytes, host))

    def _add_highlight(self, ts, pid, img, cat, ev, detail):
        if len(self.timeline_highlights) < 500:
            self.timeline_highlights.append({
                "timestamp": ts, "pid": pid, "image": img,
                "category": cat, "event": ev, "detail": detail[:220],
            })

    def _reconstruct_http_streams(self):
        for (pid, sid, direction, family), chunks in self.agent_chunks.items():
            chunks.sort(key=lambda x: x[0])
            blob = b"".join(c[1] for c in chunks)
            host = self.stream_hosts.get((pid, sid), "") or next((c[2] for c in chunks if c[2]), "")
            text = blob[:8192].decode("utf-8", errors="replace")

            method, url, ua, status = "", "", "", ""
            if direction == "OUT":
                m = re.match(r"^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT)\s+(\S+)\s+HTTP/", text)
                if m:
                    method = m.group(1)
                    path = m.group(2)
                    mh = re.search(r"(?im)^Host:\s*([^\r\n]+)", text)
                    if mh and not host:
                        host = mh.group(1).strip()
                    mua = re.search(r"(?im)^User-Agent:\s*([^\r\n]+)", text)
                    if mua:
                        ua = mua.group(1).strip()
                    scheme = "https" if family in ("TLS", "OPENSSL") else "http"
                    url = path if path.startswith("http") else (f"{scheme}://{host}{path}" if host else path)
                    self._add_mitre("T1071.001", pid, f"{method} {url[:100]}")
            else:
                ms = re.match(r"^HTTP/\d\.\d\s+(\d{3}[^\r\n]*)", text)
                if ms:
                    status = ms.group(1).strip()

            if host:
                th = self.tls_hosts.setdefault(host.lower(), {"pids": set(), "count": 0})
                th["pids"].add(pid)
                th["count"] += 1

            preview = "".join(ch if (32 <= ord(ch) < 127 or ch in "\r\n\t") else "." for ch in text[:1024])
            self.http_streams.append({
                "pid": pid,
                "image": self.processes.get(pid, {}).get("image", ""),
                "stream_id": sid,
                "family": family,
                "direction": direction,
                "host": host,
                "method": method,
                "url": url,
                "user_agent": ua,
                "status": status,
                "total_bytes": len(blob),
                "preview": preview,
            })

    def _compute_score(self):
        score = 0
        for tid, info in self.mitre_hits.items():
            weight = MITRE_CATALOG[tid][2]
            score += weight
        score = min(100, score)
        if score >= 70:
            verdict = "MALICIOUS"
        elif score >= 35:
            verdict = "SUSPICIOUS"
        elif score >= 10:
            verdict = "LOW"
        else:
            verdict = "BENIGN"
        return score, verdict

    def _build_iocs(self):
        iocs = {
            "domains": [],
            "ips": [],
            "urls": [],
            "user_agents": [],
            "hashes": [],
            "named_pipes": sorted(self.named_objects.get("NamedPipe", [])),
            "persistence_keys": [],
            "drivers": self.drivers_loaded,
        }
        seen_dom = set()
        for d, info in list(self.dns_queries.items()) + list(self.tls_hosts.items()):
            if not d or d in seen_dom:
                continue
            seen_dom.add(d)
            iocs["domains"].append({
                "value": d, "defanged": defang_domain(d),
                "count": info["count"], "pids": sorted(info["pids"]),
            })

        seen_ip = set()
        for (pid, rip, rport, proto), info in self.net_flows.items():
            key = (rip, rport, proto)
            if key in seen_ip:
                continue
            seen_ip.add(key)
            iocs["ips"].append({
                "ip": rip, "port": rport, "proto": proto,
                "public": is_public_ip(rip),
                "defanged": f"{defang_domain(rip)}:{rport}",
                "pid": pid, "image": info["image"], "count": info["count"],
            })

        seen_url, seen_ua = set(), set()
        for s in self.http_streams:
            if s["url"] and s["url"] not in seen_url:
                seen_url.add(s["url"])
                iocs["urls"].append({"value": s["url"], "defanged": defang_url(s["url"]), "method": s["method"], "pid": s["pid"]})
            if s["user_agent"] and s["user_agent"] not in seen_ua:
                seen_ua.add(s["user_agent"])
                iocs["user_agents"].append(s["user_agent"])

        seen_hash = set()
        for pid, p in self.processes.items():
            h = p.get("sha256", "")
            if h and h not in seen_hash:
                seen_hash.add(h)
                iocs["hashes"].append({"sha256": h, "source": "process", "name": p.get("image", ""), "signed": p.get("signed_status", "")})
        for df in self.dumped_files:
            if df["sha256"] not in seen_hash:
                seen_hash.add(df["sha256"])
                iocs["hashes"].append({"sha256": df["sha256"], "source": df["kind"], "name": df["filename"], "magic": df["magic"]})

        for k, v in self.reg_set.items():
            low = k.lower()
            if any(x in low for x in ("\\currentversion\\run", "\\winlogon\\", "\\image file execution options\\", "\\currentcontrolset\\services\\")):
                iocs["persistence_keys"].append({"key": k, "value": v["value"], "pid": v["pid"], "image": v["image"]})
        return iocs

    def _export_stix_bundle(self, iocs: dict, out_path: str):
        now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
        objs = []

        def add_ind(name, pattern, labels):
            iid = f"indicator--{uuid.uuid5(STIX_NS, pattern)}"
            objs.append({
                "type": "indicator",
                "spec_version": "2.1",
                "id": iid,
                "created": now,
                "modified": now,
                "name": name,
                "indicator_types": labels,
                "pattern": pattern,
                "pattern_type": "stix",
                "valid_from": now,
            })

        for d in iocs["domains"]:
            add_ind(f"Domain: {d['value']}", f"[domain-name:value = '{d['value']}']", ["malicious-activity"])
        for ip in iocs["ips"]:
            if ip["public"]:
                t = "ipv6-addr" if ":" in ip["ip"] else "ipv4-addr"
                add_ind(f"IP: {ip['ip']}:{ip['port']}", f"[{t}:value = '{ip['ip']}']", ["malicious-activity"])
        for u in iocs["urls"]:
            esc = u["value"].replace("'", "\\'")
            add_ind(f"URL: {u['value'][:80]}", f"[url:value = '{esc}']", ["malicious-activity"])
        for h in iocs["hashes"]:
            if h.get("signed") != "VALID":
                add_ind(f"File: {h['name']}", f"[file:hashes.'SHA-256' = '{h['sha256']}']", ["anomalous-activity"])

        bundle = {
            "type": "bundle",
            "id": f"bundle--{uuid.uuid4()}",
            "objects": objs,
        }
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(bundle, f, indent=2)

    def _export_iocs_csv(self, iocs: dict, out_path: str):
        with open(out_path, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["type", "value", "defanged", "context"])
            for d in iocs["domains"]:
                w.writerow(["domain", d["value"], d["defanged"], f"count={d['count']} pids={d['pids']}"])
            for ip in iocs["ips"]:
                w.writerow(["ip", f"{ip['ip']}:{ip['port']}", ip["defanged"], f"proto={ip['proto']} public={ip['public']} proc={ip['image']}"])
            for u in iocs["urls"]:
                w.writerow(["url", u["value"], u["defanged"], f"method={u['method']} pid={u['pid']}"])
            for h in iocs["hashes"]:
                w.writerow(["sha256", h["sha256"], h["sha256"], f"source={h['source']} name={h['name']}"])
            for p in iocs["named_pipes"]:
                w.writerow(["named_pipe", p, p, ""])
            for pk in iocs["persistence_keys"]:
                w.writerow(["registry_persistence", pk["key"], pk["key"], pk["value"]])

    def _parse_root_pid(self) -> int:
        base = os.path.basename(self.run_dir)
        m = re.match(r"^(\d+)-", base)
        if m:
            pid = int(m.group(1))
            if pid > 4 and pid in self.processes:
                return pid
        return 0

    def _build_process_graph(self) -> dict:
        alert_counts = collections.Counter()
        for a in self.alerts:
            apid = safe_int(a.get("pid"), 0)
            if apid > 0:
                alert_counts[apid] += 1

        all_pids = set(self.processes.keys())
        spawn_pairs = set(self.spawn_edges.keys())
        for pid, p in self.processes.items():
            parent = p.get("real_creator_pid", 0) if (p.get("ppid_spoofed") and p.get("real_creator_pid", 0) in all_pids) else p.get("ppid", 0)
            if parent > 0 and parent != pid and parent in all_pids:
                spawn_pairs.add((parent, pid))

        children_set = {dst for (_, dst) in spawn_pairs}
        has_children = {src for (src, _) in spawn_pairs}
        root_pid = self._parse_root_pid()
        if not root_pid and self.processes:
            top = [p for pid, p in self.processes.items() if pid not in children_set] or list(self.processes.values())
            top.sort(key=lambda p: ((1 if p["pid"] in has_children else 0) * 1_000_000) + self.pid_event_counts.get(p["pid"], 0), reverse=True)
            root_pid = top[0]["pid"]

        # Descendants of root
        child_adj = collections.defaultdict(list)
        for s, d in spawn_pairs:
            child_adj[s].append(d)
        tree_desc = set()
        if root_pid:
            q = collections.deque([root_pid])
            while q:
                cur = q.popleft()
                for k in child_adj.get(cur, []):
                    if k not in tree_desc:
                        tree_desc.add(k)
                        q.append(k)

        inj_targets = {d for (_, d, k) in self.proc_edges.keys() if k == "injected"}
        int_targets = {d for (_, d, k) in self.proc_edges.keys() if k == "interacted"}

        nodes = []
        for pid in sorted(self.processes.keys()):
            p = self.processes[pid]
            roles = []
            if pid == root_pid:
                roles.append("root")
            elif pid in tree_desc or pid in children_set:
                roles.append("child")
            if pid in inj_targets:
                roles.append("injected")
            if pid in int_targets:
                roles.append("interacted")
            if not roles:
                roles.append("other")
            primary_role = (
                "root" if pid == root_pid else
                "injected" if (pid in inj_targets and pid not in tree_desc) else
                "child" if (pid in tree_desc or pid in children_set) else
                "interacted" if pid in int_targets else
                "other"
            )
            nodes.append({
                "pid": pid,
                "ppid": p.get("ppid", 0),
                "real_creator_pid": p.get("real_creator_pid", 0),
                "ppid_spoofed": bool(p.get("ppid_spoofed")),
                "is_wow64": bool(p.get("is_wow64")),
                "image": p.get("image") or f"pid_{pid}",
                "full_path": p.get("full_path", ""),
                "cmdline": p.get("cmdline", ""),
                "sha256": p.get("sha256", ""),
                "signed_status": p.get("signed_status", "UNKNOWN"),
                "signer": p.get("signer", ""),
                "integrity": p.get("integrity", "Unknown"),
                "privileges": p.get("privileges", []),
                "event_count": self.pid_event_counts.get(pid, 0),
                "payload_count": self.pid_payload_counts.get(pid, 0),
                "category_counts": dict(self.pid_cat_counts.get(pid, {})),
                "alert_count": alert_counts.get(pid, 0),
                "exited": pid in self.exited_pids,
                "first_ts": self.pid_first_ts.get(pid, 0),
                "last_ts": self.pid_last_ts.get(pid, 0),
                "role": primary_role,
                "roles": roles,
            })

        edges = []
        for s, d in sorted(spawn_pairs):
            ed = self.spawn_edges.get((s, d))
            spoofed = bool(self.processes.get(d, {}).get("ppid_spoofed"))
            edges.append({
                "src": s,
                "dst": d,
                "kind": "child",
                "apis": sorted(ed["apis"]) if ed else ["ProcessCreate"],
                "count": ed["count"] if ed else 1,
                "payload_count": ed["payload_count"] if ed else 0,
                "first_ts": ed["first_ts"] if ed else 0,
                "last_ts": ed["last_ts"] if ed else 0,
                "spoofed": spoofed,
                "ops": ed["ops"] if ed else [],
            })
        for (s, d, kind), ed in sorted(self.proc_edges.items()):
            edges.append({
                "src": s,
                "dst": d,
                "kind": kind,
                "apis": sorted(ed["apis"]),
                "count": ed["count"],
                "payload_count": ed["payload_count"],
                "first_ts": ed["first_ts"],
                "last_ts": ed["last_ts"],
                "spoofed": False,
                "ops": ed["ops"],
            })

        # Select top resource nodes cleanly (prioritize payload-bearing, network, driver, then top files/registry)
        res_by_kind = collections.defaultdict(list)
        for rn in self.resource_nodes.values():
            res_by_kind[rn["kind"]].append(rn)
        caps = {"network": 40, "driver": 30, "file": 45, "registry": 40}
        kept_res_ids = set()
        resource_nodes_out = []
        for rk, cap in caps.items():
            items = res_by_kind.get(rk, [])
            items.sort(key=lambda x: (x["payload_count"], x["count"]), reverse=True)
            for rn in items[:cap]:
                kept_res_ids.add(rn["id"])
                resource_nodes_out.append({
                    "id": rn["id"],
                    "kind": rn["kind"],
                    "label": rn["label"],
                    "full": rn["full"],
                    "count": rn["count"],
                    "payload_count": rn["payload_count"],
                    "pids": sorted(rn["pids"]),
                })

        resource_edges_out = []
        for (pid, res_id, kind), ed in sorted(self.resource_edges.items()):
            if res_id not in kept_res_ids:
                continue
            resource_edges_out.append({
                "src": pid,
                "dst_resource": res_id,
                "kind": kind,
                "apis": sorted(ed["apis"]),
                "count": ed["count"],
                "payload_count": ed["payload_count"],
                "first_ts": ed["first_ts"],
                "last_ts": ed["last_ts"],
                "ops": ed["ops"],
            })

        return {
            "root_pid": root_pid,
            "total_events": self.total_events,
            "payload_events": self.payload_event_count,
            "nodes": nodes,
            "edges": edges,
            "resource_nodes": resource_nodes_out,
            "resource_edges": resource_edges_out,
        }

    def _finalize_sqlite(self, iocs: dict, graph: dict):
        conn = self._db_conn
        cur = self._db_cur
        self._flush_event_batch()

        cur.executemany(
            "INSERT OR REPLACE INTO processes VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            [
                (
                    p["pid"], p.get("ppid", 0), p.get("real_creator_pid", 0),
                    1 if p.get("ppid_spoofed") else 0, 1 if p.get("is_wow64") else 0,
                    p.get("image", ""), p.get("full_path", ""), p.get("cmdline", ""),
                    p.get("sha256", ""), p.get("signed_status", "UNKNOWN"),
                    p.get("signer", ""), p.get("integrity", "Unknown"),
                    ",".join(p.get("privileges", [])), self.pid_event_counts.get(p["pid"], 0),
                )
                for p in self.processes.values()
            ],
        )
        cur.executemany(
            "INSERT INTO alerts(timestamp,severity,rule,mitre_id,pid,target_pid,image,detail) VALUES (?,?,?,?,?,?,?,?)",
            [
                (a.get("timestamp", 0), a.get("severity", ""), a.get("rule", ""), a.get("mitre", ""),
                 a.get("pid", 0), a.get("target_pid", 0), a.get("image", ""), a.get("detail", ""))
                for a in self.alerts
            ],
        )
        ioc_rows = []
        for d in iocs["domains"]:
            ioc_rows.append(("domain", d["value"], d["defanged"], f"count={d['count']}"))
        for ip in iocs["ips"]:
            ioc_rows.append(("ip", f"{ip['ip']}:{ip['port']}", ip["defanged"], f"{ip['proto']} proc={ip['image']}"))
        for u in iocs["urls"]:
            ioc_rows.append(("url", u["value"], u["defanged"], u["method"]))
        for h in iocs["hashes"]:
            ioc_rows.append(("sha256", h["sha256"], h["sha256"], f"{h['source']}:{h['name']}"))
        for pk in iocs["persistence_keys"]:
            ioc_rows.append(("persistence", pk["key"], pk["key"], pk["value"]))
        cur.executemany("INSERT INTO iocs(type,value,defanged,context) VALUES (?,?,?,?)", ioc_rows)

        cur.executemany(
            "INSERT INTO http_streams(pid,image,stream_id,family,direction,host,method,url,user_agent,status,total_bytes,preview) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            [
                (s["pid"], s["image"], s["stream_id"], s["family"], s["direction"],
                 s["host"], s["method"], s["url"], s["user_agent"], s["status"],
                 s["total_bytes"], s["preview"])
                for s in self.http_streams
            ],
        )
        cur.executemany(
            "INSERT INTO dumped_artifacts(filename,kind,pid,size,sha256,entropy,magic) VALUES (?,?,?,?,?,?,?)",
            [
                (d["filename"], d["kind"], d["pid"], d["size"], d["sha256"], d["entropy"], d["magic"])
                for d in self.dumped_files
            ],
        )

        # Persist graph nodes & edges built from JSONL events
        gnode_rows = []
        for n in graph["nodes"]:
            gnode_rows.append((
                f"pid:{n['pid']}", "process", n["pid"], n["image"], n["cmdline"] or n["full_path"] or n["image"],
                n["role"], n["event_count"], n["payload_count"], 1 if n["exited"] else 0,
                json.dumps({"roles": n["roles"], "category_counts": n["category_counts"]}, ensure_ascii=False),
            ))
        for rn in graph["resource_nodes"]:
            gnode_rows.append((
                rn["id"], rn["kind"], 0, rn["label"], rn["full"],
                rn["kind"], rn["count"], rn["payload_count"], 0,
                json.dumps({"pids": rn["pids"]}, ensure_ascii=False),
            ))
        cur.executemany("INSERT OR REPLACE INTO graph_nodes VALUES (?,?,?,?,?,?,?,?,?,?)", gnode_rows)

        gedge_rows = []
        for e in graph["edges"]:
            gedge_rows.append((
                f"pid:{e['src']}", f"pid:{e['dst']}", e["kind"],
                json.dumps(e["apis"], ensure_ascii=False), e["count"], e["payload_count"],
                e["first_ts"], e["last_ts"], json.dumps(e["ops"], ensure_ascii=False),
            ))
        for e in graph["resource_edges"]:
            gedge_rows.append((
                f"pid:{e['src']}", e["dst_resource"], e["kind"],
                json.dumps(e["apis"], ensure_ascii=False), e["count"], e["payload_count"],
                e["first_ts"], e["last_ts"], json.dumps(e["ops"], ensure_ascii=False),
            ))
        cur.executemany(
            "INSERT INTO graph_edges(src_id,dst_id,kind,apis_json,count,payload_count,first_ts,last_ts,ops_json) VALUES (?,?,?,?,?,?,?,?,?)",
            gedge_rows,
        )

        # Indexes + Prebuilt Analyst Views
        cur.executescript("""
            CREATE INDEX idx_ev_pid ON events(pid);
            CREATE INDEX idx_ev_tid ON events(tid);
            CREATE INDEX idx_ev_cat ON events(category);
            CREATE INDEX idx_ev_event ON events(event);
            CREATE INDEX idx_ev_tpid ON events(target_pid);
            CREATE INDEX idx_ev_ts ON events(timestamp);
            CREATE INDEX idx_ev_has_payload ON events(has_payload);
            CREATE INDEX idx_ev_dump ON events(dump_file) WHERE dump_file != '';

            CREATE VIEW v_process_tree AS
            SELECT pid, ppid, real_creator_pid, ppid_spoofed, image, signed_status, signer, integrity, privileges, event_count, cmdline
            FROM processes ORDER BY pid;

            CREATE VIEW v_injections AS
            SELECT line_no, timestamp, pid, image, event, target_pid, target_image, payload, params_json, returns_json, written_data_text, dump_file, status_name
            FROM events
            WHERE scope = 'remote' AND event IN ('NtAllocateVirtualMemory','NtProtectVirtualMemory','NtWriteVirtualMemory','NtCreateThreadEx','NtQueueApcThread','NtSetContextThread','NtUnmapViewOfSection','NtMapViewOfSection');

            CREATE VIEW v_payload_events AS
            SELECT line_no, timestamp, pid, image, category, event, target_pid, target_image, payload, bytes_len, written_data_text, dump_file, status_name
            FROM events
            WHERE written_data != '' OR agent_data != '' OR dump_file != '';

            CREATE VIEW v_cross_process_ops AS
            SELECT line_no, timestamp, pid, image, event, target_pid, target_image, scope, direct, payload, params_json, returns_json, written_data_text, dump_file, status_name
            FROM events
            WHERE pid > 0 AND target_pid > 0 AND pid != target_pid;

            CREATE VIEW v_network_flows AS
            SELECT line_no, timestamp, pid, image, event, host, payload, params_json, bytes_len, written_data_text
            FROM events WHERE category = 'NETWORK' OR event IN ('DNS_QUERY','TLS_HOST','TLS_OUT_PLAIN','TLS_IN_PLAIN','WINHTTP_OUT','WINHTTP_IN','WININET_OUT','WININET_IN','OPENSSL_OUT','OPENSSL_IN');

            CREATE VIEW v_file_changes AS
            SELECT line_no, timestamp, pid, image, event, payload, params_json, written_data_text, dump_file, status_name
            FROM events WHERE category = 'FILE_SYSTEM' AND event IN ('NtCreateFile','NtWriteFile','NtSetInformationFile','FileDeleteSnapshot');

            CREATE VIEW v_reg_changes AS
            SELECT line_no, timestamp, pid, image, event, payload, params_json, written_data_text, status_name
            FROM events WHERE category = 'REGISTRY' AND (event LIKE '%SetValue%' OR event LIKE '%Delete%');

            CREATE VIEW v_evasion_syscalls AS
            SELECT line_no, timestamp, pid, image, event, direct_syscall, indirect_syscall, unbacked_caller, ppid_spoofed, user_rip, payload, call_stack_json
            FROM events WHERE direct_syscall=1 OR indirect_syscall=1 OR unbacked_caller=1 OR ppid_spoofed=1;

            CREATE VIEW v_driver_activity AS
            SELECT line_no, timestamp, pid, image, event, driver_origin, payload, params_json, returns_json, status_name
            FROM events WHERE category='DRIVER' OR driver_origin=1 OR event='NtLoadDriver';

            CREATE VIEW v_unsigned_processes AS
            SELECT pid, ppid, image, signed_status, integrity, sha256, full_path, cmdline
            FROM processes WHERE signed_status != 'VALID' ORDER BY event_count DESC;
        """)
        # External-content FTS5 index for sub-millisecond full-text search across payloads & metadata
        try:
            cur.executescript("""
                CREATE VIRTUAL TABLE events_fts USING fts5(
                    event, image, target_image, payload, params_json, returns_json,
                    written_data_text, host, dump_file,
                    content='events', content_rowid='line_no'
                );
                INSERT INTO events_fts(events_fts) VALUES('rebuild');
            """)
        except Exception as e:
            print(f"[!] Warning: FTS5 index skipped ({e})")
        conn.commit()
        conn.close()
        self._db_conn = None
        self._db_cur = None

    def _build_html_report(self, summary: dict, iocs: dict, graph: dict, out_path: str):
        score   = summary["risk_score"]
        verdict = summary["verdict"]
        vcolor  = {"MALICIOUS": "#ef4444", "SUSPICIOUS": "#f59e0b", "LOW": "#3b82f6", "BENIGN": "#10b981"}[verdict]

        # Build MITRE ATT&CK Tactics columns HTML
        tactic_cols = []
        for tac in TACTIC_ORDER:
            cards = []
            for tid, (t, name, weight) in MITRE_CATALOG.items():
                if t != tac:
                    continue
                hit = self.mitre_hits.get(tid)
                cls = "tech hit" if hit else "tech"
                ev_str = html.escape(" | ".join(hit["evidence"][:3])) if hit else "No detections"
                badge = f"<span class='cnt'>{hit['count']}</span>" if hit else ""
                cards.append(f"<div class='{cls}' title='{ev_str}'><div class='tid'>{tid}{badge}</div><div class='tname'>{html.escape(name)}</div></div>")
            tactic_cols.append(f"<div class='tactic'><h4>{html.escape(tac)}</h4>{''.join(cards)}</div>")

        # Embed JSON data safely for interactive tables, graph & op-by-op events
        payload_data = json.dumps({
            "alerts": self.alerts[:500],
            "processes": sorted(self.processes.values(), key=lambda x: x["pid"]),
            "graph": graph,
            "events": self.html_events,
            "total_events": self.total_events,
            "files_created": [{"path": k, **v} for k, v in list(self.files_created.items())[:300]],
            "files_written": [{"path": k, **v} for k, v in sorted(self.files_written.items(), key=lambda kv: kv[1]["bytes"], reverse=True)[:300]],
            "files_deleted": [{"path": k, **v} for k, v in list(self.files_deleted.items())[:200]],
            "reg_set": [{"key": k, **v} for k, v in list(self.reg_set.items())[:300]],
            "reg_deleted": [{"key": k, **v} for k, v in list(self.reg_deleted.items())[:200]],
            "named_objects": {k: sorted(v)[:100] for k, v in self.named_objects.items()},
            "iocs": iocs,
            "http_streams": self.http_streams[:200],
            "dumps": self.dumped_files[:200],
            "timeline": self.timeline_highlights[:500],
        }, ensure_ascii=False).replace("</", "<\\/")

        html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<title>Nanga Triage Report — {html.escape(os.path.basename(self.run_dir))}</title>
<style>
:root {{ --bg:#0b0f17; --card:#121826; --border:#1f2a3d; --text:#e5e7eb; --muted:#94a3b8; --accent:#38bdf8; --red:#ef4444; --amber:#f59e0b; --green:#10b981; }}
* {{ box-sizing:border-box; }}
body {{ margin:0; font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,monospace; background:var(--bg); color:var(--text); font-size:13px; }}
header {{ display:flex; justify-content:space-between; align-items:center; padding:18px 24px; background:var(--card); border-bottom:1px solid var(--border); }}
.title h1 {{ margin:0; font-size:20px; letter-spacing:.5px; }}
.title .sub {{ color:var(--muted); margin-top:4px; font-size:12px; }}
.score-box {{ display:flex; align-items:center; gap:14px; }}
.score-ring {{ width:58px; height:58px; border-radius:50%; border:4px solid {vcolor}; display:flex; align-items:center; justify-content:center; font-weight:700; font-size:18px; color:{vcolor}; }}
.verdict {{ font-size:15px; font-weight:700; color:{vcolor}; }}
.kpis {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(150px,1fr)); gap:12px; padding:16px 24px; }}
.kpi {{ background:var(--card); border:1px solid var(--border); border-radius:8px; padding:12px 14px; }}
.kpi .val {{ font-size:22px; font-weight:700; color:var(--accent); }}
.kpi .lbl {{ color:var(--muted); font-size:11px; text-transform:uppercase; margin-top:2px; }}
section {{ padding:0 24px 20px; }}
h2 {{ font-size:14px; text-transform:uppercase; letter-spacing:.6px; color:var(--muted); margin:18px 0 10px; }}
.matrix {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:8px; }}
.tactic {{ background:var(--card); border:1px solid var(--border); border-radius:8px; padding:8px; }}
.tactic h4 {{ margin:0 0 8px; font-size:11px; text-transform:uppercase; color:var(--accent); border-bottom:1px solid var(--border); padding-bottom:4px; }}
.tech {{ padding:6px 7px; margin-bottom:5px; border-radius:5px; background:#0f1623; border:1px solid #1b2537; opacity:.45; }}
.tech.hit {{ opacity:1; background:#2a1215; border-color:var(--red); }}
.tech .tid {{ font-weight:700; font-size:11px; display:flex; justify-content:space-between; }}
.tech .cnt {{ background:var(--red); color:#fff; border-radius:10px; padding:0 6px; font-size:10px; }}
.tech .tname {{ font-size:11px; color:var(--muted); margin-top:2px; }}
.tabs {{ display:flex; gap:6px; flex-wrap:wrap; border-bottom:1px solid var(--border); padding-bottom:8px; margin-bottom:12px; }}
.tab {{ background:var(--card); border:1px solid var(--border); color:var(--text); padding:7px 12px; border-radius:6px; cursor:pointer; font-size:12px; }}
.tab.active {{ background:var(--accent); color:#06101c; font-weight:700; border-color:var(--accent); }}
.search {{ width:100%; max-width:420px; padding:7px 10px; background:var(--card); border:1px solid var(--border); color:var(--text); border-radius:6px; margin-bottom:10px; }}
.btn {{ background:#1d2b44; border:1px solid #334a70; color:var(--text); padding:6px 12px; border-radius:6px; cursor:pointer; font-size:12px; }}
.btn:hover {{ background:#273b5e; }}
table {{ width:100%; border-collapse:collapse; background:var(--card); border:1px solid var(--border); border-radius:8px; overflow:hidden; }}
th, td {{ text-align:left; padding:7px 9px; border-bottom:1px solid var(--border); vertical-align:top; word-break:break-word; }}
th {{ background:#0f1623; color:var(--muted); font-size:11px; text-transform:uppercase; }}
.badge {{ display:inline-block; padding:2px 6px; border-radius:4px; font-size:10px; font-weight:700; margin-right:4px; }}
.b-crit {{ background:#7f1d1d; color:#fecaca; }}
.b-high {{ background:#78350f; color:#fde68a; }}
.b-med  {{ background:#1e3a8a; color:#bfdbfe; }}
.b-ok   {{ background:#064e3b; color:#a7f3d0; }}
.b-warn {{ background:#581c87; color:#e9d5ff; }}
pre {{ margin:4px 0 0; padding:8px; background:#090d14; border:1px solid var(--border); border-radius:6px; overflow:auto; max-height:180px; font-size:11px; color:#cbd5e1; }}
.hidden {{ display:none; }}
</style>
</head>
<body>
<header>
  <div class="title">
    <h1>NANGA PROCESS ANALYZER REPORT</h1>
    <div class="sub">Run: {html.escape(os.path.basename(self.run_dir))} &nbsp;|&nbsp; Generated: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')} &nbsp;|&nbsp; SQLite: session.db</div>
  </div>
  <div class="score-box">
    <div class="score-ring">{score}</div>
    <div><div class="verdict">{verdict}</div><div class="sub">{len(self.mitre_hits)} ATT&amp;CK techniques</div></div>
  </div>
</header>

<div class="kpis">
  <div class="kpi"><div class="val">{self.total_events:,}</div><div class="lbl">Total Events</div></div>
  <div class="kpi"><div class="val">{len(self.processes)}</div><div class="lbl">Processes</div></div>
  <div class="kpi"><div class="val" style="color:var(--red)">{len(self.alerts)}</div><div class="lbl">Live Alerts</div></div>
  <div class="kpi"><div class="val">{len(iocs['domains']) + len(iocs['ips'])}</div><div class="lbl">Network IOCs</div></div>
  <div class="kpi"><div class="val">{len(self.files_written) + len(self.files_deleted)}</div><div class="lbl">File Changes</div></div>
  <div class="kpi"><div class="val">{len(self.reg_set) + len(self.reg_deleted)}</div><div class="lbl">Registry Changes</div></div>
  <div class="kpi"><div class="val">{len(self.dumped_files)}</div><div class="lbl">Forensic Dumps</div></div>
  <div class="kpi"><div class="val">{len(self.http_streams)}</div><div class="lbl">HTTP/TLS Streams</div></div>
</div>

<section>
  <h2>MITRE ATT&amp;CK Behavioral Matrix</h2>
  <div class="matrix">{''.join(tactic_cols)}</div>
</section>

<section>
  <div class="tabs">
    <button class="tab active" onclick="showTab('alerts',this)">Alerts ({len(self.alerts)})</button>
    <button class="tab" onclick="showTab('graph',this)">Op-by-Op Graph ({len(graph['edges']) + len(graph['resource_edges'])})</button>
    <button class="tab" onclick="showTab('events',this)">All Events &amp; Payloads ({len(self.html_events):,}/{self.total_events:,})</button>
    <button class="tab" onclick="showTab('procs',this)">Process Tree &amp; Identity ({len(self.processes)})</button>
    <button class="tab" onclick="showTab('diff',this)">System Artifact Diff</button>
    <button class="tab" onclick="showTab('net',this)">Network &amp; HTTP/TLS ({len(self.http_streams)})</button>
    <button class="tab" onclick="showTab('iocs',this)">IOCs &amp; STIX</button>
    <button class="tab" onclick="showTab('dumps',this)">Forensic Dumps ({len(self.dumped_files)})</button>
    <button class="tab" onclick="showTab('timeline',this)">Key Timeline ({len(self.timeline_highlights)})</button>
  </div>
  <input id="filterBox" class="search" placeholder="Filter current table..." oninput="renderActive()"/>
  <div id="panel-alerts" class="panel"></div>
  <div id="panel-graph" class="panel hidden"></div>
  <div id="panel-events" class="panel hidden"></div>
  <div id="panel-procs" class="panel hidden"></div>
  <div id="panel-diff" class="panel hidden"></div>
  <div id="panel-net" class="panel hidden"></div>
  <div id="panel-iocs" class="panel hidden"></div>
  <div id="panel-dumps" class="panel hidden"></div>
  <div id="panel-timeline" class="panel hidden"></div>
</section>

<script>
const D = {payload_data};
let activeTab = 'alerts';
const esc = s => String(s ?? '').replace(/[&<>"']/g, m => ({{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}}[m]));
const sevBadge = s => s==='CRITICAL' ? '<span class="badge b-crit">CRITICAL</span>' : s==='HIGH' ? '<span class="badge b-high">HIGH</span>' : '<span class="badge b-med">'+esc(s)+'</span>';
const sigBadge = (st,cn) => st==='VALID' ? '<span class="badge b-ok">SIGNED</span> '+esc(cn) : st==='UNSIGNED' ? '<span class="badge b-high">UNSIGNED</span>' : '<span class="badge b-med">'+esc(st)+'</span>';

function showTab(id, btn) {{
  activeTab = id;
  document.querySelectorAll('.tab').forEach(b => b.classList.remove('active'));
  if (btn) btn.classList.add('active');
  document.querySelectorAll('.panel').forEach(p => p.classList.add('hidden'));
  document.getElementById('panel-' + id).classList.remove('hidden');
  renderActive();
}}

function matchQ(obj, q) {{ return !q || JSON.stringify(obj).toLowerCase().includes(q); }}

function renderActive() {{
  const q = document.getElementById('filterBox').value.trim().toLowerCase();
  if (activeTab === 'alerts') {{
    const rows = D.alerts.filter(x => matchQ(x,q)).map(a =>
      `<tr><td>${{sevBadge(a.severity)}}</td><td><b>${{esc(a.rule)}}</b></td><td>${{esc(a.mitre||'-')}}</td><td>${{esc(a.image)}} (${{a.pid}})</td><td>${{esc(a.detail)}}</td></tr>`).join('');
    document.getElementById('panel-alerts').innerHTML = `<table><thead><tr><th>Severity</th><th>Rule</th><th>ATT&amp;CK</th><th>Process</th><th>Details</th></tr></thead><tbody>${{rows || '<tr><td colspan=5>No alerts</td></tr>'}}</tbody></table>`;
  }} else if (activeTab === 'procs') {{
    const rows = D.processes.filter(x => matchQ(x,q)).map(p => {{
      const flags = (p.ppid_spoofed ? '<span class="badge b-crit">PPID SPOOFED (real='+p.real_creator_pid+')</span>' : '') + (p.is_wow64 ? '<span class="badge b-warn">WoW64</span>' : '');
      return `<tr><td><b>${{p.pid}}</b></td><td>${{p.ppid}}</td><td><b>${{esc(p.image)}}</b> ${{flags}}<div style="color:#94a3b8;font-size:11px">${{esc(p.cmdline||p.full_path)}}</div></td><td>${{sigBadge(p.signed_status,p.signer)}}</td><td>${{esc(p.integrity)}}<div style="color:#94a3b8;font-size:10px">${{esc((p.privileges||[]).join(', '))}}</div></td><td style="font-size:10px">${{esc(p.sha256)}}</td></tr>`;
    }}).join('');
    document.getElementById('panel-procs').innerHTML = `<table><thead><tr><th>PID</th><th>PPID</th><th>Image / Command Line</th><th>Authenticode</th><th>Integrity / Privileges</th><th>SHA-256</th></tr></thead><tbody>${{rows}}</tbody></table>`;
  }} else if (activeTab === 'diff') {{
    const fw = D.files_written.filter(x=>matchQ(x,q)).map(f=>`<tr><td>WRITE</td><td>${{esc(f.image)}} (${{f.pid}})</td><td>${{esc(f.path)}}</td><td>${{f.bytes}} B (${{f.writes}} ops)</td></tr>`).join('');
    const fd = D.files_deleted.filter(x=>matchQ(x,q)).map(f=>`<tr><td><span class="badge b-high">DELETE</span></td><td>${{esc(f.image)}} (${{f.pid}})</td><td>${{esc(f.path)}}</td><td>${{esc(f.snapshot||'-')}}</td></tr>`).join('');
    const rs = D.reg_set.filter(x=>matchQ(x,q)).map(r=>`<tr><td>SET (${{esc(r.type)}})</td><td>${{esc(r.image)}} (${{r.pid}})</td><td>${{esc(r.key)}}</td><td>${{esc(r.value)}}</td></tr>`).join('');
    const rd = D.reg_deleted.filter(x=>matchQ(x,q)).map(r=>`<tr><td><span class="badge b-high">DEL</span></td><td>${{esc(r.image)}} (${{r.pid}})</td><td>${{esc(r.key)}}</td><td>-</td></tr>`).join('');
    document.getElementById('panel-diff').innerHTML = `
      <h2>File Changes (Written / Deleted)</h2>
      <table><thead><tr><th>Op</th><th>Process</th><th>Path</th><th>Details</th></tr></thead><tbody>${{fw+fd || '<tr><td colspan=4>None</td></tr>'}}</tbody></table>
      <h2>Registry Changes (Decoded Values)</h2>
      <table><thead><tr><th>Op</th><th>Process</th><th>Key\\Value</th><th>Decoded Data</th></tr></thead><tbody>${{rs+rd || '<tr><td colspan=4>None</td></tr>'}}</tbody></table>`;
  }} else if (activeTab === 'net') {{
    const rows = D.http_streams.filter(x=>matchQ(x,q)).map(s =>
      `<tr><td>${{esc(s.family)}} / ${{esc(s.direction)}}</td><td>${{esc(s.image)}} (${{s.pid}})</td><td><b>${{esc(s.host)}}</b></td><td>${{esc(s.method||s.status)}} ${{esc(s.url)}}</td><td>${{s.total_bytes}} B<pre>${{esc(s.preview)}}</pre></td></tr>`).join('');
    document.getElementById('panel-net').innerHTML = `<table><thead><tr><th>Protocol</th><th>Process</th><th>Host / SNI</th><th>Request / Status</th><th>Payload Preview</th></tr></thead><tbody>${{rows || '<tr><td colspan=5>No HTTP/TLS streams captured (run reader with -i)</td></tr>'}}</tbody></table>`;
  }} else if (activeTab === 'iocs') {{
    const lines = [
      ...D.iocs.domains.map(d => 'DOMAIN: ' + d.defanged),
      ...D.iocs.ips.filter(i=>i.public).map(i => 'IP: ' + i.defanged + ' (' + i.proto + ')'),
      ...D.iocs.urls.map(u => 'URL: ' + u.defanged),
      ...D.iocs.hashes.map(h => 'SHA256: ' + h.sha256 + ' # ' + h.name),
      ...D.iocs.named_pipes.map(p => 'PIPE: ' + p),
      ...D.iocs.persistence_keys.map(k => 'REG_PERSIST: ' + k.key + ' = ' + k.value),
    ].filter(l => !q || l.toLowerCase().includes(q));
    document.getElementById('panel-iocs').innerHTML = `<button class="btn" onclick="navigator.clipboard.writeText(document.getElementById('iocPre').innerText)">Copy Defanged IOCs</button><pre id="iocPre" style="max-height:460px">${{esc(lines.join('\\n') || 'No IOCs extracted')}}</pre>`;
  }} else if (activeTab === 'dumps') {{
    const rows = D.dumps.filter(x=>matchQ(x,q)).map(d =>
      `<tr><td><span class="badge b-warn">${{esc(d.kind)}}</span></td><td><b>${{esc(d.filename)}}</b></td><td>${{d.pid}}</td><td>${{d.size}} B</td><td>${{d.entropy}}</td><td>${{esc(d.magic)}}</td><td style="font-size:10px">${{esc(d.sha256)}}<pre>${{esc((d.strings||[]).join('\\n'))}}</pre></td></tr>`).join('');
    document.getElementById('panel-dumps').innerHTML = `<table><thead><tr><th>Kind</th><th>File</th><th>PID</th><th>Size</th><th>Entropy</th><th>Type</th><th>SHA-256 &amp; Strings</th></tr></thead><tbody>${{rows || '<tr><td colspan=7>No dumped payloads</td></tr>'}}</tbody></table>`;
  }} else if (activeTab === 'graph') {{
    const g = D.graph || {{nodes:[], edges:[], resource_nodes:[], resource_edges:[]}};
    const pName = pid => {{ const n = (g.nodes||[]).find(x=>x.pid===pid); return n ? `${{n.image}} (${{pid}})` : `pid_${{pid}}`; }};
    const rMap = new Map((g.resource_nodes||[]).map(r=>[r.id, r]));
    const procEdges = (g.edges||[]).filter(e=>matchQ(e,q)).map(e=>{{
      const opsHtml = (e.ops||[]).slice(0,15).map(o=>`<div>#${{o.line_no}} <b>${{esc(o.event)}}</b> ${{esc(o.status_name||'')}} ${{esc(o.payload||o.params||'')}} ${{o.written_preview ? ' | DATA: '+esc(o.written_preview) : ''}}</div>`).join('');
      const cls = e.kind==='injected' ? 'b-crit' : e.kind==='child' ? 'b-ok' : 'b-high';
      return `<tr><td><span class="badge ${{cls}}">${{esc(e.kind.toUpperCase())}}</span></td><td><b>${{esc(pName(e.src))}}</b></td><td><b>${{esc(pName(e.dst))}}</b></td><td>${{esc((e.apis||[]).join(', '))}} (×${{e.count}})</td><td><details><summary>${{(e.ops||[]).length}} op(s)${{e.payload_count ? ' · '+e.payload_count+' w/ data' : ''}}</summary><pre>${{opsHtml || '(none)'}}</pre></details></td></tr>`;
    }}).join('');
    const resEdges = (g.resource_edges||[]).filter(e=>matchQ(e,q) || matchQ(rMap.get(e.dst_resource),q)).map(e=>{{
      const rn = rMap.get(e.dst_resource) || {{label:e.dst_resource, full:e.dst_resource}};
      const opsHtml = (e.ops||[]).slice(0,15).map(o=>`<div>#${{o.line_no}} <b>${{esc(o.event)}}</b> ${{esc(o.status_name||'')}} ${{esc(o.params||'')}} ${{o.written_preview ? ' | DATA: '+esc(o.written_preview) : ''}}</div>`).join('');
      return `<tr><td><span class="badge b-med">${{esc(e.kind.toUpperCase())}}</span></td><td><b>${{esc(pName(e.src))}}</b></td><td title="${{esc(rn.full)}}">${{esc(rn.full)}}</td><td>${{esc((e.apis||[]).join(', '))}} (×${{e.count}})</td><td><details><summary>${{(e.ops||[]).length}} op(s)${{e.payload_count ? ' · '+e.payload_count+' w/ data' : ''}}</summary><pre>${{opsHtml || '(none)'}}</pre></details></td></tr>`;
    }}).join('');
    document.getElementById('panel-graph').innerHTML = `
      <h2>Process-to-Process Relationships (${{(g.edges||[]).length}})</h2>
      <table><thead><tr><th>Kind</th><th>Source Process</th><th>Target Process</th><th>APIs &amp; Count</th><th>Op-by-Op Sequence</th></tr></thead><tbody>${{procEdges || '<tr><td colspan=5>No cross-process edges</td></tr>'}}</tbody></table>
      <h2>Process-to-Resource Activity Graph (${{(g.resource_edges||[]).length}})</h2>
      <table><thead><tr><th>Resource Type</th><th>Process</th><th>Resource Target</th><th>APIs &amp; Count</th><th>Op-by-Op Sequence</th></tr></thead><tbody>${{resEdges || '<tr><td colspan=5>No resource edges</td></tr>'}}</tbody></table>`;
  }} else if (activeTab === 'events') {{
    const evs = (D.events||[]).filter(x=>matchQ(x,q)).slice(0, 800);
    const rows = evs.map(e=>{{
      const dataBadge = e.has_data ? `<span class="badge b-warn">DATA ${{e.bytes_len||0}}B</span>` : '';
      const dumpBadge = e.dump_file ? `<span class="badge b-crit">DUMP</span>` : '';
      const extra = [
        e.params ? 'params: ' + e.params : '',
        e.returns ? 'returns: ' + e.returns : '',
        e.written_preview ? 'decoded: ' + e.written_preview : '',
        e.written_data ? 'written_hex: ' + e.written_data : '',
        e.agent_data ? 'agent_data: ' + e.agent_data : '',
        e.dump_file ? 'dump_file: ' + e.dump_file : '',
      ].filter(Boolean).join('\\n');
      return `<tr><td>#${{e.line_no}}</td><td>${{esc(e.image)}} (${{e.pid}}/${{e.tid}})</td><td>${{esc(e.category)}}</td><td><b>${{esc(e.event)}}</b> ${{dataBadge}}${{dumpBadge}}</td><td>${{e.target_pid ? esc(e.target_image)+'('+e.target_pid+')' : '-'}}</td><td>${{esc(e.status_name||'')}}</td><td><div>${{esc(e.payload||'')}}</div>${{extra ? `<details><summary>Params / Returns / Payload</summary><pre>${{esc(extra)}}</pre></details>` : ''}}</td></tr>`;
    }}).join('');
    document.getElementById('panel-events').innerHTML = `<div class="sub" style="margin-bottom:8px">Showing ${{evs.length}} of ${{(D.events||[]).length}} embedded op-by-op events (all ${{D.total_events.toLocaleString()}} full lossless records + raw JSONL are indexed in session.db).</div><table><thead><tr><th>#</th><th>Process (PID/TID)</th><th>Cat</th><th>Event</th><th>Target</th><th>Status</th><th>Payload &amp; Details</th></tr></thead><tbody>${{rows || '<tr><td colspan=7>No matching events</td></tr>'}}</tbody></table>`;
  }} else if (activeTab === 'timeline') {{
    const rows = D.timeline.filter(x=>matchQ(x,q)).map(t =>
      `<tr><td>${{t.timestamp}}</td><td>${{esc(t.image)}} (${{t.pid}})</td><td>${{esc(t.category)}}</td><td><b>${{esc(t.event)}}</b></td><td>${{esc(t.detail)}}</td></tr>`).join('');
    document.getElementById('panel-timeline').innerHTML = `<table><thead><tr><th>Timestamp</th><th>Process</th><th>Category</th><th>Event</th><th>Detail</th></tr></thead><tbody>${{rows}}</tbody></table>`;
  }}
}}
renderActive();
</script>
</body>
</html>"""
        with open(out_path, "w", encoding="utf-8") as f:
            f.write(html_doc)

    def run(self):
        db_path = os.path.join(self.run_dir, "session.db")
        self._load_processes_json()
        self._load_alerts_jsonl()
        self._load_custom_rules()
        self._scan_dumped_files()
        self._init_sqlite_events(db_path)
        self._ingest_jsonl()
        self._correlate_indirect_spawns()
        self._reconstruct_http_streams()

        score, verdict = self._compute_score()
        iocs = self._build_iocs()
        graph = self._build_process_graph()

        mitre_summary = {
            tid: {
                "tactic": MITRE_CATALOG[tid][0],
                "name": MITRE_CATALOG[tid][1],
                "count": info["count"],
                "pids": sorted(info["pids"]),
                "evidence": info["evidence"],
            }
            for tid, info in self.mitre_hits.items()
        }

        summary = {
            "run_dir": self.run_dir,
            "jsonl": self.jsonl_path,
            "raw_jsonl": self.raw_jsonl_path,
            "risk_score": score,
            "verdict": verdict,
            "total_events": self.total_events,
            "payload_events": self.payload_event_count,
            "categories": dict(self.cat_counts),
            "top_events": self.event_counts.most_common(25),
            "alert_count": len(self.alerts),
            "mitre_attack": mitre_summary,
            "process_count": len(self.processes),
            "processes": sorted(self.processes.values(), key=lambda x: x["pid"]),
            "graph_stats": {
                "process_nodes": len(graph["nodes"]),
                "process_edges": len(graph["edges"]),
                "resource_nodes": len(graph["resource_nodes"]),
                "resource_edges": len(graph["resource_edges"]),
            },
            "artifact_diff": {
                "files_created": self.files_created,
                "files_written": self.files_written,
                "files_deleted": self.files_deleted,
                "registry_set": self.reg_set,
                "registry_deleted": self.reg_deleted,
                "named_objects": {k: sorted(v) for k, v in self.named_objects.items()},
                "drivers_loaded": self.drivers_loaded,
                "dumped_artifacts": self.dumped_files,
            },
        }

        summary_path = os.path.join(self.run_dir, "summary.json")
        graph_path   = os.path.join(self.run_dir, "process_graph.json")
        iocs_path    = os.path.join(self.run_dir, "iocs.json")
        csv_path     = os.path.join(self.run_dir, "iocs.csv")
        stix_path    = os.path.join(self.run_dir, "iocs_stix.json")
        http_path    = os.path.join(self.run_dir, "http_streams.json")
        html_path    = os.path.join(self.run_dir, "report.html")

        with open(summary_path, "w", encoding="utf-8") as f:
            json.dump(summary, f, indent=2)
        with open(graph_path, "w", encoding="utf-8") as f:
            json.dump(graph, f, indent=2)
        with open(iocs_path, "w", encoding="utf-8") as f:
            json.dump(iocs, f, indent=2)
        self._export_iocs_csv(iocs, csv_path)
        self._export_stix_bundle(iocs, stix_path)
        with open(http_path, "w", encoding="utf-8") as f:
            json.dump(self.http_streams, f, indent=2)
        self._finalize_sqlite(iocs, graph)
        self._build_html_report(summary, iocs, graph, html_path)

        print(f"[+] Nanga Analysis Complete: {verdict} (Risk Score: {score}/100)")
        print(f"    Events: {self.total_events:,} ({self.payload_event_count:,} w/ data payloads) | Processes: {len(self.processes)} | Alerts: {len(self.alerts)} | ATT&CK: {len(mitre_summary)}")
        print(f"    Graph  : {graph_path} ({len(graph['nodes'])} procs, {len(graph['edges'])} proc edges, {len(graph['resource_nodes'])} resources)")
        print(f"    Report : {html_path}")
        print(f"    SQLite : {db_path}")
        print(f"    Summary: {summary_path}")
        if self.raw_jsonl_path:
            print(f"    RawLog : {self.raw_jsonl_path}")
        print(f"    IOCs   : {iocs_path} (+ iocs.csv, iocs_stix.json)")
        return summary


def run_sql_query(run_dir: str, sql: str, as_json: bool):
    db_path = os.path.join(run_dir, "session.db") if os.path.isdir(run_dir) else run_dir
    if not os.path.isfile(db_path):
        print(f"[!] session.db not found at {db_path}. Run without --sql first.")
        sys.exit(1)
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    rows = cur.execute(sql).fetchall()
    conn.close()
    if as_json:
        print(json.dumps([dict(r) for r in rows], indent=2))
        return
    if not rows:
        print("(0 rows)")
        return
    cols = rows[0].keys()
    print(" | ".join(cols))
    print("-" * (len(" | ".join(cols)) + 8))
    for r in rows:
        print(" | ".join(str(r[c])[:80] for c in cols))


def print_pivots(run_dir: str):
    summary_path = os.path.join(run_dir, "summary.json")
    if not os.path.isfile(summary_path):
        NangaAnalyzer(run_dir).run()
    with open(summary_path, "r", encoding="utf-8") as f:
        s = json.load(f)
    print(f"\n=== NANGA ANALYST PIVOTS: {s['verdict']} ({s['risk_score']}/100) ===")
    print("ATT&CK Hits:")
    for tid, info in s["mitre_attack"].items():
        print(f"  {tid} [{info['tactic']}] {info['name']} (x{info['count']})")
    unsigned = [p for p in s["processes"] if p.get("signed_status") != "VALID"]
    print(f"Unsigned / Non-Valid Processes ({len(unsigned)}):")
    for p in unsigned[:10]:
        sp = " [PPID SPOOFED!]" if p.get("ppid_spoofed") else ""
        print(f"  pid={p['pid']} ppid={p['ppid']} {p['image']} ({p.get('integrity','')}) {p.get('signed_status','')}{sp}")
    ad = s["artifact_diff"]
    print(f"Files Written: {len(ad['files_written'])} | Deleted: {len(ad['files_deleted'])} | Reg Set: {len(ad['registry_set'])} | Dumps: {len(ad['dumped_artifacts'])}")


def main():
    ap = argparse.ArgumentParser(description="Nanga Post-Capture & Offline Process Analyzer")
    ap.add_argument("target", help="Nanga run directory (C:\\NangaData\\<run>) or .jsonl file")
    ap.add_argument("--sql", help="Execute a SQL query against <run_dir>/session.db")
    ap.add_argument("--json", action="store_true", help="Output --sql results as JSON")
    ap.add_argument("--pivots", action="store_true", help="Print executive analyst pivots")
    ap.add_argument("--raw", action="store_true", help="Analyze unfiltered *_raw.jsonl instead of target-filtered JSONL")
    args = ap.parse_args()

    if args.sql:
        run_sql_query(args.target, args.sql, args.json)
    elif args.pivots:
        print_pivots(args.target)
    else:
        NangaAnalyzer(args.target, use_raw=args.raw).run()


if __name__ == "__main__":
    main()
