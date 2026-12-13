use crate::win_ops::find_repo_and_bin;
use serde::{Deserialize, Serialize};
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::process::{Child, Command};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};
use tauri::{AppHandle, Emitter};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, ERROR_ALREADY_EXISTS, ERROR_PIPE_CONNECTED, HANDLE,
    INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{ReadFile, PIPE_ACCESS_INBOUND, SYNCHRONIZE};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE,
    PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{CreateEventW, OpenMutexW, SetEvent};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

#[derive(Deserialize, Clone, Debug)]
pub struct CaptureConfig {
    pub mode: String, // "attach" | "spawn" | "edr" | "driver"
    pub target_pid: Option<u32>,
    pub spawn_exe: Option<String>,
    pub spawn_args: Option<String>,
    pub de_elevate: bool,
    pub driver_name: Option<String>,
    pub user_injection: bool,
    pub etw_ti: bool,
    pub low_layers: bool,
    pub targeted_filter: bool,
    pub drop_noisy_queries: bool,
    pub capture_stacks: bool,
    pub categories: Vec<String>,
    pub excluded_images: Vec<String>,
    pub max_disk_mb: u64,
    pub compress: bool,
    pub pcap: bool,
    pub auto_analyze: bool,
}

#[derive(Serialize, Clone)]
pub struct CaptureStateInfo {
    pub active: bool,
    pub phase: String,
    pub run_dir: String,
    pub mode: String,
}

struct ActiveCapture {
    stop_event: usize, // HANDLE stored as usize so ActiveCapture is Send
    child: Option<Child>,
    phase: String,
    run_dir: String,
    mode: String,
}

pub struct CaptureManager {
    inner: Arc<Mutex<Option<ActiveCapture>>>,
}

impl CaptureManager {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(None)),
        }
    }

    pub fn is_active(&self) -> bool {
        self.inner.lock().map(|g| g.is_some()).unwrap_or(false)
    }

    pub fn status(&self) -> CaptureStateInfo {
        if let Ok(g) = self.inner.lock() {
            if let Some(ref c) = *g {
                return CaptureStateInfo {
                    active: true,
                    phase: c.phase.clone(),
                    run_dir: c.run_dir.clone(),
                    mode: c.mode.clone(),
                };
            }
        }
        CaptureStateInfo {
            active: false,
            phase: "IDLE".into(),
            run_dir: String::new(),
            mode: String::new(),
        }
    }

    pub fn start(&self, app: AppHandle, cfg: CaptureConfig) -> Result<String, String> {
        {
            let guard = self.inner.lock().map_err(|_| "Lock poisoned")?;
            if guard.is_some() {
                return Err("A capture session is already active.".into());
            }
        }

        // Check global mutex in case an external CLI reader.exe is running
        unsafe {
            let w = to_wide("Global\\NangaActiveCapture");
            let hm = OpenMutexW(SYNCHRONIZE, 0, w.as_ptr());
            if !hm.is_null() {
                CloseHandle(hm);
                return Err("Another Nanga reader.exe capture is already active on this machine.".into());
            }
        }

        let reader_path = find_repo_and_bin("reader.exe")
            .ok_or_else(|| "reader.exe not found. Build Nanga first.".to_string())?;

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(1);
        let stop_event_name = format!("Global\\NangaStop_{}", nonce);
        let pipe_name = format!(r"\\.\pipe\NangaUI_{}", nonce);

        // Create SYSTEM+Admin ACL'd stop event and named pipe server so even
        // --etw-ti SYSTEM-elevated reader.exe can communicate cleanly.
        let (h_event, h_pipe) = create_ipc_objects(&stop_event_name, &pipe_name)?;

        // Build CLI arguments
        let mut args: Vec<String> = Vec::new();
        args.push("--stop-event".into());
        args.push(stop_event_name.clone());
        args.push("--ui-pipe".into());
        args.push(pipe_name.clone());

        if cfg.user_injection && cfg.mode != "edr" {
            args.push("-i".into());
        }
        if cfg.etw_ti {
            args.push("-e".into());
        }
        if cfg.low_layers {
            args.push("-l".into());
        }
        if cfg.targeted_filter && cfg.mode != "edr" {
            args.push("--targeted".into());
        }
        if cfg.drop_noisy_queries {
            args.push("--drop-noisy-queries".into());
        }
        if cfg.capture_stacks {
            args.push("--stacks".into());
        }
        if !cfg.categories.is_empty() {
            args.push("--categories".into());
            args.push(cfg.categories.join(","));
        }
        for ex in &cfg.excluded_images {
            let trimmed = ex.trim();
            if !trimmed.is_empty() {
                args.push("--exclude-image".into());
                args.push(trimmed.to_string());
            }
        }
        if cfg.max_disk_mb > 0 {
            args.push("--max-disk-mb".into());
            args.push(cfg.max_disk_mb.to_string());
        }
        if !cfg.compress {
            args.push("--no-compress".into());
        }
        if !cfg.pcap {
            args.push("--no-pcap".into());
        }
        if !cfg.auto_analyze {
            args.push("--no-analyze".into());
        }
        if let Some(ref drv) = cfg.driver_name {
            let d = drv.trim();
            if !d.is_empty() {
                args.push("-D".into());
                args.push(d.to_string());
            }
        }

        match cfg.mode.as_str() {
            "edr" => {
                args.push("--edr".into());
            }
            "attach" => {
                let pid = cfg.target_pid.ok_or("Select a target PID to attach.")?;
                if pid == 0 {
                    cleanup_handles(h_event, h_pipe);
                    return Err("Target PID must be > 0.".into());
                }
                args.push(pid.to_string());
            }
            "spawn" => {
                let exe = cfg
                    .spawn_exe
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or("Select an executable path to spawn.")?;
                if cfg.de_elevate {
                    args.push("--de-elevate".into());
                }
                args.push("-s".into());
                args.push(exe.to_string());
                if let Some(ref extra) = cfg.spawn_args {
                    for tok in split_args(extra) {
                        args.push(tok);
                    }
                }
            }
            "driver" => {
                if cfg.driver_name.as_deref().map(str::trim).unwrap_or("").is_empty() {
                    cleanup_handles(h_event, h_pipe);
                    return Err("Specify a loaded driver name (e.g. target.sys).".into());
                }
            }
            other => {
                cleanup_handles(h_event, h_pipe);
                return Err(format!("Unknown capture mode: {}", other));
            }
        }

        let work_dir = reader_path.parent().unwrap_or(std::path::Path::new("."));
        let child = Command::new(&reader_path)
            .args(&args)
            .current_dir(work_dir)
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .map_err(|e| {
                cleanup_handles(h_event, h_pipe);
                format!("Failed to start reader.exe: {}", e)
            })?;

        {
            let mut guard = self.inner.lock().map_err(|_| "Lock poisoned")?;
            *guard = Some(ActiveCapture {
                stop_event: h_event as usize,
                child: Some(child),
                phase: "STARTING".into(),
                run_dir: String::new(),
                mode: cfg.mode.clone(),
            });
        }

        let _ = app.emit(
            "nanga://phase",
            serde_json::json!({
                "phase": "STARTING",
                "run_dir": "",
                "detail": "Launching collector..."
            }),
        );

        // Spawn named pipe reader thread that streams live NDJSON frames from reader.exe to the UI
        let inner_arc = Arc::clone(&self.inner);
        let pipe_usize = h_pipe as usize;
        let event_usize = h_event as usize;
        thread::spawn(move || {
            let hp = pipe_usize as HANDLE;
            let connected = unsafe {
                ConnectNamedPipe(hp, std::ptr::null_mut()) != 0
                    || GetLastError() == ERROR_PIPE_CONNECTED
            };
            if connected {
                let mut buf = [0u8; 4096];
                let mut pending = String::new();
                loop {
                    let mut read_bytes = 0u32;
                    let ok = unsafe {
                        ReadFile(
                            hp,
                            buf.as_mut_ptr() as *mut _,
                            buf.len() as u32,
                            &mut read_bytes,
                            std::ptr::null_mut(),
                        )
                    };
                    if ok == 0 || read_bytes == 0 {
                        break;
                    }
                    pending.push_str(&String::from_utf8_lossy(&buf[..read_bytes as usize]));
                    while let Some(nl) = pending.find('\n') {
                        let line = pending[..nl].trim().to_string();
                        pending.drain(..=nl);
                        if line.is_empty() {
                            continue;
                        }
                        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&line) {
                            let ty = val.get("type").and_then(|v| v.as_str()).unwrap_or("");
                            match ty {
                                "stats" => {
                                    let _ = app.emit("nanga://stats", &val);
                                }
                                "alert" => {
                                    let _ = app.emit("nanga://alert", &val);
                                }
                                "process" => {
                                    let _ = app.emit("nanga://process", &val);
                                }
                                "process_exit" => {
                                    let _ = app.emit("nanga://process-exit", &val);
                                }
                                "relation" => {
                                    let _ = app.emit("nanga://relation", &val);
                                }
                                "event" => {
                                    let _ = app.emit("nanga://event", &val);
                                }
                                "phase" => {
                                    let ph = val
                                        .get("phase")
                                        .and_then(|v| v.as_str())
                                        .unwrap_or("")
                                        .to_string();
                                    let rd = val
                                        .get("run_dir")
                                        .and_then(|v| v.as_str())
                                        .unwrap_or("")
                                        .to_string();
                                    if let Ok(mut g) = inner_arc.lock() {
                                        if let Some(ref mut ac) = *g {
                                            if !ph.is_empty() {
                                                ac.phase = ph;
                                            }
                                            if !rd.is_empty() {
                                                ac.run_dir = rd;
                                            }
                                        }
                                    }
                                    let _ = app.emit("nanga://phase", &val);
                                }
                                "log" => {
                                    let _ = app.emit("nanga://log", &val);
                                }
                                _ => {}
                            }
                        }
                    }
                }
                unsafe {
                    DisconnectNamedPipe(hp);
                }
            }

            // Wait briefly for child handle cleanup and clear active state
            let mut final_dir = String::new();
            let mut final_phase = String::new();
            if let Ok(mut g) = inner_arc.lock() {
                if let Some(mut ac) = g.take() {
                    final_dir = ac.run_dir;
                    final_phase = ac.phase;
                    if let Some(mut ch) = ac.child.take() {
                        let _ = ch.wait();
                    }
                }
            }
            unsafe {
                CloseHandle(hp);
                CloseHandle(event_usize as HANDLE);
            }
            if final_phase != "DONE" && final_phase != "ERROR" {
                let _ = app.emit(
                    "nanga://phase",
                    serde_json::json!({
                        "phase": "DONE",
                        "run_dir": final_dir,
                        "detail": "Capture collector exited."
                    }),
                );
            }
        });

        Ok("Capture started.".into())
    }

    /// Graceful stop: signals reader.exe's --stop-event so it flushes .nbin -> JSONL -> analysis.
    pub fn stop(&self) -> Result<String, String> {
        let guard = self.inner.lock().map_err(|_| "Lock poisoned")?;
        if let Some(ref ac) = *guard {
            unsafe {
                SetEvent(ac.stop_event as HANDLE);
            }
            Ok("Graceful stop signal sent — flushing telemetry and generating report...".into())
        } else {
            Err("No active capture session.".into())
        }
    }

    /// Emergency escape hatch if reader.exe is genuinely wedged.
    pub fn force_kill(&self) -> Result<String, String> {
        let mut guard = self.inner.lock().map_err(|_| "Lock poisoned")?;
        if let Some(ref mut ac) = *guard {
            unsafe {
                SetEvent(ac.stop_event as HANDLE);
            }
            if let Some(ref mut ch) = ac.child {
                let _ = ch.kill();
            }
            Ok("Force kill sent to reader process.".into())
        } else {
            Err("No active capture session.".into())
        }
    }
}

fn create_ipc_objects(stop_event_name: &str, pipe_name: &str) -> Result<(HANDLE, HANDLE), String> {
    unsafe {
        let sddl = to_wide("D:(A;;GA;;;SY)(A;;GA;;;BA)");
        let mut psd = std::ptr::null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut psd,
            std::ptr::null_mut(),
        ) == 0
        {
            return Err("Failed to build security descriptor for IPC.".into());
        }
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: psd,
            bInheritHandle: 0,
        };

        let wev = to_wide(stop_event_name);
        let h_event = CreateEventW(&sa, 1, 0, wev.as_ptr());
        if h_event.is_null() || GetLastError() == ERROR_ALREADY_EXISTS {
            if !h_event.is_null() {
                CloseHandle(h_event);
            }
            LocalFree(psd);
            return Err("Failed to create graceful stop event.".into());
        }

        let wp = to_wide(pipe_name);
        let h_pipe = CreateNamedPipeW(
            wp.as_ptr(),
            PIPE_ACCESS_INBOUND,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            1,
            65536,
            65536,
            0,
            &sa,
        );
        LocalFree(psd);

        if h_pipe == INVALID_HANDLE_VALUE || h_pipe.is_null() {
            CloseHandle(h_event);
            return Err("Failed to create UI telemetry named pipe.".into());
        }
        Ok((h_event, h_pipe))
    }
}

fn cleanup_handles(h_event: HANDLE, h_pipe: HANDLE) {
    unsafe {
        if !h_pipe.is_null() && h_pipe != INVALID_HANDLE_VALUE {
            CloseHandle(h_pipe);
        }
        if !h_event.is_null() {
            CloseHandle(h_event);
        }
    }
}

fn split_args(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    for ch in s.chars() {
        match ch {
            '"' => in_quotes = !in_quotes,
            ' ' | '\t' if !in_quotes => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            _ => cur.push(ch),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}
