use serde::Serialize;
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};
use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Memory::{
    MapViewOfFile, OpenFileMappingW, UnmapViewOfFile, FILE_MAP_READ,
};
use windows_sys::Win32::System::ProcessStatus::{EnumDeviceDrivers, GetDeviceDriverBaseNameW};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ,
};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, ControlService, OpenSCManagerW, OpenServiceW, QueryServiceStatus,
    StartServiceW, SC_MANAGER_CONNECT, SERVICE_CONTROL_STOP, SERVICE_QUERY_STATUS, SERVICE_RUNNING,
    SERVICE_START, SERVICE_STATUS, SERVICE_STOP, SERVICE_STOPPED,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW,
    PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows_sys::Win32::UI::Controls::Dialogs::{
    GetOpenFileNameW, OFN_FILEMUSTEXIST, OFN_NOCHANGEDIR, OFN_PATHMUSTEXIST, OPENFILENAMEW,
};
use windows_sys::Win32::UI::Shell::ShellExecuteW;
use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

fn from_wide_buf(buf: &[u16]) -> String {
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..len])
}

#[derive(Serialize, Clone)]
pub struct SystemHealth {
    pub is_admin: bool,
    pub testsigning: bool,
    pub core_driver: String,
    pub minifilter: String,
    pub active_ssdt_hooks: i32,
    pub expected_ssdt_hooks: i32,
    pub driver_health_flags: u32,
    pub wire_version: u32,
    pub ssns_configured: bool,
    pub reader_found: bool,
    pub agent_found: bool,
    pub agent32_found: bool,
    pub analyzer_found: bool,
    pub python_found: bool,
    pub reader_path: String,
    pub free_disk_gb: f64,
}

#[repr(C, packed)]
struct SharedLogHeaderV3 {
    magic: u32,
    version: u32,
    lane_count: u32,
    slots_per_lane: u32,
    active_ssdt_hooks: i32,
    expected_ssdt_hooks: i32,
    driver_health_flags: u32,
    reserved0: u32,
}

fn read_live_driver_health() -> (i32, i32, u32, u32) {
    unsafe {
        let name = to_wide("Global\\SyscallLog");
        let hmap = OpenFileMappingW(FILE_MAP_READ, 0, name.as_ptr());
        if hmap.is_null() {
            return (0, 0, 0, 0);
        }
        let view = MapViewOfFile(hmap, FILE_MAP_READ, 0, 0, 64);
        if view.Value.is_null() {
            CloseHandle(hmap);
            return (0, 0, 0, 0);
        }
        let hdr = std::ptr::read_unaligned(view.Value as *const SharedLogHeaderV3);
        UnmapViewOfFile(view);
        CloseHandle(hmap);
        if hdr.magic != 0x4E414E47 {
            return (0, 0, 0, 0);
        }
        if hdr.version >= 3 {
            (hdr.active_ssdt_hooks, hdr.expected_ssdt_hooks, hdr.driver_health_flags, hdr.version)
        } else {
            (0, 0, 0, hdr.version)
        }
    }
}

fn read_reg_string(subkey: &str, value_name: &str) -> Option<String> {
    unsafe {
        let wk = to_wide(subkey);
        let mut hkey: HKEY = std::ptr::null_mut();
        if RegOpenKeyExW(HKEY_LOCAL_MACHINE, wk.as_ptr(), 0, KEY_READ, &mut hkey) != 0 {
            return None;
        }
        let wv = to_wide(value_name);
        let mut ty: u32 = 0;
        let mut buf = [0u16; 256];
        let mut cb: u32 = (buf.len() * 2) as u32;
        let rc = RegQueryValueExW(
            hkey,
            wv.as_ptr(),
            std::ptr::null_mut(),
            &mut ty,
            buf.as_mut_ptr() as *mut u8,
            &mut cb,
        );
        RegCloseKey(hkey);
        if rc != 0 || cb < 2 {
            return None;
        }
        let wlen = (cb as usize / 2).min(buf.len());
        Some(from_wide_buf(&buf[..wlen]).trim().to_string())
    }
}

fn ssns_up_to_date() -> bool {
    let cur_build = read_reg_string(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "CurrentBuildNumber")
        .unwrap_or_default();
    let stored = read_reg_string(r"SYSTEM\CurrentControlSet\Services\Nanga_Core\Parameters\Ssns", "OsBuild");
    match stored {
        Some(b) if !cur_build.is_empty() => b == cur_build,
        Some(b) => !b.is_empty(),
        None => {
            // Check if at least ZwOpenProcess override exists
            unsafe {
                let wk = to_wide(r"SYSTEM\CurrentControlSet\Services\Nanga_Core\Parameters\Ssns");
                let mut hkey: HKEY = std::ptr::null_mut();
                if RegOpenKeyExW(HKEY_LOCAL_MACHINE, wk.as_ptr(), 0, KEY_READ, &mut hkey) != 0 {
                    return false;
                }
                let wv = to_wide("ZwOpenProcess");
                let mut ty: u32 = 0;
                let mut val: u32 = 0;
                let mut cb: u32 = 4;
                let rc = RegQueryValueExW(hkey, wv.as_ptr(), std::ptr::null_mut(), &mut ty, &mut val as *mut u32 as *mut u8, &mut cb);
                RegCloseKey(hkey);
                rc == 0 && val > 0
            }
        }
    }
}

#[derive(Serialize, Clone)]
pub struct ProcessEntry {
    pub pid: u32,
    pub ppid: u32,
    pub name: String,
    pub path: String,
}

#[derive(Serialize, Clone)]
pub struct DriverEntry {
    pub name: String,
    pub base: String,
}

pub fn find_repo_and_bin(filename: &str) -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let exe_dir = exe.parent()?;
    let candidates = [
        exe_dir.join(filename),
        exe_dir.join("reader\\x64\\Release").join(filename),
        exe_dir.join("..\\..\\..\\reader\\x64\\Release").join(filename),
        exe_dir.join("..\\..\\..").join(filename),
        exe_dir.join("..\\..").join(filename),
        PathBuf::from(filename),
        PathBuf::from("reader\\x64\\Release").join(filename),
    ];
    for c in candidates {
        if c.is_file() {
            return Some(c.canonicalize().unwrap_or(c));
        }
    }
    None
}

pub fn is_elevated() -> bool {
    unsafe {
        let mut tok = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) == 0 {
            return false;
        }
        let mut elev: TOKEN_ELEVATION = std::mem::zeroed();
        let mut ret_len = 0u32;
        let ok = GetTokenInformation(
            tok,
            TokenElevation,
            &mut elev as *mut _ as *mut _,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        );
        CloseHandle(tok);
        ok != 0 && elev.TokenIsElevated != 0
    }
}

pub fn query_service_state(svc_name: &str) -> String {
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return "UNKNOWN".into();
        }
        let wname = to_wide(svc_name);
        let svc = OpenServiceW(scm, wname.as_ptr(), SERVICE_QUERY_STATUS);
        if svc.is_null() {
            CloseServiceHandle(scm);
            return "NOT_INSTALLED".into();
        }
        let mut st: SERVICE_STATUS = std::mem::zeroed();
        let res = if QueryServiceStatus(svc, &mut st) != 0 {
            match st.dwCurrentState {
                SERVICE_RUNNING => "RUNNING",
                SERVICE_STOPPED => "STOPPED",
                2 => "START_PENDING",
                3 => "STOP_PENDING",
                _ => "OTHER",
            }
        } else {
            "UNKNOWN"
        };
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        res.into()
    }
}

fn check_testsigning() -> bool {
    Command::new("bcdedit")
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map(|o| {
            let s = String::from_utf8_lossy(&o.stdout).to_lowercase();
            s.contains("testsigning") && s.contains("yes")
        })
        .unwrap_or(false)
}

fn check_python() -> bool {
    Command::new("python")
        .arg("--version")
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn get_free_disk_gb(path: &str) -> f64 {
    unsafe {
        let _ = std::fs::create_dir_all(path);
        let w = to_wide(path);
        let mut avail = 0u64;
        let mut total = 0u64;
        let mut free = 0u64;
        if GetDiskFreeSpaceExW(w.as_ptr(), &mut avail, &mut total, &mut free) != 0 {
            (avail as f64) / (1024.0 * 1024.0 * 1024.0)
        } else {
            0.0
        }
    }
}

pub fn get_system_health() -> SystemHealth {
    let reader = find_repo_and_bin("reader.exe");
    let agent = find_repo_and_bin("sheldon_agent.dll");
    let agent32 = find_repo_and_bin("sheldon_agent32.dll");
    let analyzer = find_repo_and_bin("nanga_analyze.py");
    let core_driver = query_service_state("Nanga_Core");
    let minifilter = query_service_state("Nanga_Minifilter");
    let (active_ssdt_hooks, expected_ssdt_hooks, driver_health_flags, wire_version) =
        if core_driver == "RUNNING" {
            read_live_driver_health()
        } else {
            (0, 0, 0, 0)
        };
    SystemHealth {
        is_admin: is_elevated(),
        testsigning: check_testsigning(),
        core_driver,
        minifilter,
        active_ssdt_hooks,
        expected_ssdt_hooks,
        driver_health_flags,
        wire_version,
        ssns_configured: ssns_up_to_date(),
        reader_found: reader.is_some(),
        agent_found: agent.is_some(),
        agent32_found: agent32.is_some(),
        analyzer_found: analyzer.is_some(),
        python_found: check_python(),
        reader_path: reader
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_default(),
        free_disk_gb: (get_free_disk_gb("C:\\NangaData") * 10.0).round() / 10.0,
    }
}

fn start_single_service(svc_name: &str) -> Result<(), String> {
    if query_service_state(svc_name) == "RUNNING" {
        return Ok(());
    }
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return Err("Failed to open Service Control Manager (run as Administrator).".into());
        }
        let wname = to_wide(svc_name);
        let svc = OpenServiceW(scm, wname.as_ptr(), SERVICE_START | SERVICE_QUERY_STATUS);
        if svc.is_null() {
            CloseServiceHandle(scm);
            return Err(format!("Service '{}' is not installed. Run Install first.", svc_name));
        }
        let ok = StartServiceW(svc, 0, std::ptr::null());
        if ok == 0 {
            let err = std::io::Error::last_os_error();
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
            return Err(format!("Failed to start '{}': {}", svc_name, err));
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut st: SERVICE_STATUS = std::mem::zeroed();
        while Instant::now() < deadline {
            if QueryServiceStatus(svc, &mut st) != 0 && st.dwCurrentState == SERVICE_RUNNING {
                CloseServiceHandle(svc);
                CloseServiceHandle(scm);
                return Ok(());
            }
            thread::sleep(Duration::from_millis(150));
        }
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        Err(format!("Timed out waiting for '{}' to reach RUNNING.", svc_name))
    }
}

fn stop_single_service(svc_name: &str) -> Result<(), String> {
    let cur = query_service_state(svc_name);
    if cur == "STOPPED" || cur == "NOT_INSTALLED" {
        return Ok(());
    }
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return Err("Failed to open Service Control Manager.".into());
        }
        let wname = to_wide(svc_name);
        let svc = OpenServiceW(scm, wname.as_ptr(), SERVICE_STOP | SERVICE_QUERY_STATUS);
        if svc.is_null() {
            CloseServiceHandle(scm);
            return Ok(());
        }
        let mut st: SERVICE_STATUS = std::mem::zeroed();
        let _ = ControlService(svc, SERVICE_CONTROL_STOP, &mut st);
        let deadline = Instant::now() + Duration::from_secs(12);
        while Instant::now() < deadline {
            if QueryServiceStatus(svc, &mut st) != 0 && st.dwCurrentState == SERVICE_STOPPED {
                CloseServiceHandle(svc);
                CloseServiceHandle(scm);
                return Ok(());
            }
            thread::sleep(Duration::from_millis(200));
        }
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        Err(format!("Timed out waiting for '{}' to stop.", svc_name))
    }
}

fn is_file_authenticode_signed(path: &Path) -> bool {
    let ps = format!(
        "(Get-AuthenticodeSignature '{}').Status -ne 'NotSigned'",
        path.to_string_lossy().replace('\'', "''")
    );
    Command::new("powershell.exe")
        .args(["-NoProfile", "-Command", &ps])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().eq_ignore_ascii_case("True"))
        .unwrap_or(false)
}

/// Auto-signs .sys binaries if unsigned, auto-installs services if not installed,
/// then starts strictly in order: Nanga_Core first (creates shared ring), then Nanga_Minifilter.
pub fn start_drivers() -> Result<String, String> {
    let mut actions: Vec<&str> = Vec::new();

    // 1. Check if driver.sys or minifilter.sys needs self-signing
    let core_sys = find_repo_and_bin("driver.sys");
    let mini_sys = find_repo_and_bin("minifilter.sys");
    let needs_sign = match (&core_sys, &mini_sys) {
        (Some(c), Some(m)) => !is_file_authenticode_signed(c) || !is_file_authenticode_signed(m),
        (Some(c), None) => !is_file_authenticode_signed(c),
        (None, Some(m)) => !is_file_authenticode_signed(m),
        (None, None) => false,
    };
    if needs_sign {
        run_manager_action("Sign")
            .map_err(|e| format!("Auto self-sign failed: {}", e))?;
        actions.push("self-signed drivers");
    }

    // 2. Check if either Windows service is not installed yet
    let core_st = query_service_state("Nanga_Core");
    let mini_st = query_service_state("Nanga_Minifilter");
    if core_st == "NOT_INSTALLED" || mini_st == "NOT_INSTALLED" {
        run_manager_action("Install")
            .map_err(|e| format!("Auto install failed: {}", e))?;
        actions.push("installed services");
        thread::sleep(Duration::from_millis(300));
    }

    // 2b. Auto-sync live ntdll.dll SSNs if missing or OS build changed so SSDT hooks always attach
    if !ssns_up_to_date() {
        run_manager_action("ConfigureSsns")
            .map_err(|e| format!("Auto SSN sync failed: {}", e))?;
        actions.push("synced live SSNs");
    }

    // 3. Start Nanga_Core first, then Nanga_Minifilter
    start_single_service("Nanga_Core")?;
    thread::sleep(Duration::from_millis(400));
    start_single_service("Nanga_Minifilter")?;
    actions.push("started Nanga_Core & Nanga_Minifilter");

    let (active_hooks, expected_hooks, _, ver) = read_live_driver_health();
    if ver >= 3 && expected_hooks > 0 {
        return Ok(format!(
            "Drivers ready: {} (Wire v{}, SSDT hooks {}/{}).",
            actions.join(" → "),
            ver,
            active_hooks,
            expected_hooks
        ));
    }

    Ok(format!("Drivers ready: {}.", actions.join(" → ")))
}

/// Strict shutdown order: Nanga_Minifilter first, then Nanga_Core.
pub fn stop_drivers() -> Result<String, String> {
    stop_single_service("Nanga_Minifilter")?;
    thread::sleep(Duration::from_millis(400));
    stop_single_service("Nanga_Core")?;
    Ok("Nanga_Minifilter and Nanga_Core stopped cleanly.".into())
}

pub fn run_manager_action(action: &str) -> Result<String, String> {
    let allowed = ["ConfigureSsns", "ConfigureOffsets", "Install", "Uninstall", "Sign"];
    if !allowed.contains(&action) {
        return Err(format!("Unsupported manager action: {}", action));
    }
    let script = find_repo_and_bin("Nanga_Manager.ps1")
        .ok_or_else(|| "Nanga_Manager.ps1 not found next to Nanga binaries.".to_string())?;
    let work_dir = script.parent().unwrap_or(Path::new("."));
    let out = Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            &script.to_string_lossy(),
            action,
        ])
        .current_dir(work_dir)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("Failed to invoke PowerShell: {}", e))?;

    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    if out.status.success() {
        Ok(combined.trim().to_string())
    } else {
        Err(combined.trim().to_string())
    }
}

pub fn list_processes() -> Vec<ProcessEntry> {
    let mut out = Vec::new();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE || snap.is_null() {
            return out;
        }
        let mut pe: PROCESSENTRY32W = std::mem::zeroed();
        pe.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(snap, &mut pe) != 0 {
            loop {
                let pid = pe.th32ProcessID;
                let ppid = pe.th32ParentProcessID;
                let name = from_wide_buf(&pe.szExeFile);
                let mut path = String::new();
                if pid > 4 {
                    let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
                    if !h.is_null() {
                        let mut buf = [0u16; 512];
                        let mut len = buf.len() as u32;
                        if QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len) != 0 {
                            path = String::from_utf16_lossy(&buf[..len as usize]);
                        }
                        CloseHandle(h);
                    }
                }
                if pid > 0 {
                    out.push(ProcessEntry { pid, ppid, name, path });
                }
                if Process32NextW(snap, &mut pe) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }
    out.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()).then(a.pid.cmp(&b.pid)));
    out
}

pub fn list_drivers() -> Vec<DriverEntry> {
    let mut out = Vec::new();
    unsafe {
        let mut addrs = vec![std::ptr::null_mut(); 1024];
        let mut needed = 0u32;
        if EnumDeviceDrivers(
            addrs.as_mut_ptr(),
            (addrs.len() * std::mem::size_of::<*mut core::ffi::c_void>()) as u32,
            &mut needed,
        ) != 0
        {
            let count = (needed as usize) / std::mem::size_of::<*mut core::ffi::c_void>();
            for &addr in addrs.iter().take(count.min(addrs.len())) {
                let mut name_buf = [0u16; 260];
                let n = GetDeviceDriverBaseNameW(addr, name_buf.as_mut_ptr(), name_buf.len() as u32);
                if n > 0 {
                    let name = String::from_utf16_lossy(&name_buf[..n as usize]);
                    out.push(DriverEntry {
                        name,
                        base: format!("0x{:016X}", addr as usize),
                    });
                }
            }
        }
    }
    out.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    out
}

pub fn pick_executable() -> Option<String> {
    unsafe {
        let mut file_buf = [0u16; 1024];
        let filter = to_wide("Executables (*.exe;*.bat;*.cmd;*.ps1)\0*.exe;*.bat;*.cmd;*.ps1\0All Files (*.*)\0*.*\0");
        let title = to_wide("Select Target Executable to Spawn");
        let mut ofn: OPENFILENAMEW = std::mem::zeroed();
        ofn.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
        ofn.lpstrFilter = filter.as_ptr();
        ofn.lpstrFile = file_buf.as_mut_ptr();
        ofn.nMaxFile = file_buf.len() as u32;
        ofn.lpstrTitle = title.as_ptr();
        ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
        if GetOpenFileNameW(&mut ofn) != 0 {
            let s = from_wide_buf(&file_buf);
            if !s.is_empty() {
                return Some(s);
            }
        }
    }
    None
}

pub fn shell_open(target: &str) -> Result<(), String> {
    unsafe {
        let op = to_wide("open");
        let path = to_wide(target);
        let rc = ShellExecuteW(
            std::ptr::null_mut(),
            op.as_ptr(),
            path.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        );
        if (rc as isize) <= 32 {
            Err(format!("Failed to open '{}' (ShellExecute code {})", target, rc as isize))
        } else {
            Ok(())
        }
    }
}

pub fn open_in_wireshark(pcap_path: &str) -> Result<(), String> {
    if !Path::new(pcap_path).is_file() {
        return Err("capture.pcapng not found in this session.".into());
    }
    let ws_paths = [
        r"C:\Program Files\Wireshark\Wireshark.exe",
        r"C:\Program Files (x86)\Wireshark\Wireshark.exe",
    ];
    for ws in ws_paths {
        if Path::new(ws).is_file() {
            Command::new(ws)
                .arg(pcap_path)
                .spawn()
                .map_err(|e| format!("Failed to launch Wireshark: {}", e))?;
            return Ok(());
        }
    }
    shell_open(pcap_path)
}
