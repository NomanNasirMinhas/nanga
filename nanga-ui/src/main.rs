#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod capture;
mod sessions;
mod win_ops;

use capture::{CaptureConfig, CaptureManager, CaptureStateInfo};
use sessions::{DumpPreview, EventPage, EventQuery, SessionListItem, SqlResult};
use serde_json::Value;
use tauri::{AppHandle, Emitter, Manager, State, WindowEvent};
use win_ops::{DriverEntry, ProcessEntry, SystemHealth};

#[tauri::command]
fn get_system_health() -> SystemHealth {
    win_ops::get_system_health()
}

#[tauri::command]
fn start_drivers() -> Result<String, String> {
    win_ops::start_drivers()
}

#[tauri::command]
fn stop_drivers(cap: State<'_, CaptureManager>) -> Result<String, String> {
    if cap.is_active() {
        return Err("Cannot stop kernel drivers while a capture session is active. Stop the capture first.".into());
    }
    win_ops::stop_drivers()
}

#[tauri::command]
fn run_manager_action(action: String, cap: State<'_, CaptureManager>) -> Result<String, String> {
    if cap.is_active() && (action == "Uninstall" || action == "Install") {
        return Err("Stop the active capture before modifying driver services.".into());
    }
    win_ops::run_manager_action(&action)
}

#[tauri::command]
fn list_processes() -> Vec<ProcessEntry> {
    win_ops::list_processes()
}

#[tauri::command]
fn list_drivers() -> Vec<DriverEntry> {
    win_ops::list_drivers()
}

#[tauri::command]
fn pick_executable() -> Option<String> {
    win_ops::pick_executable()
}

#[tauri::command]
fn get_capture_status(cap: State<'_, CaptureManager>) -> CaptureStateInfo {
    cap.status()
}

#[tauri::command]
fn start_capture(app: AppHandle, cap: State<'_, CaptureManager>, config: CaptureConfig) -> Result<String, String> {
    cap.start(app, config)
}

#[tauri::command]
fn stop_capture(cap: State<'_, CaptureManager>) -> Result<String, String> {
    cap.stop()
}

#[tauri::command]
fn force_kill_capture(cap: State<'_, CaptureManager>) -> Result<String, String> {
    cap.force_kill()
}

#[tauri::command]
fn list_sessions() -> Vec<SessionListItem> {
    sessions::list_sessions()
}

#[tauri::command]
fn load_session_bundle(run_dir: String) -> Result<Value, String> {
    sessions::load_session_bundle(&run_dir)
}

#[tauri::command]
fn query_events(query: EventQuery) -> Result<EventPage, String> {
    sessions::query_events(query)
}

#[tauri::command]
fn run_custom_sql(run_dir: String, sql: String) -> Result<SqlResult, String> {
    sessions::run_custom_sql(&run_dir, &sql)
}

#[tauri::command]
fn read_dump_preview(run_dir: String, filename: String, max_bytes: Option<usize>) -> Result<DumpPreview, String> {
    sessions::read_dump_preview(&run_dir, &filename, max_bytes.unwrap_or(4096))
}

#[tauri::command]
fn reanalyze_session(run_dir: String) -> Result<String, String> {
    sessions::reanalyze_session(&run_dir)
}

#[tauri::command]
fn replay_nbin_session(run_dir: String, filter_pids: Option<Vec<u32>>) -> Result<String, String> {
    sessions::replay_nbin_session(&run_dir, filter_pids)
}

#[tauri::command]
fn load_session_notes(run_dir: String) -> Result<Value, String> {
    sessions::load_session_notes(&run_dir)
}

#[tauri::command]
fn save_session_notes(run_dir: String, notes: Value) -> Result<(), String> {
    sessions::save_session_notes(&run_dir, notes)
}

#[tauri::command]
fn compare_sessions(run_dir_a: String, run_dir_b: String) -> Result<Value, String> {
    sessions::compare_sessions(&run_dir_a, &run_dir_b)
}

#[tauri::command]
fn delete_session(run_dir: String) -> Result<(), String> {
    sessions::delete_session(&run_dir)
}

#[tauri::command]
fn open_path(target: String) -> Result<(), String> {
    win_ops::shell_open(&target)
}

#[tauri::command]
fn open_in_wireshark(pcap_path: String) -> Result<(), String> {
    win_ops::open_in_wireshark(&pcap_path)
}

fn main() {
    // Store WebView2 profile under ProgramData so elevated Administrator runs
    // never collide with user-profile ACLs.
    let wv_dir = r"C:\ProgramData\Nanga\WebView2";
    let _ = std::fs::create_dir_all(wv_dir);
    std::env::set_var("WEBVIEW2_USER_DATA_FOLDER", wv_dir);

    tauri::Builder::default()
        .manage(CaptureManager::new())
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                let cap = window.state::<CaptureManager>();
                if cap.is_active() {
                    // Prevent orphaned reader.exe leaving CaptureEnabled=1 in kernel!
                    api.prevent_close();
                    let _ = window.emit(
                        "nanga://close-blocked",
                        "A capture session is still running. Stop & flush cleanly before closing Nanga.",
                    );
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_system_health,
            start_drivers,
            stop_drivers,
            run_manager_action,
            list_processes,
            list_drivers,
            pick_executable,
            get_capture_status,
            start_capture,
            stop_capture,
            force_kill_capture,
            list_sessions,
            load_session_bundle,
            query_events,
            run_custom_sql,
            read_dump_preview,
            reanalyze_session,
            replay_nbin_session,
            load_session_notes,
            save_session_notes,
            compare_sessions,
            delete_session,
            open_path,
            open_in_wireshark,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Nanga desktop UI");
}
