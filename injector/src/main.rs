use std::env;
use std::fs::OpenOptions;
use std::io::Write;
use std::ptr;
use std::thread;
use std::ffi::c_void;

use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Storage::FileSystem::*;
use windows_sys::Win32::System::Diagnostics::Debug::WriteProcessMemory;
use windows_sys::Win32::System::LibraryLoader::*;
use windows_sys::Win32::System::Memory::*;
use windows_sys::Win32::System::Pipes::*;
use windows_sys::Win32::System::Threading::*;
use windows_sys::Win32::Security::*; // For Null DACL

const PIPE_ACCESS_INBOUND: u32 = 1;

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 3 {
        eprintln!("Usage: {} <PID> <PathToDll>", args[0]);
        return;
    }

    let pid: u32 = args[1].parse().expect("Invalid PID");
    let dll_path = format!("{}\0", args[2]);

    // 1. Start the Named Pipe Server
    thread::spawn(|| {
        run_pipe_server();
    });

    thread::sleep(std::time::Duration::from_millis(500));

    // 2. Inject the DLL
    println!("[*] Injecting into PID: {}", pid);
    if let Err(e) = inject_dll(pid, &dll_path) {
        eprintln!("[-] Injection failed: {}", e);
    } else {
        println!("[+] Injection successful! Listening for telemetry...");
    }

    loop {
        thread::sleep(std::time::Duration::from_secs(1));
    }
}

fn run_pipe_server() {
    unsafe {
        // --- THE FIX: Create a Null DACL to allow ANY process to connect ---
        let mut sd: SECURITY_DESCRIPTOR = std::mem::zeroed();
        InitializeSecurityDescriptor(&mut sd as *mut _ as *mut c_void, 1);
        SetSecurityDescriptorDacl(&mut sd as *mut _ as *mut c_void, 1, ptr::null(), 0);

        let mut sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: &mut sd as *mut _ as *mut c_void,
            bInheritHandle: 0,
        };

        let h_pipe = CreateNamedPipeA(
            b"\\\\.\\pipe\\NangaTest\0".as_ptr(),
            PIPE_ACCESS_INBOUND,
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
            1,
            4096,
            4096,
            0,
            &sa, // <--- Apply the Security Attributes here
        );

        if h_pipe == INVALID_HANDLE_VALUE {
            eprintln!("[-] Failed to create named pipe.");
            return;
        }

        println!("[*] Pipe server listening on \\\\.\\pipe\\NangaTest");

        let connected = ConnectNamedPipe(h_pipe, ptr::null_mut());
        if connected != 0 || GetLastError() == ERROR_PIPE_CONNECTED {
            println!("[+] Client connected to pipe!");

            let mut log_file = OpenOptions::new()
                .create(true)
                .append(true)
                .open("capture.log")
                .expect("Failed to open log file");

            let mut buffer = [0u8; 4096];
            let mut bytes_read = 0;

            loop {
                let success = ReadFile(
                    h_pipe,
                    buffer.as_mut_ptr() as _,
                    buffer.len() as u32,
                    &mut bytes_read,
                    ptr::null_mut(),
                );

                if success != 0 && bytes_read > 0 {
                    let data = &buffer[..bytes_read as usize];
                    log_file.write_all(data).unwrap();
                    log_file.write_all(b"\n").unwrap();
                    log_file.flush().unwrap();
                } else {
                    let err = GetLastError();
                    if err == ERROR_BROKEN_PIPE {
                        println!("[-] Client disconnected.");
                        break;
                    }
                }
            }
        }
    }
}

fn inject_dll(pid: u32, dll_path: &str) -> Result<(), String> {
    unsafe {
        let h_process = OpenProcess(
            PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ,
            0,
            pid,
        );

        if h_process == 0 {
            return Err("Failed to open target process.".to_string());
        }

        let path_len = dll_path.len();
        let alloc_addr = VirtualAllocEx(
            h_process,
            ptr::null(),
            path_len,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        );

        if alloc_addr.is_null() {
            return Err("VirtualAllocEx failed.".to_string());
        }

        let mut bytes_written = 0;
        WriteProcessMemory(
            h_process,
            alloc_addr,
            dll_path.as_ptr() as _,
            path_len,
            &mut bytes_written,
        );

        let kernel32 = GetModuleHandleA(b"kernel32.dll\0".as_ptr());
        let load_library = GetProcAddress(kernel32, b"LoadLibraryA\0".as_ptr());

        let h_thread = CreateRemoteThread(
            h_process,
            ptr::null(),
            0,
            std::mem::transmute(load_library.unwrap()),
            alloc_addr,
            0,
            ptr::null_mut(),
        );

        if h_thread == 0 {
            return Err("CreateRemoteThread failed.".to_string());
        }

        CloseHandle(h_thread);
        CloseHandle(h_process);
        Ok(())
    }
}