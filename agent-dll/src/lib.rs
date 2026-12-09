use std::collections::HashMap;
use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

use minhook::MinHook;
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Storage::FileSystem::*;
use windows_sys::Win32::System::Diagnostics::Debug::OutputDebugStringA;
use windows_sys::Win32::System::LibraryLoader::*;
use windows_sys::Win32::System::Pipes::WaitNamedPipeA;
use windows_sys::Win32::System::SystemServices::*;
use windows_sys::Win32::System::Threading::*;

const GENERIC_WRITE: u32 = 0x40000000;
const STR_BUF: usize = 4096;
const MAX_FRAME_PAYLOAD: usize = 65536;

// --- Frame protocol (must match reader.cpp's FrameHeader) ---
const FRAME_MAGIC: u32       = 0x4641_474E; // 'NGAF'
const EV_DLL_LOAD: u32       = 1;
const EV_PROC_SPAWN: u32     = 2;
const EV_TLS_OUT_PLAIN: u32  = 3;
const EV_TLS_IN_PLAIN: u32   = 4;
const EV_AGENT_ONLINE: u32   = 5;
const EV_TLS_HOST: u32       = 6;
const EV_WINHTTP_OUT: u32    = 7;
const EV_WINHTTP_IN: u32     = 8;
const EV_WININET_OUT: u32    = 9;
const EV_WININET_IN: u32     = 10;
const EV_SOCKET_OUT: u32     = 11;
const EV_SOCKET_IN: u32      = 12;
const EV_DNS_QUERY: u32      = 13;
const EV_OPENSSL_OUT: u32    = 14;
const EV_OPENSSL_IN: u32     = 15;

#[repr(C, packed)]
struct FrameHeader {
    magic: u32,
    event: u32,
    stream_id: u64,
    seq: u64,
    payload_len: u32,
    reserved: u32,
}

// --- Globals ---
static mut G_PIPE_HANDLE: HANDLE = INVALID_HANDLE_VALUE;
static PIPE_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
static INITIALIZED: AtomicBool = AtomicBool::new(false);
static SHUTTING_DOWN: AtomicBool = AtomicBool::new(false);
static PIPE_BROKEN: AtomicBool = AtomicBool::new(false);
static OPENSSL_HOOKED: AtomicBool = AtomicBool::new(false);
static SEQ: AtomicU64 = AtomicU64::new(1);

// Overlapped WSARecv pending tracking: lpOverlapped address -> (socket, first buffer ptr, len)
#[derive(Clone, Copy)]
struct PendingRecv {
    socket: u64,
    buf: usize,
    len: usize,
}
static PENDING_RECVS: OnceLock<Mutex<HashMap<usize, PendingRecv>>> = OnceLock::new();

fn pipe_mutex() -> &'static Mutex<()> {
    PIPE_LOCK.get_or_init(|| Mutex::new(()))
}

fn pending_recvs() -> &'static Mutex<HashMap<usize, PendingRecv>> {
    PENDING_RECVS.get_or_init(|| Mutex::new(HashMap::new()))
}

// --- Windows Internal Structs ---
#[repr(C)]
#[allow(non_camel_case_types)]
struct UNICODE_STRING {
    length: u16,
    maximum_length: u16,
    buffer: *mut u16,
}

#[repr(C)]
#[allow(non_snake_case)]
struct SecBuffer {
    cbBuffer: u32,
    BufferType: u32,
    pvBuffer: *mut u8,
}

#[repr(C)]
#[allow(non_snake_case)]
struct SecBufferDesc {
    ulVersion: u32,
    cBuffers: u32,
    pBuffers: *mut SecBuffer,
}
const SECBUFFER_DATA: u32 = 1;

#[repr(C)]
struct WsaBuf {
    len: u32,
    buf: *mut u8,
}

// --- Hook Signatures ---
type FnLdrLoadDll = unsafe extern "system" fn(*mut u16, *const u32, *const UNICODE_STRING, *mut *mut c_void) -> NTSTATUS;
static mut ORIG_LDRLOADDLL: Option<FnLdrLoadDll> = None;

type FnCreateProcessInternalW = unsafe extern "system" fn(
    HANDLE, *const u16, *mut u16, *mut c_void, *mut c_void, BOOL, u32, *mut c_void, *const u16, *mut c_void, *mut c_void, *mut c_void
) -> BOOL;
static mut ORIG_CREATEPROCESSINTERNALW: Option<FnCreateProcessInternalW> = None;

// SSPI
type FnEncryptMessage = unsafe extern "system" fn(*mut c_void, u32, *mut SecBufferDesc, u32) -> i32;
static mut ORIG_ENCRYPTMESSAGE: Option<FnEncryptMessage> = None;

type FnDecryptMessage = unsafe extern "system" fn(*mut c_void, *mut SecBufferDesc, u32, *mut u32) -> i32;
static mut ORIG_DECRYPTMESSAGE: Option<FnDecryptMessage> = None;

type FnInitSecCtxW = unsafe extern "system" fn(
    *mut c_void, *mut c_void, *const u16, u32, u32, u32,
    *mut c_void, u32, *mut c_void, *mut c_void, *mut u32, *mut i64,
) -> i32;
static mut ORIG_INITSECCTXW: Option<FnInitSecCtxW> = None;

// WinHttp
type FnWinHttpSendRequest = unsafe extern "system" fn(*mut c_void, *const u16, u32, *mut c_void, u32, u32, usize) -> i32;
static mut ORIG_WINHTTPSENDREQUEST: Option<FnWinHttpSendRequest> = None;

type FnWinHttpWriteData = unsafe extern "system" fn(*mut c_void, *const c_void, u32, *mut u32) -> i32;
static mut ORIG_WINHTTPWRITEDATA: Option<FnWinHttpWriteData> = None;

type FnWinHttpReadData = unsafe extern "system" fn(*mut c_void, *mut c_void, u32, *mut u32) -> i32;
static mut ORIG_WINHTTPREADDATA: Option<FnWinHttpReadData> = None;

// WinInet
type FnHttpSendRequestW = unsafe extern "system" fn(*mut c_void, *const u16, u32, *mut c_void, u32) -> i32;
static mut ORIG_HTTPSENDREQUESTW: Option<FnHttpSendRequestW> = None;

type FnHttpSendRequestA = unsafe extern "system" fn(*mut c_void, *const u8, u32, *mut c_void, u32) -> i32;
static mut ORIG_HTTPSENDREQUESTA: Option<FnHttpSendRequestA> = None;

type FnInternetReadFile = unsafe extern "system" fn(*mut c_void, *mut c_void, u32, *mut u32) -> i32;
static mut ORIG_INTERNETREADFILE: Option<FnInternetReadFile> = None;

type FnInternetWriteFile = unsafe extern "system" fn(*mut c_void, *const c_void, u32, *mut u32) -> i32;
static mut ORIG_INTERNETWRITEFILE: Option<FnInternetWriteFile> = None;

// Winsock + Overlapped completion
type FnSend = unsafe extern "system" fn(usize, *const u8, i32, i32) -> i32;
static mut ORIG_SEND: Option<FnSend> = None;

type FnRecv = unsafe extern "system" fn(usize, *mut u8, i32, i32) -> i32;
static mut ORIG_RECV: Option<FnRecv> = None;

type FnWSASend = unsafe extern "system" fn(usize, *const WsaBuf, u32, *mut u32, u32, *mut c_void, *mut c_void) -> i32;
static mut ORIG_WSASEND: Option<FnWSASend> = None;

type FnWSARecv = unsafe extern "system" fn(usize, *mut WsaBuf, u32, *mut u32, *mut u32, *mut c_void, *mut c_void) -> i32;
static mut ORIG_WSARECV: Option<FnWSARecv> = None;

type FnWSAGetOverlappedResult = unsafe extern "system" fn(usize, *mut c_void, *mut u32, BOOL, *mut u32) -> BOOL;
static mut ORIG_WSAGETOVERLAPPEDRESULT: Option<FnWSAGetOverlappedResult> = None;

type FnGetQueuedCompletionStatus = unsafe extern "system" fn(HANDLE, *mut u32, *mut usize, *mut *mut c_void, u32) -> BOOL;
static mut ORIG_GQCS: Option<FnGetQueuedCompletionStatus> = None;

// DNS hooks
type FnDnsQueryW = unsafe extern "system" fn(*const u16, u16, u32, *mut c_void, *mut *mut c_void, *mut *mut c_void) -> i32;
static mut ORIG_DNSQUERYW: Option<FnDnsQueryW> = None;

type FnGetAddrInfoExW = unsafe extern "system" fn(
    *const u16, *const u16, u32, *mut c_void, *const c_void, *mut *mut c_void,
    *mut c_void, *mut c_void, *mut c_void, *mut HANDLE,
) -> i32;
static mut ORIG_GETADDRINFOEXW: Option<FnGetAddrInfoExW> = None;

// OpenSSL / BoringSSL hooks (cdecl on Windows x64 == standard Windows ABI)
type FnSslWrite = unsafe extern "C" fn(*mut c_void, *const u8, i32) -> i32;
static mut ORIG_SSL_WRITE: Option<FnSslWrite> = None;

type FnSslRead = unsafe extern "C" fn(*mut c_void, *mut u8, i32) -> i32;
static mut ORIG_SSL_READ: Option<FnSslRead> = None;

// --- Utility: Protected Process Check ---
const PROTECTED_PROCESSES: &[&[u8]] = &[
    b"smss.exe", b"csrss.exe", b"wininit.exe", b"services.exe",
    b"lsass.exe", b"winlogon.exe", b"dwm.exe", b"system",
];

fn ascii_lower(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        if (b'A'..=b'Z').contains(b) { *b += 0x20; }
    }
}

unsafe fn host_process_is_protected() -> bool {
    let mut wbuf: [u16; 260] = [0; 260];
    let n = GetModuleFileNameW(0, wbuf.as_mut_ptr(), wbuf.len() as u32);
    if n == 0 { return true; }
    let mut start = 0usize;
    for i in 0..(n as usize) {
        if wbuf[i] == b'\\' as u16 || wbuf[i] == b'/' as u16 { start = i + 1; }
    }
    let mut name = [0u8; 64];
    let mut len = 0usize;
    for i in start..(n as usize) {
        if len >= name.len() { break; }
        let u = wbuf[i];
        name[len] = if u < 0x80 { u as u8 } else { b'?' };
        len += 1;
    }
    ascii_lower(&mut name[..len]);
    PROTECTED_PROCESSES.iter().any(|&p| p == &name[..len])
}

// --- Thread-Safe Framed Binary Telemetry Core ---
// Acquires PIPE_LOCK and writes header + payload in ONE contiguous WriteFile
// call so concurrent threads in multi-threaded apps can never interleave frames.
unsafe fn send_frame(event: u32, stream_id: u64, payload: &[u8]) {
    if SHUTTING_DOWN.load(Ordering::Acquire) { return; }
    if PIPE_BROKEN.load(Ordering::Acquire) { return; }
    if G_PIPE_HANDLE == INVALID_HANDLE_VALUE { return; }

    let _guard = match pipe_mutex().lock() {
        Ok(g) => g,
        Err(_) => return,
    };
    if PIPE_BROKEN.load(Ordering::Acquire) || G_PIPE_HANDLE == INVALID_HANDLE_VALUE {
        return;
    }

    let hdr_size = core::mem::size_of::<FrameHeader>();
    let mut offset = 0usize;
    let len = payload.len();
    let mut wire = Vec::with_capacity(hdr_size + core::cmp::min(len, MAX_FRAME_PAYLOAD));

    loop {
        let take = if len == 0 { 0 } else { core::cmp::min(MAX_FRAME_PAYLOAD, len - offset) };
        let hdr = FrameHeader {
            magic: FRAME_MAGIC,
            event,
            stream_id,
            seq: SEQ.fetch_add(1, Ordering::Relaxed),
            payload_len: take as u32,
            reserved: 0,
        };
        wire.clear();
        let hdr_bytes = core::slice::from_raw_parts(&hdr as *const _ as *const u8, hdr_size);
        wire.extend_from_slice(hdr_bytes);
        if take > 0 {
            wire.extend_from_slice(&payload[offset..offset + take]);
        }

        let mut written = 0u32;
        let ok = WriteFile(
            G_PIPE_HANDLE,
            wire.as_ptr() as _,
            wire.len() as u32,
            &mut written,
            std::ptr::null_mut(),
        );
        if ok == 0 {
            PIPE_BROKEN.store(true, Ordering::Release);
            OutputDebugStringA(b"Nanga: Pipe write FAILED - marking broken\0".as_ptr());
            return;
        }
        offset += take;
        if len == 0 || offset >= len { break; }
    }
}

// --- Dynamic OpenSSL / BoringSSL Hooking ---
unsafe extern "C" fn hooked_ssl_write(ssl: *mut c_void, buf: *const u8, num: i32) -> i32 {
    if INITIALIZED.load(Ordering::Acquire) && !SHUTTING_DOWN.load(Ordering::Acquire)
        && !buf.is_null() && num > 0 {
        let slice = std::slice::from_raw_parts(buf, num as usize);
        send_frame(EV_OPENSSL_OUT, ssl as u64, slice);
    }
    match ORIG_SSL_WRITE {
        Some(orig) => orig(ssl, buf, num),
        None => -1,
    }
}

unsafe extern "C" fn hooked_ssl_read(ssl: *mut c_void, buf: *mut u8, num: i32) -> i32 {
    let rv = match ORIG_SSL_READ {
        Some(orig) => orig(ssl, buf, num),
        None => return -1,
    };
    if rv > 0 && INITIALIZED.load(Ordering::Acquire) && !SHUTTING_DOWN.load(Ordering::Acquire)
        && !buf.is_null() {
        let slice = std::slice::from_raw_parts(buf, rv as usize);
        send_frame(EV_OPENSSL_IN, ssl as u64, slice);
    }
    rv
}

unsafe fn try_hook_openssl_module(hmod: HMODULE) {
    if hmod == 0 || OPENSSL_HOOKED.load(Ordering::Acquire) { return; }
    let w = GetProcAddress(hmod, b"SSL_write\0".as_ptr());
    let r = GetProcAddress(hmod, b"SSL_read\0".as_ptr());
    if w.is_none() && r.is_none() { return; }
    if OPENSSL_HOOKED.swap(true, Ordering::AcqRel) { return; }

    if let Some(target) = w {
        if let Ok(orig) = MinHook::create_hook(target as _, hooked_ssl_write as _) {
            ORIG_SSL_WRITE = Some(std::mem::transmute(orig));
            let _ = MinHook::enable_hook(target as _);
        }
    }
    if let Some(target) = r {
        if let Ok(orig) = MinHook::create_hook(target as _, hooked_ssl_read as _) {
            ORIG_SSL_READ = Some(std::mem::transmute(orig));
            let _ = MinHook::enable_hook(target as _);
        }
    }
    OutputDebugStringA(b"Nanga: OpenSSL/BoringSSL hooks attached\0".as_ptr());
}

unsafe fn scan_known_openssl_modules() {
    const CANDIDATES: &[&[u8]] = &[
        b"libssl-3-x64.dll\0",
        b"libssl-3.dll\0",
        b"libssl-1_1-x64.dll\0",
        b"libssl-1_1.dll\0",
        b"ssleay32.dll\0",
        b"boringssl.dll\0",
        b"libssl.dll\0",
    ];
    for name in CANDIDATES {
        let h = GetModuleHandleA(name.as_ptr());
        if h != 0 {
            try_hook_openssl_module(h);
            break;
        }
    }
}

fn looks_like_ssl_dll(ascii_name: &[u8]) -> bool {
    let mut lower = [0u8; 128];
    let n = core::cmp::min(ascii_name.len(), lower.len());
    lower[..n].copy_from_slice(&ascii_name[..n]);
    ascii_lower(&mut lower[..n]);
    let s = &lower[..n];
    s.windows(6).any(|w| w == b"libssl")
        || s.windows(6).any(|w| w == b"ssleay")
        || s.windows(9).any(|w| w == b"boringssl")
}

// --- Hook: LdrLoadDll ---
unsafe extern "system" fn hooked_ldr_load_dll(
    p: *mut u16, f: *const u32, name: *const UNICODE_STRING, h: *mut *mut c_void
) -> NTSTATUS {
    let mut buf = [0u8; STR_BUF];
    let mut pos = 0usize;
    if INITIALIZED.load(Ordering::Acquire) && !SHUTTING_DOWN.load(Ordering::Acquire)
        && !name.is_null() && !(*name).buffer.is_null() {
        let wchars = (*name).length as usize / 2;
        let src = std::slice::from_raw_parts((*name).buffer, wchars);
        for &u in src {
            if pos >= buf.len() { break; }
            buf[pos] = if u < 0x80 { u as u8 } else { b'?' };
            pos += 1;
        }
        send_frame(EV_DLL_LOAD, 0, &buf[..pos]);
    }
    let st = match ORIG_LDRLOADDLL {
        Some(orig) => orig(p, f, name, h),
        None => 0,
    };
    if st == 0 && pos > 0 && !h.is_null() && !(*h).is_null() && !OPENSSL_HOOKED.load(Ordering::Relaxed) {
        if looks_like_ssl_dll(&buf[..pos]) {
            try_hook_openssl_module(*h as HMODULE);
        }
    }
    st
}

// --- Hook: CreateProcessInternalW ---
unsafe extern "system" fn hooked_create_process(
    ht: HANDLE, an: *const u16, cl: *mut u16, pa: *mut c_void, ta: *mut c_void,
    ih: BOOL, cf: u32, env: *mut c_void, cd: *const u16, si: *mut c_void,
    pi: *mut c_void, rt: *mut c_void
) -> BOOL {
    if INITIALIZED.load(Ordering::Acquire) && !SHUTTING_DOWN.load(Ordering::Acquire) && !cl.is_null() {
        let mut buf = [0u8; STR_BUF];
        let mut pos = 0usize;
        let mut len = 0usize;
        while *cl.add(len) != 0 && len < STR_BUF { len += 1; }
        let src = std::slice::from_raw_parts(cl, len);
        for &u in src {
            if pos >= buf.len() { break; }
            buf[pos] = if u < 0x80 { u as u8 } else { b'?' };
            pos += 1;
        }
        send_frame(EV_PROC_SPAWN, 0, &buf[..pos]);
    }
    match ORIG_CREATEPROCESSINTERNALW {
        Some(orig) => orig(ht, an, cl, pa, ta, ih, cf, env, cd, si, pi, rt),
        None => 0,
    }
}

#[inline]
unsafe fn ctxt_handle_id(p: *const c_void) -> u64 {
    if p.is_null() { return 0; }
    core::ptr::read_unaligned(p as *const u64)
}

// --- Hook: EncryptMessage / DecryptMessage / InitializeSecurityContextW ---
unsafe extern "system" fn hooked_encrypt_message(
    ph_context: *mut c_void, f_qop: u32, p_message: *mut SecBufferDesc, msg_seq: u32
) -> i32 {
    if INITIALIZED.load(Ordering::Acquire) && !SHUTTING_DOWN.load(Ordering::Acquire) && !p_message.is_null() {
        let sid = ctxt_handle_id(ph_context);
        let desc = &*p_message;
        if !desc.pBuffers.is_null() {
            let buffers = std::slice::from_raw_parts(desc.pBuffers, desc.cBuffers as usize);
            for buf in buffers {
                if buf.BufferType == SECBUFFER_DATA && !buf.pvBuffer.is_null() && buf.cbBuffer > 0 {
                    let slice = std::slice::from_raw_parts(buf.pvBuffer, buf.cbBuffer as usize);
                    send_frame(EV_TLS_OUT_PLAIN, sid, slice);
                }
            }
        }
    }
    match ORIG_ENCRYPTMESSAGE {
        Some(orig) => orig(ph_context, f_qop, p_message, msg_seq),
        None => -1,
    }
}

unsafe extern "system" fn hooked_decrypt_message(
    ph_context: *mut c_void, p_message: *mut SecBufferDesc, msg_seq: u32, pf_qop: *mut u32
) -> i32 {
    let status = match ORIG_DECRYPTMESSAGE {
        Some(orig) => orig(ph_context, p_message, msg_seq, pf_qop),
        None => return -1,
    };
    if status == 0 && INITIALIZED.load(Ordering::Acquire) && !SHUTTING_DOWN.load(Ordering::Acquire) && !p_message.is_null() {
        let sid = ctxt_handle_id(ph_context);
        let desc = &*p_message;
        if !desc.pBuffers.is_null() {
            let buffers = std::slice::from_raw_parts(desc.pBuffers, desc.cBuffers as usize);
            for buf in buffers {
                if buf.BufferType == SECBUFFER_DATA && !buf.pvBuffer.is_null() && buf.cbBuffer > 0 {
                    let slice = std::slice::from_raw_parts(buf.pvBuffer, buf.cbBuffer as usize);
                    send_frame(EV_TLS_IN_PLAIN, sid, slice);
                }
            }
        }
    }
    status
}

unsafe extern "system" fn hooked_init_sec_ctx_w(
    ph_cred: *mut c_void, ph_ctx: *mut c_void, target: *const u16,
    f_req: u32, r1: u32, tdr: u32, p_in: *mut c_void, r2: u32,
    ph_new_ctx: *mut c_void, p_out: *mut c_void, p_attr: *mut u32, p_exp: *mut i64
) -> i32 {
    let mut host_buf = [0u8; 256];
    let mut host_len = 0usize;
    if !target.is_null() {
        let mut i = 0usize;
        loop {
            let u = *target.add(i);
            if u == 0 || host_len >= host_buf.len() { break; }
            host_buf[host_len] = if u < 0x80 { u as u8 } else { b'?' };
            host_len += 1; i += 1;
        }
    }

    let status = match ORIG_INITSECCTXW {
        Some(orig) => orig(ph_cred, ph_ctx, target, f_req, r1, tdr, p_in, r2, ph_new_ctx, p_out, p_attr, p_exp),
        None => return -1,
    };

    if host_len > 0 {
        let mut sid = ctxt_handle_id(ph_new_ctx);
        if sid == 0 { sid = ctxt_handle_id(ph_ctx); }
        if sid != 0 {
            send_frame(EV_TLS_HOST, sid, &host_buf[..host_len]);
        }
    }
    status
}

// --- DNS Hooks ---
unsafe extern "system" fn hooked_dns_query_w(
    name: *const u16, wtype: u16, opts: u32, extra: *mut c_void,
    pp_results: *mut *mut c_void, reserved: *mut *mut c_void
) -> i32 {
    if INITIALIZED.load(Ordering::Acquire) && !SHUTTING_DOWN.load(Ordering::Acquire) && !name.is_null() {
        let mut buf = [0u8; 256];
        let mut len = 0usize;
        while len < buf.len() {
            let u = *name.add(len);
            if u == 0 { break; }
            buf[len] = if u < 0x80 { u as u8 } else { b'?' };
            len += 1;
        }
        if len > 0 {
            send_frame(EV_DNS_QUERY, wtype as u64, &buf[..len]);
        }
    }
    match ORIG_DNSQUERYW {
        Some(orig) => orig(name, wtype, opts, extra, pp_results, reserved),
        None => -1,
    }
}

unsafe extern "system" fn hooked_getaddrinfo_ex_w(
    p_name: *const u16, p_svc: *const u16, ns: u32, lp_nsp: *mut c_void,
    hints: *const c_void, pp_res: *mut *mut c_void, timeout: *mut c_void,
    ovl: *mut c_void, comp: *mut c_void, cancel: *mut HANDLE
) -> i32 {
    if INITIALIZED.load(Ordering::Acquire) && !SHUTTING_DOWN.load(Ordering::Acquire) && !p_name.is_null() {
        let mut buf = [0u8; 256];
        let mut len = 0usize;
        while len < buf.len() {
            let u = *p_name.add(len);
            if u == 0 { break; }
            buf[len] = if u < 0x80 { u as u8 } else { b'?' };
            len += 1;
        }
        if len > 0 {
            send_frame(EV_DNS_QUERY, 0, &buf[..len]);
        }
    }
    match ORIG_GETADDRINFOEXW {
        Some(orig) => orig(p_name, p_svc, ns, lp_nsp, hints, pp_res, timeout, ovl, comp, cancel),
        None => -1,
    }
}

// --- Buffer helpers for HTTP hooks ---
unsafe fn wide_headers_to_bytes(p: *const u16, char_len_or_neg1: u32) -> Vec<u8> {
    if p.is_null() { return Vec::new(); }
    let len = if char_len_or_neg1 == u32::MAX {
        let mut n = 0usize;
        while *p.add(n) != 0 && n < 16384 { n += 1; }
        n
    } else {
        core::cmp::min(char_len_or_neg1 as usize, 16384)
    };
    let mut out = Vec::with_capacity(len);
    let src = std::slice::from_raw_parts(p, len);
    for &w in src { out.push(if w < 0x80 { w as u8 } else { b'?' }); }
    out
}

unsafe fn ascii_headers_to_bytes(p: *const u8, len_or_neg1: u32) -> Vec<u8> {
    if p.is_null() { return Vec::new(); }
    let len = if len_or_neg1 == u32::MAX {
        let mut n = 0usize;
        while *p.add(n) != 0 && n < 16384 { n += 1; }
        n
    } else {
        core::cmp::min(len_or_neg1 as usize, 16384)
    };
    std::slice::from_raw_parts(p, len).to_vec()
}

// --- WinHttp ---
unsafe extern "system" fn hooked_winhttp_send_request(
    h_request: *mut c_void, pwsz_headers: *const u16, dw_headers_length: u32,
    lp_optional: *mut c_void, dw_optional_length: u32, dw_total_length: u32, dw_context: usize
) -> i32 {
    if INITIALIZED.load(Ordering::Acquire) && !SHUTTING_DOWN.load(Ordering::Acquire) {
        let sid = h_request as u64;
        let hdrs = wide_headers_to_bytes(pwsz_headers, dw_headers_length);
        if !hdrs.is_empty() { send_frame(EV_WINHTTP_OUT, sid, &hdrs); }
        if !lp_optional.is_null() && dw_optional_length > 0 {
            let body = std::slice::from_raw_parts(lp_optional as *const u8, dw_optional_length as usize);
            send_frame(EV_WINHTTP_OUT, sid, body);
        }
    }
    match ORIG_WINHTTPSENDREQUEST {
        Some(orig) => orig(h_request, pwsz_headers, dw_headers_length, lp_optional, dw_optional_length, dw_total_length, dw_context),
        None => 0,
    }
}

unsafe extern "system" fn hooked_winhttp_write_data(
    h_request: *mut c_void, lp_buffer: *const c_void, dw_num_bytes_to_write: u32, lpdw_num_bytes_written: *mut u32
) -> i32 {
    if INITIALIZED.load(Ordering::Acquire) && !SHUTTING_DOWN.load(Ordering::Acquire)
        && !lp_buffer.is_null() && dw_num_bytes_to_write > 0 {
        let slice = std::slice::from_raw_parts(lp_buffer as *const u8, dw_num_bytes_to_write as usize);
        send_frame(EV_WINHTTP_OUT, h_request as u64, slice);
    }
    match ORIG_WINHTTPWRITEDATA {
        Some(orig) => orig(h_request, lp_buffer, dw_num_bytes_to_write, lpdw_num_bytes_written),
        None => 0,
    }
}

unsafe extern "system" fn hooked_winhttp_read_data(
    h_request: *mut c_void, lp_buffer: *mut c_void, dw_num_bytes_to_read: u32, lpdw_num_bytes_read: *mut u32
) -> i32 {
    let rv = match ORIG_WINHTTPREADDATA {
        Some(orig) => orig(h_request, lp_buffer, dw_num_bytes_to_read, lpdw_num_bytes_read),
        None => return 0,
    };
    if rv != 0 && INITIALIZED.load(Ordering::Acquire) && !SHUTTING_DOWN.load(Ordering::Acquire)
        && !lp_buffer.is_null() && !lpdw_num_bytes_read.is_null() {
        let got = *lpdw_num_bytes_read;
        if got > 0 {
            let slice = std::slice::from_raw_parts(lp_buffer as *const u8, got as usize);
            send_frame(EV_WINHTTP_IN, h_request as u64, slice);
        }
    }
    rv
}

// --- WinInet ---
unsafe extern "system" fn hooked_http_send_request_w(
    h_request: *mut c_void, lpsz_headers: *const u16, dw_headers_length: u32,
    lp_optional: *mut c_void, dw_optional_length: u32
) -> i32 {
    if INITIALIZED.load(Ordering::Acquire) && !SHUTTING_DOWN.load(Ordering::Acquire) {
        let sid = h_request as u64;
        let hdrs = wide_headers_to_bytes(lpsz_headers, dw_headers_length);
        if !hdrs.is_empty() { send_frame(EV_WININET_OUT, sid, &hdrs); }
        if !lp_optional.is_null() && dw_optional_length > 0 {
            let body = std::slice::from_raw_parts(lp_optional as *const u8, dw_optional_length as usize);
            send_frame(EV_WININET_OUT, sid, body);
        }
    }
    match ORIG_HTTPSENDREQUESTW {
        Some(orig) => orig(h_request, lpsz_headers, dw_headers_length, lp_optional, dw_optional_length),
        None => 0,
    }
}

unsafe extern "system" fn hooked_http_send_request_a(
    h_request: *mut c_void, lpsz_headers: *const u8, dw_headers_length: u32,
    lp_optional: *mut c_void, dw_optional_length: u32
) -> i32 {
    if INITIALIZED.load(Ordering::Acquire) && !SHUTTING_DOWN.load(Ordering::Acquire) {
        let sid = h_request as u64;
        let hdrs = ascii_headers_to_bytes(lpsz_headers, dw_headers_length);
        if !hdrs.is_empty() { send_frame(EV_WININET_OUT, sid, &hdrs); }
        if !lp_optional.is_null() && dw_optional_length > 0 {
            let body = std::slice::from_raw_parts(lp_optional as *const u8, dw_optional_length as usize);
            send_frame(EV_WININET_OUT, sid, body);
        }
    }
    match ORIG_HTTPSENDREQUESTA {
        Some(orig) => orig(h_request, lpsz_headers, dw_headers_length, lp_optional, dw_optional_length),
        None => 0,
    }
}

unsafe extern "system" fn hooked_internet_read_file(
    h_file: *mut c_void, lp_buffer: *mut c_void, dw_num_bytes_to_read: u32, lpdw_num_bytes_read: *mut u32
) -> i32 {
    let rv = match ORIG_INTERNETREADFILE {
        Some(orig) => orig(h_file, lp_buffer, dw_num_bytes_to_read, lpdw_num_bytes_read),
        None => return 0,
    };
    if rv != 0 && INITIALIZED.load(Ordering::Acquire) && !SHUTTING_DOWN.load(Ordering::Acquire)
        && !lp_buffer.is_null() && !lpdw_num_bytes_read.is_null() {
        let got = *lpdw_num_bytes_read;
        if got > 0 {
            let slice = std::slice::from_raw_parts(lp_buffer as *const u8, got as usize);
            send_frame(EV_WININET_IN, h_file as u64, slice);
        }
    }
    rv
}

unsafe extern "system" fn hooked_internet_write_file(
    h_file: *mut c_void, lp_buffer: *const c_void, dw_num_bytes_to_write: u32, lpdw_num_bytes_written: *mut u32
) -> i32 {
    if INITIALIZED.load(Ordering::Acquire) && !SHUTTING_DOWN.load(Ordering::Acquire)
        && !lp_buffer.is_null() && dw_num_bytes_to_write > 0 {
        let slice = std::slice::from_raw_parts(lp_buffer as *const u8, dw_num_bytes_to_write as usize);
        send_frame(EV_WININET_OUT, h_file as u64, slice);
    }
    match ORIG_INTERNETWRITEFILE {
        Some(orig) => orig(h_file, lp_buffer, dw_num_bytes_to_write, lpdw_num_bytes_written),
        None => 0,
    }
}

// --- Winsock + Overlapped WSARecv Capture ---
unsafe extern "system" fn hooked_send(s: usize, buf: *const u8, len: i32, flags: i32) -> i32 {
    if INITIALIZED.load(Ordering::Acquire) && !SHUTTING_DOWN.load(Ordering::Acquire)
        && !buf.is_null() && len > 0 {
        let slice = std::slice::from_raw_parts(buf, len as usize);
        send_frame(EV_SOCKET_OUT, s as u64, slice);
    }
    match ORIG_SEND { Some(orig) => orig(s, buf, len, flags), None => -1 }
}

unsafe extern "system" fn hooked_recv(s: usize, buf: *mut u8, len: i32, flags: i32) -> i32 {
    let rv = match ORIG_RECV { Some(orig) => orig(s, buf, len, flags), None => return -1 };
    if rv > 0 && INITIALIZED.load(Ordering::Acquire) && !SHUTTING_DOWN.load(Ordering::Acquire) && !buf.is_null() {
        let slice = std::slice::from_raw_parts(buf, rv as usize);
        send_frame(EV_SOCKET_IN, s as u64, slice);
    }
    rv
}

unsafe extern "system" fn hooked_wsa_send(
    s: usize, lp_buffers: *const WsaBuf, dw_buffer_count: u32,
    lp_num_bytes_sent: *mut u32, dw_flags: u32,
    lp_overlapped: *mut c_void, lp_completion_routine: *mut c_void
) -> i32 {
    if INITIALIZED.load(Ordering::Acquire) && !SHUTTING_DOWN.load(Ordering::Acquire)
        && !lp_buffers.is_null() && dw_buffer_count > 0 {
        let bufs = std::slice::from_raw_parts(lp_buffers, dw_buffer_count as usize);
        for b in bufs {
            if !b.buf.is_null() && b.len > 0 {
                let slice = std::slice::from_raw_parts(b.buf, b.len as usize);
                send_frame(EV_SOCKET_OUT, s as u64, slice);
            }
        }
    }
    match ORIG_WSASEND {
        Some(orig) => orig(s, lp_buffers, dw_buffer_count, lp_num_bytes_sent, dw_flags, lp_overlapped, lp_completion_routine),
        None => -1,
    }
}

unsafe extern "system" fn hooked_wsa_recv(
    s: usize, lp_buffers: *mut WsaBuf, dw_buffer_count: u32,
    lp_num_bytes_recvd: *mut u32, lp_flags: *mut u32,
    lp_overlapped: *mut c_void, lp_completion_routine: *mut c_void
) -> i32 {
    // Track overlapped WSARecv requests so completion hooks can read the filled buffer.
    if !lp_overlapped.is_null() && !lp_buffers.is_null() && dw_buffer_count > 0 {
        let b0 = &*lp_buffers;
        if !b0.buf.is_null() && b0.len > 0 {
            if let Ok(mut map) = pending_recvs().lock() {
                if map.len() > 2048 { map.clear(); }
                map.insert(lp_overlapped as usize, PendingRecv {
                    socket: s as u64,
                    buf: b0.buf as usize,
                    len: b0.len as usize,
                });
            }
        }
    }

    let rv = match ORIG_WSARECV {
        Some(orig) => orig(s, lp_buffers, dw_buffer_count, lp_num_bytes_recvd, lp_flags, lp_overlapped, lp_completion_routine),
        None => return -1,
    };

    if rv == 0 && INITIALIZED.load(Ordering::Acquire) && !SHUTTING_DOWN.load(Ordering::Acquire)
        && !lp_buffers.is_null() && !lp_num_bytes_recvd.is_null() {
        // Completed synchronously (even if lp_overlapped was provided!)
        if !lp_overlapped.is_null() {
            if let Ok(mut map) = pending_recvs().lock() {
                map.remove(&(lp_overlapped as usize));
            }
        }
        let mut remaining = *lp_num_bytes_recvd as usize;
        let bufs = std::slice::from_raw_parts(lp_buffers, dw_buffer_count as usize);
        for b in bufs {
            if remaining == 0 { break; }
            if !b.buf.is_null() && b.len > 0 {
                let take = core::cmp::min(b.len as usize, remaining);
                let slice = std::slice::from_raw_parts(b.buf, take);
                send_frame(EV_SOCKET_IN, s as u64, slice);
                remaining -= take;
            }
        }
    }
    rv
}

unsafe fn emit_completed_overlapped(ovl: *mut c_void, bytes: u32) {
    if ovl.is_null() || bytes == 0 { return; }
    let entry = match pending_recvs().lock() {
        Ok(mut map) => map.remove(&(ovl as usize)),
        Err(_) => None,
    };
    if let Some(p) = entry {
        let take = core::cmp::min(bytes as usize, p.len);
        if take > 0 && p.buf != 0 {
            let slice = std::slice::from_raw_parts(p.buf as *const u8, take);
            send_frame(EV_SOCKET_IN, p.socket, slice);
        }
    }
}

unsafe extern "system" fn hooked_wsa_get_overlapped_result(
    s: usize, lp_overlapped: *mut c_void, lpcb_transfer: *mut u32,
    f_wait: BOOL, lpdw_flags: *mut u32
) -> BOOL {
    let rv = match ORIG_WSAGETOVERLAPPEDRESULT {
        Some(orig) => orig(s, lp_overlapped, lpcb_transfer, f_wait, lpdw_flags),
        None => return 0,
    };
    if rv != 0 && !lpcb_transfer.is_null() && INITIALIZED.load(Ordering::Acquire) && !SHUTTING_DOWN.load(Ordering::Acquire) {
        emit_completed_overlapped(lp_overlapped, *lpcb_transfer);
    }
    rv
}

unsafe extern "system" fn hooked_gqcs(
    completion_port: HANDLE, lp_bytes: *mut u32, lp_key: *mut usize,
    lp_overlapped: *mut *mut c_void, dw_ms: u32
) -> BOOL {
    let rv = match ORIG_GQCS {
        Some(orig) => orig(completion_port, lp_bytes, lp_key, lp_overlapped, dw_ms),
        None => return 0,
    };
    if rv != 0 && !lp_bytes.is_null() && !lp_overlapped.is_null()
        && INITIALIZED.load(Ordering::Acquire) && !SHUTTING_DOWN.load(Ordering::Acquire) {
        emit_completed_overlapped(*lp_overlapped, *lp_bytes);
    }
    rv
}

// --- Initialization ---
unsafe extern "system" fn init_worker(_: *mut c_void) -> u32 {
    OutputDebugStringA(b"Nanga: Worker Started (v2)\0".as_ptr());
    if host_process_is_protected() { return 0; }

    let pid = GetCurrentProcessId();
    let mut name = [0u8; 64];
    let prefix = b"\\\\.\\pipe\\Nanga_Agent_";
    name[..prefix.len()].copy_from_slice(prefix);
    let mut pos = prefix.len();
    let mut digits = [0u8; 10]; let mut n = pid; let mut d = 0;
    if n == 0 { digits[0] = b'0'; d = 1; }
    while n > 0 { digits[d] = b'0' + (n % 10) as u8; n /= 10; d += 1; }
    for i in 0..d { name[pos] = digits[d - 1 - i]; pos += 1; }
    name[pos] = 0;

    let _ = WaitNamedPipeA(name.as_ptr(), 2000);
    G_PIPE_HANDLE = CreateFileA(name.as_ptr(), GENERIC_WRITE, 0, std::ptr::null(), OPEN_EXISTING, 0, 0);
    if G_PIPE_HANDLE == INVALID_HANDLE_VALUE {
        OutputDebugStringA(b"Nanga: Pipe Connection Failed\0".as_ptr());
        return 0;
    }

    // 1. Ntdll (DLL Loads + lazy OpenSSL detection)
    let ntdll = GetModuleHandleA(b"ntdll.dll\0".as_ptr());
    if ntdll != 0 {
        if let Some(t) = GetProcAddress(ntdll, b"LdrLoadDll\0".as_ptr()) {
            if let Ok(o) = MinHook::create_hook(t as _, hooked_ldr_load_dll as _) {
                ORIG_LDRLOADDLL = Some(std::mem::transmute(o));
            }
        }
    }

    // 2. Kernelbase (Process Spawns + IOCP overlapped recv completion)
    let kbase = GetModuleHandleA(b"kernelbase.dll\0".as_ptr());
    if kbase != 0 {
        if let Some(t) = GetProcAddress(kbase, b"CreateProcessInternalW\0".as_ptr()) {
            if let Ok(o) = MinHook::create_hook(t as _, hooked_create_process as _) {
                ORIG_CREATEPROCESSINTERNALW = Some(std::mem::transmute(o));
            }
        }
        if let Some(t) = GetProcAddress(kbase, b"GetQueuedCompletionStatus\0".as_ptr()) {
            if let Ok(o) = MinHook::create_hook(t as _, hooked_gqcs as _) {
                ORIG_GQCS = Some(std::mem::transmute(o));
            }
        }
    }

    // 3. SSPI / SChannel
    LoadLibraryA(b"sspicli.dll\0".as_ptr());
    let sspi = GetModuleHandleA(b"sspicli.dll\0".as_ptr());
    if sspi != 0 {
        if let Some(t) = GetProcAddress(sspi, b"EncryptMessage\0".as_ptr()) {
            if let Ok(o) = MinHook::create_hook(t as _, hooked_encrypt_message as _) {
                ORIG_ENCRYPTMESSAGE = Some(std::mem::transmute(o));
            }
        }
        if let Some(t) = GetProcAddress(sspi, b"DecryptMessage\0".as_ptr()) {
            if let Ok(o) = MinHook::create_hook(t as _, hooked_decrypt_message as _) {
                ORIG_DECRYPTMESSAGE = Some(std::mem::transmute(o));
            }
        }
        if let Some(t) = GetProcAddress(sspi, b"InitializeSecurityContextW\0".as_ptr()) {
            if let Ok(o) = MinHook::create_hook(t as _, hooked_init_sec_ctx_w as _) {
                ORIG_INITSECCTXW = Some(std::mem::transmute(o));
            }
        }
    }

    // 4. DNS (dnsapi.dll)
    LoadLibraryA(b"dnsapi.dll\0".as_ptr());
    let dnsapi = GetModuleHandleA(b"dnsapi.dll\0".as_ptr());
    if dnsapi != 0 {
        if let Some(t) = GetProcAddress(dnsapi, b"DnsQuery_W\0".as_ptr()) {
            if let Ok(o) = MinHook::create_hook(t as _, hooked_dns_query_w as _) {
                ORIG_DNSQUERYW = Some(std::mem::transmute(o));
            }
        }
    }

    // 5. WinHttp
    LoadLibraryA(b"winhttp.dll\0".as_ptr());
    let winhttp = GetModuleHandleA(b"winhttp.dll\0".as_ptr());
    if winhttp != 0 {
        if let Some(t) = GetProcAddress(winhttp, b"WinHttpSendRequest\0".as_ptr()) {
            if let Ok(o) = MinHook::create_hook(t as _, hooked_winhttp_send_request as _) {
                ORIG_WINHTTPSENDREQUEST = Some(std::mem::transmute(o));
            }
        }
        if let Some(t) = GetProcAddress(winhttp, b"WinHttpWriteData\0".as_ptr()) {
            if let Ok(o) = MinHook::create_hook(t as _, hooked_winhttp_write_data as _) {
                ORIG_WINHTTPWRITEDATA = Some(std::mem::transmute(o));
            }
        }
        if let Some(t) = GetProcAddress(winhttp, b"WinHttpReadData\0".as_ptr()) {
            if let Ok(o) = MinHook::create_hook(t as _, hooked_winhttp_read_data as _) {
                ORIG_WINHTTPREADDATA = Some(std::mem::transmute(o));
            }
        }
    }

    // 6. WinInet
    LoadLibraryA(b"wininet.dll\0".as_ptr());
    let wininet = GetModuleHandleA(b"wininet.dll\0".as_ptr());
    if wininet != 0 {
        if let Some(t) = GetProcAddress(wininet, b"HttpSendRequestW\0".as_ptr()) {
            if let Ok(o) = MinHook::create_hook(t as _, hooked_http_send_request_w as _) {
                ORIG_HTTPSENDREQUESTW = Some(std::mem::transmute(o));
            }
        }
        if let Some(t) = GetProcAddress(wininet, b"HttpSendRequestA\0".as_ptr()) {
            if let Ok(o) = MinHook::create_hook(t as _, hooked_http_send_request_a as _) {
                ORIG_HTTPSENDREQUESTA = Some(std::mem::transmute(o));
            }
        }
        if let Some(t) = GetProcAddress(wininet, b"InternetReadFile\0".as_ptr()) {
            if let Ok(o) = MinHook::create_hook(t as _, hooked_internet_read_file as _) {
                ORIG_INTERNETREADFILE = Some(std::mem::transmute(o));
            }
        }
        if let Some(t) = GetProcAddress(wininet, b"InternetWriteFile\0".as_ptr()) {
            if let Ok(o) = MinHook::create_hook(t as _, hooked_internet_write_file as _) {
                ORIG_INTERNETWRITEFILE = Some(std::mem::transmute(o));
            }
        }
    }

    // 7. Winsock (+ GetAddrInfoExW + WSAGetOverlappedResult)
    LoadLibraryA(b"ws2_32.dll\0".as_ptr());
    let ws2 = GetModuleHandleA(b"ws2_32.dll\0".as_ptr());
    if ws2 != 0 {
        if let Some(t) = GetProcAddress(ws2, b"send\0".as_ptr()) {
            if let Ok(o) = MinHook::create_hook(t as _, hooked_send as _) {
                ORIG_SEND = Some(std::mem::transmute(o));
            }
        }
        if let Some(t) = GetProcAddress(ws2, b"recv\0".as_ptr()) {
            if let Ok(o) = MinHook::create_hook(t as _, hooked_recv as _) {
                ORIG_RECV = Some(std::mem::transmute(o));
            }
        }
        if let Some(t) = GetProcAddress(ws2, b"WSASend\0".as_ptr()) {
            if let Ok(o) = MinHook::create_hook(t as _, hooked_wsa_send as _) {
                ORIG_WSASEND = Some(std::mem::transmute(o));
            }
        }
        if let Some(t) = GetProcAddress(ws2, b"WSARecv\0".as_ptr()) {
            if let Ok(o) = MinHook::create_hook(t as _, hooked_wsa_recv as _) {
                ORIG_WSARECV = Some(std::mem::transmute(o));
            }
        }
        if let Some(t) = GetProcAddress(ws2, b"WSAGetOverlappedResult\0".as_ptr()) {
            if let Ok(o) = MinHook::create_hook(t as _, hooked_wsa_get_overlapped_result as _) {
                ORIG_WSAGETOVERLAPPEDRESULT = Some(std::mem::transmute(o));
            }
        }
        if let Some(t) = GetProcAddress(ws2, b"GetAddrInfoExW\0".as_ptr()) {
            if let Ok(o) = MinHook::create_hook(t as _, hooked_getaddrinfo_ex_w as _) {
                ORIG_GETADDRINFOEXW = Some(std::mem::transmute(o));
            }
        }
    }

    // 8. Scan any already-loaded OpenSSL/BoringSSL DLLs
    scan_known_openssl_modules();

    let _ = MinHook::enable_all_hooks();
    INITIALIZED.store(true, Ordering::Release);
    send_frame(EV_AGENT_ONLINE, 0, &[]);
    0
}

#[no_mangle]
extern "system" fn DllMain(h: HINSTANCE, r: u32, _: *mut c_void) -> BOOL {
    if r == DLL_PROCESS_ATTACH {
        unsafe {
            DisableThreadLibraryCalls(h);
            let t = CreateThread(std::ptr::null(), 0, Some(init_worker), std::ptr::null_mut(), 0, std::ptr::null_mut());
            if t != 0 { CloseHandle(t); }
        }
    } else if r == DLL_PROCESS_DETACH {
        SHUTTING_DOWN.store(true, Ordering::Release);
    }
    1
}
