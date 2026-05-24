use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use minhook::MinHook;
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Storage::FileSystem::*;
use windows_sys::Win32::System::LibraryLoader::*;
use windows_sys::Win32::System::SystemServices::*;
use windows_sys::Win32::System::Threading::*;
use windows_sys::Win32::System::Pipes::WaitNamedPipeA;
use windows_sys::Win32::System::Diagnostics::Debug::OutputDebugStringA;

// --- Shared Constants ---
const GENERIC_WRITE: u32 = 0x40000000;

// Bound on DLL_LOAD / PROC_SPAWN string payloads. TLS payloads are NOT capped
// by this — they are sliced straight from the SChannel SECBUFFER_DATA buffer.
const STR_BUF: usize = 4096;

// Max payload bytes per single frame.  Larger TLS records are split into
// several frames sharing the same stream_id with consecutive seq numbers,
// which the reader concatenates by (stream_id, seq) order.
const MAX_FRAME_PAYLOAD: usize = 65536;

// --- Frame protocol (must match reader.cpp's FrameHeader) ---
const FRAME_MAGIC: u32      = 0x4641_474E; // 'NGAF' little-endian on disk
const EV_DLL_LOAD: u32      = 1;
const EV_PROC_SPAWN: u32    = 2;
const EV_TLS_OUT_PLAIN: u32 = 3;
const EV_TLS_IN_PLAIN: u32  = 4;
const EV_AGENT_ONLINE: u32  = 5;
const EV_TLS_HOST: u32      = 6;
// Non-TLS application data taps.  Each is a {stream_id, seq, bytes} event
// just like TLS_OUT/IN — the reader hex-encodes payload for JSON.
// stream_id is the per-API handle: HINTERNET for WinHttp/WinInet, SOCKET
// for Winsock.  These hooks WILL double-cover HTTPS that flows through
// the same process (you'll see plaintext at WinHttp/WinInet *and* again
// at SChannel) — that is intentional, since either path may carry data
// the other doesn't (plain HTTP via WinHttp, non-HTTP via raw sockets).
const EV_WINHTTP_OUT: u32   = 7;
const EV_WINHTTP_IN: u32    = 8;
const EV_WININET_OUT: u32   = 9;
const EV_WININET_IN: u32    = 10;
const EV_SOCKET_OUT: u32    = 11;
const EV_SOCKET_IN: u32     = 12;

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
static INITIALIZED: AtomicBool = AtomicBool::new(false);
static SHUTTING_DOWN: AtomicBool = AtomicBool::new(false);
static PIPE_BROKEN: AtomicBool = AtomicBool::new(false);
// Monotonic per-process counter — every frame's `seq` is unique within the
// agent.  Reader sorts (stream_id, seq) to reconstruct ordered conversations.
static SEQ: AtomicU64 = AtomicU64::new(1);

// One-shot flags for hook-fire diagnostics (avoid flooding DebugView).
static DBG_WINHTTP_SEND: AtomicBool = AtomicBool::new(false);
static DBG_WINHTTP_READ: AtomicBool = AtomicBool::new(false);
static DBG_WINHTTP_WRITE: AtomicBool = AtomicBool::new(false);
static DBG_WININET_SEND: AtomicBool = AtomicBool::new(false);
static DBG_WININET_READ: AtomicBool = AtomicBool::new(false);
static DBG_WININET_WRITE: AtomicBool = AtomicBool::new(false);
static DBG_SEND: AtomicBool = AtomicBool::new(false);
static DBG_RECV: AtomicBool = AtomicBool::new(false);
static DBG_WSASEND: AtomicBool = AtomicBool::new(false);
static DBG_WSARECV: AtomicBool = AtomicBool::new(false);
static DBG_ENCRYPT: AtomicBool = AtomicBool::new(false);
static DBG_DECRYPT: AtomicBool = AtomicBool::new(false);

// --- Windows Internal Structs ---
#[repr(C)]
#[allow(non_camel_case_types)]
struct UNICODE_STRING {
    length: u16,
    maximum_length: u16,
    buffer: *mut u16,
}

// --- SSPI / TLS Cryptography Structs ---
#[repr(C)]
struct SecBuffer {
    cbBuffer: u32,
    BufferType: u32,
    pvBuffer: *mut u8,
}

#[repr(C)]
struct SecBufferDesc {
    ulVersion: u32,
    cBuffers: u32,
    pBuffers: *mut SecBuffer,
}
const SECBUFFER_DATA: u32 = 1; // The buffer type that holds actual application plaintext

// --- Hook Signatures ---
type FnLdrLoadDll = unsafe extern "system" fn(*mut u16, *const u32, *const UNICODE_STRING, *mut *mut c_void) -> NTSTATUS;
static mut ORIG_LDRLOADDLL: Option<FnLdrLoadDll> = None;

type FnCreateProcessInternalW = unsafe extern "system" fn(
    HANDLE, *const u16, *mut u16, *mut c_void, *mut c_void, BOOL, u32, *mut c_void, *const u16, *mut c_void, *mut c_void, *mut c_void
) -> BOOL;
static mut ORIG_CREATEPROCESSINTERNALW: Option<FnCreateProcessInternalW> = None;

// SSPI Hook Signatures
type FnEncryptMessage = unsafe extern "system" fn(*mut c_void, u32, *mut SecBufferDesc, u32) -> i32;
static mut ORIG_ENCRYPTMESSAGE: Option<FnEncryptMessage> = None;

type FnDecryptMessage = unsafe extern "system" fn(*mut c_void, *mut SecBufferDesc, u32, *mut u32) -> i32;
static mut ORIG_DECRYPTMESSAGE: Option<FnDecryptMessage> = None;

type FnInitSecCtxW = unsafe extern "system" fn(
    *mut c_void,   // phCredential
    *mut c_void,   // phContext (may be NULL on first call)
    *const u16,    // pszTargetName  ← SNI hostname (wide)
    u32, u32, u32,
    *mut c_void,   // pInput
    u32,
    *mut c_void,   // phNewContext
    *mut c_void,   // pOutput
    *mut u32,
    *mut i64,
) -> i32;
static mut ORIG_INITSECCTXW: Option<FnInitSecCtxW> = None;

// --- WinHttp ---
type FnWinHttpSendRequest = unsafe extern "system" fn(
    *mut c_void,   // hRequest
    *const u16,    // pwszHeaders (wide; or NULL)
    u32,           // dwHeadersLength (chars, or 0xFFFFFFFF for NUL-terminated)
    *mut c_void,   // lpOptional (body bytes, or NULL)
    u32,           // dwOptionalLength (bytes)
    u32,           // dwTotalLength
    usize,         // dwContext
) -> i32;
static mut ORIG_WINHTTPSENDREQUEST: Option<FnWinHttpSendRequest> = None;

type FnWinHttpWriteData = unsafe extern "system" fn(
    *mut c_void,   // hRequest
    *const c_void, // lpBuffer
    u32,           // dwNumberOfBytesToWrite
    *mut u32,      // lpdwNumberOfBytesWritten
) -> i32;
static mut ORIG_WINHTTPWRITEDATA: Option<FnWinHttpWriteData> = None;

type FnWinHttpReadData = unsafe extern "system" fn(
    *mut c_void,   // hRequest
    *mut c_void,   // lpBuffer
    u32,           // dwNumberOfBytesToRead
    *mut u32,      // lpdwNumberOfBytesRead
) -> i32;
static mut ORIG_WINHTTPREADDATA: Option<FnWinHttpReadData> = None;

// --- WinInet ---
type FnHttpSendRequestW = unsafe extern "system" fn(
    *mut c_void,   // hRequest
    *const u16,    // lpszHeaders (wide; or NULL)
    u32,           // dwHeadersLength (chars, or 0xFFFFFFFF)
    *mut c_void,   // lpOptional
    u32,           // dwOptionalLength
) -> i32;
static mut ORIG_HTTPSENDREQUESTW: Option<FnHttpSendRequestW> = None;

type FnHttpSendRequestA = unsafe extern "system" fn(
    *mut c_void,   // hRequest
    *const u8,     // lpszHeaders (narrow; or NULL)
    u32,           // dwHeadersLength
    *mut c_void,   // lpOptional
    u32,           // dwOptionalLength
) -> i32;
static mut ORIG_HTTPSENDREQUESTA: Option<FnHttpSendRequestA> = None;

type FnInternetReadFile = unsafe extern "system" fn(
    *mut c_void,   // hFile
    *mut c_void,   // lpBuffer
    u32,           // dwNumberOfBytesToRead
    *mut u32,      // lpdwNumberOfBytesRead
) -> i32;
static mut ORIG_INTERNETREADFILE: Option<FnInternetReadFile> = None;

type FnInternetWriteFile = unsafe extern "system" fn(
    *mut c_void,   // hFile
    *const c_void, // lpBuffer
    u32,           // dwNumberOfBytesToWrite
    *mut u32,      // lpdwNumberOfBytesWritten
) -> i32;
static mut ORIG_INTERNETWRITEFILE: Option<FnInternetWriteFile> = None;

// --- Winsock (ws2_32) ---
//
// SOCKET is a UINT_PTR.  send/recv use C int returns where -1 == SOCKET_ERROR.
// WSASend/WSARecv use scatter-gather WSABUF arrays and return 0 on success.
//
// For recv/WSARecv we MUST call original first then read the populated
// buffer; for send/WSASend the buffer is caller-supplied so we can read it
// before delegating.  Overlapped WSARecv (lp_overlapped != NULL) has its
// completion happen asynchronously — we deliberately skip capture in that
// case rather than read stale buffer contents.
#[repr(C)]
struct WsaBuf {
    len: u32,
    buf: *mut u8,
}

type FnSend = unsafe extern "system" fn(usize, *const u8, i32, i32) -> i32;
static mut ORIG_SEND: Option<FnSend> = None;

type FnRecv = unsafe extern "system" fn(usize, *mut u8, i32, i32) -> i32;
static mut ORIG_RECV: Option<FnRecv> = None;

type FnWSASend = unsafe extern "system" fn(
    usize,             // s (SOCKET)
    *const WsaBuf,     // lpBuffers
    u32,               // dwBufferCount
    *mut u32,          // lpNumberOfBytesSent
    u32,               // dwFlags
    *mut c_void,       // lpOverlapped
    *mut c_void,       // lpCompletionRoutine
) -> i32;
static mut ORIG_WSASEND: Option<FnWSASend> = None;

type FnWSARecv = unsafe extern "system" fn(
    usize,             // s (SOCKET)
    *mut WsaBuf,       // lpBuffers
    u32,               // dwBufferCount
    *mut u32,          // lpNumberOfBytesRecvd
    *mut u32,          // lpFlags
    *mut c_void,       // lpOverlapped
    *mut c_void,       // lpCompletionRoutine
) -> i32;
static mut ORIG_WSARECV: Option<FnWSARecv> = None;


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

// --- Telemetry Core: framed binary protocol ---
//
// Header (32 bytes, little-endian) + payload of payload_len bytes.
// One Encrypt/DecryptMessage SECBUFFER_DATA chunk may exceed 64KB only in
// theory (TLS record cap is ~16KB); we chunk it across frames just in case.
// Reader splices chunks by (stream_id, seq) order.
unsafe fn send_frame(event: u32, stream_id: u64, payload: &[u8]) {
    if SHUTTING_DOWN.load(Ordering::Acquire) { return; }
    if PIPE_BROKEN.load(Ordering::Acquire) { return; }
    if G_PIPE_HANDLE == INVALID_HANDLE_VALUE { return; }

    // Empty payload (AGENT_ONLINE) still emits one header frame so the reader
    // sees the event.
    let mut offset = 0usize;
    let len = payload.len();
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
        let mut written = 0u32;
        let ok = WriteFile(
            G_PIPE_HANDLE,
            &hdr as *const _ as _,
            core::mem::size_of::<FrameHeader>() as u32,
            &mut written, std::ptr::null_mut());
        if ok == 0 {
            PIPE_BROKEN.store(true, Ordering::Release);
            OutputDebugStringA(b"Nanga: Pipe write FAILED (header) - marking broken\0".as_ptr());
            return;
        }
        if take > 0 {
            let ok = WriteFile(
                G_PIPE_HANDLE,
                payload[offset..offset + take].as_ptr() as _,
                take as u32,
                &mut written, std::ptr::null_mut());
            if ok == 0 {
                PIPE_BROKEN.store(true, Ordering::Release);
                OutputDebugStringA(b"Nanga: Pipe write FAILED (payload) - marking broken\0".as_ptr());
                return;
            }
        }
        offset += take;
        if len == 0 || offset >= len { break; }
    }
}

// --- Hook: LdrLoadDll ---
unsafe extern "system" fn hooked_ldr_load_dll(p: *mut u16, f: *const u32, name: *const UNICODE_STRING, h: *mut *mut c_void) -> NTSTATUS {
    if INITIALIZED.load(Ordering::Acquire) && !SHUTTING_DOWN.load(Ordering::Acquire) && !name.is_null() && !(*name).buffer.is_null() {
        let mut buf = [0u8; STR_BUF];
        let mut pos = 0usize;
        let wchars = (*name).length as usize / 2;
        let src = std::slice::from_raw_parts((*name).buffer, wchars);
        for &u in src {
            if pos >= buf.len() { break; }
            buf[pos] = if u < 0x80 { u as u8 } else { b'?' };
            pos += 1;
        }
        send_frame(EV_DLL_LOAD, 0, &buf[..pos]);
    }
    match ORIG_LDRLOADDLL { Some(orig) => orig(p, f, name, h), None => 0 }
}

// --- Hook: CreateProcessInternalW ---
unsafe extern "system" fn hooked_create_process(ht: HANDLE, an: *const u16, cl: *mut u16, pa: *mut c_void, ta: *mut c_void, ih: BOOL, cf: u32, env: *mut c_void, cd: *const u16, si: *mut c_void, pi: *mut c_void, rt: *mut c_void) -> BOOL {
    if INITIALIZED.load(Ordering::Acquire) && !SHUTTING_DOWN.load(Ordering::Acquire) && !cl.is_null() {
        let mut buf = [0u8; STR_BUF];
        let mut pos = 0usize;
        let mut len = 0usize;
        while *cl.add(len) != 0 { len += 1; }
        let src = std::slice::from_raw_parts(cl, len);
        for &u in src {
            if pos >= buf.len() { break; }
            buf[pos] = if u < 0x80 { u as u8 } else { b'?' };
            pos += 1;
        }
        send_frame(EV_PROC_SPAWN, 0, &buf[..pos]);
    }
    match ORIG_CREATEPROCESSINTERNALW { Some(orig) => orig(ht, an, cl, pa, ta, ih, cf, env, cd, si, pi, rt), None => 0 }
}

// Read the CtxtHandle's `dwLower` (first ULONG_PTR of the 16-byte struct)
// as the stream correlation key.
//
// Why dwLower instead of the pointer-to-CtxtHandle: CtxtHandle is a
// caller-owned 16-byte struct, and high-level wrappers (.NET SslStream,
// WinHttp, etc.) routinely *copy* the struct between handshake and bulk
// I/O — same logical TLS session, but the `phContext` pointer we see in
// EncryptMessage / DecryptMessage is at a different memory address than
// what InitializeSecurityContextW filled in.  SChannel writes its real
// session identifier into dwLower, and that survives memcpys of the
// outer struct, so it correctly correlates copies of the same session.
#[inline]
unsafe fn ctxt_handle_id(p: *const c_void) -> u64 {
    if p.is_null() { return 0; }
    // Use read_unaligned to avoid UB if the caller's CtxtHandle isn't
    // 8-byte aligned (unlikely on x64, but defensive).
    core::ptr::read_unaligned(p as *const u64)
}

// --- Hook: EncryptMessage (OUTBOUND PLAINTEXT) ---
//
// Send the SECBUFFER_DATA chunk to the reader IN RAW form (no escaping, no
// length cap, no printable filtering).  The reader hex-encodes for JSON.
unsafe extern "system" fn hooked_encrypt_message(
    ph_context: *mut c_void, f_qop: u32, p_message: *mut SecBufferDesc, msg_seq: u32
) -> i32 {
    if INITIALIZED.load(Ordering::Acquire) && !SHUTTING_DOWN.load(Ordering::Acquire) && !p_message.is_null() {
        if !DBG_ENCRYPT.swap(true, Ordering::Relaxed) {
            OutputDebugStringA(b"Nanga: hook EncryptMessage fired\0".as_ptr());
        }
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

// --- Hook: DecryptMessage (INBOUND PLAINTEXT) ---
unsafe extern "system" fn hooked_decrypt_message(
    ph_context: *mut c_void, p_message: *mut SecBufferDesc, msg_seq: u32, pf_qop: *mut u32
) -> i32 {
    // 1. Call original first so SChannel decrypts the ciphertext buffer.
    let status = match ORIG_DECRYPTMESSAGE {
        Some(orig) => orig(ph_context, p_message, msg_seq, pf_qop),
        None => return -1,
    };

    // 2. On SEC_E_OK, snapshot the now-plaintext SECBUFFER_DATA chunks.
    if status == 0 && INITIALIZED.load(Ordering::Acquire) && !SHUTTING_DOWN.load(Ordering::Acquire) && !p_message.is_null() {
        if !DBG_DECRYPT.swap(true, Ordering::Relaxed) {
            OutputDebugStringA(b"Nanga: hook DecryptMessage fired\0".as_ptr());
        }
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

// --- Hook: InitializeSecurityContextW (HOST CAPTURE) ---
//
// SChannel calls this several times during the TLS handshake. The
// pszTargetName argument is the SNI hostname the application requested.
// We snapshot it BEFORE delegating, then key it under the resulting
// CtxtHandle's `dwLower` field — that is what EncryptMessage /
// DecryptMessage will see as `*phContext`'s first ULONG_PTR for this
// session, even if the high-level wrapper (.NET SslStream, WinHttp, ...)
// copies the 16-byte CtxtHandle struct to a different memory address
// between handshake and bulk I/O.  Keying under the pointer-to-CtxtHandle
// breaks in exactly that case → bulk PNG bytes show up under an
// `unknown-host` stream id because they came through a copy of the same
// SChannel session at a different address.
unsafe extern "system" fn hooked_init_sec_ctx_w(
    ph_cred: *mut c_void, ph_ctx: *mut c_void, target: *const u16,
    f_req: u32, r1: u32, tdr: u32, p_in: *mut c_void, r2: u32,
    ph_new_ctx: *mut c_void, p_out: *mut c_void, p_attr: *mut u32, p_exp: *mut i64
) -> i32 {
    // Snapshot the hostname BEFORE the call — caller-owned, stable across
    // the delegate.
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

    // Prefer phNewContext (SChannel writes the new session's dwLower into
    // its first ULONG_PTR), fall back to phContext (reused on subsequent
    // handshake round-trips).  Reading dwLower (not the pointer-to-handle)
    // means a downstream memcpy of the CtxtHandle by a wrapper layer still
    // joins back to this host record.
    if host_len > 0 {
        let mut sid = ctxt_handle_id(ph_new_ctx);
        if sid == 0 { sid = ctxt_handle_id(ph_ctx); }
        if sid != 0 {
            send_frame(EV_TLS_HOST, sid, &host_buf[..host_len]);
        }
    }
    status
}


// --- Buffer helpers for the HTTP hooks ---
//
// WinHttp / WinInet headers come in either pre-counted (chars) or NUL-
// terminated (length == 0xFFFFFFFF).  Convert to a UTF-8-ish byte buffer
// for the wire; non-ASCII codepoints get '?' to keep the line printable.
// Cap at 16 KB to avoid runaway in case of a corrupted length.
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
    for &w in src {
        out.push(if w < 0x80 { w as u8 } else { b'?' });
    }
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

// --- Hook: WinHttpSendRequest ---
//
// Captures the headers + optional body the application is about to send.
// stream_id is the HINTERNET request handle.  For HTTPS this fires BEFORE
// SChannel's EncryptMessage too, so analysts see the plaintext at both
// layers — useful when one path is buggy / mis-attributed.
unsafe extern "system" fn hooked_winhttp_send_request(
    h_request: *mut c_void,
    pwsz_headers: *const u16,
    dw_headers_length: u32,
    lp_optional: *mut c_void,
    dw_optional_length: u32,
    dw_total_length: u32,
    dw_context: usize,
) -> i32 {
    if INITIALIZED.load(Ordering::Acquire) && !SHUTTING_DOWN.load(Ordering::Acquire) {
        if !DBG_WINHTTP_SEND.swap(true, Ordering::Relaxed) {
            OutputDebugStringA(b"Nanga: hook WinHttpSendRequest fired\0".as_ptr());
        }
        let sid = h_request as u64;
        let hdrs = wide_headers_to_bytes(pwsz_headers, dw_headers_length);
        if !hdrs.is_empty() {
            send_frame(EV_WINHTTP_OUT, sid, &hdrs);
        }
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
    h_request: *mut c_void,
    lp_buffer: *const c_void,
    dw_num_bytes_to_write: u32,
    lpdw_num_bytes_written: *mut u32,
) -> i32 {
    if INITIALIZED.load(Ordering::Acquire) && !SHUTTING_DOWN.load(Ordering::Acquire)
        && !lp_buffer.is_null() && dw_num_bytes_to_write > 0 {
        if !DBG_WINHTTP_WRITE.swap(true, Ordering::Relaxed) {
            OutputDebugStringA(b"Nanga: hook WinHttpWriteData fired\0".as_ptr());
        }
        let slice = std::slice::from_raw_parts(lp_buffer as *const u8, dw_num_bytes_to_write as usize);
        send_frame(EV_WINHTTP_OUT, h_request as u64, slice);
    }
    match ORIG_WINHTTPWRITEDATA {
        Some(orig) => orig(h_request, lp_buffer, dw_num_bytes_to_write, lpdw_num_bytes_written),
        None => 0,
    }
}

// WinHttpReadData fills lpBuffer; we must call original FIRST, then read
// the actual byte count from lpdwNumberOfBytesRead.
unsafe extern "system" fn hooked_winhttp_read_data(
    h_request: *mut c_void,
    lp_buffer: *mut c_void,
    dw_num_bytes_to_read: u32,
    lpdw_num_bytes_read: *mut u32,
) -> i32 {
    let rv = match ORIG_WINHTTPREADDATA {
        Some(orig) => orig(h_request, lp_buffer, dw_num_bytes_to_read, lpdw_num_bytes_read),
        None => return 0,
    };
    if rv != 0 && INITIALIZED.load(Ordering::Acquire) && !SHUTTING_DOWN.load(Ordering::Acquire)
        && !lp_buffer.is_null() && !lpdw_num_bytes_read.is_null() {
        if !DBG_WINHTTP_READ.swap(true, Ordering::Relaxed) {
            OutputDebugStringA(b"Nanga: hook WinHttpReadData fired\0".as_ptr());
        }
        let got = *lpdw_num_bytes_read;
        if got > 0 {
            let slice = std::slice::from_raw_parts(lp_buffer as *const u8, got as usize);
            send_frame(EV_WINHTTP_IN, h_request as u64, slice);
        }
    }
    rv
}

// --- Hook: HttpSendRequestW / HttpSendRequestA (WinInet) ---
unsafe extern "system" fn hooked_http_send_request_w(
    h_request: *mut c_void,
    lpsz_headers: *const u16,
    dw_headers_length: u32,
    lp_optional: *mut c_void,
    dw_optional_length: u32,
) -> i32 {
    if INITIALIZED.load(Ordering::Acquire) && !SHUTTING_DOWN.load(Ordering::Acquire) {
        if !DBG_WININET_SEND.swap(true, Ordering::Relaxed) {
            OutputDebugStringA(b"Nanga: hook HttpSendRequestW fired\0".as_ptr());
        }
        let sid = h_request as u64;
        let hdrs = wide_headers_to_bytes(lpsz_headers, dw_headers_length);
        if !hdrs.is_empty() {
            send_frame(EV_WININET_OUT, sid, &hdrs);
        }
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
    h_request: *mut c_void,
    lpsz_headers: *const u8,
    dw_headers_length: u32,
    lp_optional: *mut c_void,
    dw_optional_length: u32,
) -> i32 {
    if INITIALIZED.load(Ordering::Acquire) && !SHUTTING_DOWN.load(Ordering::Acquire) {
        let sid = h_request as u64;
        let hdrs = ascii_headers_to_bytes(lpsz_headers, dw_headers_length);
        if !hdrs.is_empty() {
            send_frame(EV_WININET_OUT, sid, &hdrs);
        }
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
    h_file: *mut c_void,
    lp_buffer: *mut c_void,
    dw_num_bytes_to_read: u32,
    lpdw_num_bytes_read: *mut u32,
) -> i32 {
    let rv = match ORIG_INTERNETREADFILE {
        Some(orig) => orig(h_file, lp_buffer, dw_num_bytes_to_read, lpdw_num_bytes_read),
        None => return 0,
    };
    if rv != 0 && INITIALIZED.load(Ordering::Acquire) && !SHUTTING_DOWN.load(Ordering::Acquire)
        && !lp_buffer.is_null() && !lpdw_num_bytes_read.is_null() {
        if !DBG_WININET_READ.swap(true, Ordering::Relaxed) {
            OutputDebugStringA(b"Nanga: hook InternetReadFile fired\0".as_ptr());
        }
        let got = *lpdw_num_bytes_read;
        if got > 0 {
            let slice = std::slice::from_raw_parts(lp_buffer as *const u8, got as usize);
            send_frame(EV_WININET_IN, h_file as u64, slice);
        }
    }
    rv
}

unsafe extern "system" fn hooked_internet_write_file(
    h_file: *mut c_void,
    lp_buffer: *const c_void,
    dw_num_bytes_to_write: u32,
    lpdw_num_bytes_written: *mut u32,
) -> i32 {
    if INITIALIZED.load(Ordering::Acquire) && !SHUTTING_DOWN.load(Ordering::Acquire)
        && !lp_buffer.is_null() && dw_num_bytes_to_write > 0 {
        if !DBG_WININET_WRITE.swap(true, Ordering::Relaxed) {
            OutputDebugStringA(b"Nanga: hook InternetWriteFile fired\0".as_ptr());
        }
        let slice = std::slice::from_raw_parts(lp_buffer as *const u8, dw_num_bytes_to_write as usize);
        send_frame(EV_WININET_OUT, h_file as u64, slice);
    }
    match ORIG_INTERNETWRITEFILE {
        Some(orig) => orig(h_file, lp_buffer, dw_num_bytes_to_write, lpdw_num_bytes_written),
        None => 0,
    }
}

// --- Hook: send / recv / WSASend / WSARecv (Winsock) ---
//
// `s` (the SOCKET) is the stream_id.  Note that Winsock will see the
// CIPHERTEXT of an HTTPS connection — those bytes are useful only for
// flow accounting (sizes, timing), not content.  Plain HTTP, FTP, SMTP,
// custom TCP protocols and the like show their actual payload here.
unsafe extern "system" fn hooked_send(s: usize, buf: *const u8, len: i32, flags: i32) -> i32 {
    if INITIALIZED.load(Ordering::Acquire) && !SHUTTING_DOWN.load(Ordering::Acquire)
        && !buf.is_null() && len > 0 {
        if !DBG_SEND.swap(true, Ordering::Relaxed) {
            OutputDebugStringA(b"Nanga: hook send fired\0".as_ptr());
        }
        let slice = std::slice::from_raw_parts(buf, len as usize);
        send_frame(EV_SOCKET_OUT, s as u64, slice);
    }
    match ORIG_SEND {
        Some(orig) => orig(s, buf, len, flags),
        None => -1,
    }
}

unsafe extern "system" fn hooked_recv(s: usize, buf: *mut u8, len: i32, flags: i32) -> i32 {
    let rv = match ORIG_RECV {
        Some(orig) => orig(s, buf, len, flags),
        None => return -1,
    };
    if rv > 0 && INITIALIZED.load(Ordering::Acquire) && !SHUTTING_DOWN.load(Ordering::Acquire) && !buf.is_null() {
        if !DBG_RECV.swap(true, Ordering::Relaxed) {
            OutputDebugStringA(b"Nanga: hook recv fired\0".as_ptr());
        }
        let slice = std::slice::from_raw_parts(buf, rv as usize);
        send_frame(EV_SOCKET_IN, s as u64, slice);
    }
    rv
}

unsafe extern "system" fn hooked_wsa_send(
    s: usize,
    lp_buffers: *const WsaBuf,
    dw_buffer_count: u32,
    lp_num_bytes_sent: *mut u32,
    dw_flags: u32,
    lp_overlapped: *mut c_void,
    lp_completion_routine: *mut c_void,
) -> i32 {
    if INITIALIZED.load(Ordering::Acquire) && !SHUTTING_DOWN.load(Ordering::Acquire)
        && !lp_buffers.is_null() && dw_buffer_count > 0 {
        if !DBG_WSASEND.swap(true, Ordering::Relaxed) {
            OutputDebugStringA(b"Nanga: hook WSASend fired\0".as_ptr());
        }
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

// Skip overlapped WSARecv (lpOverlapped != NULL) — the buffer is filled
// asynchronously via a completion port / event and the contents are not
// valid at function return.  Capturing them here would log uninitialised
// memory.  Sync WSARecv (lpOverlapped == NULL) fills buffers before
// returning, so we read post-call as with recv().
unsafe extern "system" fn hooked_wsa_recv(
    s: usize,
    lp_buffers: *mut WsaBuf,
    dw_buffer_count: u32,
    lp_num_bytes_recvd: *mut u32,
    lp_flags: *mut u32,
    lp_overlapped: *mut c_void,
    lp_completion_routine: *mut c_void,
) -> i32 {
    let rv = match ORIG_WSARECV {
        Some(orig) => orig(s, lp_buffers, dw_buffer_count, lp_num_bytes_recvd, lp_flags, lp_overlapped, lp_completion_routine),
        None => return -1,
    };
    if rv == 0 && lp_overlapped.is_null()
        && INITIALIZED.load(Ordering::Acquire) && !SHUTTING_DOWN.load(Ordering::Acquire)
        && !lp_buffers.is_null() && !lp_num_bytes_recvd.is_null() {
        if !DBG_WSARECV.swap(true, Ordering::Relaxed) {
            OutputDebugStringA(b"Nanga: hook WSARecv fired\0".as_ptr());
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


// --- Initialization ---
unsafe extern "system" fn init_worker(_: *mut c_void) -> u32 {
    OutputDebugStringA(b"Nanga: Worker Started\0".as_ptr());
    if host_process_is_protected() { return 0; }

    // Build "\\.\pipe\Nanga_Agent_<pid>\0"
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

    // Wait up to 2 s for reader to have the pipe instance ready, then connect.
    let _ = WaitNamedPipeA(name.as_ptr(), 2000);
    G_PIPE_HANDLE = CreateFileA(name.as_ptr(), GENERIC_WRITE, 0, std::ptr::null(), OPEN_EXISTING, 0, 0);

    if G_PIPE_HANDLE == INVALID_HANDLE_VALUE {
        OutputDebugStringA(b"Nanga: Pipe Connection Failed\0".as_ptr());
        return 0;
    }

    // 1. Hook Ntdll (DLL Loads)
    let ntdll = GetModuleHandleA(b"ntdll.dll\0".as_ptr());
    if ntdll != 0 {
        if let Some(target) = GetProcAddress(ntdll, b"LdrLoadDll\0".as_ptr()) {
            if let Ok(orig) = MinHook::create_hook(target as _, hooked_ldr_load_dll as _) {
                ORIG_LDRLOADDLL = Some(std::mem::transmute(orig));
            }
        }
    }

    // 2. Hook Kernelbase (Process Spawns)
    let kbase = GetModuleHandleA(b"kernelbase.dll\0".as_ptr());
    if kbase != 0 {
        if let Some(target) = GetProcAddress(kbase, b"CreateProcessInternalW\0".as_ptr()) {
            if let Ok(orig) = MinHook::create_hook(target as _, hooked_create_process as _) {
                ORIG_CREATEPROCESSINTERNALW = Some(std::mem::transmute(orig));
            }
        }
    }

    // 3. Hook SSPI / Schannel (Plaintext TLS Traffic + Host capture)
    LoadLibraryA(b"sspicli.dll\0".as_ptr());
    let sspi = GetModuleHandleA(b"sspicli.dll\0".as_ptr());
    if sspi != 0 {
        if let Some(target) = GetProcAddress(sspi, b"EncryptMessage\0".as_ptr()) {
            if let Ok(orig) = MinHook::create_hook(target as _, hooked_encrypt_message as _) {
                ORIG_ENCRYPTMESSAGE = Some(std::mem::transmute(orig));
            }
        }
        if let Some(target) = GetProcAddress(sspi, b"DecryptMessage\0".as_ptr()) {
            if let Ok(orig) = MinHook::create_hook(target as _, hooked_decrypt_message as _) {
                ORIG_DECRYPTMESSAGE = Some(std::mem::transmute(orig));
            }
        }
        if let Some(target) = GetProcAddress(sspi, b"InitializeSecurityContextW\0".as_ptr()) {
            if let Ok(orig) = MinHook::create_hook(target as _, hooked_init_sec_ctx_w as _) {
                ORIG_INITSECCTXW = Some(std::mem::transmute(orig));
            }
        }
    }

    // 4. Hook WinHttp (HINTERNET-based HTTP/S — used by Invoke-WebRequest,
    //    HttpClient, modern Windows binaries).  LoadLibrary because winhttp
    //    isn't always pre-loaded into a process.
    LoadLibraryA(b"winhttp.dll\0".as_ptr());
    let winhttp = GetModuleHandleA(b"winhttp.dll\0".as_ptr());
    if winhttp != 0 {
        if let Some(target) = GetProcAddress(winhttp, b"WinHttpSendRequest\0".as_ptr()) {
            if let Ok(orig) = MinHook::create_hook(target as _, hooked_winhttp_send_request as _) {
                ORIG_WINHTTPSENDREQUEST = Some(std::mem::transmute(orig));
            }
        }
        if let Some(target) = GetProcAddress(winhttp, b"WinHttpWriteData\0".as_ptr()) {
            if let Ok(orig) = MinHook::create_hook(target as _, hooked_winhttp_write_data as _) {
                ORIG_WINHTTPWRITEDATA = Some(std::mem::transmute(orig));
            }
        }
        if let Some(target) = GetProcAddress(winhttp, b"WinHttpReadData\0".as_ptr()) {
            if let Ok(orig) = MinHook::create_hook(target as _, hooked_winhttp_read_data as _) {
                ORIG_WINHTTPREADDATA = Some(std::mem::transmute(orig));
            }
        }
    }

    // 5. Hook WinInet (legacy IE-era HTTP/S — still used by older installers,
    //    .NET 2.0-style code, and `urlmon` consumers).
    LoadLibraryA(b"wininet.dll\0".as_ptr());
    let wininet = GetModuleHandleA(b"wininet.dll\0".as_ptr());
    if wininet != 0 {
        if let Some(target) = GetProcAddress(wininet, b"HttpSendRequestW\0".as_ptr()) {
            if let Ok(orig) = MinHook::create_hook(target as _, hooked_http_send_request_w as _) {
                ORIG_HTTPSENDREQUESTW = Some(std::mem::transmute(orig));
            }
        }
        if let Some(target) = GetProcAddress(wininet, b"HttpSendRequestA\0".as_ptr()) {
            if let Ok(orig) = MinHook::create_hook(target as _, hooked_http_send_request_a as _) {
                ORIG_HTTPSENDREQUESTA = Some(std::mem::transmute(orig));
            }
        }
        if let Some(target) = GetProcAddress(wininet, b"InternetReadFile\0".as_ptr()) {
            if let Ok(orig) = MinHook::create_hook(target as _, hooked_internet_read_file as _) {
                ORIG_INTERNETREADFILE = Some(std::mem::transmute(orig));
            }
        }
        if let Some(target) = GetProcAddress(wininet, b"InternetWriteFile\0".as_ptr()) {
            if let Ok(orig) = MinHook::create_hook(target as _, hooked_internet_write_file as _) {
                ORIG_INTERNETWRITEFILE = Some(std::mem::transmute(orig));
            }
        }
    }

    // 6. Hook Winsock (raw TCP/UDP — catches everything that bypasses the
    //    HTTP wrappers: custom protocols, FTP, SMTP plaintext, redis, etc.).
    LoadLibraryA(b"ws2_32.dll\0".as_ptr());
    let ws2 = GetModuleHandleA(b"ws2_32.dll\0".as_ptr());
    if ws2 != 0 {
        if let Some(target) = GetProcAddress(ws2, b"send\0".as_ptr()) {
            if let Ok(orig) = MinHook::create_hook(target as _, hooked_send as _) {
                ORIG_SEND = Some(std::mem::transmute(orig));
            }
        }
        if let Some(target) = GetProcAddress(ws2, b"recv\0".as_ptr()) {
            if let Ok(orig) = MinHook::create_hook(target as _, hooked_recv as _) {
                ORIG_RECV = Some(std::mem::transmute(orig));
            }
        }
        if let Some(target) = GetProcAddress(ws2, b"WSASend\0".as_ptr()) {
            if let Ok(orig) = MinHook::create_hook(target as _, hooked_wsa_send as _) {
                ORIG_WSASEND = Some(std::mem::transmute(orig));
            }
        }
        if let Some(target) = GetProcAddress(ws2, b"WSARecv\0".as_ptr()) {
            if let Ok(orig) = MinHook::create_hook(target as _, hooked_wsa_recv as _) {
                ORIG_WSARECV = Some(std::mem::transmute(orig));
            }
        }
    }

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
