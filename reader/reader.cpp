#define _CRT_SECURE_NO_WARNINGS
#define _WIN32_WINNT 0x0601
#define UNICODE
#define _UNICODE

#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <tchar.h>
#include <psapi.h>
#include <string>
#include <unordered_map>
#include <vector>
#include <set>
#include <unordered_set>
#include <evntrace.h>
#include <tdh.h>
#include <algorithm>
#include <intrin.h>

#include "../nanga_shared.h"
#include "nanga_compress.h"
#include "nanga_detect.h"
#include "nanga_pcapng.h"
#include "nanga_procinfo.h"
#include "nanga_ui_ipc.h"

#pragma comment(lib, "psapi.lib")
#pragma comment(lib, "tdh.lib")

static_assert(sizeof(SYSCALL_LOG_ENTRY) == 1944, "wire format v3 drift");

volatile BOOL g_KeepRunning = TRUE;
static PSYSCALL_LOG_BUFFER g_LogBuf = NULL;
FILE* g_JsonFile = NULL;
static NangaBinWriter    g_BinWriter;
static NangaDetector     g_Detector;
static NangaPcapngWriter g_PcapWriter;
static NangaProcEnricher g_ProcEnricher;
static NangaUiChannel    g_UiChannel;
static volatile LONG64   g_TotalDrainedEvents = 0;

static CRITICAL_SECTION          g_UiLiveLock;
static bool                      g_UiLiveLockInit = false;
static std::unordered_set<DWORD> g_UiLiveTreePids;
static std::unordered_set<DWORD> g_UiLiveActivePids;
static std::unordered_set<DWORD> g_UiLiveExitedPids;
static std::unordered_set<std::string> g_UiSentRelations;
static DWORD                     g_UiRootPid = 0;

static bool IsProcessStillAlive(DWORD pid) {
    if (pid <= 4) return true;
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) {
        return (GetLastError() == ERROR_ACCESS_DENIED);
    }
    DWORD code = 0;
    bool alive = (GetExitCodeProcess(h, &code) && code == STILL_ACTIVE);
    CloseHandle(h);
    return alive;
}

static void OnLiveDetectorAlert(const NangaAlert& a) {
    g_UiChannel.SendAlert(a.timestamp, a.pid, a.targetPid, a.severity, a.rule, a.image, a.detail);
}
static BOOL     g_PcapEnabled     = TRUE;
static BOOL     g_AutoAnalyze     = TRUE;
static BOOL     g_CompressEnabled = TRUE;
static uint64_t g_MaxDiskMb       = 512;
FILE* g_RawJsonFile = NULL;      // Filtered replay output target (points to g_JsonFile during replay)
FILE* g_AllRawJsonFile = NULL;   // Unfiltered raw JSONL containing ALL captured events (*_raw.jsonl)
static std::string g_DumpDir;                              // C:\NangaData
static std::unordered_map<DWORD, HANDLE> g_TargetHandles;  // pid -> PROCESS_VM_READ handle (cached)
static CRITICAL_SECTION g_TargetHandlesLock;
static volatile BOOL g_TargetHandlesLockInit = FALSE;
static const SIZE_T NANGA_DUMP_CAP = 16 * 1024 * 1024;     // 16 MB hard cap per write
static std::string DumpWrittenMemory(DWORD targetPid, ULONG64 baseAddr,
                                     ULONG64 size, ULONG64 timestamp,
                                     const char* prefix = "writevm");

static HANDLE GetOrOpenTargetProcess(DWORD pid) {
    if (!pid) return NULL;
    if (g_TargetHandlesLockInit) EnterCriticalSection(&g_TargetHandlesLock);
    HANDLE h = NULL;
    auto it = g_TargetHandles.find(pid);
    if (it != g_TargetHandles.end()) {
        h = it->second;
    } else {
        h = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        g_TargetHandles[pid] = h;
    }
    if (g_TargetHandlesLockInit) LeaveCriticalSection(&g_TargetHandlesLock);
    return h;
}

static bool IsAddressUnbackedPrivate(DWORD pid, ULONG64 addr) {
    if (!pid || addr < 0x10000 || addr >= 0x7FFFFFFFFFFFULL) return false;
    HANDLE h = GetOrOpenTargetProcess(pid);
    if (!h) return false;
    MEMORY_BASIC_INFORMATION mbi = {};
    if (VirtualQueryEx(h, (LPCVOID)(uintptr_t)addr, &mbi, sizeof(mbi)) == sizeof(mbi)) {
        return (mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE);
    }
    return false;
}

// Convert NT device path (\Device\HarddiskVolume3\foo) -> Win32 path (C:\foo)
static std::string NtPathToDosPath(const std::string& ntPath) {
    if (ntPath.rfind("\\Device\\", 0) != 0) return ntPath;
    char drives[512] = { 0 };
    DWORD n = GetLogicalDriveStringsA(sizeof(drives) - 1, drives);
    for (DWORD i = 0; i < n; ) {
        char drive[4] = { drives[i], ':', 0, 0 };
        char dev[MAX_PATH] = { 0 };
        if (QueryDosDeviceA(drive, dev, MAX_PATH) > 0) {
            size_t dlen = strlen(dev);
            if (_strnicmp(ntPath.c_str(), dev, dlen) == 0 &&
                (ntPath.size() == dlen || ntPath[dlen] == '\\')) {
                return std::string(drive) + ntPath.substr(dlen);
            }
        }
        while (i < n && drives[i] != '\0') i++;
        i++;
    }
    return ntPath;
}

static std::string SnapshotFileBeforeDelete(const std::string& ntPath, DWORD pid, LONGLONG ts) {
    std::string dosPath = NtPathToDosPath(ntPath);
    HANDLE hIn = CreateFileA(dosPath.c_str(), GENERIC_READ,
                             FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                             NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hIn == INVALID_HANDLE_VALUE) return std::string();

    LARGE_INTEGER fsz = {};
    if (!GetFileSizeEx(hIn, &fsz) || fsz.QuadPart <= 0 || (SIZE_T)fsz.QuadPart > NANGA_DUMP_CAP) {
        CloseHandle(hIn);
        return std::string();
    }

    std::vector<BYTE> buf((SIZE_T)fsz.QuadPart);
    DWORD got = 0;
    if (!ReadFile(hIn, buf.data(), (DWORD)buf.size(), &got, NULL) || got == 0) {
        CloseHandle(hIn);
        return std::string();
    }
    CloseHandle(hIn);

    size_t slash = dosPath.find_last_of("\\/");
    std::string base = (slash != std::string::npos) ? dosPath.substr(slash + 1) : dosPath;
    for (char& c : base) {
        if (c < 0x20 || c == '\\' || c == '/' || c == ':' || c == '*' || c == '?' || c == '"' || c == '<' || c == '>' || c == '|') c = '_';
    }
    if (base.size() > 64) base.resize(64);

    char fname[MAX_PATH];
    snprintf(fname, sizeof(fname), "%s\\deleted_%I64u_pid%lu_%s",
             g_DumpDir.c_str(), (unsigned long long)ts, (unsigned long)pid, base.c_str());
    FILE* fp = fopen(fname, "wb");
    if (!fp) return std::string();
    fwrite(buf.data(), 1, got, fp);
    fclose(fp);

    g_Detector.ScanDumpedBuffer(pid, fname, buf.data(), got);
    return fname;
}

static std::unordered_map<DWORD, std::string> g_procImages;
static CRITICAL_SECTION g_ProcImagesLock;
static volatile BOOL g_ProcImagesLockInit = FALSE;

static HANDLE g_hDrainThread = NULL;
static volatile BOOL g_DrainExit = FALSE;

enum DumpKind {
    DUMP_WRITEVM     = 0,
    DUMP_UNPACKED    = 1,
    DUMP_FILE_DELETE = 2,
    DUMP_ENRICH_PID  = 3,
};

struct DumpRequest {
    DumpKind kind;
    DWORD targetPid;
    ULONG64 baseAddr;
    ULONG64 size;
    LONGLONG timestamp;
    uint64_t logicalId;
    std::string filePath;
};
static std::vector<DumpRequest> g_DumpQueue;
static CRITICAL_SECTION g_DumpQueueLock;
static std::unordered_map<uint64_t, std::string> g_DumpPaths;
static HANDLE g_hDumpThread = NULL;
static volatile BOOL g_DumpThreadRunning = FALSE;
static volatile BOOL g_DumpLockInit = FALSE;

static DWORD WINAPI DumpWorkerThread(LPVOID) {
    while (g_DumpThreadRunning) {
        DumpRequest req;
        BOOL hasWork = FALSE;
        EnterCriticalSection(&g_DumpQueueLock);
        if (!g_DumpQueue.empty()) {
            req = std::move(g_DumpQueue.back());
            g_DumpQueue.pop_back();
            hasWork = TRUE;
        }
        LeaveCriticalSection(&g_DumpQueueLock);
        if (hasWork) {
            if (req.kind == DUMP_ENRICH_PID) {
                g_ProcEnricher.EnrichPidOnce(req.targetPid, req.filePath);
                continue;
            }
            std::string path;
            if (req.kind == DUMP_FILE_DELETE) {
                path = SnapshotFileBeforeDelete(req.filePath, req.targetPid, req.timestamp);
            } else {
                const char* prefix = (req.kind == DUMP_UNPACKED) ? "unpacked" : "writevm";
                path = DumpWrittenMemory(req.targetPid, req.baseAddr, req.size, req.timestamp, prefix);
            }
            if (!path.empty()) {
                EnterCriticalSection(&g_DumpQueueLock);
                g_DumpPaths[req.logicalId] = path;
                LeaveCriticalSection(&g_DumpQueueLock);
            }
        } else {
            Sleep(1);
        }
    }
    return 0;
}

static void SubmitDumpRequest(DumpKind kind, DWORD targetPid, ULONG64 baseAddr, ULONG64 size,
                              LONGLONG timestamp, uint64_t logicalId, const std::string& filePath = "") {
    if (!g_DumpLockInit) return;
    if (kind != DUMP_FILE_DELETE && kind != DUMP_ENRICH_PID && (size == 0 || size > NANGA_DUMP_CAP)) return;
    DumpRequest req = { kind, targetPid, baseAddr, size, timestamp, logicalId, filePath };
    EnterCriticalSection(&g_DumpQueueLock);
    if (g_DumpQueue.size() < 4096) g_DumpQueue.push_back(std::move(req));
    LeaveCriticalSection(&g_DumpQueueLock);
}

static std::string DumpWrittenMemory(DWORD targetPid, ULONG64 baseAddr,
                                     ULONG64 size, ULONG64 timestamp, const char* prefix) {
    if (!targetPid || !baseAddr || !size || size > NANGA_DUMP_CAP) return std::string();
    HANDLE h = GetOrOpenTargetProcess(targetPid);
    if (!h) return std::string();

    std::vector<BYTE> buf((SIZE_T)size);
    SIZE_T got = 0;
    if (!ReadProcessMemory(h, (LPCVOID)(uintptr_t)baseAddr, buf.data(), (SIZE_T)size, &got) || got == 0)
        return std::string();

    char fname[MAX_PATH];
    snprintf(fname, sizeof(fname),
             "%s\\%s_%I64u_pid%lu_at%I64X_%Iu.bin",
             g_DumpDir.c_str(),
             prefix ? prefix : "writevm",
             (unsigned long long)timestamp,
             (unsigned long)targetPid,
             (unsigned long long)baseAddr,
             got);
    FILE* fp = fopen(fname, "wb");
    if (!fp) return std::string();
    fwrite(buf.data(), 1, got, fp);
    fclose(fp);

    g_Detector.ScanDumpedBuffer(targetPid, fname, buf.data(), got);
    return fname;
}
BOOL g_Verbose = FALSE;
// EDR mode: capture every PID system-wide. No target argument required.
// At replay time the trackedSnapshot filter is bypassed so every PID's
// events land in the JSONL. Output goes to C:\NangaData\EDR-<TIMESTAMP>\.
BOOL g_EdrMode = FALSE;

// ===================================================================
// Forward declarations — ETW-TI code (defined later) uses these
// utility functions and tables that are defined below ProcessEntry.
// ===================================================================
static std::string EscapeJsonStr(const std::string& s);
static std::string FlagsToString(ULONG64 v, const std::pair<ULONG64, const char*>* table);
static std::string DecodeNtStatus(ULONG64 s);
void EscapeJsonString(const UCHAR* src, char* dest);

static const std::pair<ULONG64, const char*> kPageProtect[] = {
    {0x80, "PAGE_WRITECOMBINE"},
    {0x40, "PAGE_EXECUTE_READWRITE"},
    {0x20, "PAGE_EXECUTE_READ"},
    {0x10, "PAGE_EXECUTE"},
    {0x08, "PAGE_WRITECOPY"},
    {0x04, "PAGE_READWRITE"},
    {0x02, "PAGE_READONLY"},
    {0x01, "PAGE_NOACCESS"},
    {0x100, "PAGE_GUARD"},
    {0x200, "PAGE_NOCACHE"},
    {0,0}
};

static const std::pair<ULONG64, const char*> kAllocType[] = {
    {0x1000, "MEM_COMMIT"},
    {0x2000, "MEM_RESERVE"},
    {0x8000, "MEM_RESET"},
    {0x80000, "MEM_RESET_UNDO"},
    {0x100000, "MEM_TOP_DOWN"},
    {0x200000, "MEM_WRITE_WATCH"},
    {0x400000, "MEM_PHYSICAL"},
    {0x20000000, "MEM_LARGE_PAGES"},
    {0x4000, "MEM_DECOMMIT"},
    {0x8000, "MEM_RELEASE"},
    {0,0}
};

static const std::pair<ULONG64, const char*> kGenericAccess[] = {
    {0x80000000, "GENERIC_READ"}, {0x40000000, "GENERIC_WRITE"},
    {0x20000000, "GENERIC_EXECUTE"}, {0x10000000, "GENERIC_ALL"},
    {0x00100000, "SYNCHRONIZE"}, {0x00080000, "WRITE_OWNER"},
    {0x00040000, "WRITE_DAC"},   {0x00020000, "READ_CONTROL"},
    {0x00010000, "DELETE"},
    {0,0}
};

// ===================================================================
// ETW-TI (Event Tracing for Windows - Threat Intelligence)
// Consumes the Microsoft-Windows-Threat-Intelligence provider
// for process, thread, image, VM, and handle telemetry.
// Requires SYSTEM privileges (auto-elevates if needed).
// ===================================================================
static CRITICAL_SECTION g_JsonLock;        // protects g_JsonFile writes + g_procs access
static TRACEHANDLE g_EtwSessionHandle = 0;
static TRACEHANDLE g_EtwTraceHandle  = 0;
static HANDLE       g_EtwThread      = NULL;
static volatile BOOL g_EtwRunning    = FALSE;
static BOOL         g_EtwTiEnabled  = FALSE;
static volatile LONG g_EtwEventCount = 0;

// {F4E8887C-5CBE-49A4-8C7F-9E749E434BF7}
static const GUID g_EtwTiGuid =
    { 0xF4E8887C, 0x5CBE, 0x49A4, { 0x8C, 0x7F, 0x9E, 0x74, 0x9E, 0x43, 0x4B, 0xF7 } };

// Check if an ETW provider GUID is registered on this system using TdhEnumerateProviders.
static BOOL IsProviderRegistered(const GUID* targetGuid) {
    ULONG bufferSize = 0;
    ULONG status = TdhEnumerateProviders(NULL, &bufferSize);
    if (status != ERROR_INSUFFICIENT_BUFFER && status != ERROR_SUCCESS)
        return TRUE;  // Can't enumerate, assume provider exists

    BYTE* buffer = (BYTE*)malloc(bufferSize);
    if (!buffer) return TRUE;  // Can't allocate, assume provider exists

    ULONG returnedSize = bufferSize;
    status = TdhEnumerateProviders((PROVIDER_ENUMERATION_INFO*)buffer, &returnedSize);
    if (status != ERROR_SUCCESS) {
        free(buffer);
        return TRUE;  // Can't enumerate, assume provider exists
    }

    PPROVIDER_ENUMERATION_INFO info = (PPROVIDER_ENUMERATION_INFO)buffer;
    for (ULONG i = 0; i < info->NumberOfProviders; i++) {
        if (memcmp(&info->TraceProviderInfoArray[i].ProviderGuid, targetGuid, sizeof(GUID)) == 0) {
            free(buffer);
            return TRUE;
        }
    }

    free(buffer);
    return FALSE;
}

// ETW-TI SSN range: 0xE01-0xE0F
static const struct { ULONG ssn; const char* name; } g_EtwTiEvents[] = {
    { 0xE01, "ProcessCreate" },
    { 0xE02, "ProcessTerminate" },
    { 0xE03, "ThreadCreate" },
    { 0xE04, "ThreadTerminate" },
    { 0xE05, "ImageLoad" },
    { 0xE06, "ImageUnload" },
    { 0xE07, "VirtualAlloc" },
    { 0xE08, "VirtualProtect" },
    { 0xE09, "WriteVm" },
    { 0xE0A, "MapView" },
    { 0xE0B, "HandleCreate" },
    { 0xE0C, "HandleDuplicate" },
    { 0xE0D, "HandleGrantAccess" },
    { 0xE0E, "SetContextThread" },
    { 0xE0F, "Alpc" },
};

static const char* EtwTiEventName(ULONG ssn) {
    for (int i = 0; i < _countof(g_EtwTiEvents); i++)
        if (g_EtwTiEvents[i].ssn == ssn) return g_EtwTiEvents[i].name;
    return "Unknown";
}

// ===================================================================
// Process table (PID -> {image, ppid})
// Populated from kernel-supplied ImageName/ParentProcessId on every record
// and from 0x888/0x889 events. Userland fallback for PIDs the kernel
// hasn't observed (pre-existing processes) via QueryFullProcessImageName.
// ===================================================================
struct ProcInfo {
    std::string name;
    DWORD ppid = 0;
    bool exited = false;
    // OS-name resolution state for the truncated-fallback retry path in
    // UpsertProc. After this many failed FetchImageFromOs attempts we stop
    // retrying and keep whatever (possibly truncated) name we have, so a
    // PPL/AppContainer process that we can never open doesn't cause us to
    // burn OpenProcess on every event.
    BYTE  fetchAttempts = 0;
    bool  fetchResolved = false;
};
static std::unordered_map<DWORD, ProcInfo> g_procs;

// Every PID that was EVER in buf->TrackedPids during this run. The kernel
// removes PIDs from TrackedPids on process termination (ProcessNotify's
// terminate branch calls RemoveTrackedPid). Short-lived processes (ipconfig,
// child cmd shells, etc.) exit while we're still capturing, so by stop time
// they're gone from buf->TrackedPids — even though their events are sitting
// in the .bin file. We snapshot the kernel's set on every outer drain loop
// pass and union it into g_TrackedEver, then use this set as the filter at
// stop time instead of buf->TrackedPids alone.
static std::unordered_set<DWORD> g_TrackedEver;

// Target chain = spawn target + processes spawned BY a target-chain member.
// Strictly a subset of TrackedPids (which also includes peers the target
// chain merely touched via handle resolution). Used at JSON emit time to
// compute the per-record "direct" flag: an event is direct iff its caller
// is in this set, the SSN is a manipulation-class syscall (write/alloc/read
// memory, create remote thread, etc — NOT query ops), and the target_pid
// is a different process.
//
// Seeded with the spawn target PID at the top of the replay pass. Grows as
// the replay walks ProcessCreate (SSN 0x888) entries — when a target-chain
// process spawns a child, the child joins the chain.
static std::unordered_set<DWORD> g_TargetChain;

static std::string ImageBytesToString(const UCHAR* img, size_t cap = MAX_IMAGE_NAME) {
    std::string s;
    for (size_t i = 0; i < cap && img[i] != 0; ++i) s.push_back((char)img[i]);
    return s;
}

static std::string FetchImageFromOs(DWORD pid) {
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return std::string();
    char buf[MAX_PATH] = { 0 };
    DWORD len = MAX_PATH;
    std::string out;
    if (QueryFullProcessImageNameA(h, 0, buf, &len)) {
        const char* slash = strrchr(buf, '\\');
        out = slash ? (slash + 1) : buf;
    }
    CloseHandle(h);
    return out;
}

static const ProcInfo& UpsertProc(DWORD pid, const UCHAR* kernelImage, DWORD ppid) {
    auto& info = g_procs[pid];

    // Kernel stamps a name from EPROCESS->ImageFileName via PsGetProcessImageFileName.
    // That field is 15 bytes wide BUT the actual usable image name varies: on
    // many builds it's null-terminated EARLY (e.g. "RuntimeBroker.\0..." for
    // "RuntimeBroker.exe" — only 14 chars before NUL), so we can't reliably
    // detect truncation by checking string length. Solution: always attempt
    // OS resolution until it succeeds or we exhaust the per-PID retry budget.
    // The budget caps OpenProcess calls so a permanently unopenable PID (PPL
    // / AppContainer / already-exited) doesn't burn syscalls every event.
    //
    // fetchResolved=true means we've got the canonical full name from
    // QueryFullProcessImageName and should never touch FetchImageFromOs
    // again. fetchAttempts caps the failure retries.
    static const BYTE kMaxFetchAttempts = 8;
    const bool needsRetry = !info.fetchResolved
                            && info.fetchAttempts < kMaxFetchAttempts;
    if (needsRetry) {
        std::string osName = FetchImageFromOs(pid);
        info.fetchAttempts++;
        if (!osName.empty()) {
            info.name = osName;          // canonical full name — lock it in.
            info.fetchResolved = true;
        } else if (info.name.empty()) {
            // First seed when OS lookup failed: use the kernel-stamped
            // (possibly truncated) name so something is visible downstream.
            // Later retries won't overwrite this — they'll only swap to a
            // full name once FetchImageFromOs starts succeeding.
            std::string kImg = (kernelImage && kernelImage[0])
                ? ImageBytesToString(kernelImage) : std::string();
            info.name = !kImg.empty() ? kImg : std::string("<unknown>");
        }
    }
    if (ppid && info.ppid == 0) info.ppid = ppid;
    return info;
}

static std::string PidLabel(DWORD pid) {
    auto it = g_procs.find(pid);
    if (it != g_procs.end()) return it->second.name + "(" + std::to_string(pid) + ")";
    return "(" + std::to_string(pid) + ")";
}

// ===================================================================
// User-mode DLL injection (gated by -i / --user-injection)
// ===================================================================
// We auto-inject sheldon_agent.dll into every tracked PID that's *not* in
// our critical-process denylist. Critical processes (csrss, lsass, services,
// …) would trigger CRITICAL_PROCESS_DIED if they crash, so we never touch
// them. Injection is idempotent per PID (g_InjectedPids memoizes attempts).

static BOOL g_UserInjection = FALSE;
static char g_AgentDllPath[MAX_PATH] = { 0 };
static char g_AgentDll32Path[MAX_PATH] = { 0 };
static DWORD g_Wow64LoadLibRva = 0;
static std::set<DWORD> g_InjectedPids;
// Count of InjectIntoPid failures per PID.  After 3 strikes we memoize the
// PID into g_InjectedPids and tear down its orphan pipe — common when a
// short-lived process (ping.exe) exits during injection, or when CIG /
// signature-mitigation refuses to load our unsigned DLL.
static std::unordered_map<DWORD, int> g_InjectAttempts;
static const int INJECT_MAX_ATTEMPTS = 3;

// Per-PID named pipe session for receiving agent DLL events.
// streamHost maps a TLS CtxtHandle pointer (stream_id) to the SNI hostname
// captured from InitializeSecurityContextW.  TLS_OUT/IN events join against
// this map when emitting JSONL so each request/response carries its host.
struct AgentSession {
    HANDLE hPipe;
    HANDLE hThread;
    DWORD  pid;
    std::unordered_map<uint64_t, std::string> streamHost;
    CRITICAL_SECTION hostLock;
    BOOL   hostLockInit;   // tracks whether InitializeCriticalSection ran
    DWORD  frameCount;     // total frames received
    DWORD  frameCounts[16]; // per-event-type counts (event index 0-15)
};
static std::unordered_map<DWORD, AgentSession> g_AgentSessions;
static DWORD WINAPI AgentReaderThread(LPVOID param);

// Wire protocol with sheldon_agent.dll (see agent-dll/src/lib.rs send_frame).
// 32-byte header, little-endian, followed by payload_len raw bytes.
#pragma pack(push, 1)
struct AgentFrameHeader {
    uint32_t magic;       // 0x4641474E ('NGAF')
    uint32_t event;       // 1=DLL_LOAD 2=PROC_SPAWN 3=TLS_OUT 4=TLS_IN 5=AGENT_ONLINE 6=TLS_HOST
    uint64_t stream_id;   // CtxtHandle pointer for TLS events, 0 otherwise
    uint64_t seq;         // monotonic per-process counter
    uint32_t payload_len; // bytes following header (capped at 65536)
    uint32_t reserved;
};
#pragma pack(pop)
static_assert(sizeof(AgentFrameHeader) == 32, "agent frame header drift");

#define AGENT_MAGIC          0x4641474Eu
#define AGENT_EV_DLL_LOAD      1u
#define AGENT_EV_PROC_SPAWN    2u
#define AGENT_EV_TLS_OUT_PLAIN 3u
#define AGENT_EV_TLS_IN_PLAIN  4u
#define AGENT_EV_AGENT_ONLINE  5u
#define AGENT_EV_TLS_HOST      6u
#define AGENT_EV_WINHTTP_OUT   7u
#define AGENT_EV_WINHTTP_IN    8u
#define AGENT_EV_WININET_OUT   9u
#define AGENT_EV_WININET_IN    10u
#define AGENT_EV_SOCKET_OUT    11u
#define AGENT_EV_SOCKET_IN     12u
#define AGENT_EV_DNS_QUERY     13u
#define AGENT_EV_OPENSSL_OUT   14u
#define AGENT_EV_OPENSSL_IN    15u
#define AGENT_MAX_PAYLOAD      65536u

static const char* AgentEventName(uint32_t e) {
    switch (e) {
        case AGENT_EV_DLL_LOAD:      return "DLL_LOAD";
        case AGENT_EV_PROC_SPAWN:    return "PROC_SPAWN";
        case AGENT_EV_TLS_OUT_PLAIN: return "TLS_OUT_PLAIN";
        case AGENT_EV_TLS_IN_PLAIN:  return "TLS_IN_PLAIN";
        case AGENT_EV_AGENT_ONLINE:  return "AGENT_ONLINE";
        case AGENT_EV_TLS_HOST:      return "TLS_HOST";
        case AGENT_EV_WINHTTP_OUT:   return "WINHTTP_OUT";
        case AGENT_EV_WINHTTP_IN:    return "WINHTTP_IN";
        case AGENT_EV_WININET_OUT:   return "WININET_OUT";
        case AGENT_EV_WININET_IN:    return "WININET_IN";
        case AGENT_EV_SOCKET_OUT:    return "SOCKET_OUT";
        case AGENT_EV_SOCKET_IN:     return "SOCKET_IN";
        case AGENT_EV_DNS_QUERY:     return "DNS_QUERY";
        case AGENT_EV_OPENSSL_OUT:   return "OPENSSL_OUT";
        case AGENT_EV_OPENSSL_IN:    return "OPENSSL_IN";
        default:                     return "unknown";
    }
}

static bool AgentEventIsStream(uint32_t e) {
    return e == AGENT_EV_TLS_OUT_PLAIN || e == AGENT_EV_TLS_IN_PLAIN ||
           e == AGENT_EV_TLS_HOST      ||
           e == AGENT_EV_WINHTTP_OUT   || e == AGENT_EV_WINHTTP_IN ||
           e == AGENT_EV_WININET_OUT   || e == AGENT_EV_WININET_IN ||
           e == AGENT_EV_SOCKET_OUT    || e == AGENT_EV_SOCKET_IN ||
           e == AGENT_EV_OPENSSL_OUT   || e == AGENT_EV_OPENSSL_IN;
}

static bool AgentEventHasHexBody(uint32_t e) {
    return e == AGENT_EV_TLS_OUT_PLAIN || e == AGENT_EV_TLS_IN_PLAIN ||
           e == AGENT_EV_WINHTTP_OUT   || e == AGENT_EV_WINHTTP_IN ||
           e == AGENT_EV_WININET_OUT   || e == AGENT_EV_WININET_IN ||
           e == AGENT_EV_SOCKET_OUT    || e == AGENT_EV_SOCKET_IN ||
           e == AGENT_EV_OPENSSL_OUT   || e == AGENT_EV_OPENSSL_IN;
}

static bool AgentEventIsHttpOut(uint32_t e) {
    return e == AGENT_EV_TLS_OUT_PLAIN ||
           e == AGENT_EV_WINHTTP_OUT   ||
           e == AGENT_EV_WININET_OUT   ||
           e == AGENT_EV_OPENSSL_OUT;
}

// Hex-encode `n` bytes from `p` into `out` (lowercase).  Used for the JSON
// `data` field of TLS frames so binary payloads round-trip losslessly.
static void HexEncode(const BYTE* p, size_t n, std::string& out) {
    static const char H[] = "0123456789abcdef";
    out.resize(n * 2);
    for (size_t i = 0; i < n; i++) {
        out[2 * i]     = H[(p[i] >> 4) & 0xF];
        out[2 * i + 1] = H[p[i] & 0xF];
    }
}

// Read exactly `n` bytes from the pipe.  Returns FALSE on disconnect / error.
static BOOL ReadExactFromPipe(HANDLE h, void* dst, DWORD n) {
    BYTE* p = (BYTE*)dst; DWORD got = 0;
    while (n) {
        DWORD r = 0;
        if (!ReadFile(h, p + got, n, &r, NULL) || r == 0) return FALSE;
        got += r; n -= r;
    }
    return TRUE;
}

static BOOL IsSafeToInject(DWORD pid, const std::string& imageHint) {
    if (pid == 0 || pid == 4) return FALSE;
    if (pid == GetCurrentProcessId()) return FALSE;

    std::string name = imageHint;
    if (name.empty()) {
        auto it = g_procs.find(pid);
        if (it != g_procs.end()) name = it->second.name;
    }
    if (name.empty() || name == "<unknown>") return FALSE;

    // Lowercase compare against the denylist. ASCII-only path; image names
    // on Windows are.
    std::string lc; lc.reserve(name.size());
    for (char c : name) lc.push_back((c >= 'A' && c <= 'Z') ? (char)(c + 32) : c);

    static const char* deny[] = {
        "smss.exe", "csrss.exe", "wininit.exe", "services.exe", "lsass.exe",
        "lsaiso.exe", "winlogon.exe", "fontdrvhost.exe", "dwm.exe",
        "sihost.exe", "logonui.exe", "memcompression", "registry", "system",
        "runtimebroker.exe", "searchindexer.exe",
        "audiodg.exe", "wuauclt.exe", "reader.exe", "svchost.exe", "vm3dservice.exe", "vgauthservice.exe", "conhost.exe",
        "nanga-ui.exe", "msedgewebview2.exe"
    };
    for (const char* d : deny) {
        if (lc == d) return FALSE;
    }
    return TRUE;
}

// Parse PE32 export directory of C:\Windows\SysWOW64\kernel32.dll to obtain the
// RVA of LoadLibraryA so our 64-bit reader can inject sheldon_agent32.dll into
// 32-bit WoW64 processes without needing an external 32-bit helper executable.
static DWORD ResolveSysWow64LoadLibraryARva() {
    if (g_Wow64LoadLibRva) return g_Wow64LoadLibRva;
    char path[MAX_PATH] = { 0 };
    UINT n = GetSystemWow64DirectoryA(path, MAX_PATH);
    if (n == 0 || n >= MAX_PATH - 16) return 0;
    strcat_s(path, "\\kernel32.dll");
    FILE* f = fopen(path, "rb");
    if (!f) return 0;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz < 0x400 || sz > 16 * 1024 * 1024) { fclose(f); return 0; }
    std::vector<uint8_t> img((size_t)sz);
    if (fread(img.data(), 1, (size_t)sz, f) != (size_t)sz) { fclose(f); return 0; }
    fclose(f);

    auto rvaToOff = [&](DWORD rva) -> DWORD {
        if (img.size() < sizeof(IMAGE_DOS_HEADER)) return 0;
        auto* dos = (const IMAGE_DOS_HEADER*)img.data();
        if (dos->e_magic != IMAGE_DOS_SIGNATURE || (size_t)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS32) > img.size()) return 0;
        auto* nt = (const IMAGE_NT_HEADERS32*)(img.data() + dos->e_lfanew);
        if (nt->Signature != IMAGE_NT_SIGNATURE) return 0;
        auto* sec = IMAGE_FIRST_SECTION(nt);
        for (WORD i = 0; i < nt->FileHeader.NumberOfSections; i++) {
            if ((const uint8_t*)&sec[i + 1] > img.data() + img.size()) break;
            DWORD va = sec[i].VirtualAddress;
            DWORD vs = sec[i].Misc.VirtualSize ? sec[i].Misc.VirtualSize : sec[i].SizeOfRawData;
            if (rva >= va && rva < va + vs) {
                DWORD off = sec[i].PointerToRawData + (rva - va);
                return off < img.size() ? off : 0;
            }
        }
        return 0;
    };

    auto* dos = (const IMAGE_DOS_HEADER*)img.data();
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || (size_t)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS32) > img.size()) return 0;
    auto* nt = (const IMAGE_NT_HEADERS32*)(img.data() + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC) return 0;
    DWORD expRva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    DWORD expOff = rvaToOff(expRva);
    if (!expOff || expOff + sizeof(IMAGE_EXPORT_DIRECTORY) > img.size()) return 0;
    auto* exp = (const IMAGE_EXPORT_DIRECTORY*)(img.data() + expOff);
    DWORD namesOff = rvaToOff(exp->AddressOfNames);
    DWORD ordsOff  = rvaToOff(exp->AddressOfNameOrdinals);
    DWORD funcsOff = rvaToOff(exp->AddressOfFunctions);
    if (!namesOff || !ordsOff || !funcsOff) return 0;

    const DWORD* names = (const DWORD*)(img.data() + namesOff);
    const WORD*  ords  = (const WORD*)(img.data() + ordsOff);
    const DWORD* funcs = (const DWORD*)(img.data() + funcsOff);
    for (DWORD i = 0; i < exp->NumberOfNames; i++) {
        if ((const uint8_t*)&names[i + 1] > img.data() + img.size()) break;
        DWORD nOff = rvaToOff(names[i]);
        if (!nOff || nOff + 13 > img.size()) continue;
        if (strcmp((const char*)(img.data() + nOff), "LoadLibraryA") == 0) {
            WORD ord = ords[i];
            if (ord < exp->NumberOfFunctions && (const uint8_t*)&funcs[ord + 1] <= img.data() + img.size()) {
                g_Wow64LoadLibRva = funcs[ord];
                return g_Wow64LoadLibRva;
            }
        }
    }
    return 0;
}

static FARPROC ResolveRemoteWow64LoadLibraryA(HANDLE hProc) {
    DWORD rva = ResolveSysWow64LoadLibraryARva();
    if (!rva) return NULL;
    HMODULE mods[256];
    DWORD needed = 0;
    if (!EnumProcessModulesEx(hProc, mods, sizeof(mods), &needed, LIST_MODULES_32BIT)) return NULL;
    DWORD count = needed / sizeof(HMODULE);
    if (count > 256) count = 256;
    for (DWORD i = 0; i < count; i++) {
        char baseName[64] = { 0 };
        if (GetModuleBaseNameA(hProc, mods[i], baseName, sizeof(baseName)) > 0) {
            if (_stricmp(baseName, "kernel32.dll") == 0) {
                return (FARPROC)((ULONG_PTR)mods[i] + (ULONG_PTR)rva);
            }
        }
    }
    return NULL;
}

static BOOL InjectIntoPid(DWORD pid, const char* dllPath) {
    HANDLE h = OpenProcess(
        PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ |
        PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION,
        FALSE, pid);
    if (!h) return FALSE;

    BOOL isWow = FALSE;
    const char* targetDll = dllPath;
    FARPROC pLL = NULL;
    if (IsWow64Process(h, &isWow) && isWow) {
        if (g_AgentDll32Path[0] == 0) {
            CloseHandle(h);
            return FALSE;
        }
        targetDll = g_AgentDll32Path;
        pLL = ResolveRemoteWow64LoadLibraryA(h);
    } else {
        HMODULE k32 = GetModuleHandleA("kernel32.dll");
        pLL = k32 ? GetProcAddress(k32, "LoadLibraryA") : NULL;
    }
    if (!pLL) {
        CloseHandle(h);
        return FALSE;
    }

    BOOL ok = FALSE;
    SIZE_T n = strlen(targetDll) + 1;
    LPVOID rem = VirtualAllocEx(h, NULL, n, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (rem) {
        SIZE_T written = 0;
        if (WriteProcessMemory(h, rem, targetDll, n, &written) && written == n) {
            HANDLE t = CreateRemoteThread(
                h, NULL, 0,
                (LPTHREAD_START_ROUTINE)pLL, rem, 0, NULL);
            if (t) {
                DWORD waited = 0;
                while (waited < 5000 && g_KeepRunning) {
                    if (WaitForSingleObject(t, 100) == WAIT_OBJECT_0) break;
                    waited += 100;
                }
                DWORD code = 0;
                if (GetExitCodeThread(t, &code) && code != 0 && code != STILL_ACTIVE) {
                    ok = TRUE;
                }
                CloseHandle(t);
            }
        }
        VirtualFreeEx(h, rem, 0, MEM_RELEASE);
    }
    CloseHandle(h);
    return ok;
}

// --- Per-PID named pipe server for agent DLL events ---

static BOOL StartAgentPipeForPid(DWORD pid) {
    char name[64];
    snprintf(name, sizeof(name), "\\\\.\\pipe\\Nanga_Agent_%lu", (unsigned long)pid);

    // NULL DACL so the target process (any integrity level) can open it.
    SECURITY_DESCRIPTOR sd; SECURITY_ATTRIBUTES sa = {0};
    InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
    SetSecurityDescriptorDacl(&sd, TRUE, NULL, FALSE);
    sa.nLength = sizeof(sa); sa.lpSecurityDescriptor = &sd;

    HANDLE h = CreateNamedPipeA(
        name, PIPE_ACCESS_INBOUND,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
        1, 4096, 4096, 0, &sa);
    if (h == INVALID_HANDLE_VALUE) return FALSE;

    // Insert into map first so the address is stable (unordered_map does not
    // invalidate references on insertion), then pass that address to the thread.
    AgentSession& sess = g_AgentSessions[pid];
    sess.hPipe = h;
    sess.pid = pid;
    sess.hThread = NULL;
    sess.frameCount = 0;
    memset(sess.frameCounts, 0, sizeof(sess.frameCounts));
    InitializeCriticalSection(&sess.hostLock);
    sess.hostLockInit = TRUE;

    HANDLE t = CreateThread(NULL, 0, AgentReaderThread, &sess, 0, NULL);
    if (!t) {
        CloseHandle(h);
        DeleteCriticalSection(&sess.hostLock);
        g_AgentSessions.erase(pid);
        return FALSE;
    }
    sess.hThread = t;
    return TRUE;
}

// Best-effort: if a TLS_OUT payload starts with an HTTP method and we have
// no host on file for this stream yet, scrape `Host:` out of the request
// headers and record it.  Covers the small window where the request is
// emitted before our InitializeSecurityContextW hook fired (or HTTP/2 where
// SNI was set elsewhere).
static std::string SniffHttpHost(const BYTE* p, size_t n) {
    if (n < 16) return std::string();
    static const char* methods[] = { "GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "PATCH " };
    BOOL isHttp = FALSE;
    for (const char* m : methods) {
        size_t mlen = strlen(m);
        if (n >= mlen && memcmp(p, m, mlen) == 0) { isHttp = TRUE; break; }
    }
    if (!isHttp) return std::string();
    size_t scan = n < 4096 ? n : 4096;
    for (size_t i = 0; i + 8 < scan; i++) {
        if (p[i] == '\n' &&
            (p[i+1] == 'H' || p[i+1] == 'h') &&
            (p[i+2] == 'o' || p[i+2] == 'O') &&
            (p[i+3] == 's' || p[i+3] == 'S') &&
            (p[i+4] == 't' || p[i+4] == 'T') &&
            p[i+5] == ':') {
            size_t j = i + 6;
            while (j < scan && (p[j] == ' ' || p[j] == '\t')) j++;
            size_t start = j;
            while (j < scan && p[j] != '\r' && p[j] != '\n') j++;
            return std::string((const char*)p + start, j - start);
        }
    }
    return std::string();
}

// Emit one JSONL record for a single agent frame.  Holds g_JsonLock for the
// duration of the fprintf so output stays line-atomic relative to kernel
// syscall records being written by the main loop.
static void EmitAgentFrame(AgentSession* sess,
                           const AgentFrameHeader& hdr,
                           const std::vector<BYTE>& payload) {
    const char* event = AgentEventName(hdr.event);
    DWORD pid = sess->pid;

    // Look up image name (under g_JsonLock not strictly needed; g_procs is
    // updated from the main thread, but a brief inconsistency is harmless).
    std::string image;
    {
        auto it = g_procs.find(pid);
        image = (it != g_procs.end()) ? it->second.name : std::string("<unknown>");
    }

    // For TLS_HOST: stash the hostname in the per-session map BEFORE emitting,
    // so subsequent stream events on this stream_id pick it up.
    std::string hostFromMap;
    if (hdr.event == AGENT_EV_TLS_HOST) {
        std::string host((const char*)payload.data(), payload.size());
        EnterCriticalSection(&sess->hostLock);
        sess->streamHost[hdr.stream_id] = host;
        LeaveCriticalSection(&sess->hostLock);
        hostFromMap = host;
    } else if (AgentEventIsStream(hdr.event)) {
        EnterCriticalSection(&sess->hostLock);
        auto it = sess->streamHost.find(hdr.stream_id);
        if (it != sess->streamHost.end()) hostFromMap = it->second;
        LeaveCriticalSection(&sess->hostLock);

        // Fallback: scrape Host: header from outgoing HTTP if we still don't
        // know the host.  Works on outbound TLS plaintext as well as the
        // pre-encrypt buffers from WinHttp / WinInet — same HTTP request
        // bytes, just captured at a different layer.
        if (hostFromMap.empty() && AgentEventIsHttpOut(hdr.event)) {
            std::string h = SniffHttpHost(payload.data(), payload.size());
            if (!h.empty()) {
                EnterCriticalSection(&sess->hostLock);
                sess->streamHost[hdr.stream_id] = h;
                LeaveCriticalSection(&sess->hostLock);
                hostFromMap = h;
            }
        }
    }

    EnterCriticalSection(&g_JsonLock);
    if (!g_JsonFile) { LeaveCriticalSection(&g_JsonLock); return; }

    // Use FILETIME (100ns ticks since 1601) matching kernel KeQuerySystemTimePrecise
    // so AGENT events align chronologically with kernel/FS/registry/network events.
    FILETIME ft = {};
    GetSystemTimeAsFileTime(&ft);
    ULARGE_INTEGER uli = {};
    uli.LowPart = ft.dwLowDateTime;
    uli.HighPart = ft.dwHighDateTime;

    // Build single atomic JSONL line so both filtered and unfiltered raw logs stay identical.
    std::string line;
    line.reserve(256 + payload.size() * 2);
    char hdrBuf[512];
    snprintf(hdrBuf, sizeof(hdrBuf),
        "{\"timestamp\":%llu,\"pid\":%lu,\"image\":\"%s\","
        "\"category\":\"AGENT\",\"event\":\"%s\"",
        (unsigned long long)uli.QuadPart,
        (unsigned long)pid,
        EscapeJsonStr(image).c_str(),
        event);
    line += hdrBuf;

    // stream_id + seq (every stream-y event), plus host when known.
    if (AgentEventIsStream(hdr.event)) {
        char streamBuf[128];
        snprintf(streamBuf, sizeof(streamBuf), ",\"stream_id\":\"0x%016llx\",\"seq\":%llu",
                (unsigned long long)hdr.stream_id,
                (unsigned long long)hdr.seq);
        line += streamBuf;
        if (!hostFromMap.empty()) {
            line += ",\"host\":\"";
            line += EscapeJsonStr(hostFromMap);
            line += "\"";
        }
    }

    // Event-specific body — always populate "payload" consistently alongside
    // "data"/"host" so downstream analyzers and graphs see every agent payload.
    if (AgentEventHasHexBody(hdr.event)) {
        // Raw bytes, hex-encoded.  Lossless round-trip; client can decode
        // and reconstruct the full byte stream by sorting on (stream_id, seq).
        std::string hex;
        HexEncode(payload.data(), payload.size(), hex);
        char lenBuf[64];
        snprintf(lenBuf, sizeof(lenBuf), ",\"bytes_len\":%zu,\"data\":\"", payload.size());
        line += lenBuf;
        line += hex;
        line += "\",\"payload\":\"";
        line += EscapeJsonStr(hostFromMap);
        line += "\"";
    } else if (hdr.event == AGENT_EV_DLL_LOAD ||
               hdr.event == AGENT_EV_PROC_SPAWN ||
               hdr.event == AGENT_EV_DNS_QUERY) {
        // ASCII/UTF-8 string — pass through JSON escaping.
        std::string s((const char*)payload.data(), payload.size());
        std::string esc = EscapeJsonStr(s);
        line += ",\"data\":\"";
        line += esc;
        line += "\",\"payload\":\"";
        line += esc;
        line += "\"";
    } else if (hdr.event == AGENT_EV_TLS_HOST) {
        // Also emit "payload" alongside "host" for uniform indexing.
        line += ",\"payload\":\"";
        line += EscapeJsonStr(hostFromMap);
        line += "\"";
    } else {
        line += ",\"payload\":\"\"";
    }
    // AGENT_ONLINE: empty payload.
    line += "}\n";

    fwrite(line.data(), 1, line.size(), g_JsonFile);
    fflush(g_JsonFile);
    if (g_AllRawJsonFile) {
        fwrite(line.data(), 1, line.size(), g_AllRawJsonFile);
    }
    LeaveCriticalSection(&g_JsonLock);

    // Increment per-session frame counters (outside lock).
    sess->frameCount++;
    if (hdr.event < 16) sess->frameCounts[hdr.event]++;

    // Console log for stream events so the user sees real-time activity.
    // Must be OUTSIDE g_JsonLock — printf can block on stdout, and holding
    // the lock across a blocking console write would deadlock the main loop.
    if (AgentEventHasHexBody(hdr.event)) {
        printf("[agent] pid=%lu event=%s stream_id=0x%llx seq=%llu bytes=%zu\n",
               (unsigned long)pid, event,
               (unsigned long long)hdr.stream_id,
               (unsigned long long)hdr.seq,
               payload.size());
    } else if (hdr.event == AGENT_EV_TLS_HOST) {
        std::string h((const char*)payload.data(), payload.size());
        printf("[agent] pid=%lu event=TLS_HOST host=%s\n",
               (unsigned long)pid, h.c_str());
    } else {
        printf("[agent] pid=%lu event=%s\n", (unsigned long)pid, event);
    }
}

static DWORD WINAPI AgentReaderThread(LPVOID param) {
    AgentSession* sess = (AgentSession*)param;
    DWORD pid = sess->pid;
    HANDLE hPipe = sess->hPipe;

    // Wait for the agent DLL to connect.
    printf("[agent] pipe thread for pid=%lu: waiting for client connect...\n", (unsigned long)pid);
    if (!ConnectNamedPipe(hPipe, NULL) && GetLastError() != ERROR_PIPE_CONNECTED) {
        printf("[agent] pipe thread for pid=%lu: ConnectNamedPipe FAILED (err=%lu)\n",
               (unsigned long)pid, GetLastError());
        CloseHandle(hPipe);
        return 0;
    }
    printf("[agent] pipe thread for pid=%lu: client connected\n", (unsigned long)pid);

    DWORD frameCount = 0;
    BOOL firstFrame = TRUE;

    while (g_KeepRunning) {
        AgentFrameHeader hdr;
        if (!ReadExactFromPipe(hPipe, &hdr, sizeof(hdr))) break;
        if (hdr.magic != AGENT_MAGIC) {
            printf("[agent] pid=%lu: bad magic 0x%08x, closing stream\n",
                   (unsigned long)pid, hdr.magic);
            break;
        }
        if (hdr.payload_len > AGENT_MAX_PAYLOAD) {
            printf("[agent] pid=%lu: oversize payload %u, closing stream\n",
                   (unsigned long)pid, hdr.payload_len);
            break;
        }

        std::vector<BYTE> payload(hdr.payload_len);
        if (hdr.payload_len && !ReadExactFromPipe(hPipe, payload.data(), hdr.payload_len)) break;

        if (firstFrame) {
            printf("[agent] pid=%lu: first frame event=%s payload=%u bytes\n",
                   (unsigned long)pid, AgentEventName(hdr.event), hdr.payload_len);
            firstFrame = FALSE;
        }

        EmitAgentFrame(sess, hdr, payload);
        frameCount++;
    }

    printf("[agent] pipe thread for pid=%lu: exiting (%lu frames read)\n",
           (unsigned long)pid, (unsigned long)frameCount);
    DisconnectNamedPipe(hPipe);
    CloseHandle(hPipe);
    return 0;
}

// Global SSN Maps
ULONG g_Map_NtAllocVM = 0, g_Map_NtProtectVM = 0, g_Map_NtWriteVM = 0, g_Map_NtReadVM = 0;
ULONG g_Map_NtFreeVM = 0, g_Map_NtQueryVM = 0, g_Map_NtQueueApc = 0, g_Map_NtSetCtx = 0;
ULONG g_Map_NtGetCtx = 0, g_Map_NtLoadDrv = 0, g_Map_NtDupObj = 0, g_Map_NtSuspend = 0;
ULONG g_Map_NtResume = 0, g_Map_NtAlertResume = 0, g_Map_NtQuerySys = 0, g_Map_NtMapView = 0;
ULONG g_Map_NtUnmapView = 0, g_Map_NtOpenProcess = 0, g_Map_NtTerminateProcess = 0;
ULONG g_Map_NtTerminateThread = 0, g_Map_NtOpenProcessToken = 0, g_Map_NtOpenProcessTokenEx = 0;
ULONG g_Map_NtOpenThreadToken = 0, g_Map_NtOpenThreadTokenEx = 0, g_Map_NtSetInfoProcess = 0;
ULONG g_Map_NtQueryInfoProcess = 0, g_Map_NtSetInfoThread = 0, g_Map_NtQueryInfoThread = 0;
ULONG g_Map_NtClose = 0, g_Map_NtDelayExecution = 0, g_Map_NtCreateThreadEx = 0;
ULONG g_Map_NtCreateSection = 0, g_Map_NtOpenSection = 0, g_Map_NtCreateProcessEx = 0;
ULONG g_Map_NtCreateUserProcess = 0;
ULONG g_Map_NtAddAtom = 0, g_Map_NtQueryInfoAtom = 0, g_Map_NtOpenThread = 0;
// Token / privilege
ULONG g_Map_NtAdjustPrivToken = 0, g_Map_NtImpersonateAnonToken = 0;
ULONG g_Map_NtFilterToken = 0, g_Map_NtSetInfoToken = 0;
// ALPC / LPC / pipe
ULONG g_Map_NtAlpcConnect = 0, g_Map_NtSecureConnect = 0, g_Map_NtAlpcSendRecv = 0;
ULONG g_Map_NtCreateNamedPipe = 0, g_Map_NtCreateWaitPort = 0, g_Map_NtReplyWaitRecvPort = 0;
// System / debug / hard error / symlink / job / txn
ULONG g_Map_NtSetSysInfo = 0, g_Map_NtSysDebugCtl = 0, g_Map_NtRaiseHardErr = 0;
ULONG g_Map_NtCreateSymLink = 0, g_Map_NtAssignJob = 0, g_Map_NtCreateTxn = 0;
// Driver-audit round: file / registry / event / directory syscalls
ULONG g_Map_NtOpenFile = 0, g_Map_NtCreateFile = 0, g_Map_NtReadFile = 0, g_Map_NtWriteFile = 0;
ULONG g_Map_NtDevIoCtlFile = 0, g_Map_NtFsCtlFile = 0;
ULONG g_Map_NtQueryInfoFile = 0, g_Map_NtSetInfoFile = 0;
ULONG g_Map_NtOpenKey = 0, g_Map_NtCreateKey = 0;
ULONG g_Map_NtQueryValueKey = 0, g_Map_NtSetValueKey = 0;
ULONG g_Map_NtDeleteValueKey = 0, g_Map_NtDeleteKey = 0;
ULONG g_Map_NtUnloadDrv = 0, g_Map_NtCreateEvent = 0, g_Map_NtOpenEvent = 0, g_Map_NtSetEvent = 0;
ULONG g_Map_NtOpenDirObj = 0;

BOOL WINAPI CtrlHandler(DWORD fdwCtrlType) {
    if (fdwCtrlType == CTRL_C_EVENT || fdwCtrlType == CTRL_CLOSE_EVENT) {
        g_KeepRunning = FALSE;
        g_EtwRunning = FALSE;
        // Use WriteConsoleA instead of printf — printf acquires the stdio
        // lock, which can deadlock if the main thread was mid-printf when
        // the console control thread fired.  WriteConsoleA goes directly to
        // the console driver and is safe to call from any thread.
        DWORD written = 0;
        const char* msg = "\n[!] Stopping capture...\n";
        WriteConsoleA(GetStdHandle(STD_OUTPUT_HANDLE), msg, (DWORD)strlen(msg), &written, NULL);
        // Do NOT zero g_LogBuf->PidCount from this handler — it races the
        // kernel's Interlocked* ops on the same field in AddTrackedPid /
        // RemoveTrackedPid.  The main loop already polls g_KeepRunning and
        // will exit on its own.
        return TRUE;
    }
    return FALSE;
}

// ===================================================================
// SYSTEM elevation for ETW-TI (requires SYSTEM to consume TI provider)
// ===================================================================

static BOOL IsRunningAsSystem() {
    BOOL isSystem = FALSE;
    SID_IDENTIFIER_AUTHORITY ntAuth = SECURITY_NT_AUTHORITY;
    PSID pSystemSid = NULL;
    if (AllocateAndInitializeSid(&ntAuth, 1, SECURITY_LOCAL_SYSTEM_RID,
                                  0, 0, 0, 0, 0, 0, 0, &pSystemSid)) {
        CheckTokenMembership(NULL, pSystemSid, &isSystem);
        FreeSid(pSystemSid);
    }
    return isSystem;
}

static BOOL EnablePrivilege(LPCSTR privilege) {
    HANDLE hToken;
    if (!OpenProcessToken(GetCurrentProcess(),
                          TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hToken))
        return FALSE;
    TOKEN_PRIVILEGES tp = {};
    if (!LookupPrivilegeValueA(NULL, privilege, &tp.Privileges[0].Luid)) {
        CloseHandle(hToken);
        return FALSE;
    }
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    BOOL ok = AdjustTokenPrivileges(hToken, FALSE, &tp, 0, NULL, NULL);
    CloseHandle(hToken);
    return ok && GetLastError() == ERROR_SUCCESS;
}

// Re-launch reader.exe as SYSTEM using a token from the System process (PID 4).
// On success, waits for the SYSTEM copy to finish, then exits this instance.
// The --etw-ti-system marker flag prevents re-elevation loops.
static void ElevateToSystem(int argc, char* argv[]) {
    if (!EnablePrivilege("SeDebugPrivilege")) {
        printf("[!] ETW-TI: Cannot enable SeDebugPrivilege (error %lu)\n", GetLastError());
        return;
    }

    // Open the System process (PID 4) and get its token
    HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, 4);
    if (!hProc) {
        printf("[!] ETW-TI: Cannot open System process (error %lu)\n", GetLastError());
        return;
    }
    HANDLE hToken;
    if (!OpenProcessToken(hProc, TOKEN_DUPLICATE | TOKEN_QUERY, &hToken)) {
        printf("[!] ETW-TI: Cannot open System token (error %lu)\n", GetLastError());
        CloseHandle(hProc);
        return;
    }
    CloseHandle(hProc);

    // Duplicate to a primary token
    HANDLE hDupToken = NULL;
    if (!DuplicateTokenEx(hToken, TOKEN_ALL_ACCESS, NULL,
                          SecurityDelegation, TokenPrimary, &hDupToken)) {
        printf("[!] ETW-TI: DuplicateTokenEx failed (error %lu)\n", GetLastError());
        CloseHandle(hToken);
        return;
    }
    CloseHandle(hToken);

    // Build command line: original exe + original args + --etw-ti-system marker
    char exePath[MAX_PATH];
    GetModuleFileNameA(NULL, exePath, MAX_PATH);
    std::string cmdLine = std::string("\"") + exePath + "\"";
    for (int i = 1; i < argc; i++) {
        cmdLine += " ";
        if (strchr(argv[i], ' ')) cmdLine += std::string("\"") + argv[i] + "\"";
        else cmdLine += argv[i];
    }
    cmdLine += " --etw-ti-system";

    // Convert to wide strings for CreateProcessWithTokenW
    int wLen = MultiByteToWideChar(CP_UTF8, 0, cmdLine.c_str(), -1, NULL, 0);
    std::vector<WCHAR> wCmdLine(wLen);
    MultiByteToWideChar(CP_UTF8, 0, cmdLine.c_str(), -1, wCmdLine.data(), wLen);
    WCHAR wExePath[MAX_PATH];
    MultiByteToWideChar(CP_UTF8, 0, exePath, -1, wExePath, MAX_PATH);

    STARTUPINFOW si = { sizeof(si) };
    PROCESS_INFORMATION pi = {};
    if (!CreateProcessWithTokenW(hDupToken, LOGON_WITH_PROFILE,
            wExePath, wCmdLine.data(), CREATE_NEW_CONSOLE,
            NULL, NULL, &si, &pi)) {
        printf("[!] ETW-TI: CreateProcessWithTokenW failed (error %lu)\n", GetLastError());
        CloseHandle(hDupToken);
        return;
    }
    CloseHandle(hDupToken);
    printf("[+] ETW-TI: Relaunched as SYSTEM (PID %lu). This instance exiting.\n", pi.dwProcessId);

    // Wait for the SYSTEM copy to finish so the console stays open
    WaitForSingleObject(pi.hProcess, INFINITE);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    ExitProcess(0);
}

// ===================================================================
// ETW-TI trace session management and event processing
// ===================================================================

static BOOL IsTrackedPidEtw(DWORD pid) {
    if (!g_LogBuf) return FALSE;
    LONG count = g_LogBuf->PidCount;
    if (count <= 0) return FALSE;
    for (LONG i = 0; i < count && i < MAX_TRACKED_PIDS; i++) {
        if (g_LogBuf->TrackedPids[i] == pid) return TRUE;
    }
    return FALSE;
}

static ULONG EtwTiEventTypeToSSN(PEVENT_RECORD ev) {
    USHORT evtId = ev->EventHeader.EventDescriptor.Id;
    switch (evtId) {
        case 1:  return 0xE01;  // ProcessCreate
        case 2:  return 0xE02;  // ProcessTerminate
        case 3:  return 0xE03;  // ThreadCreate
        case 4:  return 0xE04;  // ThreadTerminate
        case 5:  return 0xE05;  // ImageLoad
        case 6:  return 0xE06;  // ImageUnload
        case 7:  return 0xE07;  // VirtualAlloc
        case 8:  return 0xE08;  // VirtualProtect
        case 9:  return 0xE09;  // WriteVm
        case 10: return 0xE0A;  // MapView
        case 11: return 0xE0B;  // HandleCreate
        case 12: return 0xE0C;  // HandleDuplicate
        case 13: return 0xE0D;  // HandleGrantAccess
        case 14: return 0xE0E;  // SetContextThread
        case 15: return 0xE0F;  // Alpc
        default: return 0;
    }
}

// Try to extract a named property from an ETW event using TdhGetEventInformation.
// Returns TRUE if the property was found and extracted.
static BOOL GetEtwProperty(PEVENT_RECORD ev, PTRACE_EVENT_INFO pInfo,
                            USHORT propIndex, ULONG64& outVal, std::string& outStr) {
    EVENT_PROPERTY_INFO& prop = pInfo->EventPropertyInfoArray[propIndex];
    PROPERTY_DATA_DESCRIPTOR desc = {};
    desc.PropertyName = (ULONGLONG)((BYTE*)pInfo + prop.NameOffset);
    desc.ArrayIndex = ULONG_MAX;

    ULONG propSize = 0;
    ULONG err = TdhGetPropertySize(ev, 0, NULL, 1, &desc, &propSize);
    if (err != ERROR_SUCCESS || propSize == 0 || propSize > 4096) return FALSE;

    std::vector<BYTE> buf(propSize);
    err = TdhGetProperty(ev, 0, NULL, 1, &desc, propSize, buf.data());
    if (err != ERROR_SUCCESS) return FALSE;

    // Determine type from the property info
    if (prop.Flags & PropertyStruct) return FALSE;  // skip structs

    USHORT inType = prop.nonStructType.InType;
    if (inType == TDH_INTYPE_UNICODESTRING || inType == TDH_INTYPE_ANSISTRING) {
        // String property
        if (inType == TDH_INTYPE_UNICODESTRING && propSize >= 2) {
            WCHAR* ws = (WCHAR*)buf.data();
            // Find null terminator
            size_t wLen = propSize / 2;
            for (size_t i = 0; i < wLen; i++) { if (ws[i] == 0) { wLen = i; break; } }
            if (wLen > 0) {
                int mLen = WideCharToMultiByte(CP_UTF8, 0, ws, (int)wLen, NULL, 0, NULL, NULL);
                if (mLen > 0) {
                    outStr.resize(mLen);
                    WideCharToMultiByte(CP_UTF8, 0, ws, (int)wLen, &outStr[0], mLen, NULL, NULL);
                }
            }
        } else if (inType == TDH_INTYPE_ANSISTRING && propSize >= 1) {
            outStr.assign((char*)buf.data(), strnlen((char*)buf.data(), propSize));
        }
        outVal = 0;
        return TRUE;
    }

    // Numeric types
    outStr.clear();
    switch (propSize) {
        case 1: outVal = buf[0]; break;
        case 2: outVal = *(USHORT*)buf.data(); break;
        case 4: outVal = *(ULONG*)buf.data(); break;
        case 8: outVal = *(ULONG64*)buf.data(); break;
        default: return FALSE;
    }
    return TRUE;
}

// Build params JSON for ETW-TI events.
static std::string BuildEtwTiParamsJson(ULONG ssn, DWORD srcPid, DWORD targetPid,
    ULONG64 p1, ULONG64 p2, ULONG64 p3, ULONG64 p4,
    const std::string& payload) {
    std::string out = "{";
    bool first = true;
    auto append = [&](const char* k, const std::string& v) {
        if (!first) out += ',';
        out += "\""; out += k; out += "\":\""; out += EscapeJsonStr(v); out += "\"";
        first = false;
    };
    auto appendHex = [&](const char* k, ULONG64 v) {
        char b[32]; snprintf(b, sizeof(b), "0x%llX", (unsigned long long)v);
        append(k, b);
    };
    auto appendDec = [&](const char* k, ULONG64 v) {
        char b[32]; snprintf(b, sizeof(b), "%llu", (unsigned long long)v);
        append(k, b);
    };

    switch (ssn) {
        case 0xE01: // ProcessCreate
            appendDec("NewPid", p1);
            appendDec("ParentPid", p2);
            if (!payload.empty()) append("ImagePath", payload);
            break;
        case 0xE02: // ProcessTerminate
            appendDec("Pid", p1);
            append("ExitStatus", DecodeNtStatus(p2));
            break;
        case 0xE03: // ThreadCreate
            appendDec("ProcessId", p1);
            appendDec("ThreadId", p2);
            if (p3) appendHex("StartAddress", p3);
            break;
        case 0xE04: // ThreadTerminate
            appendDec("ProcessId", p1);
            appendDec("ThreadId", p2);
            break;
        case 0xE05: // ImageLoad
        case 0xE06: // ImageUnload
            appendHex("ImageBase", p1);
            appendHex("ImageSize", p2);
            if (!payload.empty()) append("ImagePath", payload);
            break;
        case 0xE07: // VirtualAlloc
            appendHex("BaseAddress", p1);
            appendHex("RegionSize", p2);
            append("Protect", FlagsToString(p3, kPageProtect));
            append("AllocationType", FlagsToString(p4, kAllocType));
            break;
        case 0xE08: // VirtualProtect
            appendHex("BaseAddress", p1);
            appendHex("RegionSize", p2);
            append("NewProtect", FlagsToString(p3, kPageProtect));
            break;
        case 0xE09: // WriteVm
            appendHex("BaseAddress", p1);
            appendHex("NumberOfBytes", p2);
            break;
        case 0xE0A: // MapView
            appendHex("BaseAddress", p1);
            appendHex("ViewSize", p2);
            if (!payload.empty()) append("SectionPath", payload);
            break;
        case 0xE0B: // HandleCreate
            appendHex("HandleValue", p1);
            append("DesiredAccess", FlagsToString(p2, kGenericAccess));
            if (!payload.empty()) append("ObjectType", payload);
            break;
        case 0xE0C: // HandleDuplicate
            appendHex("SourceHandle", p1);
            appendHex("NewHandle", p2);
            append("DesiredAccess", FlagsToString(p3, kGenericAccess));
            break;
        case 0xE0D: // HandleGrantAccess
            appendHex("HandleValue", p1);
            append("GrantedAccess", FlagsToString(p2, kGenericAccess));
            break;
        case 0xE0E: // SetContextThread
            appendDec("ProcessId", p1);
            appendDec("ThreadId", p2);
            break;
        case 0xE0F: // Alpc
            if (!payload.empty()) append("PortName", payload);
            break;
        default:
            if (p1) appendHex("p1", p1);
            if (p2) appendHex("p2", p2);
            if (p3) appendHex("p3", p3);
            if (p4) appendHex("p4", p4);
            break;
    }
    out += '}';
    return out;
}

// Main ETW-TI event callback — called by ProcessTrace on each event.
static VOID WINAPI EtwTiEventCallback(PEVENT_RECORD ev) {
    InterlockedIncrement(&g_EtwEventCount);
    if (!g_EtwRunning || !g_JsonFile) return;

    ULONG ssn = EtwTiEventTypeToSSN(ev);
    if (ssn == 0) return;  // Unknown event type

    DWORD srcPid = (DWORD)ev->EventHeader.ProcessId;
    DWORD srcTid = (DWORD)ev->EventHeader.ThreadId;

    // PID filtering: source PID must be tracked, OR for cross-process events,
    // the target PID must be tracked.
    BOOL srcTracked = IsTrackedPidEtw(srcPid);

    // For events that target another process (VM ops, handle ops, remote threads),
    // also check the target PID. We'll extract the target PID from event data.
    // For local-only events (process, thread, image), require source PID to be tracked.
    // ProcessCreate (0xE01) is also accepted if the parent PID is tracked (child of
    // our target). Since parentPid is only available after property extraction, we
    // defer local-event filtering until after parsing event properties.
    // For cross-process events (VM, handle), we'll check target PID after extraction.

    // --- Extract event properties ---
    // Try TdhGetEventInformation for structured property access.
    // Fall back to raw UserData parsing for events without manifests.
    PTRACE_EVENT_INFO pInfo = NULL;
    ULONG infoSize = 0;
    ULONG err = TdhGetEventInformation(ev, 0, NULL, pInfo, &infoSize);
    if (err == ERROR_INSUFFICIENT_BUFFER && infoSize > 0) {
        pInfo = (PTRACE_EVENT_INFO)malloc(infoSize);
        if (pInfo) err = TdhGetEventInformation(ev, 0, NULL, pInfo, &infoSize);
    }

    // Key fields to extract
    DWORD targetPid = 0;
    ULONG64 p1 = 0, p2 = 0, p3 = 0, p4 = 0;
    std::string payload;  // For image paths, object types, etc.
    DWORD parentPid = 0;

    if (pInfo && err == ERROR_SUCCESS) {
        // Structured property extraction via TdhGetEventInformation
        USHORT propCount = (USHORT)pInfo->TopLevelPropertyCount;
        for (USHORT i = 0; i < propCount; i++) {
            ULONG64 val = 0;
            std::string str;
            if (!GetEtwProperty(ev, pInfo, i, val, str)) continue;

            // Get property name for mapping
            PWSTR pName = (PWSTR)((BYTE*)pInfo + pInfo->EventPropertyInfoArray[i].NameOffset);
            char nameBuf[64] = {};
            wcstombs(nameBuf, pName, sizeof(nameBuf) - 1);

            // Map known property names to our p1-p4 fields based on event type
            if (_stricmp(nameBuf, "ProcessId") == 0 || _stricmp(nameBuf, "CreatedProcessId") == 0) {
                p1 = val;
                if (ssn >= 0xE07 && ssn <= 0xE0E) targetPid = (DWORD)val;
            } else if (_stricmp(nameBuf, "ParentProcessId") == 0) {
                p2 = val; parentPid = (DWORD)val;
            } else if (_stricmp(nameBuf, "ThreadId") == 0 || _stricmp(nameBuf, "NewThreadId") == 0) {
                p2 = val;
            } else if (_stricmp(nameBuf, "StartAddress") == 0 || _stricmp(nameBuf, "StartRoutine") == 0) {
                p3 = val;
            } else if (_stricmp(nameBuf, "ImageBase") == 0 || _stricmp(nameBuf, "BaseAddress") == 0) {
                p1 = val;
            } else if (_stricmp(nameBuf, "ImageSize") == 0 || _stricmp(nameBuf, "RegionSize") == 0
                       || _stricmp(nameBuf, "ViewSize") == 0 || _stricmp(nameBuf, "NumberOfBytes") == 0
                       || _stricmp(nameBuf, "NumberOfBytesWritten") == 0) {
                p2 = val;
            } else if (_stricmp(nameBuf, "Protect") == 0 || _stricmp(nameBuf, "NewProtect") == 0) {
                p3 = val;
            } else if (_stricmp(nameBuf, "AllocationType") == 0) {
                p4 = val;
            } else if (_stricmp(nameBuf, "HandleValue") == 0 || _stricmp(nameBuf, "SourceHandle") == 0) {
                p1 = val;
            } else if (_stricmp(nameBuf, "NewHandle") == 0 || _stricmp(nameBuf, "TargetHandle") == 0) {
                p2 = val;
            } else if (_stricmp(nameBuf, "DesiredAccess") == 0 || _stricmp(nameBuf, "GrantedAccess") == 0) {
                p3 = val;
            } else if (_stricmp(nameBuf, "ExitStatus") == 0) {
                p2 = val;
            } else if (_stricmp(nameBuf, "ImagePath") == 0 || _stricmp(nameBuf, "FileName") == 0
                       || _stricmp(nameBuf, "SectionPath") == 0 || _stricmp(nameBuf, "CommandLine") == 0
                       || _stricmp(nameBuf, "ObjectName") == 0 || _stricmp(nameBuf, "ObjectType") == 0) {
                payload = str;
            } else if (_stricmp(nameBuf, "TargetProcessId") == 0) {
                targetPid = (DWORD)val;
            }
        }
    } else {
        // Fallback: parse raw UserData based on known offsets.
        // ETW-TI events typically have the first DWORD as ProcessId.
        BYTE* data = (BYTE*)ev->UserData;
        USHORT dataLen = ev->UserDataLength;
        if (data && dataLen >= 4) {
            DWORD pid = *(DWORD*)data;
            if (srcPid == 0) srcPid = pid;  // Use header PID as fallback
            if (p1 == 0) p1 = pid;
            if (dataLen >= 8) p2 = *(DWORD*)(data + 4);
            if (dataLen >= 12) p3 = *(DWORD*)(data + 8);
            if (dataLen >= 16) p4 = *(DWORD*)(data + 12);
        }
    }
    if (pInfo) { free(pInfo); pInfo = NULL; }

    // PID filtering (deferred until after property extraction so we can check parentPid).
    // Local events: accept if source PID is tracked, or (for ProcessCreate) if parent is tracked.
    // Cross-process events: accept if source OR target PID is tracked.
    if (ssn <= 0xE06) {
        if (!srcTracked) {
            // ProcessCreate: also accept if the parent PID is one we're tracking
            if (ssn == 0xE01 && parentPid && IsTrackedPidEtw(parentPid)) {
                // keep — child of a tracked process
            } else {
                return;
            }
        }
    } else if (ssn >= 0xE07 && ssn <= 0xE0E) {
        if (!srcTracked && !IsTrackedPidEtw(targetPid)) {
            return;
        }
    }

    // --- Build and output the event ---
    EnterCriticalSection(&g_JsonLock);

    // Update process table
    if (srcPid) UpsertProc(srcPid, nullptr, parentPid);
    if (targetPid) UpsertProc(targetPid, nullptr, 0);
    if (ssn == 0xE01 && p1) UpsertProc((DWORD)p1, nullptr, srcPid);  // ProcessCreate: child PID

    const char* eventName = EtwTiEventName(ssn);
    std::string callerLabel = PidLabel(srcPid);
    std::string targetLabel = targetPid ? PidLabel(targetPid) : "";

    // Console output
    if (g_Verbose) {
        printf("[ETW-TI]  %s | TID:%lu | %s", callerLabel.c_str(), srcTid, eventName);
        if (targetPid && targetPid != srcPid) printf(" -> %s", targetLabel.c_str());
        printf("\n");
        // Print key details
        switch (ssn) {
            case 0xE01: printf("  └─ new PID=%llu, parent PID=%llu\n", (unsigned long long)p1, (unsigned long long)p2); break;
            case 0xE05: case 0xE06: printf("  └─ base=0x%llX size=0x%llX\n", (unsigned long long)p1, (unsigned long long)p2); break;
            case 0xE07: printf("  └─ base=0x%llX size=0x%llX protect=%s\n", (unsigned long long)p1, (unsigned long long)p2, FlagsToString(p3, kPageProtect).c_str()); break;
            case 0xE09: printf("  └─ base=0x%llX bytes=%llu\n", (unsigned long long)p1, (unsigned long long)p2); break;
        }
        printf("\n");
    }

    // JSONL output
    if (g_JsonFile) {
        std::string image, parentName, targetImage;
        {
            auto it = g_procs.find(srcPid);
            if (it != g_procs.end()) image = it->second.name;
            if (image.empty()) image = FetchImageFromOs(srcPid);
            if (image.empty()) image = "<unknown>";
        }
        if (parentPid) {
            auto pit = g_procs.find(parentPid);
            if (pit != g_procs.end()) parentName = pit->second.name;
            else parentName = FetchImageFromOs(parentPid);
            if (parentName.empty() && parentPid) parentName = "<unknown>";
        }
        if (targetPid) {
            auto tit = g_procs.find(targetPid);
            if (tit != g_procs.end()) targetImage = tit->second.name;
            else targetImage = FetchImageFromOs(targetPid);
            if (targetImage.empty() && targetPid) targetImage = "<unknown>";
        }

        const char* scope = (targetPid && targetPid != srcPid) ? "remote" : "local";
        std::string paramsJson = BuildEtwTiParamsJson(ssn, srcPid, targetPid, p1, p2, p3, p4, payload);
        char escapedPayload[MAX_PAYLOAD * 2] = {};
        EscapeJsonString((const UCHAR*)payload.c_str(), escapedPayload);

        fprintf(g_JsonFile,
            "{\"timestamp\":%I64d,\"pid\":%lu,\"image\":\"%s\",\"ppid\":%lu,\"parent_image\":\"%s\","
            "\"tid\":%lu,\"target_pid\":%lu,\"target_image\":\"%s\","
            "\"category\":\"etw-ti\",\"event\":\"%s\",\"ssn\":%lu,\"scope\":\"%s\","
            "\"params\":%s,\"returns\":{},"
            "\"payload\":\"%s\"}\n",
            ev->EventHeader.TimeStamp.QuadPart, srcPid, EscapeJsonStr(image).c_str(),
            parentPid, parentName.c_str(),
            srcTid, targetPid, targetImage.c_str(),
            eventName, ssn, scope,
            paramsJson.c_str(), escapedPayload);
        fflush(g_JsonFile);
        if (g_AllRawJsonFile) {
            fprintf(g_AllRawJsonFile,
                "{\"timestamp\":%I64d,\"pid\":%lu,\"image\":\"%s\",\"ppid\":%lu,\"parent_image\":\"%s\","
                "\"tid\":%lu,\"target_pid\":%lu,\"target_image\":\"%s\","
                "\"category\":\"etw-ti\",\"event\":\"%s\",\"ssn\":%lu,\"scope\":\"%s\","
                "\"params\":%s,\"returns\":{},"
                "\"payload\":\"%s\"}\n",
                ev->EventHeader.TimeStamp.QuadPart, srcPid, EscapeJsonStr(image).c_str(),
                parentPid, parentName.c_str(),
                srcTid, targetPid, targetImage.c_str(),
                eventName, ssn, scope,
                paramsJson.c_str(), escapedPayload);
        }
    }

    LeaveCriticalSection(&g_JsonLock);
}

// Background thread that runs ProcessTrace (blocking).
static DWORD WINAPI EtwTiTraceThreadProc(LPVOID param) {
    ULONG err = ProcessTrace(&g_EtwTraceHandle, 1, NULL, NULL);
    printf("[*] ETW-TI: ProcessTrace exited (status %lu)\n", err);
    return err;
}

// Start ETW-TI trace session. Returns TRUE on success.
static BOOL StartEtwTiTrace() {
    ULONG propsSize = sizeof(EVENT_TRACE_PROPERTIES) + (MAX_PATH + 1) * sizeof(WCHAR);
    EVENT_TRACE_PROPERTIES* pProps = (EVENT_TRACE_PROPERTIES*)malloc(propsSize);
    if (!pProps) return FALSE;
    ZeroMemory(pProps, propsSize);
    pProps->Wnode.BufferSize = propsSize;
    pProps->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    pProps->Wnode.ClientContext = 1;  // QPC timestamps
    pProps->LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    pProps->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
    pProps->MinimumBuffers = 2;
    pProps->MaximumBuffers = 8;
    pProps->BufferSize = 64;  // 64KB per buffer

    // Try to start the trace session; if it already exists, stop it first.
    ULONG err = StartTrace(&g_EtwSessionHandle, L"NangaEtwTi", pProps);
    if (err == ERROR_ALREADY_EXISTS) {
        ControlTrace(0, L"NangaEtwTi", pProps, EVENT_TRACE_CONTROL_STOP);
        err = StartTrace(&g_EtwSessionHandle, L"NangaEtwTi", pProps);
    }
    if (err != ERROR_SUCCESS) {
        printf("[!] ETW-TI: StartTrace failed (error %lu). Provider may not be available.\n", err);
        free(pProps);
        g_EtwSessionHandle = 0;
        return FALSE;
    }

    // Enable the TI provider with all keywords and verbose level.
    // MatchAnyKeyword=0xFFFFFFFF: deliver events matching ANY keyword (OR filter).
    // MatchAllKeyword=0: no AND filtering — any event the provider fires is delivered.
    ENABLE_TRACE_PARAMETERS etp = {};
    etp.Version = ENABLE_TRACE_PARAMETERS_VERSION_2;
    etp.EnableProperty = EVENT_ENABLE_PROPERTY_SID | EVENT_ENABLE_PROPERTY_TS_ID;
    err = EnableTraceEx2(g_EtwSessionHandle, &g_EtwTiGuid,
                          EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                          TRACE_LEVEL_VERBOSE,
                          0xFFFFFFFF, 0,  // match any keyword, no AND filter
                          0, &etp);
    if (err != ERROR_SUCCESS) {
        printf("[!] ETW-TI: EnableTraceEx2 failed (error %lu). Requires SYSTEM privileges.\n", err);
        ControlTrace(g_EtwSessionHandle, L"NangaEtwTi", pProps, EVENT_TRACE_CONTROL_STOP);
        g_EtwSessionHandle = 0;
        free(pProps);
        return FALSE;
    }

    // Open the real-time trace for consumption.
    EVENT_TRACE_LOGFILE logFile = {};
    logFile.LoggerName = const_cast<LPWSTR>(L"NangaEtwTi");
    logFile.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    logFile.EventRecordCallback = EtwTiEventCallback;
    logFile.ProcessTraceMode = PROCESS_TRACE_MODE_EVENT_RECORD | PROCESS_TRACE_MODE_REAL_TIME;
    g_EtwTraceHandle = OpenTrace(&logFile);
    if (g_EtwTraceHandle == INVALID_PROCESSTRACE_HANDLE) {
        printf("[!] ETW-TI: OpenTrace failed (error %lu)\n", GetLastError());
        ControlTrace(g_EtwSessionHandle, L"NangaEtwTi", pProps, EVENT_TRACE_CONTROL_STOP);
        g_EtwSessionHandle = 0;
        g_EtwTraceHandle = 0;
        free(pProps);
        return FALSE;
    }

    // Launch background thread for ProcessTrace.
    g_EtwRunning = TRUE;
    g_EtwThread = CreateThread(NULL, 0, EtwTiTraceThreadProc, NULL, 0, NULL);
    if (!g_EtwThread) {
        printf("[!] ETW-TI: CreateThread failed (error %lu)\n", GetLastError());
        CloseTrace(g_EtwTraceHandle);
        ControlTrace(g_EtwSessionHandle, L"NangaEtwTi", pProps, EVENT_TRACE_CONTROL_STOP);
        g_EtwSessionHandle = 0;
        g_EtwTraceHandle = 0;
        free(pProps);
        return FALSE;
    }

    printf("[+] ETW-TI: Trace session started. Threat Intelligence events will be captured.\n");
    free(pProps);
    return TRUE;
}

// Stop ETW-TI trace session and wait for the background thread.
static void StopEtwTiTrace() {
    if (!g_EtwRunning && !g_EtwSessionHandle) return;
    g_EtwRunning = FALSE;

    // Close the trace handle to unblock ProcessTrace.
    if (g_EtwTraceHandle && g_EtwTraceHandle != INVALID_PROCESSTRACE_HANDLE) {
        CloseTrace(g_EtwTraceHandle);
        g_EtwTraceHandle = 0;
    }

    // Stop the trace session.
    if (g_EtwSessionHandle) {
        EVENT_TRACE_PROPERTIES props = {};
        props.Wnode.BufferSize = sizeof(props);
        props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        ControlTrace(g_EtwSessionHandle, L"NangaEtwTi", &props, EVENT_TRACE_CONTROL_STOP);
        g_EtwSessionHandle = 0;
    }

    // Wait for the background thread to finish.
    if (g_EtwThread) {
        WaitForSingleObject(g_EtwThread, 5000);
        CloseHandle(g_EtwThread);
        g_EtwThread = NULL;
    }
    printf("[*] ETW-TI: Trace session stopped. Events received: %ld\n", g_EtwEventCount);
}

ULONG GetUserModeSSN(const char* funcName) {
    HMODULE hNtdll = GetModuleHandleA("ntdll.dll");
    if (!hNtdll) return 0;
    FARPROC addr = GetProcAddress(hNtdll, funcName);
    if (addr) {
        unsigned char* p = (unsigned char*)addr;
        if (p[0] == 0x4C && p[1] == 0x8B && p[2] == 0xD1 && p[3] == 0xB8) return *(ULONG*)(p + 4);
    }
    return 0;
}

void InitializeSSNMap() {
    g_Map_NtAllocVM = GetUserModeSSN("NtAllocateVirtualMemory"); g_Map_NtProtectVM = GetUserModeSSN("NtProtectVirtualMemory");
    g_Map_NtWriteVM = GetUserModeSSN("NtWriteVirtualMemory"); g_Map_NtReadVM = GetUserModeSSN("NtReadVirtualMemory");
    g_Map_NtFreeVM = GetUserModeSSN("NtFreeVirtualMemory"); g_Map_NtQueryVM = GetUserModeSSN("NtQueryVirtualMemory");
    g_Map_NtQueueApc = GetUserModeSSN("NtQueueApcThread"); g_Map_NtSetCtx = GetUserModeSSN("NtSetContextThread");
    g_Map_NtGetCtx = GetUserModeSSN("NtGetContextThread"); g_Map_NtLoadDrv = GetUserModeSSN("NtLoadDriver");
    g_Map_NtDupObj = GetUserModeSSN("NtDuplicateObject"); g_Map_NtSuspend = GetUserModeSSN("NtSuspendThread");
    g_Map_NtResume = GetUserModeSSN("NtResumeThread"); g_Map_NtAlertResume = GetUserModeSSN("NtAlertResumeThread");
    g_Map_NtQuerySys = GetUserModeSSN("NtQuerySystemInformation"); g_Map_NtMapView = GetUserModeSSN("NtMapViewOfSection");
    g_Map_NtUnmapView = GetUserModeSSN("NtUnmapViewOfSection"); g_Map_NtOpenProcess = GetUserModeSSN("NtOpenProcess");
    g_Map_NtTerminateProcess = GetUserModeSSN("NtTerminateProcess"); g_Map_NtTerminateThread = GetUserModeSSN("NtTerminateThread");
    g_Map_NtOpenProcessToken = GetUserModeSSN("NtOpenProcessToken"); g_Map_NtOpenProcessTokenEx = GetUserModeSSN("NtOpenProcessTokenEx");
    g_Map_NtOpenThreadToken = GetUserModeSSN("NtOpenThreadToken"); g_Map_NtOpenThreadTokenEx = GetUserModeSSN("NtOpenThreadTokenEx");
    g_Map_NtSetInfoProcess = GetUserModeSSN("NtSetInformationProcess"); g_Map_NtQueryInfoProcess = GetUserModeSSN("NtQueryInformationProcess");
    g_Map_NtSetInfoThread = GetUserModeSSN("NtSetInformationThread"); g_Map_NtQueryInfoThread = GetUserModeSSN("NtQueryInformationThread");
    g_Map_NtClose = GetUserModeSSN("NtClose"); g_Map_NtDelayExecution = GetUserModeSSN("NtDelayExecution");
    g_Map_NtCreateThreadEx = GetUserModeSSN("NtCreateThreadEx");
    g_Map_NtCreateSection = GetUserModeSSN("NtCreateSection"); g_Map_NtOpenSection = GetUserModeSSN("NtOpenSection");
    g_Map_NtCreateProcessEx = GetUserModeSSN("NtCreateProcessEx");
    g_Map_NtCreateUserProcess = GetUserModeSSN("NtCreateUserProcess");
    g_Map_NtAddAtom = GetUserModeSSN("NtAddAtom"); g_Map_NtQueryInfoAtom = GetUserModeSSN("NtQueryInformationAtom"); g_Map_NtOpenThread = GetUserModeSSN("NtOpenThread");
    // Token / privilege
    g_Map_NtAdjustPrivToken = GetUserModeSSN("NtAdjustPrivilegesToken");
    g_Map_NtImpersonateAnonToken = GetUserModeSSN("NtImpersonateAnonymousToken");
    g_Map_NtFilterToken = GetUserModeSSN("NtFilterToken");
    g_Map_NtSetInfoToken = GetUserModeSSN("NtSetInformationToken");
    // ALPC / LPC / pipe
    g_Map_NtAlpcConnect = GetUserModeSSN("NtAlpcConnectPort");
    g_Map_NtSecureConnect = GetUserModeSSN("NtSecureConnectPort");
    g_Map_NtAlpcSendRecv = GetUserModeSSN("NtAlpcSendWaitReceivePort");
    g_Map_NtCreateNamedPipe = GetUserModeSSN("NtCreateNamedPipeFile");
    g_Map_NtCreateWaitPort = GetUserModeSSN("NtCreateWaitablePort");
    g_Map_NtReplyWaitRecvPort = GetUserModeSSN("NtReplyWaitReceivePort");
    // System / debug / hard error / symlink / job / txn
    g_Map_NtSetSysInfo = GetUserModeSSN("NtSetSystemInformation");
    g_Map_NtSysDebugCtl = GetUserModeSSN("NtSystemDebugControl");
    g_Map_NtRaiseHardErr = GetUserModeSSN("NtRaiseHardError");
    g_Map_NtCreateSymLink = GetUserModeSSN("NtCreateSymbolicLinkObject");
    g_Map_NtAssignJob = GetUserModeSSN("NtAssignProcessToJobObject");
    g_Map_NtCreateTxn = GetUserModeSSN("NtCreateTransaction");
    // Driver-audit round
    g_Map_NtOpenFile = GetUserModeSSN("NtOpenFile"); g_Map_NtCreateFile = GetUserModeSSN("NtCreateFile");
    g_Map_NtReadFile = GetUserModeSSN("NtReadFile"); g_Map_NtWriteFile = GetUserModeSSN("NtWriteFile");
    g_Map_NtDevIoCtlFile = GetUserModeSSN("NtDeviceIoControlFile"); g_Map_NtFsCtlFile = GetUserModeSSN("NtFsControlFile");
    g_Map_NtQueryInfoFile = GetUserModeSSN("NtQueryInformationFile"); g_Map_NtSetInfoFile = GetUserModeSSN("NtSetInformationFile");
    g_Map_NtOpenKey = GetUserModeSSN("NtOpenKey"); g_Map_NtCreateKey = GetUserModeSSN("NtCreateKey");
    g_Map_NtQueryValueKey = GetUserModeSSN("NtQueryValueKey"); g_Map_NtSetValueKey = GetUserModeSSN("NtSetValueKey");
    g_Map_NtDeleteValueKey = GetUserModeSSN("NtDeleteValueKey"); g_Map_NtDeleteKey = GetUserModeSSN("NtDeleteKey");
    g_Map_NtUnloadDrv = GetUserModeSSN("NtUnloadDriver");
    g_Map_NtCreateEvent = GetUserModeSSN("NtCreateEvent"); g_Map_NtOpenEvent = GetUserModeSSN("NtOpenEvent");
    g_Map_NtSetEvent = GetUserModeSSN("NtSetEvent"); g_Map_NtOpenDirObj = GetUserModeSSN("NtOpenDirectoryObject");
}

const char* GetApiName(ULONG ssn) {
    if (ssn == g_Map_NtAllocVM) return "NtAllocateVirtualMemory"; if (ssn == g_Map_NtProtectVM) return "NtProtectVirtualMemory";
    if (ssn == g_Map_NtWriteVM) return "NtWriteVirtualMemory"; if (ssn == g_Map_NtReadVM) return "NtReadVirtualMemory";
    if (ssn == g_Map_NtFreeVM) return "NtFreeVirtualMemory"; if (ssn == g_Map_NtQueryVM) return "NtQueryVirtualMemory";
    if (ssn == g_Map_NtQueueApc) return "NtQueueApcThread"; if (ssn == g_Map_NtSetCtx) return "NtSetContextThread";
    if (ssn == g_Map_NtGetCtx) return "NtGetContextThread"; if (ssn == g_Map_NtLoadDrv) return "NtLoadDriver";
    if (ssn == g_Map_NtDupObj) return "NtDuplicateObject"; if (ssn == g_Map_NtSuspend) return "NtSuspendThread";
    if (ssn == g_Map_NtResume) return "NtResumeThread"; if (ssn == g_Map_NtAlertResume) return "NtAlertResumeThread";
    if (ssn == g_Map_NtQuerySys) return "NtQuerySystemInformation"; if (ssn == g_Map_NtMapView) return "NtMapViewOfSection";
    if (ssn == g_Map_NtUnmapView) return "NtUnmapViewOfSection"; if (ssn == g_Map_NtOpenProcess) return "NtOpenProcess";
    if (ssn == g_Map_NtTerminateProcess) return "NtTerminateProcess"; if (ssn == g_Map_NtTerminateThread) return "NtTerminateThread";
    if (ssn == g_Map_NtOpenProcessToken) return "NtOpenProcessToken"; if (ssn == g_Map_NtOpenProcessTokenEx) return "NtOpenProcessTokenEx";
    if (ssn == g_Map_NtOpenThreadToken) return "NtOpenThreadToken"; if (ssn == g_Map_NtOpenThreadTokenEx) return "NtOpenThreadTokenEx";
    if (ssn == g_Map_NtSetInfoProcess) return "NtSetInformationProcess"; if (ssn == g_Map_NtQueryInfoProcess) return "NtQueryInformationProcess";
    if (ssn == g_Map_NtSetInfoThread) return "NtSetInformationThread"; if (ssn == g_Map_NtQueryInfoThread) return "NtQueryInformationThread";
    if (ssn == g_Map_NtClose) return "NtClose"; if (ssn == g_Map_NtDelayExecution) return "NtDelayExecution";
    if (ssn == g_Map_NtCreateThreadEx) return "NtCreateThreadEx";
    if (ssn == g_Map_NtCreateSection) return "NtCreateSection"; if (ssn == g_Map_NtOpenSection) return "NtOpenSection";
    if (ssn == g_Map_NtCreateProcessEx) return "NtCreateProcessEx";
    if (ssn == g_Map_NtCreateUserProcess) return "NtCreateUserProcess";
    if (ssn == g_Map_NtAddAtom) return "NtAddAtom";
    if (ssn == g_Map_NtQueryInfoAtom) return "NtQueryInformationAtom";
    if (ssn == g_Map_NtOpenThread) return "NtOpenThread";
    // Token / privilege
    if (ssn == g_Map_NtAdjustPrivToken) return "NtAdjustPrivilegesToken";
    if (ssn == g_Map_NtImpersonateAnonToken) return "NtImpersonateAnonymousToken";
    if (ssn == g_Map_NtFilterToken) return "NtFilterToken";
    if (ssn == g_Map_NtSetInfoToken) return "NtSetInformationToken";
    // ALPC / LPC / pipe
    if (ssn == g_Map_NtAlpcConnect) return "NtAlpcConnectPort";
    if (ssn == g_Map_NtSecureConnect) return "NtSecureConnectPort";
    if (ssn == g_Map_NtAlpcSendRecv) return "NtAlpcSendWaitReceivePort";
    if (ssn == g_Map_NtCreateNamedPipe) return "NtCreateNamedPipeFile";
    if (ssn == g_Map_NtCreateWaitPort) return "NtCreateWaitablePort";
    if (ssn == g_Map_NtReplyWaitRecvPort) return "NtReplyWaitReceivePort";
    // System / debug / hard error / symlink / job / txn
    if (ssn == g_Map_NtSetSysInfo) return "NtSetSystemInformation";
    if (ssn == g_Map_NtSysDebugCtl) return "NtSystemDebugControl";
    if (ssn == g_Map_NtRaiseHardErr) return "NtRaiseHardError";
    if (ssn == g_Map_NtCreateSymLink) return "NtCreateSymbolicLinkObject";
    if (ssn == g_Map_NtAssignJob) return "NtAssignProcessToJobObject";
    if (ssn == g_Map_NtCreateTxn) return "NtCreateTransaction";
    // Driver-audit round
    if (ssn == g_Map_NtOpenFile) return "NtOpenFile"; if (ssn == g_Map_NtCreateFile) return "NtCreateFile";
    if (ssn == g_Map_NtReadFile) return "NtReadFile"; if (ssn == g_Map_NtWriteFile) return "NtWriteFile";
    if (ssn == g_Map_NtDevIoCtlFile) return "NtDeviceIoControlFile"; if (ssn == g_Map_NtFsCtlFile) return "NtFsControlFile";
    if (ssn == g_Map_NtQueryInfoFile) return "NtQueryInformationFile"; if (ssn == g_Map_NtSetInfoFile) return "NtSetInformationFile";
    if (ssn == g_Map_NtOpenKey) return "NtOpenKey"; if (ssn == g_Map_NtCreateKey) return "NtCreateKey";
    if (ssn == g_Map_NtQueryValueKey) return "NtQueryValueKey"; if (ssn == g_Map_NtSetValueKey) return "NtSetValueKey";
    if (ssn == g_Map_NtDeleteValueKey) return "NtDeleteValueKey"; if (ssn == g_Map_NtDeleteKey) return "NtDeleteKey";
    if (ssn == g_Map_NtUnloadDrv) return "NtUnloadDriver";
    if (ssn == g_Map_NtCreateEvent) return "NtCreateEvent"; if (ssn == g_Map_NtOpenEvent) return "NtOpenEvent";
    if (ssn == g_Map_NtSetEvent) return "NtSetEvent"; if (ssn == g_Map_NtOpenDirObj) return "NtOpenDirectoryObject";
    return "Unknown_Syscall";
}

// Kernel filter (driver.c RegistryCallback) only emits these four pre-ops —
// the actual security-relevant value reads/writes/deletes and key deletes.
// All other REG_NOTIFY_CLASS values were noise (Create/Open/Enumerate/Query
// Key/HandleClose/SetInfo/Load/Save/Restore/Rename + all Post-*) and have
// been suppressed kernel-side. Numeric values follow ntddk.h REG_NOTIFY_CLASS:
//   RegNtDeleteKey / RegNtPreDeleteKey         = 0
//   RegNtSetValueKey / RegNtPreSetValueKey     = 1
//   RegNtDeleteValueKey / RegNtPreDeleteValueKey = 2
//   RegNtQueryValueKey / RegNtPreQueryValueKey = 8
const char* GetRegistryOperationName(ULONG NotifyClass) {
    switch (NotifyClass) {
    case 1: return "RegNtPreSetValueKey";       // value WRITE
    case 8: return "RegNtPreQueryValueKey";     // value READ
    case 2: return "RegNtPreDeleteValueKey";    // value DELETE
    case 0: return "RegNtPreDeleteKey";         // key DELETE
    default: return "RegNtUnknown";
    }
}

void EscapeJsonString(const UCHAR* src, char* dest) {
    int j = 0;
    for (int i = 0; src[i] != '\0' && i < MAX_PAYLOAD; i++) {
        if (src[i] == '\\' || src[i] == '"') dest[j++] = '\\';
        dest[j++] = src[i];
    }
    dest[j] = '\0';
}

static void BytesToHex(const UCHAR* src, size_t len, char* out) {
    static const char hextab[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[i * 2]     = hextab[src[i] >> 4];
        out[i * 2 + 1] = hextab[src[i] & 0xF];
    }
    out[len * 2] = '\0';
}

// ===================================================================
// Semantic decoders for params + return values.
// Keep tables small; everything not matched falls back to hex.
// ===================================================================
static std::string FlagsToString(ULONG64 v, const std::pair<ULONG64, const char*>* table) {
    std::string out;
    for (size_t i = 0; table[i].second; ++i) {
        if ((v & table[i].first) == table[i].first && table[i].first != 0) {
            if (!out.empty()) out += "|";
            out += table[i].second;
            v &= ~table[i].first;
        }
    }
    if (v) {
        char buf[32]; sprintf(buf, "%s0x%llX", out.empty() ? "" : "|", (unsigned long long)v);
        out += buf;
    }
    if (out.empty()) out = "0";
    return out;
}

static std::string DecodeNtStatus(ULONG64 s) {
    switch ((ULONG)s) {
        case 0x00000000: return "STATUS_SUCCESS";
        case 0x00000103: return "STATUS_PENDING";
        case 0x80000005: return "STATUS_BUFFER_OVERFLOW";
        case 0x80000006: return "STATUS_NO_MORE_FILES";
        case 0xC0000001: return "STATUS_UNSUCCESSFUL";
        case 0xC0000002: return "STATUS_NOT_IMPLEMENTED";
        case 0xC0000005: return "STATUS_ACCESS_VIOLATION";
        case 0xC0000008: return "STATUS_INVALID_HANDLE";
        case 0xC000000D: return "STATUS_INVALID_PARAMETER";
        case 0xC000000E: return "STATUS_NO_SUCH_DEVICE";
        case 0xC000000F: return "STATUS_NO_SUCH_FILE";
        case 0xC0000010: return "STATUS_INVALID_DEVICE_REQUEST";
        case 0xC0000022: return "STATUS_ACCESS_DENIED";
        case 0xC0000023: return "STATUS_BUFFER_TOO_SMALL";
        case 0xC0000024: return "STATUS_OBJECT_TYPE_MISMATCH";
        case 0xC0000033: return "STATUS_OBJECT_NAME_INVALID";
        case 0xC0000034: return "STATUS_OBJECT_NAME_NOT_FOUND";
        case 0xC0000035: return "STATUS_OBJECT_NAME_COLLISION";
        case 0xC0000043: return "STATUS_SHARING_VIOLATION";
        case 0xC000007A: return "STATUS_PROCEDURE_NOT_FOUND";
        case 0xC0000098: return "STATUS_FILE_INVALID";
        case 0xC00000BB: return "STATUS_NOT_SUPPORTED";
        case 0xC0000120: return "STATUS_CANCELLED";
        case 0xC0000121: return "STATUS_CANNOT_DELETE";
        case 0xC0000142: return "STATUS_DLL_INIT_FAILED";
        case 0xC000018B: return "STATUS_BAD_IMPERSONATION_LEVEL";
        case 0xC0000225: return "STATUS_NOT_FOUND";
        case 0xC000022D: return "STATUS_RETRY";
    }
    char buf[32]; sprintf(buf, "0x%08llX", (unsigned long long)s);
    return buf;
}

static const std::pair<ULONG64, const char*> kProcAccess[] = {
    {0x001F0FFF, "PROCESS_ALL_ACCESS"},
    {0x0001, "PROCESS_TERMINATE"},
    {0x0002, "PROCESS_CREATE_THREAD"},
    {0x0008, "PROCESS_VM_OPERATION"},
    {0x0010, "PROCESS_VM_READ"},
    {0x0020, "PROCESS_VM_WRITE"},
    {0x0040, "PROCESS_DUP_HANDLE"},
    {0x0080, "PROCESS_CREATE_PROCESS"},
    {0x0100, "PROCESS_SET_QUOTA"},
    {0x0200, "PROCESS_SET_INFORMATION"},
    {0x0400, "PROCESS_QUERY_INFORMATION"},
    {0x0800, "PROCESS_SUSPEND_RESUME"},
    {0x1000, "PROCESS_QUERY_LIMITED_INFORMATION"},
    {0x100000, "SYNCHRONIZE"},
    {0,0}
};

static const std::pair<ULONG64, const char*> kThreadAccess[] = {
    {0x001F03FF, "THREAD_ALL_ACCESS"},
    {0x0001, "THREAD_TERMINATE"},
    {0x0002, "THREAD_SUSPEND_RESUME"},
    {0x0008, "THREAD_GET_CONTEXT"},
    {0x0010, "THREAD_SET_CONTEXT"},
    {0x0020, "THREAD_SET_INFORMATION"},
    {0x0040, "THREAD_QUERY_INFORMATION"},
    {0x0080, "THREAD_SET_THREAD_TOKEN"},
    {0x0100, "THREAD_IMPERSONATE"},
    {0x0200, "THREAD_DIRECT_IMPERSONATION"},
    {0x100000, "SYNCHRONIZE"},
    {0,0}
};

static const std::pair<ULONG64, const char*> kFileAccess[] = {
    {0x10000000, "GENERIC_ALL"},
    {0x80000000, "GENERIC_READ"},
    {0x40000000, "GENERIC_WRITE"},
    {0x20000000, "GENERIC_EXECUTE"},
    {0x0001, "FILE_READ_DATA"},
    {0x0002, "FILE_WRITE_DATA"},
    {0x0004, "FILE_APPEND_DATA"},
    {0x0008, "FILE_READ_EA"},
    {0x0010, "FILE_WRITE_EA"},
    {0x0020, "FILE_EXECUTE"},
    {0x0080, "FILE_READ_ATTRIBUTES"},
    {0x0100, "FILE_WRITE_ATTRIBUTES"},
    {0x00010000, "DELETE"},
    {0x00020000, "READ_CONTROL"},
    {0x00040000, "WRITE_DAC"},
    {0x00080000, "WRITE_OWNER"},
    {0x00100000, "SYNCHRONIZE"},
    {0,0}
};

// Section allocation attributes (SEC_COMMIT, SEC_IMAGE, etc.) used by NtCreateSection.
static const std::pair<ULONG64, const char*> kSectionAttrib[] = {
    {0x8000000, "SEC_COMMIT"},    {0x4000000, "SEC_RESERVE"},
    {0x1000000, "SEC_IMAGE"},     {0x800000,  "SEC_FILE"},
    {0x2000000, "SEC_NOCACHE"},   {0x40000000,"SEC_LARGE_PAGES"},
    {0x80,      "SEC_WRITECOMBINE"},
    {0,0}
};

static const char* DecodeProcInfoClass(ULONG c) {
    switch (c) {
        case 0:  return "ProcessBasicInformation";
        case 7:  return "ProcessDebugPort";
        case 9:  return "ProcessWow64Information";
        case 26: return "ProcessExecuteFlags";
        case 27: return "ProcessTlsInformation";
        case 29: return "ProcessBreakOnTermination";
        case 30: return "ProcessDebugObjectHandle";
        case 31: return "ProcessDebugFlags";
        case 34: return "ProcessHandleTracing";
        case 41: return "ProcessImageFileNameWin32";
        case 51: return "ProcessImageInformation";
        default: { static thread_local char b[32]; sprintf(b, "ProcInfo[%u]", c); return b; }
    }
}

static const char* DecodeThreadInfoClass(ULONG c) {
    switch (c) {
        case 0:  return "ThreadBasicInformation";
        case 6:  return "ThreadAffinityMask";
        case 7:  return "ThreadImpersonationToken";
        case 17: return "ThreadHideFromDebugger";
        case 38: return "ThreadNameInformation";
        default: { static thread_local char b[32]; sprintf(b, "ThreadInfo[%u]", c); return b; }
    }
}

static const char* DecodeFileInfoClass(ULONG c) {
    switch (c) {
        case 4:  return "FileBasicInformation";
        case 5:  return "FileStandardInformation";
        case 13: return "FileDispositionInformation";
        case 10: return "FileRenameInformation";
        case 16: return "FileEndOfFileInformation";
        case 36: return "FileNetworkOpenInformation";
        case 64: return "FileDispositionInformationEx";
        default: { static thread_local char b[32]; sprintf(b, "FileInfo[%u]", c); return b; }
    }
}

static std::string DecodeIoctl(ULONG64 code) {
    ULONG c = (ULONG)code;
    ULONG dev = (c >> 16) & 0xFFFF;
    ULONG fn  = (c >> 2) & 0xFFF;
    ULONG meth = c & 0x3;
    ULONG acc = (c >> 14) & 0x3;
    static const char* methStr[] = {"BUFFERED","IN_DIRECT","OUT_DIRECT","NEITHER"};
    static const char* accStr[] = {"ANY","READ","WRITE","RW"};
    char buf[80];
    sprintf(buf, "0x%08X[dev=0x%X fn=0x%X meth=%s acc=%s]", c, dev, fn, methStr[meth], accStr[acc]);
    return buf;
}

// ===================================================================
// Tagged-parameter / decoded-return support — ports the logic from
// export_syscalls.py into the reader so the JSONL we emit is already
// the "exported" form (named params + decoded flags).
// ===================================================================
static std::string EnumLookup(ULONG64 v, const std::pair<ULONG64, const char*>* table) {
    for (size_t i = 0; table[i].second; ++i)
        if (v == table[i].first) return table[i].second;
    char buf[24]; sprintf(buf, "0x%llX", (unsigned long long)v);
    return buf;
}

static std::string EscapeJsonStr(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (char c : s) {
        if (c == '\\' || c == '"') { out += '\\'; out += c; }
        else if (c == '\n') out += "\\n";
        else if (c == '\r') out += "\\r";
        else if (c == '\t') out += "\\t";
        else if ((unsigned char)c < 0x20) {
            char b[8]; sprintf(b, "\\u%04X", (unsigned char)c); out += b;
        } else out += c;
    }
    return out;
}

static const std::pair<ULONG64, const char*> kTokenAccess[] = {
    {0x000F01FF, "TOKEN_ALL_ACCESS"},
    {0x0001, "TOKEN_ASSIGN_PRIMARY"}, {0x0002, "TOKEN_DUPLICATE"},
    {0x0004, "TOKEN_IMPERSONATE"},    {0x0008, "TOKEN_QUERY"},
    {0x0010, "TOKEN_QUERY_SOURCE"},   {0x0020, "TOKEN_ADJUST_PRIVILEGES"},
    {0x0040, "TOKEN_ADJUST_GROUPS"},  {0x0080, "TOKEN_ADJUST_DEFAULT"},
    {0x0100, "TOKEN_ADJUST_SESSIONID"},
    {0,0}
};

static const std::pair<ULONG64, const char*> kCreateOptions[] = {
    {0x00000001, "FILE_DIRECTORY_FILE"},        {0x00000002, "FILE_WRITE_THROUGH"},
    {0x00000004, "FILE_SEQUENTIAL_ONLY"},       {0x00000008, "FILE_NO_INTERMEDIATE_BUFFERING"},
    {0x00000010, "FILE_SYNCHRONOUS_IO_ALERT"},  {0x00000020, "FILE_SYNCHRONOUS_IO_NONALERT"},
    {0x00000040, "FILE_NON_DIRECTORY_FILE"},    {0x00000100, "FILE_CREATE_TREE_CONNECTION"},
    {0x00000200, "FILE_COMPLETE_IF_OPLOCKED"},  {0x00000400, "FILE_NO_EA_KNOWLEDGE"},
    {0x00000800, "FILE_OPEN_REMOTE_INSTANCE"},  {0x00001000, "FILE_RANDOM_ACCESS"},
    {0x00002000, "FILE_DELETE_ON_CLOSE"},       {0x00004000, "FILE_OPEN_BY_FILE_ID"},
    {0x00008000, "FILE_OPEN_FOR_BACKUP_INTENT"},{0x00010000, "FILE_NO_COMPRESSION"},
    {0,0}
};

static const std::pair<ULONG64, const char*> kCreateDisposition[] = {
    {0, "FILE_SUPERSEDE"}, {1, "FILE_OPEN"},      {2, "FILE_CREATE"},
    {3, "FILE_OPEN_IF"},   {4, "FILE_OVERWRITE"}, {5, "FILE_OVERWRITE_IF"},
    {0,0}  // sentinel — EnumLookup terminates on .second == NULL
};

static const std::pair<ULONG64, const char*> kFileShare[] = {
    {0x1, "FILE_SHARE_READ"}, {0x2, "FILE_SHARE_WRITE"}, {0x4, "FILE_SHARE_DELETE"},
    {0,0}
};

static const std::pair<ULONG64, const char*> kMemFreeType[] = {
    {0x4000, "MEM_DECOMMIT"}, {0x8000, "MEM_RELEASE"},
    {0,0}
};

// Trimmed to match the kernel-side filter in driver.c RegistryCallback —
// the only NotifyClass values now allowed through the ring buffer. Numbers
// are the actual ntddk.h REG_NOTIFY_CLASS enum values.
//
// EnumLookup uses zero as the sentinel terminator, which collides with
// RegNtPreDeleteKey (=0).  Walk this table explicitly in callers instead.
static const std::pair<ULONG64, const char*> kRegNotifyClass[] = {
    {0, "RegNtPreDeleteKey"},
    {1, "RegNtPreSetValueKey"},
    {2, "RegNtPreDeleteValueKey"},
    {8, "RegNtPreQueryValueKey"},
};
static const size_t kRegNotifyClassCount = sizeof(kRegNotifyClass)/sizeof(kRegNotifyClass[0]);

// Resolve a NotifyClass value to its name without relying on the
// {0,0}-terminator convention used by EnumLookup (which can't represent the
// legitimate 0 value of RegNtPreDeleteKey).
static const char* RegNotifyClassName(ULONG64 v) {
    for (size_t i = 0; i < kRegNotifyClassCount; i++)
        if (kRegNotifyClass[i].first == v) return kRegNotifyClass[i].second;
    return NULL;
}

static const char* DecodeMemInfoClass(ULONG c) {
    switch (c) {
        case 0: return "MemoryBasicInformation";
        case 1: return "MemoryWorkingSetInformation";
        case 2: return "MemoryMappedFilenameInformation";
        case 3: return "MemoryRegionInformation";
        default: { static thread_local char b[32]; sprintf(b, "MemInfo[%u]", c); return b; }
    }
}

static const char* DecodeSysInfoClass(ULONG c) {
    switch (c) {
        case 0:  return "SystemBasicInformation";
        case 5:  return "SystemProcessInformation";
        case 8:  return "SystemProcessorPerformanceInformation";
        case 11: return "SystemModuleInformation";
        default: { static thread_local char b[32]; sprintf(b, "SysInfo[%u]", c); return b; }
    }
}

// IRP major-function codes used by the driver-audit dispatch wrapper
// (SSN_DRIVER_IRP / DriverIoctl Param6).
static const char* DecodeIrpMajor(ULONG m) {
    switch (m) {
        case 0x00: return "IRP_MJ_CREATE";
        case 0x02: return "IRP_MJ_CLOSE";
        case 0x09: return "IRP_MJ_CLEANUP";
        case 0x03: return "IRP_MJ_READ";
        case 0x04: return "IRP_MJ_WRITE";
        case 0x0E: return "IRP_MJ_DEVICE_CONTROL";
        case 0x0F: return "IRP_MJ_INTERNAL_DEVICE_CONTROL";
        default: { static thread_local char b[32]; sprintf(b, "IRP_MJ[%u]", m); return b; }
    }
}

// PARAM_MAP equivalent — event name -> ordered argument names matching the
// kernel's hook signature (Param1..ParamN are the i'th argument).
static const std::unordered_map<std::string, std::vector<const char*>> g_ParamNames = {
    {"NtAllocateVirtualMemory",   {"ProcessHandle", "BaseAddress", "ZeroBits", "RegionSize", "AllocationType", "Protect"}},
    {"NtProtectVirtualMemory",    {"ProcessHandle", "BaseAddress", "RegionSize", "NewProtect", "OldProtect"}},
    {"NtWriteVirtualMemory",      {"ProcessHandle", "BaseAddress", "Buffer", "NumberOfBytesToWrite", "NumberOfBytesWritten"}},
    {"NtReadVirtualMemory",       {"ProcessHandle", "BaseAddress", "Buffer", "NumberOfBytesToRead", "NumberOfBytesRead"}},
    {"NtFreeVirtualMemory",       {"ProcessHandle", "BaseAddress", "RegionSize", "FreeType"}},
    {"NtQueryVirtualMemory",      {"ProcessHandle", "BaseAddress", "MemoryInformationClass", "MemoryInformation", "MemoryInformationLength", "ReturnLength"}},
    {"NtQueueApcThread",          {"ThreadHandle", "ApcRoutine", "ApcArgument1", "ApcArgument2", "ApcArgument3"}},
    {"NtSetContextThread",        {"ThreadHandle", "Context"}},
    {"NtGetContextThread",        {"ThreadHandle", "Context"}},
    {"NtLoadDriver",              {"DriverServiceName"}},
    {"NtDuplicateObject",         {"SourceProcessHandle", "SourceHandle", "TargetProcessHandle", "TargetHandle", "DesiredAccess", "HandleAttributes", "Options"}},
    {"NtSuspendThread",           {"ThreadHandle", "PreviousSuspendCount"}},
    {"NtResumeThread",            {"ThreadHandle", "PreviousSuspendCount"}},
    {"NtAlertResumeThread",       {"ThreadHandle", "PreviousSuspendCount"}},
    {"NtQuerySystemInformation",  {"SystemInformationClass", "SystemInformation", "SystemInformationLength", "ReturnLength"}},
    {"NtMapViewOfSection",        {"SectionHandle", "ProcessHandle", "BaseAddress", "ZeroBits", "CommitSize", "SectionOffset", "ViewSize", "InheritDisposition"}},
    {"NtUnmapViewOfSection",      {"ProcessHandle", "BaseAddress"}},
    {"NtOpenProcess",             {"ProcessHandle", "DesiredAccess", "ObjectAttributes", "ClientId"}},
    {"NtTerminateProcess",        {"ProcessHandle", "ExitStatus"}},
    {"NtTerminateThread",         {"ThreadHandle", "ExitStatus"}},
    {"NtOpenProcessToken",        {"ProcessHandle", "DesiredAccess", "TokenHandle"}},
    {"NtOpenProcessTokenEx",      {"ProcessHandle", "DesiredAccess", "HandleAttributes", "TokenHandle"}},
    {"NtOpenThreadToken",         {"ThreadHandle", "DesiredAccess", "OpenAsSelf", "TokenHandle"}},
    {"NtOpenThreadTokenEx",       {"ThreadHandle", "DesiredAccess", "OpenAsSelf", "HandleAttributes", "TokenHandle"}},
    {"NtSetInformationProcess",   {"ProcessHandle", "ProcessInformationClass", "ProcessInformation", "ProcessInformationLength"}},
    {"NtQueryInformationProcess", {"ProcessHandle", "ProcessInformationClass", "ProcessInformation", "ProcessInformationLength", "ReturnLength"}},
    {"NtSetInformationThread",    {"ThreadHandle", "ThreadInformationClass", "ThreadInformation", "ThreadInformationLength"}},
    {"NtQueryInformationThread",  {"ThreadHandle", "ThreadInformationClass", "ThreadInformation", "ThreadInformationLength", "ReturnLength"}},
    {"NtClose",                   {"Handle"}},
    {"NtDelayExecution",          {"Alertable", "DelayInterval", "DelayInterval100ns"}},
    {"NtCreateThreadEx",          {"ThreadHandle", "DesiredAccess", "ObjectAttributes", "ProcessHandle", "StartRoutine", "Argument", "CreateFlags", "StackSize"}},
    {"NtCreateSection",           {"SectionHandle", "DesiredAccess", "ObjectAttributes", "MaximumSize", "SectionPageProtection", "AllocationAttributes", "FileHandle"}},
    {"NtOpenSection",             {"SectionHandle", "DesiredAccess", "ObjectAttributes"}},
    {"NtCreateProcessEx",         {"ProcessHandle", "DesiredAccess", "ObjectAttributes", "ParentProcess", "Flags", "SectionHandle", "DebugPort", "ExceptionPort"}},
    // NtCreateUserProcess hook: Param1=ProcessHandle (resolved), Param2=ThreadHandle,
    // Param3/4=desired access, Param5/6=flags, Param7=ProcessParameters pointer.
    // CommandLine lands in DataPayload (surfaced as "payload"). ImagePathName
    // lands in WrittenData (surfaced as "written_data").
    {"NtCreateUserProcess",       {"ProcessHandle", "ThreadHandle", "ProcessDesiredAccess", "ThreadDesiredAccess", "ProcessFlags", "ThreadFlags", "ProcessParameters"}},
    {"NtCreateFile",              {"DesiredAccess", "CreateOptions", "CreateDisposition", "FileAttributes", "ShareAccess", "AllocationSize", "EaLength", "EaBuffer"}},
    {"NtReadFile",                {"Length", "ByteOffset", "Key", "ReadBuffer", "MdlAddress"}},
    {"NtWriteFile",               {"Length", "ByteOffset", "Key", "WriteBuffer", "MdlAddress"}},
    {"NtCleanup",                 {}},
    {"NtSetInformationFile",      {"FileInformationClass", "Length", "InfoBuffer", "ParentOfTarget"}},
    {"NtQueryDirectoryFile",      {"MinorFunction", "Length", "FileInformationClass"}},
    {"NtFsControlFile",           {"FsControlCode", "InputBufferLength", "OutputBufferLength"}},
    {"NtDeviceIoControlFile",     {"IoControlCode", "InputBufferLength", "OutputBufferLength"}},
    {"NtQueryAttributesFile",     {"FileInformationClass", "Length", "InfoBuffer"}},
    // Network (WFP ALE callouts) — params are positional in the V4 case;
    // V6 stores addresses in DataPayload but ports/proto here.
    {"ConnectV4",                 {"LocalAddress", "LocalPort", "RemoteAddress", "RemotePort", "Protocol"}},
    {"AcceptV4",                  {"LocalAddress", "LocalPort", "RemoteAddress", "RemotePort", "Protocol"}},
    {"ConnectV6",                 {"_unused", "LocalPort", "_unused2", "RemotePort", "Protocol"}},
    {"AcceptV6",                  {"_unused", "LocalPort", "_unused2", "RemotePort", "Protocol"}},
    // Network (WFP Transport callouts) — same 5-tuple layout as ALE
    {"OutboundTransportV4",       {"LocalAddress", "LocalPort", "RemoteAddress", "RemotePort", "Protocol"}},
    {"OutboundTransportV6",       {"_unused", "LocalPort", "_unused2", "RemotePort", "Protocol"}},
    {"InboundTransportV4",        {"LocalAddress", "LocalPort", "RemoteAddress", "RemotePort", "Protocol"}},
    {"InboundTransportV6",        {"_unused", "LocalPort", "_unused2", "RemotePort", "Protocol"}},
    // Network (WFP IP Packet callouts) — IP addresses only, no ports
    {"OutboundIPPktV4",           {"LocalAddress", "_skip", "RemoteAddress"}},
    {"OutboundIPPktV6",           {}},   // addresses in DataPayload only
    {"InboundIPPktV4",            {"LocalAddress", "_skip", "RemoteAddress"}},
    {"InboundIPPktV6",            {}},   // addresses in DataPayload only
    // Network (WFP MAC Frame Ethernet callouts)
    {"InboundMacEthernet",        {"EtherType", "NdisPort"}},
    {"OutboundMacEthernet",       {"EtherType", "NdisPort"}},
    {"ProcessCreate",             {"NewPid", "ParentPid"}},
    {"ProcessExit",               {"Pid"}},
    {"ThreadCreate",              {"ProcessId", "ThreadId"}},
    // Token / privilege
    {"NtAdjustPrivilegesToken",   {"TokenHandle", "DisableAllPrivileges", "NewState", "BufferLength"}},
    {"NtImpersonateAnonymousToken",{"ThreadHandle"}},
    {"NtFilterToken",             {"ExistingTokenHandle", "Flags", "SidsToDisable", "PrivilegesToDelete", "RestrictedSids", "NewTokenHandle"}},
    {"NtSetInformationToken",     {"TokenHandle", "TokenInformationClass", "TokenInformation", "TokenInformationLength"}},
    // ALPC / LPC / pipe
    {"NtAlpcConnectPort",         {"PortHandle", "Flags"}},
    {"NtSecureConnectPort",       {"PortHandle"}},
    {"NtAlpcSendWaitReceivePort", {"PortHandle", "Flags"}},
    {"NtCreateNamedPipeFile",     {"FileHandle", "DesiredAccess", "ShareAccess", "CreateDisposition", "CreateOptions", "NamedPipeType", "MaximumInstances"}},
    {"NtCreateWaitablePort",      {"PortHandle", "MaxConnectionInfoLength", "MaxMessageLength", "MaxPoolUsage"}},
    {"NtReplyWaitReceivePort",    {"PortHandle"}},
    // System / debug / hard error / symlink / job / txn
    {"NtSetSystemInformation",    {"SystemInformationClass", "SystemInformation", "SystemInformationLength"}},
    {"NtSystemDebugControl",      {"Command", "InputBufferLength", "OutputBufferLength"}},
    {"NtRaiseHardError",          {"ErrorStatus", "NumberOfParameters", "UnicodeStringParameterMask", "ValidResponseOptions", "Response"}},
    {"NtCreateSymbolicLinkObject",{"LinkHandle", "DesiredAccess"}},
    {"NtAssignProcessToJobObject",{"JobHandle", "ProcessHandle"}},
    {"NtCreateTransaction",       {"TransactionHandle", "DesiredAccess", "TmHandle", "CreateOptions", "IsolationLevel", "IsolationFlags"}},
    // DRIVER family — behavioral monitoring of the audited kernel driver
    // (driver_audit.c dispatch wrapper / worker).
    {"DriverInfo",    {"ImageBase", "ImageSize", "DriverObject", "DeviceCount"}},
    {"DriverIoctl",   {"IoControlCode", "InputBufferLength", "OutputBufferLength", "ReturnedLength", "RequestorPid", "MajorFunction"}},
    {"DriverIrp",     {"MajorFunction", "Length", "_skip", "_skip", "RequestorPid"}},
    {"DriverLoad",    {"ImageBase", "ImageSize"}},
    {"DriverUnload",  {}},
    // New SSDT hooks (driver-audit round). Layouts mirror the kernel-side
    // fills in driver_audit.c; handles surface via DataPayload (StampHandleName)
    // and Returns.TargetHandle instead of positional params.
    {"NtOpenFile",                {"DesiredAccess", "ShareAccess", "OpenOptions"}},
    {"NtOpenKey",                 {"DesiredAccess"}},
    {"NtCreateKey",               {"DesiredAccess", "CreateOptions", "Disposition"}},
    {"NtQueryValueKey",           {"KeyValueInformationClass", "Length"}},
    {"NtSetValueKey",             {"Type", "DataSize"}},
    {"NtQueryInformationFile",    {"FileInformationClass", "Length"}},
    {"NtCreateEvent",             {"EventType", "InitialState"}},
    {"NtOpenEvent",               {"DesiredAccess"}},
    {"NtOpenDirectoryObject",     {"DesiredAccess"}},
    {"NtSetEvent",                {"EventHandle"}},
    {"NtDeleteValueKey",          {"KeyHandle"}},
    {"NtDeleteKey",               {"KeyHandle"}},
};

// Pick a decoder for a given (event, field) and return the decoded string.
static std::string DecodeField(const std::string& event, const std::string& field, ULONG64 val) {
    if (field == "DesiredAccess") {
        if (event.find("Process") != std::string::npos) return FlagsToString(val, kProcAccess);
        if (event.find("Thread")  != std::string::npos) return FlagsToString(val, kThreadAccess);
        if (event.find("Token")   != std::string::npos) return FlagsToString(val, kTokenAccess);
        if (event.find("File")    != std::string::npos ||
            event.find("Create")  != std::string::npos) return FlagsToString(val, kFileAccess);
        return FlagsToString(val, kGenericAccess);
    }
    if (field == "Protect" || field == "NewProtect" ||
        field == "OldProtect" || field == "Win32Protect") return FlagsToString(val, kPageProtect);
    if (field == "AllocationType" || field == "AllocationType2") return FlagsToString(val, kAllocType);
    if (field == "AllocationAttributes") return FlagsToString(val, kSectionAttrib);
    if (field == "FreeType")           return FlagsToString(val, kMemFreeType);
    if (field == "NotifyClass") {
        const char* n = RegNotifyClassName(val);
        if (n) return n;
        char b[32]; snprintf(b, sizeof(b), "0x%llX", (unsigned long long)val);
        return std::string(b);
    }
    if (field == "CreateOptions")      return FlagsToString(val, kCreateOptions);
    if (field == "CreateDisposition")  return EnumLookup(val, kCreateDisposition);
    if (field == "ShareAccess")        return FlagsToString(val, kFileShare);
    if (field == "ProcessInformationClass") return DecodeProcInfoClass((ULONG)val);
    if (field == "ThreadInformationClass")  return DecodeThreadInfoClass((ULONG)val);
    if (field == "MemoryInformationClass")  return DecodeMemInfoClass((ULONG)val);
    if (field == "SystemInformationClass")  return DecodeSysInfoClass((ULONG)val);
    if (field == "FileInformationClass")    return DecodeFileInfoClass((ULONG)val);
    if (field == "IoControlCode")           return DecodeIoctl(val);
    if (field == "MajorFunction")           return DecodeIrpMajor((ULONG)val);
    if (field == "ExitStatus" || field == "ResultStatus") return DecodeNtStatus(val);
    // Network helpers
    if (field == "Protocol") {
        switch ((ULONG)val) {
            case 1:  return "ICMP";
            case 2:  return "IGMP";
            case 6:  return "TCP";
            case 17: return "UDP";
            case 41: return "IPV6";
            case 58: return "ICMPV6";
        }
    }
    if (field == "EtherType") {
        switch ((ULONG)val) {
            case 0x0800: return "IPv4";
            case 0x0806: return "ARP";
            case 0x86DD: return "IPv6";
            case 0x8100: return "802.1Q(VLAN)";
            case 0x88E5: return "802.1AE(MACsec)";
            case 0x88CC: return "LLDP";
            case 0x88E7: return "802.1Qbg(EVB)";
            default: { static thread_local char b[32]; sprintf(b, "0x%04X", (ULONG)val); return b; }
        }
    }
    if (field == "NdisPort") {
        char buf[16]; snprintf(buf, sizeof(buf), "%lu", (unsigned long)val); return buf;
    }
    if ((field == "LocalAddress" || field == "RemoteAddress") && val) {
        ULONG ip = (ULONG)val;
        char buf2[32];
        snprintf(buf2, sizeof(buf2), "%u.%u.%u.%u",
            (ip >> 24) & 0xFF, (ip >> 16) & 0xFF, (ip >> 8) & 0xFF, ip & 0xFF);
        return buf2;
    }
    if (field == "LocalPort" || field == "RemotePort") {
        char buf2[16]; snprintf(buf2, sizeof(buf2), "%llu", (unsigned long long)val); return buf2;
    }
    if (field == "IcmpType") {
        switch ((ULONG)val) {
            case 0:  return "EchoReply";
            case 3:  return "DestUnreachable";
            case 5:  return "Redirect";
            case 8:  return "EchoRequest";
            case 9:  return "RouterAdv";
            case 10: return "RouterSol";
            case 11: return "TimeExceeded";
            case 12: return "ParamProblem";
            case 13: return "Timestamp";
            case 14: return "TimestampReply";
        }
        char buf2[16]; snprintf(buf2, sizeof(buf2), "%llu", (unsigned long long)val); return buf2;
    }
    if (field == "IcmpCode") {
        char buf2[16]; snprintf(buf2, sizeof(buf2), "%llu", (unsigned long long)val); return buf2;
    }
    char buf[24]; snprintf(buf, sizeof(buf), "0x%llX", (unsigned long long)val);
    return buf;
}

// ===================================================================
// Per-handle annotation: append the handle's resolved details to the
// raw hex value of any handle-typed param/return, e.g.
//   "ProcessHandle":  "0x340 -> notepad.exe(pid=9996)"
//   "Handle":         "0x88  -> \\Device\\HarddiskVolume3\\…"
//   "ThreadHandle":   "0xFFFFFFFFFFFFFFFE -> NtCurrentThread"
// Resolution sources (all populated by the kernel-side cache):
//   - process / thread handles  -> e.TargetProcessId / e.TargetImageName
//   - generic named handles     -> e.DataPayload (kernel ObQueryNameString)
//   - falls back to g_procs     -> in case TargetImageName came back empty
// ===================================================================
static bool IsHandleField(const char* f) {
    return strcmp(f, "ProcessHandle")        == 0
        || strcmp(f, "TargetProcessHandle")  == 0
        || strcmp(f, "SourceProcessHandle")  == 0
        || strcmp(f, "ThreadHandle")         == 0
        || strcmp(f, "Handle")               == 0
        || strcmp(f, "SectionHandle")        == 0
        || strcmp(f, "SourceHandle")         == 0
        || strcmp(f, "ParentProcess")        == 0;
}

static std::string FormatHandleValue(const char* eventName, const char* field,
                                     ULONG64 v, const SYSCALL_LOG_ENTRY& e,
                                     const char* payload) {
    char buf[24]; snprintf(buf, sizeof(buf), "0x%llX", (unsigned long long)v);
    std::string out = buf;
    if (v == 0) return out;

    // Pseudo-handle short-circuit — these are kernel-recognised constants
    // that the caller passes when targeting "self".
    if (v == 0xFFFFFFFFFFFFFFFFULL) { out += " -> NtCurrentProcess"; return out; }
    if (v == 0xFFFFFFFFFFFFFFFEULL) { out += " -> NtCurrentThread";  return out; }

    bool isProcLike = (strcmp(field, "ProcessHandle") == 0
                    || strcmp(field, "TargetProcessHandle") == 0
                    || strcmp(field, "SourceProcessHandle") == 0
                    || strcmp(field, "ThreadHandle") == 0
                    || strcmp(field, "ParentProcess") == 0);
    bool isGeneric  = (strcmp(field, "Handle") == 0
                    || strcmp(field, "SectionHandle") == 0
                    || strcmp(field, "SourceHandle") == 0);

    if (isProcLike && e.TargetProcessId) {
        // STAMP_PROC_TARGET only resolves the *primary* process/thread
        // handle the hook decides to stamp — for NtDuplicateObject that
        // is TargetProcessHandle, so SourceProcessHandle has no specific
        // resolution and we skip rather than misattribute.
        if (strcmp(eventName, "NtDuplicateObject") == 0
            && strcmp(field, "SourceProcessHandle") == 0) return out;

        // Cache first (full name from QueryFullProcessImageName via UpsertProc),
        // kernel-stamped TargetImageName second (15-char cap).
        std::string image;
        {
            auto it = g_procs.find(e.TargetProcessId);
            if (it != g_procs.end()) image = it->second.name;
        }
        if (image.empty()) image = ImageBytesToString(e.TargetImageName);
        if (image.empty()) image = "?";
        out += " -> " + image + "(pid=" + std::to_string(e.TargetProcessId) + ")";
    } else if (isGeneric && payload && payload[0]) {
        // Kernel resolved the underlying object name (file path / key path /
        // section name) into DataPayload via ObQueryNameString.
        out += " -> ";
        out += payload;
    }
    return out;
}

// Build a {"FieldName":"value", ...} JSON object for the params section.
// Caller passes the event name, the category, and the (already-escaped)
// payload string for the few syscalls that surface it as a named param.
static std::string BuildParamsJson(const SYSCALL_LOG_ENTRY& e, const char* eventName,
                                   const char* category, const char* payload) {
    std::string out = "{";
    bool first = true;
    auto append = [&](const std::string& k, const std::string& v) {
        if (!first) out += ',';
        out += "\""; out += k; out += "\":\""; out += EscapeJsonStr(v); out += "\"";
        first = false;
    };

    ULONG64 vals[8] = {e.Param1, e.Param2, e.Param3, e.Param4,
                       e.Param5, e.Param6, e.Param7, e.Param8};

    // REGISTRY callbacks are always {NotifyClass, Object} regardless of
    // the resolved RegNt* event name.
    if (strcmp(category, "REGISTRY") == 0) {
        // vals[0] is NotifyClass — 0 (RegNtPreDeleteKey) is legitimate, so
        // resolve via RegNotifyClassName instead of an `if (vals[0])` gate.
        {
            const char* n = RegNotifyClassName(vals[0]);
            if (n) append("NotifyClass", n);
            else {
                char b[32]; snprintf(b, sizeof(b), "0x%llX", (unsigned long long)vals[0]);
                append("NotifyClass", b);
            }
        }
        if (vals[1]) {
            char b[24]; snprintf(b, sizeof(b), "0x%llX", (unsigned long long)vals[1]);
            append("Object", b);
        }
        // RegNtPreSetValueKey (=1): Param3=Type, Param4=DataSize.
        // RegNtPreQueryValueKey (=8): Param3=KeyValueInformationClass.
        // Kernel writes full "\REGISTRY\...\Key\ValueName" into DataPayload
        // via CmCallbackGetKeyObjectIDEx — surface it as a named field.
        if (vals[0] == 1 /*SetValueKey*/) {
            if (vals[2]) {
                char b[24]; snprintf(b, sizeof(b), "%llu", (unsigned long long)vals[2]);
                append("Type", b);
            }
            if (vals[3]) {
                char b[24]; snprintf(b, sizeof(b), "%llu", (unsigned long long)vals[3]);
                append("DataSize", b);
            }
        } else if (vals[0] == 8 /*QueryValueKey*/ && vals[2]) {
            char b[24]; snprintf(b, sizeof(b), "%llu", (unsigned long long)vals[2]);
            append("KeyValueInformationClass", b);
        }
        if (payload && payload[0]) append("KeyPath", payload);
        out += '}';
        return out;
    }

    auto it = g_ParamNames.find(eventName);
    if (it == g_ParamNames.end()) {
        // Unknown event — emit raw p1..p8 (only non-zero) so we still see
        // *something* useful instead of silently dropping the record.
        for (int i = 0; i < 8; i++) {
            if (vals[i] == 0) continue;
            char k[8]; snprintf(k, sizeof(k), "p%d", i + 1);
            char b[24]; snprintf(b, sizeof(b), "0x%llX", (unsigned long long)vals[i]);
            append(k, b);
        }
        out += '}';
        return out;
    }

    const auto& names = it->second;
    // For ICMP/ICMPv6 network events, rename port fields to type/code.
    bool isIcmpEvent = (vals[4] == 1 || vals[4] == 58);  // Protocol in Param5
    for (size_t i = 0; i < names.size() && i < 8; i++) {
        const char* field = names[i];
        const char* effectiveField = field;
        if (isIcmpEvent && strcmp(field, "LocalPort") == 0) effectiveField = "IcmpType";
        if (isIcmpEvent && strcmp(field, "RemotePort") == 0) effectiveField = "IcmpCode";
        // Skip placeholder fields (used for unused param slots in V6/IPPkt)
        if (strncmp(field, "_skip", 5) == 0 || strncmp(field, "_unused", 7) == 0) continue;
        ULONG64 v = vals[i];
        // Skip zero-valued params except where 0 is meaningful.
        if (v == 0 && strcmp(field, "Alertable") != 0 &&
                       strcmp(field, "CreateDisposition") != 0) continue;
        // Surface the payload-backed fields verbatim — the kernel writes
        // the actual string into DataPayload so the raw pointer value is
        // useless to the consumer.
        if ((strcmp(eventName, "NtOpenProcess") == 0 && strcmp(field, "ObjectAttributes") == 0) ||
            (strcmp(eventName, "NtLoadDriver")  == 0 && strcmp(field, "DriverServiceName") == 0)) {
            if (payload && payload[0]) { append(field, payload); continue; }
        }
        // Handle-typed fields get their kernel-resolved details appended:
        //   "0x340 -> notepad.exe(pid=9996)"     for process / thread handles
        //   "0x88  -> \Device\HarddiskVolume3\…" for files / keys / sections
        //   "0xFFFFFFFFFFFFFFFF -> NtCurrentProcess" for pseudo-handles
        if (IsHandleField(field)) {
            append(effectiveField, FormatHandleValue(eventName, field, v, e, payload));
            continue;
        }
        append(effectiveField, DecodeField(eventName, effectiveField, v));
    }
    // MAC Ethernet events: append the interface MAC address from DataPayload
    // (6 raw bytes, formatted as colon-hex).
    if (strstr(eventName, "MacEthernet")) {
        const UCHAR* m = e.DataPayload;
        char macStr[18];
        snprintf(macStr, sizeof(macStr), "%02X:%02X:%02X:%02X:%02X:%02X",
            m[0], m[1], m[2], m[3], m[4], m[5]);
        append("InterfaceMacAddress", macStr);
    }
    // WFP network events: emit captured packet payload as plain hex string.
    // Param6 holds the byte count; offset depends on event type
    // (V6 = 32, MAC = 6, V4/ALE/Transport/IP Packet = 0).
    if (e.SSN >= 0x4E01 && e.SSN <= 0x4E0E && e.Param6 > 0) {
        ULONG64 payloadLen = e.Param6;
        if (payloadLen > MAX_PAYLOAD) payloadLen = MAX_PAYLOAD;
        int offset = 0;
        if (e.SSN == 0x4E02 || e.SSN == 0x4E04 ||  // ALE V6
            e.SSN == 0x4E06 || e.SSN == 0x4E08 ||  // Transport V6
            e.SSN == 0x4E0A || e.SSN == 0x4E0C)     // IP Packet V6
            offset = 32;
        else if (e.SSN >= 0x4E0D && e.SSN <= 0x4E0E) // MAC Ethernet
            offset = 6;
        // Clamp: can't read past the buffer
        if ((ULONG64)offset + payloadLen > MAX_PAYLOAD)
            payloadLen = MAX_PAYLOAD - offset;
        std::string hex;
        hex.reserve((size_t)payloadLen * 2);
        for (ULONG64 i = 0; i < payloadLen; i++) {
            static const char hextab[] = "0123456789abcdef";
            UCHAR b = e.DataPayload[offset + i];
            hex.push_back(hextab[b >> 4]);
            hex.push_back(hextab[b & 0xF]);
        }
        if (!first) out += ',';
        out += "\"Payload\":\"";
        out += EscapeJsonStr(hex);
        out += "\"";
        first = false;
    }
    out += '}';
    return out;
}

// Build a {"status":"...", "status_name":"...", <named return fields>:...}
// JSON object. Only fields the kernel actually populated get emitted.
static std::string BuildReturnsJson(const SYSCALL_LOG_ENTRY& e, const char* eventName) {
    std::string out = "{";
    bool first = true;
    auto append = [&](const std::string& k, const std::string& v) {
        if (!first) out += ',';
        out += "\""; out += k; out += "\":\""; out += EscapeJsonStr(v); out += "\"";
        first = false;
    };

    char statusBuf[24];
    snprintf(statusBuf, sizeof(statusBuf), "0x%llX", (unsigned long long)e.Returns.ResultStatus);
    append("status", statusBuf);
    append("status_name", DecodeNtStatus(e.Returns.ResultStatus));

#define EMIT_RET(name)                                                      \
    do {                                                                    \
        if (e.Returns.name)                                                 \
            append(#name, DecodeField(eventName, #name, e.Returns.name));   \
    } while (0)
    EMIT_RET(BaseAddress);
    EMIT_RET(RegionSize);
    EMIT_RET(NumberOfBytesWritten);
    EMIT_RET(NumberOfBytesRead);
    EMIT_RET(ReturnLength);

    // TargetHandle / TokenHandle are output handles — annotate them with
    // the resolution the kernel already produced for the same record.
    //   NtOpenProcess          -> TargetHandle points to the opened process,
    //                             so TargetProcessId/TargetImageName apply.
    //   NtDuplicateObject      -> TargetHandle is the duplicated handle in
    //                             the target process; the underlying object
    //                             is the same as SourceHandle which the
    //                             kernel resolved into DataPayload.
    //   NtOpenProcessToken/Ex  -> TokenHandle is the opened token; the owning
    //                             process is in TargetProcessId/Image.
    //   NtOpenThreadToken/Ex   -> TokenHandle is the opened token; the owning
    //                             thread's process is in TargetProcessId/Image.
    if (e.Returns.TargetHandle) {
        if (strcmp(eventName, "NtOpenProcess") == 0)
            append("TargetHandle", FormatHandleValue(eventName, "ProcessHandle",
                       e.Returns.TargetHandle, e, NULL));
        else if (strcmp(eventName, "NtDuplicateObject") == 0)
            append("TargetHandle", FormatHandleValue(eventName, "Handle",
                       e.Returns.TargetHandle, e,
                       (const char*)e.DataPayload));
        else
            EMIT_RET(TargetHandle);
    }
    if (e.Returns.TokenHandle) {
        if (strncmp(eventName, "NtOpen", 6) == 0)
            append("TokenHandle", FormatHandleValue(eventName, "ProcessHandle",
                       e.Returns.TokenHandle, e, NULL));
        else
            EMIT_RET(TokenHandle);
    }
    EMIT_RET(ViewSize);
    EMIT_RET(PreviousSuspendCount);
    EMIT_RET(ExitStatus);
    EMIT_RET(OldProtect);
    EMIT_RET(NewProtect);
    EMIT_RET(NumberOfBytesToWrite);
    EMIT_RET(NumberOfBytesToRead);
    EMIT_RET(AllocationType);
    EMIT_RET(Protect);
    EMIT_RET(FreeType);
    EMIT_RET(ZeroBits);
    EMIT_RET(CommitSize);
    EMIT_RET(InheritDisposition);
    EMIT_RET(AllocationType2);
    EMIT_RET(Win32Protect);
    EMIT_RET(MemoryInformationClass);
    EMIT_RET(ThreadInformationClass);
    EMIT_RET(ProcessInformationClass);
    EMIT_RET(SystemInformationClass);
#undef EMIT_RET
    out += '}';
    return out;
}

// Per-event semantic decoder. Returns a one-line "param view" string the
// caller appends to the formatted record. Falls back to hex when no
// specialised decoder applies.
static std::string DecodeParams(const SYSCALL_LOG_ENTRY& e, const char* api) {
    char buf[256];
    if (e.SSN == g_Map_NtAllocVM) {
        snprintf(buf, sizeof(buf), "base=0x%llX size=0x%llX prot=%s",
            (unsigned long long)e.Param2, (unsigned long long)e.Param3,
            FlagsToString(e.Param4, kPageProtect).c_str());
        return buf;
    }
    if (e.SSN == g_Map_NtProtectVM) {
        snprintf(buf, sizeof(buf), "base=0x%llX newProt=%s",
            (unsigned long long)e.Param2, FlagsToString(e.Param3, kPageProtect).c_str());
        return buf;
    }
    if (e.SSN == g_Map_NtWriteVM || e.SSN == g_Map_NtReadVM) {
        snprintf(buf, sizeof(buf), "base=0x%llX size=0x%llX",
            (unsigned long long)e.Param2, (unsigned long long)e.Param3);
        return buf;
    }
    if (e.SSN == g_Map_NtFreeVM) {
        snprintf(buf, sizeof(buf), "base=0x%llX type=%s",
            (unsigned long long)e.Param2, FlagsToString(e.Param3, kAllocType).c_str());
        return buf;
    }
    if (e.SSN == g_Map_NtMapView) {
        snprintf(buf, sizeof(buf), "section=0x%llX base=0x%llX viewSize=0x%llX",
            (unsigned long long)e.Param1, (unsigned long long)e.Param3, (unsigned long long)e.Param4);
        return buf;
    }
    if (e.SSN == g_Map_NtOpenProcess) {
        snprintf(buf, sizeof(buf), "handle=0x%llX access=%s",
            (unsigned long long)e.Param1, FlagsToString(e.Param2, kProcAccess).c_str());
        return buf;
    }
    if (e.SSN == g_Map_NtTerminateProcess) {
        snprintf(buf, sizeof(buf), "exitStatus=%s", DecodeNtStatus(e.Param2).c_str());
        return buf;
    }
    if (e.SSN == g_Map_NtTerminateThread) {
        snprintf(buf, sizeof(buf), "exitStatus=%s", DecodeNtStatus(e.Param2).c_str());
        return buf;
    }
    if (e.SSN == g_Map_NtOpenProcessToken || e.SSN == g_Map_NtOpenProcessTokenEx) {
        snprintf(buf, sizeof(buf), "access=0x%llX token=0x%llX",
            (unsigned long long)e.Param2, (unsigned long long)e.Param3);
        return buf;
    }
    if (e.SSN == g_Map_NtOpenThreadToken || e.SSN == g_Map_NtOpenThreadTokenEx) {
        snprintf(buf, sizeof(buf), "access=%s token=0x%llX",
            FlagsToString(e.Param2, kThreadAccess).c_str(), (unsigned long long)e.Param3);
        return buf;
    }
    if (e.SSN == g_Map_NtSetInfoProcess || e.SSN == g_Map_NtQueryInfoProcess) {
        snprintf(buf, sizeof(buf), "class=%s", DecodeProcInfoClass((ULONG)e.Param2));
        return buf;
    }
    if (e.SSN == g_Map_NtSetInfoThread || e.SSN == g_Map_NtQueryInfoThread) {
        snprintf(buf, sizeof(buf), "class=%s", DecodeThreadInfoClass((ULONG)e.Param2));
        return buf;
    }
    if (e.SSN == g_Map_NtDupObj) {
        snprintf(buf, sizeof(buf), "srcHandle=0x%llX newHandle=0x%llX",
            (unsigned long long)e.Param2, (unsigned long long)e.Param4);
        return buf;
    }
    if (e.SSN == g_Map_NtQuerySys) {
        snprintf(buf, sizeof(buf), "class=%llu len=%llu",
            (unsigned long long)e.Param1, (unsigned long long)e.Param2);
        return buf;
    }
    if (e.SSN == g_Map_NtClose) {
        snprintf(buf, sizeof(buf), "handle=0x%llX", (unsigned long long)e.Param1);
        return buf;
    }
    if (e.SSN == g_Map_NtDelayExecution) {
        long long t = (long long)e.Param2;
        snprintf(buf, sizeof(buf), "alertable=%llu interval=%lld(100ns)",
            (unsigned long long)e.Param1, t);
        return buf;
    }
    if (e.SSN == g_Map_NtCreateSection) {
        snprintf(buf, sizeof(buf), "access=0x%llX prot=%s attrib=%s",
            (unsigned long long)e.Param2,
            FlagsToString(e.Param5, kPageProtect).c_str(),
            FlagsToString(e.Param6, kSectionAttrib).c_str());
        return buf;
    }
    if (e.SSN == g_Map_NtOpenSection) {
        snprintf(buf, sizeof(buf), "access=0x%llX",
            (unsigned long long)e.Param2);
        return buf;
    }
    if (e.SSN == g_Map_NtCreateProcessEx) {
        snprintf(buf, sizeof(buf), "parent=0x%llX section=0x%llX flags=0x%llX",
            (unsigned long long)e.Param4, (unsigned long long)e.Param6,
            (unsigned long long)e.Param5);
        return buf;
    }
    if (e.SSN == g_Map_NtAddAtom) {
        snprintf(buf, sizeof(buf), "atomLen=%llu atom=0x%llX",
            (unsigned long long)e.Param2, (unsigned long long)e.Param3);
        return buf;
    }
    if (e.SSN == g_Map_NtQueryInfoAtom) {
        snprintf(buf, sizeof(buf), "atom=0x%llX infoClass=%llu len=%llu",
            (unsigned long long)e.Param1, (unsigned long long)e.Param2, (unsigned long long)e.Param3);
        return buf;
    }
    if (e.SSN == g_Map_NtOpenThread) {
        snprintf(buf, sizeof(buf), "handle=0x%llX access=0x%llX targetPid=%llu targetTid=%llu",
            (unsigned long long)e.Param1, (unsigned long long)e.Param2,
            (unsigned long long)e.Param5, (unsigned long long)e.Param6);
        return buf;
    }
    // Generic fallback
    snprintf(buf, sizeof(buf), "p1=0x%llX p2=0x%llX p3=0x%llX p4=0x%llX",
        (unsigned long long)e.Param1, (unsigned long long)e.Param2,
        (unsigned long long)e.Param3, (unsigned long long)e.Param4);
    (void)api;
    return buf;
}

void ProcessEntry(PSYSCALL_LOG_ENTRY e, BOOL emitFiltered = TRUE) {
    BOOL doConsole = g_Verbose && emitFiltered;
    // Extract the direct-syscall flag before any SSN comparisons.
    // Bit 31 of the SSN field is set by the driver when the user-mode RIP
    // is outside ntdll.dll (indicating a direct/indirect syscall invocation).
    BOOL isDirectSyscall   = (e->SSN & SSN_FLAG_DIRECT_SYSCALL) != 0;
    BOOL isDriverOrigin    = (e->SSN & SSN_FLAG_DRIVER_ORIGIN) != 0;
    BOOL isIndirectSyscall = (e->SSN & SSN_FLAG_INDIRECT_SYSCALL) != 0 || (e->EntryFlags & ENTRY_FLAG_INDIRECT_SYSCALL) != 0;
    BOOL isWow64           = (e->SSN & SSN_FLAG_WOW64) != 0 || (e->EntryFlags & ENTRY_FLAG_WOW64) != 0;
    BOOL isUnbackedCaller  = (e->EntryFlags & ENTRY_FLAG_UNBACKED_CALLER) != 0;
    ULONG rawSSN = e->SSN & ~SSN_ALL_FLAGS_MASK;
    // Replace e->SSN with the masked version for all downstream logic.
    // The original e->SSN (with flag) is still available if needed.
    ULONG savedSSN = e->SSN;
    e->SSN = rawSSN;
    char escapedPayload[MAX_PAYLOAD * 2] = { 0 };
    // For MAC Ethernet events, DataPayload is a raw 6-byte MAC address, not
    // an ASCII string. Format it as colon-hex. For IPPkt V6 events, it's
    // 32 bytes of raw IPv6 address pair. In all other cases, DataPayload is
    // a NUL-terminated ASCII string and EscapeJsonString handles it.
    if (e->SSN >= 0x4E0D && e->SSN <= 0x4E0E) {
        // MAC Ethernet: format 6 raw bytes as "XX:XX:XX:XX:XX:XX"
        const UCHAR* m = e->DataPayload;
        snprintf(escapedPayload, sizeof(escapedPayload),
            "%02X:%02X:%02X:%02X:%02X:%02X", m[0], m[1], m[2], m[3], m[4], m[5]);
    } else if ((e->SSN == 0x4E02 || e->SSN == 0x4E04 ||  // ALE V6
                e->SSN == 0x4E06 || e->SSN == 0x4E08 ||  // Transport V6
                e->SSN == 0x4E0A || e->SSN == 0x4E0C) && // IPPkt V6
               e->DataPayload[0] != 0) {
        // Any V6 network event: DataPayload is 32 bytes of raw IPv6 address pair.
        const UCHAR* a = e->DataPayload;
        const UCHAR* b = e->DataPayload + 16;
        snprintf(escapedPayload, sizeof(escapedPayload),
            "%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x_%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x",
            a[0],a[1],a[2],a[3],a[4],a[5],a[6],a[7],a[8],a[9],a[10],a[11],a[12],a[13],a[14],a[15],
            b[0],b[1],b[2],b[3],b[4],b[5],b[6],b[7],b[8],b[9],b[10],b[11],b[12],b[13],b[14],b[15]);
    } else if (e->SSN >= 0x4E01 && e->SSN <= 0x4E0C) {
        // WFP V4 network events: DataPayload may contain binary packet data
        // from CopyLayerPayload. Hex payload is already in params.Payload
        // (emitted by BuildParamsJson). Leave top-level payload empty.
    } else if (e->DataPayload[0] != 0) {
        EscapeJsonString(e->DataPayload, escapedPayload);
    }

    // Refresh the process table from kernel-supplied identity fields.
    UpsertProc(e->ProcessId, e->ImageName, e->ParentProcessId);
    // Ensure the parent PID has an entry so parent_image can resolve later.
    if (e->ParentProcessId)
        UpsertProc(e->ParentProcessId, nullptr, 0);
    if (e->TargetProcessId)
        UpsertProc(e->TargetProcessId, e->TargetImageName, 0);
    if (e->SSN == 0x888) {
        // Param1=child, Param2=parent. Use TargetProcessId/TargetImageName too.
        UpsertProc((DWORD)e->Param1, e->TargetImageName, (DWORD)e->Param2);
    }
    if (e->SSN == 0x889) {
        auto it = g_procs.find((DWORD)e->Param1);
        if (it != g_procs.end()) it->second.exited = true;
    }

    const char* category = "UNKNOWN";
    const char* eventName = "Unknown";
    std::string callerLabel = PidLabel(e->ProcessId);
    std::string parentLabel = e->ParentProcessId ? PidLabel(e->ParentProcessId) : "";
    std::string targetLabel = e->TargetProcessId ? PidLabel(e->TargetProcessId) : "";
    std::string statusName  = DecodeNtStatus(e->Returns.ResultStatus);

    if (e->SSN == 0x999) {
        category = "REGISTRY"; eventName = GetRegistryOperationName((ULONG)e->Param1);
        if (doConsole) {
            printf("[REGISTRY] %s | TID:%lu | %s\n", callerLabel.c_str(), e->ThreadId, eventName);
            if (!parentLabel.empty()) printf("  ├─ parent: %s\n", parentLabel.c_str());
            if (e->DataPayload[0] != 0) printf("  └─ key: %s\n", e->DataPayload);
            printf("\n");
        }
    }
    else if (e->SSN == 0x888) {
        category = "PROCESS"; eventName = "ProcessCreate";
        if (doConsole) {
            printf("[PROCESS]  %s spawned %s\n", callerLabel.c_str(),
                e->TargetProcessId ? PidLabel(e->TargetProcessId).c_str() : "?");
            printf("  └─ child PID=%llu, parent PID=%llu\n\n",
                (unsigned long long)e->Param1, (unsigned long long)e->Param2);
        }
    }
    else if (e->SSN == 0x889) {
        category = "PROCESS"; eventName = "ProcessExit";
        if (doConsole) {
            printf("[PROCESS]  exit %s (pid %llu)\n\n", PidLabel((DWORD)e->Param1).c_str(),
                (unsigned long long)e->Param1);
        }
    }
    else if (e->SSN == 0x777) {
        category = "THREAD"; eventName = "ThreadCreate";
        if (doConsole) {
            const char* threadScope = (e->TargetProcessId > 0 && e->TargetProcessId != e->ProcessId) ? "REMOTE" : "LOCAL";
            printf("[THREAD]   %s | new TID=%llu in %s [%s]\n\n", callerLabel.c_str(),
                (unsigned long long)e->Param2, PidLabel((DWORD)e->Param1).c_str(), threadScope);
        }
    }
    else if (e->SSN >= 0xF01 && e->SSN <= 0xF0A) {
        category = "FILE_SYSTEM";
        const char* api = "?";
        std::string params;
        char tmp[128];
        if (e->SSN == 0xF01) {
            api = "NtCreateFile";
            snprintf(tmp, sizeof(tmp), "access=%s opts=0x%llX",
                FlagsToString(e->Param1, kFileAccess).c_str(),
                (unsigned long long)e->Param2);
            params = tmp;
        } else if (e->SSN == 0xF02) {
            api = "NtWriteFile";
            snprintf(tmp, sizeof(tmp), "len=0x%llX off=0x%llX",
                (unsigned long long)e->Param1, (unsigned long long)e->Param2);
            params = tmp;
        } else if (e->SSN == 0xF03) {
            api = "NtSetInformationFile";
            snprintf(tmp, sizeof(tmp), "class=%s", DecodeFileInfoClass((ULONG)e->Param1));
            params = tmp;
        } else if (e->SSN == 0xF04) {
            api = "NtDeviceIoControlFile";
            params = "ioctl=" + DecodeIoctl(e->Param1);
        } else if (e->SSN == 0xF05) {
            api = "NtQueryAttributesFile";
            snprintf(tmp, sizeof(tmp), "class=%s", DecodeFileInfoClass((ULONG)e->Param1));
            params = tmp;
        } else if (e->SSN == 0xF06) {
            api = "NtReadFile";
            snprintf(tmp, sizeof(tmp), "len=0x%llX off=0x%llX",
                (unsigned long long)e->Param1, (unsigned long long)e->Param2);
            params = tmp;
        } else if (e->SSN == 0xF07) {
            api = "NtCleanup";
            params = "(last close of file)";
        } else if (e->SSN == 0xF08) {
            api = "NtFsControlFile";
            snprintf(tmp, sizeof(tmp), "fsctl=%s in=%llu out=%llu",
                DecodeIoctl(e->Param1).c_str(),
                (unsigned long long)e->Param2, (unsigned long long)e->Param3);
            params = tmp;
        } else if (e->SSN == 0xF09) {
            api = "NtQueryDirectoryFile";
            snprintf(tmp, sizeof(tmp), "minor=%llu len=%llu class=%s",
                (unsigned long long)e->Param1, (unsigned long long)e->Param2,
                DecodeFileInfoClass((ULONG)e->Param3));
            params = tmp;
        } else if (e->SSN == SSN_FS_DELETE_SNAPSHOT) {
            api = "FileDeleteSnapshot";
            snprintf(tmp, sizeof(tmp), "disp=%llu opts=0x%llX",
                (unsigned long long)e->Param1, (unsigned long long)e->Param2);
            params = tmp;
        }
        eventName = api;
        if (doConsole) {
            printf("[FILE I/O] %s | TID:%lu | %s\n", callerLabel.c_str(), e->ThreadId, api);
            if (!parentLabel.empty()) printf("  ├─ parent: %s\n", parentLabel.c_str());
            printf("  ├─ %s\n", params.c_str());
            printf("  ├─ status: %s\n", statusName.c_str());
            if (e->DataPayload[0] != 0) printf("  └─ path: %s\n", e->DataPayload);
            printf("\n");
        }
    }
    else if (e->SSN >= 0xA01 && e->SSN <= 0xA05) {
        category = "WIN32K";
        const char* api = "?";
        std::string params;
        char tmp[256];
        if (e->SSN == 0xA01) {
            api = "NtUserSetWindowLongPtr";
            snprintf(tmp, sizeof(tmp), "hwnd=0x%llX index=%lld newLong=0x%llX",
                (unsigned long long)e->Param1, (long long)e->Param2, (unsigned long long)e->Param3);
            params = tmp;
        } else if (e->SSN == 0xA02) {
            api = "NtUserSetProp";
            snprintf(tmp, sizeof(tmp), "hwnd=0x%llX atom=0x%llX data=0x%llX",
                (unsigned long long)e->Param1, (unsigned long long)e->Param2, (unsigned long long)e->Param3);
            params = tmp;
        } else if (e->SSN == 0xA03) {
            api = "NtUserSendMessage";
            snprintf(tmp, sizeof(tmp), "hwnd=0x%llX msg=0x%llX wp=0x%llX lp=0x%llX",
                (unsigned long long)e->Param1, (unsigned long long)e->Param2,
                (unsigned long long)e->Param3, (unsigned long long)e->Param4);
            params = tmp;
        } else if (e->SSN == 0xA04) {
            api = "NtUserPostMessage";
            snprintf(tmp, sizeof(tmp), "hwnd=0x%llX msg=0x%llX wp=0x%llX lp=0x%llX",
                (unsigned long long)e->Param1, (unsigned long long)e->Param2,
                (unsigned long long)e->Param3, (unsigned long long)e->Param4);
            params = tmp;
        } else if (e->SSN == 0xA05) {
            api = "NtUserMessageCall";
            snprintf(tmp, sizeof(tmp), "hwnd=0x%llX msg=0x%llX wp=0x%llX lp=0x%llX",
                (unsigned long long)e->Param1, (unsigned long long)e->Param2,
                (unsigned long long)e->Param3, (unsigned long long)e->Param4);
            params = tmp;
        }
        eventName = api;
        if (doConsole) {
            printf("[WIN32K]  %s | %s | %s\n", callerLabel.c_str(), api, params.c_str());
            if (e->WrittenDataLen > 0) {
                char preview[33] = {};
                for (int i = 0; i < 16 && i < (int)e->WrittenDataLen; i++) {
                    static const char ht[] = "0123456789abcdef";
                    preview[i*2]   = ht[e->WrittenData[i] >> 4];
                    preview[i*2+1] = ht[e->WrittenData[i] & 0xF];
                }
                printf("  └─ written_data: %s%s\n", preview, e->WrittenDataLen > 16 ? "..." : "");
            }
            printf("\n");
        }
    }
    else if (e->SSN >= 0x4E01 && e->SSN <= 0x4E0E) {
        // ----- NETWORK (WFP callouts) -----
        // ALE:           0x4E01 ConnectV4 / 0x4E02 ConnectV6 / 0x4E03 AcceptV4 / 0x4E04 AcceptV6
        // Transport:      0x4E05 OutTransportV4 / 0x4E06 OutTransportV6
        //                0x4E07 InTransportV4  / 0x4E08 InTransportV6
        // IP Packet:      0x4E09 OutIPPktV4 / 0x4E0A OutIPPktV6
        //                0x4E0B InIPPktV4  / 0x4E0C InIPPktV6
        // MAC Ethernet:   0x4E0D InMacEth  / 0x4E0E OutMacEth
        category = "NETWORK";
        bool isTransport = (e->SSN >= 0x4E05 && e->SSN <= 0x4E08);
        bool isIPPkt    = (e->SSN >= 0x4E09 && e->SSN <= 0x4E0C);
        bool isMacEth   = (e->SSN >= 0x4E0D && e->SSN <= 0x4E0E);

        if (isTransport) {
            bool isV6 = (e->SSN == 0x4E06 || e->SSN == 0x4E08);
            bool inbound = (e->SSN == 0x4E07 || e->SSN == 0x4E08);
            eventName = inbound
                ? (isV6 ? "InboundTransportV6" : "InboundTransportV4")
                : (isV6 ? "OutboundTransportV6" : "OutboundTransportV4");
            const char* protoName = "?";
            switch ((ULONG)e->Param5) { case 6: protoName="TCP"; break; case 17: protoName="UDP"; break; case 1: protoName="ICMP"; break; case 58: protoName="ICMPv6"; break; }
            char tmp[160];
            if (!isV6) {
                ULONG l = (ULONG)e->Param1, r = (ULONG)e->Param3;
                snprintf(tmp, sizeof(tmp),
                    "%s %u.%u.%u.%u:%llu -> %u.%u.%u.%u:%llu",
                    protoName,
                    (l >> 24) & 0xFF, (l >> 16) & 0xFF, (l >> 8) & 0xFF, l & 0xFF, (unsigned long long)e->Param2,
                    (r >> 24) & 0xFF, (r >> 16) & 0xFF, (r >> 8) & 0xFF, r & 0xFF, (unsigned long long)e->Param4);
            } else {
                const UCHAR* a = e->DataPayload;
                const UCHAR* b = e->DataPayload + 16;
                char la[64], rb[64];
                snprintf(la, sizeof(la),
                    "%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x",
                    a[0],a[1],a[2],a[3],a[4],a[5],a[6],a[7],a[8],a[9],a[10],a[11],a[12],a[13],a[14],a[15]);
                snprintf(rb, sizeof(rb),
                    "%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x",
                    b[0],b[1],b[2],b[3],b[4],b[5],b[6],b[7],b[8],b[9],b[10],b[11],b[12],b[13],b[14],b[15]);
                snprintf(tmp, sizeof(tmp), "%s [%s]:%llu -> [%s]:%llu",
                    protoName, la, (unsigned long long)e->Param2, rb, (unsigned long long)e->Param4);
            }
            if (doConsole) {
                printf("[NETWORK] %s | TID:%lu | %s\n", callerLabel.c_str(), e->ThreadId, eventName);
                if (!parentLabel.empty()) printf("  ├─ parent: %s\n", parentLabel.c_str());
                printf("  └─ %s\n\n", tmp);
            }
        }
        else if (isIPPkt) {
            bool isV6 = (e->SSN == 0x4E0A || e->SSN == 0x4E0C);
            bool inbound = (e->SSN == 0x4E0B || e->SSN == 0x4E0C);
            eventName = inbound
                ? (isV6 ? "InboundIPPktV6" : "InboundIPPktV4")
                : (isV6 ? "OutboundIPPktV6" : "OutboundIPPktV4");
            char tmp[128];
            if (!isV6) {
                ULONG l = (ULONG)e->Param1, r = (ULONG)e->Param3;
                snprintf(tmp, sizeof(tmp), "%u.%u.%u.%u -> %u.%u.%u.%u",
                    (l >> 24) & 0xFF, (l >> 16) & 0xFF, (l >> 8) & 0xFF, l & 0xFF,
                    (r >> 24) & 0xFF, (r >> 16) & 0xFF, (r >> 8) & 0xFF, r & 0xFF);
            } else {
                const UCHAR* a = e->DataPayload;
                const UCHAR* b = e->DataPayload + 16;
                char la[64], rb[64];
                snprintf(la, sizeof(la),
                    "%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x",
                    a[0],a[1],a[2],a[3],a[4],a[5],a[6],a[7],a[8],a[9],a[10],a[11],a[12],a[13],a[14],a[15]);
                snprintf(rb, sizeof(rb),
                    "%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x",
                    b[0],b[1],b[2],b[3],b[4],b[5],b[6],b[7],b[8],b[9],b[10],b[11],b[12],b[13],b[14],b[15]);
                snprintf(tmp, sizeof(tmp), "[%s] -> [%s]", la, rb);
            }
            if (doConsole) {
                printf("[NETWORK] PID:0 | TID:%lu | %s\n", e->ThreadId, eventName);
                printf("  └─ %s\n\n", tmp);
            }
        }
        else if (isMacEth) {
            bool inbound = (e->SSN == 0x4E0D);
            eventName = inbound ? "InboundMacEthernet" : "OutboundMacEthernet";
            const UCHAR* mac = e->DataPayload;
            const char* etName = "?";
            switch ((ULONG)e->Param1) { case 0x0800: etName="IPv4"; break; case 0x0806: etName="ARP"; break; case 0x86DD: etName="IPv6"; break; }
            char tmp[128];
            snprintf(tmp, sizeof(tmp), "%s %02X:%02X:%02X:%02X:%02X:%02X etherType=%s(0x%04llX) ndisPort=%llu",
                eventName, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5],
                etName, (unsigned long long)e->Param1, (unsigned long long)e->Param2);
            if (doConsole) {
                printf("[NETWORK] PID:0 | TID:%lu | %s\n", e->ThreadId, eventName);
                printf("  └─ %s\n\n", tmp);
            }
        }
        else {
            // ALE callouts (original 0x4E01-0x4E04)
            bool isV6 = (e->SSN == 0x4E02 || e->SSN == 0x4E04);
            bool inbound = (e->SSN == 0x4E03 || e->SSN == 0x4E04);
            eventName = inbound
                ? (isV6 ? "AcceptV6" : "AcceptV4")
                : (isV6 ? "ConnectV6" : "ConnectV4");
            const char* protoName = "?";
            switch ((ULONG)e->Param5) { case 6: protoName="TCP"; break; case 17: protoName="UDP"; break; case 1: protoName="ICMP"; break; case 58: protoName="ICMPv6"; break; }
            char tmp[160];
            if (!isV6) {
                ULONG l = (ULONG)e->Param1, r = (ULONG)e->Param3;
                snprintf(tmp, sizeof(tmp),
                    "%s %u.%u.%u.%u:%llu -> %u.%u.%u.%u:%llu",
                    protoName,
                    (l >> 24) & 0xFF, (l >> 16) & 0xFF, (l >> 8) & 0xFF, l & 0xFF, (unsigned long long)e->Param2,
                    (r >> 24) & 0xFF, (r >> 16) & 0xFF, (r >> 8) & 0xFF, r & 0xFF, (unsigned long long)e->Param4);
            } else {
                const UCHAR* a = e->DataPayload;
                const UCHAR* b = e->DataPayload + 16;
                char la[64], rb[64];
                snprintf(la, sizeof(la),
                    "%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x",
                    a[0],a[1],a[2],a[3],a[4],a[5],a[6],a[7],a[8],a[9],a[10],a[11],a[12],a[13],a[14],a[15]);
                snprintf(rb, sizeof(rb),
                    "%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x",
                    b[0],b[1],b[2],b[3],b[4],b[5],b[6],b[7],b[8],b[9],b[10],b[11],b[12],b[13],b[14],b[15]);
                snprintf(tmp, sizeof(tmp), "%s [%s]:%llu -> [%s]:%llu",
                    protoName, la, (unsigned long long)e->Param2, rb, (unsigned long long)e->Param4);
            }
            if (doConsole) {
                printf("[NETWORK] %s | TID:%lu | %s\n", callerLabel.c_str(), e->ThreadId, eventName);
                if (!parentLabel.empty()) printf("  ├─ parent: %s\n", parentLabel.c_str());
                printf("  └─ %s\n\n", tmp);
            }
        }
    }
    else if (e->SSN >= SSN_DRIVER_MIN && e->SSN <= SSN_DRIVER_MAX) {
        category = "DRIVER";
        switch (e->SSN) {
            case SSN_DRIVER_INFO:   eventName = "DriverInfo";   break;
            case SSN_DRIVER_IOCTL:  eventName = "DriverIoctl";  break;
            case SSN_DRIVER_IRP:    eventName = "DriverIrp";    break;
            case SSN_DRIVER_API:    eventName = "DriverApi";    break;
            case SSN_DRIVER_LOAD:       eventName = "DriverLoad";      break;
            case SSN_DRIVER_UNLOAD:     eventName = "DriverUnload";    break;
            case SSN_DRIVER_IOCTL_DONE: eventName = "DriverIoctlDone"; break;
            default:                    eventName = "DriverEvent";     break;
        }
        // DriverApi ships the hooked kernel API name in the payload as
        // "Api" (or "Api|object-name"). Use it as the event name so rows
        // group per-API in the JSONL / viewer.
        if (e->SSN == SSN_DRIVER_API && e->DataPayload[0] != 0) {
            static thread_local char apiBuf[MAX_PAYLOAD];
            strncpy(apiBuf, (const char*)e->DataPayload, MAX_PAYLOAD - 1);
            apiBuf[MAX_PAYLOAD - 1] = 0;
            char* bar = strchr(apiBuf, '|');
            if (bar) *bar = 0;
            eventName = apiBuf;
        }
        if (doConsole) {
            printf("[DRIVER]   %s | TID:%lu | %s\n", callerLabel.c_str(), e->ThreadId, eventName);
            if (!parentLabel.empty()) printf("  ├─ parent: %s\n", parentLabel.c_str());
            if (e->SSN == SSN_DRIVER_IOCTL) {
                printf("  ├─ ioctl: %s\n", DecodeIoctl(e->Param1).c_str());
                printf("  └─ in:%llu out:%llu ret:%llu requestor:%llu\n\n",
                    (unsigned long long)e->Param2, (unsigned long long)e->Param3,
                    (unsigned long long)e->Param4, (unsigned long long)e->Param5);
            } else if (e->SSN == SSN_DRIVER_IRP) {
                printf("  └─ %s len:%llu requestor:%llu\n\n",
                    DecodeIrpMajor((ULONG)e->Param1), (unsigned long long)e->Param2,
                    (unsigned long long)e->Param5);
            } else {
                printf("  └─ ret: %s\n\n", statusName.c_str());
            }
        }
    }
    else if (e->SSN != 0) {
        category = "KERNEL"; eventName = GetApiName(e->SSN);
        std::string params = DecodeParams(*e, eventName);
        const char* kernelScope = (e->TargetProcessId > 0 && e->TargetProcessId != e->ProcessId) ? " [REMOTE]" : (e->TargetProcessId > 0 ? " [LOCAL]" : "");
        if (doConsole) {
            printf("[KERNEL]   %s | TID:%lu | %s (SSN:0x%03X)%s%s\n", callerLabel.c_str(), e->ThreadId, eventName, e->SSN,
                isDirectSyscall ? " [DIRECT_SYSCALL]" : "", kernelScope);
            if (!parentLabel.empty()) printf("  ├─ parent: %s\n", parentLabel.c_str());
            if (!targetLabel.empty()) printf("  ├─ target: %s\n", targetLabel.c_str());
            printf("  ├─ %s\n", params.c_str());
            // Kernel-side handle resolution surfaces here — file/key/section
            // names for NtClose, NtMapViewOfSection, NtDuplicateObject, etc.
            if (e->DataPayload[0] != 0) printf("  ├─ object: %s\n", e->DataPayload);
            printf("  └─ ret: %s\n\n", statusName.c_str());
        }
    }

    if ((g_RawJsonFile || g_AllRawJsonFile) && e->SSN != 0) {
        std::string parentName;
        if (e->ParentProcessId) {
            auto pit = g_procs.find(e->ParentProcessId);
            if (pit != g_procs.end()) {
                parentName = pit->second.name;
            } else {
                // Parent PID not in table yet — try a live OS lookup.
                parentName = FetchImageFromOs(e->ParentProcessId);
            }
            if (parentName.empty() && e->ParentProcessId)
                parentName = "<unknown>";
        }
        // Prefer the cached (OS-resolved, full) name over the kernel-stamped
        // string, which is capped at MAX_IMAGE_NAME-1 = 15 chars and routinely
        // truncates names like "RuntimeBroker.exe" / "AdobeCollabSync.exe".
        // UpsertProc has already filled g_procs by the time we get here
        // (it ran at the top of ProcessSyscallEvent).
        std::string image;
        {
            auto it = g_procs.find(e->ProcessId);
            if (it != g_procs.end()) image = it->second.name;
        }
        if (image.empty()) image = ImageBytesToString(e->ImageName);
        std::string targetImage;
        if (e->TargetProcessId) {
            auto it = g_procs.find(e->TargetProcessId);
            if (it != g_procs.end()) targetImage = it->second.name;
        }
        if (targetImage.empty()) targetImage = ImageBytesToString(e->TargetImageName);

        // Tagged-parameter form (mirrors export_syscalls.py output schema):
        //   params  -> {ArgName1: decoded-value, ArgName2: ...}
        //   returns -> {status, status_name, NamedReturnField: decoded-value, ...}
        // BuildParamsJson does its own JSON escaping, so pass the *raw* payload
        // to avoid double-escaping backslashes for the few syscalls that
        // surface DataPayload as a named param (NtOpenProcess, NtLoadDriver).
        const char* rawPayload = (const char*)e->DataPayload;
        std::string paramsJson  = BuildParamsJson(*e, eventName, category, rawPayload);
        std::string returnsJson = BuildReturnsJson(*e, eventName);

        // Export WFP packets to PCAPNG if enabled (filtered target events or EDR mode)
        if (emitFiltered && g_PcapEnabled && e->SSN >= 0x4E01 && e->SSN <= 0x4E08) {
            g_PcapWriter.WriteWfpEvent(*e, eventName, image);
        }

        // Surface stashed forensic dump path (NtWriteVM, NtProtectVM unpack, or FileDeleteSnapshot)
        std::string dumpFile;
        std::string dumpFrag;
        if (e->SSN != 0 && ((g_Map_NtWriteVM && e->SSN == g_Map_NtWriteVM) ||
                            (g_Map_NtProtectVM && e->SSN == g_Map_NtProtectVM) ||
                            e->SSN == SSN_FS_DELETE_SNAPSHOT ||
                            (e->EntryFlags & ENTRY_FLAG_DELETE_SNAPSHOT))) {
            if (e->DataPayload[0] != 0 &&
                (strstr((const char*)e->DataPayload, "\\writevm_") ||
                 strstr((const char*)e->DataPayload, "\\unpacked_") ||
                 strstr((const char*)e->DataPayload, "\\deleted_"))) {
                dumpFile = std::string((const char*)e->DataPayload);
            } else if (emitFiltered && g_Map_NtWriteVM && e->SSN == g_Map_NtWriteVM) {
                ULONG64 sz = e->Returns.NumberOfBytesWritten ? e->Returns.NumberOfBytesWritten : e->Param4;
                DWORD pid = e->TargetProcessId ? e->TargetProcessId : e->ProcessId;
                dumpFile = DumpWrittenMemory(pid, e->Param2, sz, e->Timestamp.QuadPart, "writevm");
            }
            if (!dumpFile.empty()) {
                dumpFrag = ",\"dump_file\":\"" + EscapeJsonStr(dumpFile) + "\"";
                if (doConsole) printf("  └─ dump: %s\n", dumpFile.c_str());
            }
        }

        // Additive v2 security & forensic metadata flags
        std::string directFrag;
        if (isDirectSyscall)   directFrag += ",\"direct_syscall\":true";
        if (isIndirectSyscall) directFrag += ",\"indirect_syscall\":true";
        if (isDriverOrigin)    directFrag += ",\"driver_origin\":true";
        if (isWow64)           directFrag += ",\"wow64\":true";
        if (isUnbackedCaller)  directFrag += ",\"unbacked_caller\":true";
        if (rawSSN == 0x888 && (e->EntryFlags & ENTRY_FLAG_PPID_SPOOFED)) {
            char spBuf[96];
            snprintf(spBuf, sizeof(spBuf), ",\"ppid_spoofed\":true,\"real_creator_pid\":%llu",
                     (unsigned long long)e->Param3);
            directFrag += spBuf;
        }
        if (e->UserRip != 0) {
            char ripBuf[48];
            snprintf(ripBuf, sizeof(ripBuf), ",\"user_rip\":\"0x%llX\"", (unsigned long long)e->UserRip);
            directFrag += ripBuf;
        }
        if (e->StackDepth > 0) {
            directFrag += ",\"call_stack\":[";
            UCHAR sd = e->StackDepth > MAX_STACK_FRAMES ? MAX_STACK_FRAMES : e->StackDepth;
            for (UCHAR si = 0; si < sd; si++) {
                char fb[32];
                snprintf(fb, sizeof(fb), "%s\"0x%llX\"", si ? "," : "", (unsigned long long)e->StackFrames[si]);
                directFrag += fb;
            }
            directFrag += "]";
        }

        // Emit captured written bytes as hex (WrittenData from kernel).
        std::string writtenDataFrag;
        if (e->WrittenDataLen > 0) {
            char hexBuf[MAX_WRITTEN_DATA * 2 + 1];
            BytesToHex(e->WrittenData, e->WrittenDataLen, hexBuf);
            writtenDataFrag = ",\"written_data\":\"" + std::string(hexBuf) + "\"";
            if (doConsole) {
                char preview[33] = {};
                for (int i = 0; i < 16 && i < (int)e->WrittenDataLen; i++) {
                    static const char ht[] = "0123456789abcdef";
                    preview[i*2]   = ht[e->WrittenData[i] >> 4];
                    preview[i*2+1] = ht[e->WrittenData[i] & 0xF];
                }
                printf("  └─ written_data: %s%s\n", preview,
                       e->WrittenDataLen > 16 ? "..." : "");
            }
        }

        // Determine scope: local (same process) or remote (cross-process).
        // TargetProcessId is populated by the kernel for syscalls that operate on
        // another process/thread (VM ops, OpenProcess, CreateThreadEx, etc.).
        // For ThreadCreate (0x777), TargetProcessId is the process owning the new thread.
        // For events without a target, scope is inherently local.
        const char* scope = "local";
        if (e->TargetProcessId > 0 && e->TargetProcessId != e->ProcessId)
            scope = "remote";

        // Per-record "direct" flag — true iff a target-chain process
        // actively manipulated another process via a memory/thread/process
        // syscall. Excludes passive query operations per user spec. Records
        // emitted by peers the target merely touched (e.g. RuntimeBroker's
        // own NtCreateFile) get direct=false because RB is NOT in the chain.
        //
        // The g_TargetChain set is seeded with the spawn target PID and
        // grown as the replay walks SSN==0x888 events whose parent is in
        // the chain. Strictly a subset of TrackedPids.
        bool direct = false;
        if (e->TargetProcessId > 0 && e->TargetProcessId != e->ProcessId
            && g_TargetChain.count(e->ProcessId) > 0) {
            ULONG s = rawSSN; // SSN_FLAG_DIRECT_SYSCALL already stripped upstream
            direct = (g_Map_NtWriteVM && s == g_Map_NtWriteVM)
                  || (g_Map_NtReadVM && s == g_Map_NtReadVM)
                  || (g_Map_NtAllocVM && s == g_Map_NtAllocVM)
                  || (g_Map_NtProtectVM && s == g_Map_NtProtectVM)
                  || (g_Map_NtFreeVM && s == g_Map_NtFreeVM)
                  || (g_Map_NtMapView && s == g_Map_NtMapView)
                  || (g_Map_NtUnmapView && s == g_Map_NtUnmapView)
                  || (g_Map_NtCreateThreadEx && s == g_Map_NtCreateThreadEx)
                  || (g_Map_NtQueueApc && s == g_Map_NtQueueApc)
                  || (g_Map_NtSetCtx && s == g_Map_NtSetCtx)
                  || (g_Map_NtSuspend && s == g_Map_NtSuspend)
                  || (g_Map_NtResume && s == g_Map_NtResume)
                  || (g_Map_NtAlertResume && s == g_Map_NtAlertResume)
                  || (g_Map_NtOpenProcess && s == g_Map_NtOpenProcess)
                  || (g_Map_NtOpenThread && s == g_Map_NtOpenThread)
                  || (g_Map_NtDupObj && s == g_Map_NtDupObj)
                  || (g_Map_NtCreateProcessEx && s == g_Map_NtCreateProcessEx)
                  || (g_Map_NtCreateUserProcess && s == g_Map_NtCreateUserProcess)
                  || (g_Map_NtTerminateProcess && s == g_Map_NtTerminateProcess)
                  || (g_Map_NtTerminateThread && s == g_Map_NtTerminateThread);
        }
        const char* directInteractFrag = direct ? ",\"direct\":true" : ",\"direct\":false";

        EnterCriticalSection(&g_JsonLock);
        if (emitFiltered && g_RawJsonFile) {
            fprintf(g_RawJsonFile,
                "{\"timestamp\":%I64d,\"pid\":%lu,\"image\":\"%s\",\"ppid\":%lu,\"parent_image\":\"%s\","
                "\"tid\":%lu,\"target_pid\":%lu,\"target_image\":\"%s\","
                "\"category\":\"%s\",\"event\":\"%s\",\"ssn\":%lu,\"scope\":\"%s\","
                "\"params\":%s,\"returns\":%s,"
                "\"payload\":\"%s\"%s%s%s%s}\n",
                e->Timestamp.QuadPart, e->ProcessId, image.c_str(), e->ParentProcessId, parentName.c_str(),
                e->ThreadId, e->TargetProcessId, targetImage.c_str(),
                category, eventName, savedSSN, scope,
                paramsJson.c_str(), returnsJson.c_str(),
                escapedPayload, dumpFrag.c_str(), directFrag.c_str(),
                writtenDataFrag.c_str(), directInteractFrag);
        }
        if (g_AllRawJsonFile) {
            fprintf(g_AllRawJsonFile,
                "{\"timestamp\":%I64d,\"pid\":%lu,\"image\":\"%s\",\"ppid\":%lu,\"parent_image\":\"%s\","
                "\"tid\":%lu,\"target_pid\":%lu,\"target_image\":\"%s\","
                "\"category\":\"%s\",\"event\":\"%s\",\"ssn\":%lu,\"scope\":\"%s\","
                "\"params\":%s,\"returns\":%s,"
                "\"payload\":\"%s\"%s%s%s%s}\n",
                e->Timestamp.QuadPart, e->ProcessId, image.c_str(), e->ParentProcessId, parentName.c_str(),
                e->ThreadId, e->TargetProcessId, targetImage.c_str(),
                category, eventName, savedSSN, scope,
                paramsJson.c_str(), returnsJson.c_str(),
                escapedPayload, dumpFrag.c_str(), directFrag.c_str(),
                writtenDataFrag.c_str(), directInteractFrag);
        }
        // No per-event fflush — the 16 MB libc buffer absorbs bursts and writes
        // in large chunks. Stop-time fclose flushes everything cleanly.
        LeaveCriticalSection(&g_JsonLock);
    }
    // Restore original SSN (with flags) in case caller inspects e after this
    e->SSN = savedSSN;
}

static void PrintProcessTree() {
    if (!g_Verbose) return;
    std::unordered_map<DWORD, std::vector<DWORD>> children;
    std::set<DWORD> known;
    for (auto& kv : g_procs) {
        known.insert(kv.first);
        children[kv.second.ppid].push_back(kv.first);
    }
    printf("\n[========================== PROCESS TREE ==========================]\n");
    // Roots: ppid not in known set, or ppid == 0.
    std::vector<DWORD> roots;
    for (auto& kv : g_procs)
        if (kv.second.ppid == 0 || !known.count(kv.second.ppid)) roots.push_back(kv.first);

    // Iterative DFS to keep stack shallow.
    std::vector<std::pair<DWORD, int>> stack;
    for (auto r : roots) stack.push_back({ r, 0 });
    while (!stack.empty()) {
        auto [pid, depth] = stack.back(); stack.pop_back();
        const auto& info = g_procs[pid];
        printf("%*s%s%s (pid=%lu, ppid=%lu)\n", depth * 2, "",
            info.exited ? "[X] " : "    ", info.name.c_str(), pid, info.ppid);
        auto it = children.find(pid);
        if (it != children.end())
            for (auto c : it->second) stack.push_back({ c, depth + 1 });
    }
    printf("[==================================================================]\n");
}

// Per-CPU seqlock drain thread: drains all RING_CPU_LANES independently with
// zero torn reads (double-check Sequence before/after local copy), sorts each
// batch by Timestamp, writes compact LZ4-compressed blocks to rotating .nbin
// segments, updates g_procImages in one batched lock, runs live behavioral
// detection, and dispatches forensic dumps (WriteVM, RWX unpack, pre-delete).
static DWORD WINAPI DrainThread(LPVOID lpParam) {
    PSYSCALL_LOG_BUFFER buf = (PSYSCALL_LOG_BUFFER)lpParam;
    LONG lastIdx[RING_CPU_LANES];
    for (ULONG c = 0; c < RING_CPU_LANES; c++) {
        lastIdx[c] = buf->Lanes[c].WriteIndex;
    }

    uint64_t nextLogicalId = 1;
    std::vector<SYSCALL_LOG_ENTRY> batch;
    batch.reserve(8192);
    std::unordered_set<DWORD> seenLocalPids;
    seenLocalPids.reserve(4096);
    std::vector<std::pair<DWORD, std::string>> newPidImages;
    newPidImages.reserve(256);

    while (!g_DrainExit) {
        batch.clear();
        LONG maxLanePressure = 0;

        for (ULONG c = 0; c < RING_CPU_LANES; c++) {
            PCPU_RING_BUFFER lane = &buf->Lanes[c];
            LONG current = lane->WriteIndex;
            LONG newCount = current - lastIdx[c];
            if (newCount <= 0) continue;

            if (newCount > PER_CPU_RING_SIZE) {
                LONG lost = newCount - PER_CPU_RING_SIZE;
                InterlockedExchangeAdd(&buf->DroppedEvents, lost);
                lastIdx[c] = current - PER_CPU_RING_SIZE;
                newCount = PER_CPU_RING_SIZE;
            }
            if (newCount > maxLanePressure) maxLanePressure = newCount;

            LONG cursor = lastIdx[c];
            for (; cursor < current; cursor++) {
                ULONG slot = (ULONG)cursor & (PER_CPU_RING_SIZE - 1);
                ULONG expectedSeq = (ULONG)cursor + 1;
                const SYSCALL_LOG_ENTRY* src = &lane->Entries[slot];

                ULONG seq1 = src->Sequence;
                if (seq1 != expectedSeq) {
                    // Either writer hasn't committed yet (seq1 < expectedSeq or 0)
                    // or writer already wrapped past us (seq1 > expectedSeq).
                    if (seq1 == 0 || (LONG)(seq1 - expectedSeq) < 0) {
                        // Mid-write: wait briefly only if this is near the head; break lane for next tick
                        break;
                    }
                    // Overwritten before read
                    InterlockedIncrement(&buf->DroppedEvents);
                    continue;
                }
                _ReadBarrier();
                SYSCALL_LOG_ENTRY local = *src;
                _ReadBarrier();
                ULONG seq2 = src->Sequence;
                if (seq2 != expectedSeq) {
                    // Torn read detected: writer lapped mid-copy!
                    InterlockedIncrement(&buf->DroppedEvents);
                    continue;
                }
                if (local.SSN != 0) {
                    batch.push_back(local);
                }
            }
            lastIdx[c] = cursor;
        }

        if (!batch.empty()) {
            // Merge-order per-CPU events by KeQuerySystemTimePrecise timestamp
            std::stable_sort(batch.begin(), batch.end(),
                [](const SYSCALL_LOG_ENTRY& a, const SYSCALL_LOG_ENTRY& b) {
                    return a.Timestamp.QuadPart < b.Timestamp.QuadPart;
                });

            newPidImages.clear();
            for (auto& e : batch) {
                // Check for unbacked private-memory stack frames on high-signal syscalls
                if (e.StackDepth > 0 && e.ProcessId > 4) {
                    UCHAR sd = e.StackDepth > MAX_STACK_FRAMES ? MAX_STACK_FRAMES : e.StackDepth;
                    for (UCHAR si = 0; si < sd; si++) {
                        if (IsAddressUnbackedPrivate(e.ProcessId, e.StackFrames[si])) {
                            e.EntryFlags |= ENTRY_FLAG_UNBACKED_CALLER;
                            break;
                        }
                    }
                }

                uint64_t lid = nextLogicalId++;
                g_BinWriter.Append(e, lid);

                // Live streaming behavioral detections
                g_Detector.ObserveLive(e);

                // Deduplicate PID->Image locally before acquiring g_ProcImagesLock once per batch
                if (e.ProcessId && e.ImageName[0] && seenLocalPids.insert(e.ProcessId).second) {
                    newPidImages.emplace_back(e.ProcessId, ImageBytesToString(e.ImageName));
                }
                if (e.TargetProcessId && e.TargetImageName[0] && seenLocalPids.insert(e.TargetProcessId).second) {
                    newPidImages.emplace_back(e.TargetProcessId, ImageBytesToString(e.TargetImageName));
                }

                // Dispatch async forensic dumps & process identity enrichment
                ULONG rawSSN = e.SSN & ~SSN_ALL_FLAGS_MASK;
                if (rawSSN == 0x888) {
                    DWORD childPid = (DWORD)e.Param1;
                    DWORD declPpid = (DWORD)e.Param2;
                    DWORD realPpid = (DWORD)e.Param3;
                    bool spoofed   = (e.EntryFlags & ENTRY_FLAG_PPID_SPOOFED) != 0;
                    bool wow       = (e.EntryFlags & ENTRY_FLAG_WOW64) != 0;
                    std::string childImg = ImageBytesToString(e.TargetImageName);
                    std::string cmdline((const char*)e.DataPayload);
                    g_ProcEnricher.RecordSpawnMetadata(childPid, declPpid, realPpid, spoofed, childImg, cmdline, wow);
                    bool shouldEmit = (g_EdrMode != FALSE) || (g_UiRootPid == 0) || (childPid == g_UiRootPid);
                    if (g_UiLiveLockInit) {
                        EnterCriticalSection(&g_UiLiveLock);
                        if (!shouldEmit && (g_UiLiveTreePids.count(declPpid) || (realPpid && g_UiLiveTreePids.count(realPpid)))) {
                            shouldEmit = true;
                        }
                        if (shouldEmit && childPid > 4) {
                            g_UiLiveTreePids.insert(childPid);
                            if (!g_UiLiveExitedPids.count(childPid)) g_UiLiveActivePids.insert(childPid);
                        }
                        LeaveCriticalSection(&g_UiLiveLock);
                    }
                    if (shouldEmit && childPid > 4) {
                        const char* role = (childPid == g_UiRootPid) ? "root" : "child";
                        g_UiChannel.SendProcess(childPid, declPpid, childImg, role, cmdline, spoofed, realPpid);
                    }
                    if (childPid > 4) {
                        SubmitDumpRequest(DUMP_ENRICH_PID, childPid, 0, 0, e.Timestamp.QuadPart, 0, childImg);
                    }
                } else if (rawSSN == 0x889) {
                    DWORD exitPid = (DWORD)e.Param1;
                    if (exitPid > 4 && g_UiLiveLockInit) {
                        bool notifyExit = false;
                        EnterCriticalSection(&g_UiLiveLock);
                        bool wasActive = g_UiLiveActivePids.erase(exitPid) > 0;
                        bool inTree    = g_UiLiveTreePids.count(exitPid) > 0;
                        if ((wasActive || inTree || g_EdrMode) && g_UiLiveExitedPids.insert(exitPid).second) {
                            notifyExit = true;
                        }
                        LeaveCriticalSection(&g_UiLiveLock);
                        if (notifyExit) {
                            g_UiChannel.SendProcessExit(exitPid, ImageBytesToString(e.ImageName));
                        }
                    }
                } else if (g_Map_NtWriteVM && rawSSN == g_Map_NtWriteVM &&
                    e.TargetProcessId && e.TargetProcessId != e.ProcessId) {
                    ULONG64 sz = e.Returns.NumberOfBytesWritten ? e.Returns.NumberOfBytesWritten : e.Param4;
                    SubmitDumpRequest(DUMP_WRITEVM, e.TargetProcessId, e.Param2, sz, e.Timestamp.QuadPart, lid);
                } else if (g_Map_NtProtectVM && rawSSN == g_Map_NtProtectVM &&
                           (e.Param4 == 0x40 || e.Param4 == 0x20 || e.Param4 == 0x10)) {
                    // RW->RX / RWX unpacker dump
                    DWORD pid = e.TargetProcessId ? e.TargetProcessId : e.ProcessId;
                    ULONG64 base = e.Returns.BaseAddress;
                    ULONG64 sz   = e.Returns.RegionSize;
                    if (base && sz > 0 && sz <= NANGA_DUMP_CAP) {
                        SubmitDumpRequest(DUMP_UNPACKED, pid, base, sz, e.Timestamp.QuadPart, lid);
                    }
                } else if (rawSSN == SSN_FS_DELETE_SNAPSHOT || (e.EntryFlags & ENTRY_FLAG_DELETE_SNAPSHOT)) {
                    if (e.DataPayload[0] != 0) {
                        SubmitDumpRequest(DUMP_FILE_DELETE, e.ProcessId, 0, 0, e.Timestamp.QuadPart, lid,
                                          std::string((const char*)e.DataPayload));
                    }
                }

                // Real-time cross-process relationship streaming (injected vs interacted)
                if (g_UiChannel.IsConnected() && g_UiLiveLockInit &&
                    e.TargetProcessId > 4 && e.ProcessId > 4 && e.TargetProcessId != e.ProcessId &&
                    rawSSN != 0x888 && rawSSN != 0x889) {
                    const char* relKind = nullptr;
                    const char* apiName = nullptr;
                    if (g_Map_NtWriteVM && rawSSN == g_Map_NtWriteVM)               { relKind = "injected";   apiName = "NtWriteVirtualMemory"; }
                    else if (g_Map_NtCreateThreadEx && rawSSN == g_Map_NtCreateThreadEx) { relKind = "injected"; apiName = "NtCreateThreadEx"; }
                    else if (g_Map_NtQueueApc && rawSSN == g_Map_NtQueueApc)        { relKind = "injected";   apiName = "NtQueueApcThread"; }
                    else if (g_Map_NtSetCtx && rawSSN == g_Map_NtSetCtx)            { relKind = "injected";   apiName = "NtSetContextThread"; }
                    else if (g_Map_NtMapView && rawSSN == g_Map_NtMapView)          { relKind = "injected";   apiName = "NtMapViewOfSection"; }
                    else if (g_Map_NtAllocVM && rawSSN == g_Map_NtAllocVM)          { relKind = "injected";   apiName = "NtAllocateVirtualMemory"; }
                    else if (g_Map_NtProtectVM && rawSSN == g_Map_NtProtectVM)      { relKind = "injected";   apiName = "NtProtectVirtualMemory"; }
                    else if (g_Map_NtUnmapView && rawSSN == g_Map_NtUnmapView)      { relKind = "injected";   apiName = "NtUnmapViewOfSection"; }
                    else if (g_Map_NtOpenProcess && rawSSN == g_Map_NtOpenProcess)  { relKind = "interacted"; apiName = "NtOpenProcess"; }
                    else if (g_Map_NtReadVM && rawSSN == g_Map_NtReadVM)            { relKind = "interacted"; apiName = "NtReadVirtualMemory"; }
                    else if (g_Map_NtDupObj && rawSSN == g_Map_NtDupObj)            { relKind = "interacted"; apiName = "NtDuplicateObject"; }
                    else if (g_Map_NtTerminateProcess && rawSSN == g_Map_NtTerminateProcess) { relKind = "interacted"; apiName = "NtTerminateProcess"; }
                    else if (g_Map_NtSuspend && rawSSN == g_Map_NtSuspend)          { relKind = "interacted"; apiName = "NtSuspendThread"; }
                    else if (g_Map_NtResume && rawSSN == g_Map_NtResume)            { relKind = "interacted"; apiName = "NtResumeThread"; }
                    else if (g_Map_NtOpenProcessToken && rawSSN == g_Map_NtOpenProcessToken) { relKind = "interacted"; apiName = "NtOpenProcessToken"; }
                    else if (g_Map_NtOpenProcessTokenEx && rawSSN == g_Map_NtOpenProcessTokenEx) { relKind = "interacted"; apiName = "NtOpenProcessTokenEx"; }
                    else if (g_Map_NtQueryInfoProcess && rawSSN == g_Map_NtQueryInfoProcess) { relKind = "interacted"; apiName = "NtQueryInformationProcess"; }
                    else if (g_Map_NtSetInfoProcess && rawSSN == g_Map_NtSetInfoProcess) { relKind = "interacted"; apiName = "NtSetInformationProcess"; }

                    if (relKind && apiName) {
                        bool emitRel = false;
                        EnterCriticalSection(&g_UiLiveLock);
                        bool relevant = (g_EdrMode != FALSE) || (g_UiRootPid == 0) ||
                                        (g_UiLiveTreePids.count(e.ProcessId) > 0);
                        if (relevant) {
                            std::string key = std::to_string(e.ProcessId) + ":" +
                                              std::to_string(e.TargetProcessId) + ":" +
                                              relKind + ":" + apiName;
                            if (g_UiSentRelations.size() < 4096 && g_UiSentRelations.insert(key).second) {
                                emitRel = true;
                                if (!g_UiLiveExitedPids.count(e.TargetProcessId)) {
                                    g_UiLiveActivePids.insert(e.TargetProcessId);
                                }
                            }
                        }
                        LeaveCriticalSection(&g_UiLiveLock);
                        if (emitRel) {
                            std::string srcImg = ImageBytesToString(e.ImageName);
                            std::string dstImg = ImageBytesToString(e.TargetImageName);
                            if (dstImg.empty()) dstImg = FetchImageFromOs(e.TargetProcessId);
                            g_UiChannel.SendProcessRelation(e.ProcessId, srcImg, e.TargetProcessId, dstImg, relKind, apiName);
                        }
                    }
                }

                // Rate-limited live event tail stream for desktop UI (max ~40 events/sec,
                // prioritizing target-chain or high-signal events so pipe never stalls).
                if (g_UiChannel.IsConnected() && rawSSN != 0) {
                    static ULONGLONG s_lastTailWin = 0;
                    static int s_tailSentInWin = 0;
                    ULONGLONG nowTick = GetTickCount64();
                    if (nowTick - s_lastTailWin >= 250) {
                        s_lastTailWin = nowTick;
                        s_tailSentInWin = 0;
                    }
                    if (s_tailSentInWin < 10) {
                        bool relevantPid = (g_EdrMode != FALSE) || (g_UiRootPid == 0);
                        if (!relevantPid && g_UiLiveLockInit) {
                            EnterCriticalSection(&g_UiLiveLock);
                            relevantPid = (g_UiLiveTreePids.count(e.ProcessId) > 0 ||
                                           g_UiLiveActivePids.count(e.ProcessId) > 0);
                            LeaveCriticalSection(&g_UiLiveLock);
                        }
                        bool highSignal = (rawSSN == 0x888 || rawSSN == 0x889 ||
                                           (rawSSN >= 0x4E01 && rawSSN <= 0x4E04) ||
                                           (rawSSN >= SSN_DRIVER_MIN && rawSSN <= SSN_DRIVER_MAX) ||
                                           rawSSN == 0xF02 || rawSSN == 0xF0A ||
                                           (e.TargetProcessId > 4 && e.TargetProcessId != e.ProcessId) ||
                                           e.WrittenDataLen > 0 ||
                                           (rawSSN == 0x999 && (e.Param1 == 20 || e.Param1 == 1)));
                        if (relevantPid && (highSignal || s_tailSentInWin < 4)) {
                            const char* catStr = "KERNEL";
                            const char* evStr  = GetApiName(rawSSN);
                            if (rawSSN == 0x888) { catStr = "PROCESS"; evStr = "ProcessCreate"; }
                            else if (rawSSN == 0x889) { catStr = "PROCESS"; evStr = "ProcessExit"; }
                            else if (rawSSN == 0x777) { catStr = "THREAD"; evStr = "ThreadCreate"; }
                            else if (rawSSN == 0x999) { catStr = "REGISTRY"; evStr = (e.Param1 == 20 || e.Param1 == 1) ? "RegSetValue" : "RegQuery"; }
                            else if (rawSSN >= 0xF01 && rawSSN <= 0xF0A) {
                                catStr = "FILE_SYSTEM";
                                if (rawSSN == 0xF01) evStr = "NtCreateFile";
                                else if (rawSSN == 0xF02) evStr = "NtWriteFile";
                                else if (rawSSN == 0xF03) evStr = "NtSetInformationFile";
                                else if (rawSSN == 0xF0A) evStr = "FileDeleteSnapshot";
                                else evStr = "FileOp";
                            } else if (rawSSN >= 0x4E01 && rawSSN <= 0x4E0E) {
                                catStr = "NETWORK"; evStr = (rawSSN <= 0x4E02) ? "Connect" : "NetPacket";
                            } else if (rawSSN >= SSN_DRIVER_MIN && rawSSN <= SSN_DRIVER_MAX) {
                                catStr = "DRIVER"; evStr = "DriverAudit";
                            }
                            std::string plStr;
                            if (rawSSN < 0x4E01 || rawSSN > 0x4E0E) {
                                plStr.assign((const char*)e.DataPayload, strnlen((const char*)e.DataPayload, MAX_PAYLOAD));
                            }
                            g_UiChannel.SendLiveEvent(
                                e.Timestamp.QuadPart, e.ProcessId, e.TargetProcessId,
                                ImageBytesToString(e.ImageName), ImageBytesToString(e.TargetImageName),
                                catStr, evStr, plStr, e.WrittenDataLen > 0);
                            s_tailSentInWin++;
                        }
                    }
                }
            }
            InterlockedExchangeAdd64(&g_TotalDrainedEvents, (LONG64)batch.size());

            if (!newPidImages.empty()) {
                EnterCriticalSection(&g_ProcImagesLock);
                for (const auto& kv : newPidImages) {
                    if (g_procImages.find(kv.first) == g_procImages.end())
                        g_procImages[kv.first] = kv.second;
                }
                LeaveCriticalSection(&g_ProcImagesLock);
            }
        }

        if (maxLanePressure > PER_CPU_RING_SIZE * 3 / 4) continue;
        else if (maxLanePressure > PER_CPU_RING_SIZE / 4) Sleep(0);
        else Sleep(1);
    }
    return 0;
}

static ULONG ParseCategoryMask(const std::string& csv) {
    ULONG mask = 0;
    size_t pos = 0;
    while (pos < csv.size()) {
        size_t comma = csv.find(',', pos);
        std::string tok = (comma == std::string::npos) ? csv.substr(pos) : csv.substr(pos, comma - pos);
        for (char& c : tok) if (c >= 'a' && c <= 'z') c -= 32;
        if (tok == "ALL")         mask = NANGA_CAT_ALL;
        else if (tok == "KERNEL") mask |= NANGA_CAT_KERNEL;
        else if (tok == "FILE")   mask |= NANGA_CAT_FILE;
        else if (tok == "REG" || tok == "REGISTRY") mask |= NANGA_CAT_REGISTRY;
        else if (tok == "NET" || tok == "NETWORK")  mask |= (NANGA_CAT_NETWORK_ALE | NANGA_CAT_NETWORK_TRANSPORT);
        else if (tok == "NET_ALE") mask |= NANGA_CAT_NETWORK_ALE;
        else if (tok == "NET_TRANSPORT") mask |= NANGA_CAT_NETWORK_TRANSPORT;
        else if (tok == "NET_LOW") mask |= NANGA_CAT_NETWORK_LOW;
        else if (tok == "PROC" || tok == "PROCESS") mask |= NANGA_CAT_PROCESS;
        else if (tok == "THREAD") mask |= NANGA_CAT_THREAD;
        else if (tok == "WIN32K") mask |= NANGA_CAT_WIN32K;
        else if (tok == "DRIVER") mask |= NANGA_CAT_DRIVER;
        if (comma == std::string::npos) break;
        pos = comma + 1;
    }
    return mask ? mask : NANGA_CAT_DEFAULT;
}

static void PrintUsage() {
    printf("Usage:\n");
    printf("  reader.exe [options] <TARGET_PID>\n");
    printf("  reader.exe [options] -s|--spawn <command> [target args...]\n");
    printf("  reader.exe [options] --edr\n");
    printf("  -D, --driver <name.sys>         Audit loaded kernel driver(s) (up to 8 concurrent)\n");
    printf("  -i, --user-injection            Early-bird inject sheldon_agent.dll into tracked PIDs\n");
    printf("  -e, --etw-ti                    Enable ETW Threat Intelligence (auto-elevates to SYSTEM)\n");
    printf("  -l, --low-layers                Enable IP Packet and MAC Ethernet monitoring\n");
    printf("  --targeted                      Filter untracked PIDs in kernel (lowest overhead)\n");
    printf("  --categories <list>             Comma-separated: KERNEL,FILE,REG,NET,NET_ALE,PROC,THREAD,DRIVER\n");
    printf("  --exclude-image <name>          Exclude noisy image in kernel (repeatable, e.g. MsMpEng.exe)\n");
    printf("  --drop-noisy-queries            Drop NtQuery*/NtClose for untracked PIDs in kernel\n");
    printf("  --stacks                        Capture user-mode call stacks on all kernel syscalls\n");
    printf("  --max-disk-mb <N>               Rotating compressed .nbin disk budget in MB (default 512)\n");
    printf("  --no-compress                   Disable LZ4 block compression for .nbin archive\n");
    printf("  --no-pcap                       Disable PCAPNG export (capture.pcapng enabled by default)\n");
    printf("  --no-analyze                    Skip automatic post-capture nanga_analyze.py report\n");
    printf("  --de-elevate                    Spawn -s target at Medium integrity (desktop shell token)\n");
    printf("  --stop-event <Global\\Name>      Win32 named event to trigger graceful stop (GUI mode)\n");
    printf("  --ui-pipe <\\\\.\\pipe\\Name>       Named pipe for NDJSON live telemetry (GUI mode)\n");
    printf("  --replay-nbin <dir_or_nbin>     Offline replay .nbin archive(s) -> *_raw.jsonl (no driver needed)\n");
    printf("  --filter-pids <p1,p2,...>       With --replay-nbin: also emit *_filtered.jsonl for these PIDs + children\n");
    printf("  -v, --verbose                   Enable verbose console output\n");
    printf("Output is written to C:\\NangaData\\<run>\\\n");
}

// Strip path-illegal characters from an image-name so it can be embedded in
// a Windows directory name. Replaces \/:*?"<>| and control chars with '_'.
// Caller is responsible for handing in just the basename (no directory part).
static std::string SanitizeForPath(const std::string& in) {
    std::string out;
    out.reserve(in.size());
    for (unsigned char c : in) {
        if (c < 0x20 || c == '\\' || c == '/' || c == ':' || c == '*' ||
            c == '?' || c == '"'  || c == '<' || c == '>' || c == '|') {
            out.push_back('_');
        } else {
            out.push_back((char)c);
        }
    }
    if (out.empty()) out = "unknown";
    return out;
}

// Derive a clean process basename from spawn cmdline. Strips quoted prefix,
// path, and trailing args. e.g.  "\"C:\\Foo\\bar.exe\" -x"  ->  "bar.exe"
static std::string BasenameFromCmdline(const std::string& cmd) {
    if (cmd.empty()) return std::string();
    std::string first;
    size_t i = 0;
    if (cmd[0] == '"') {
        size_t end = cmd.find('"', 1);
        first = (end == std::string::npos) ? cmd.substr(1) : cmd.substr(1, end - 1);
    } else {
        i = cmd.find(' ');
        first = (i == std::string::npos) ? cmd : cmd.substr(0, i);
    }
    size_t slash = first.find_last_of("\\/");
    if (slash != std::string::npos) first = first.substr(slash + 1);
    return first;
}

static int RunOfflineNbinReplay(const std::string& targetPath, const std::string& filterPidsCsv) {
    SetConsoleOutputCP(CP_UTF8);
    InitializeSSNMap();
    InitializeCriticalSection(&g_JsonLock);

    std::vector<std::string> segments;
    std::string baseDir;
    std::string baseStem;

    DWORD attr = GetFileAttributesA(targetPath.c_str());
    if (attr == INVALID_FILE_ATTRIBUTES) {
        printf("[!] --replay-nbin target not found: %s\n", targetPath.c_str());
        DeleteCriticalSection(&g_JsonLock);
        return 1;
    }

    if (attr & FILE_ATTRIBUTE_DIRECTORY) {
        baseDir = targetPath;
        while (!baseDir.empty() && (baseDir.back() == '\\' || baseDir.back() == '/')) baseDir.pop_back();
        WIN32_FIND_DATAA fd;
        HANDLE hFind = FindFirstFileA((baseDir + "\\*.nbin").c_str(), &fd);
        if (hFind != INVALID_HANDLE_VALUE) {
            do {
                if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
                    segments.push_back(baseDir + "\\" + fd.cFileName);
                }
            } while (FindNextFileA(hFind, &fd));
            FindClose(hFind);
        }
        std::sort(segments.begin(), segments.end());
    } else {
        segments.push_back(targetPath);
        size_t sl = targetPath.find_last_of("\\/");
        baseDir = (sl != std::string::npos) ? targetPath.substr(0, sl) : ".";
    }

    if (segments.empty()) {
        printf("[!] No .nbin segment files found at: %s\n", targetPath.c_str());
        DeleteCriticalSection(&g_JsonLock);
        return 1;
    }

    // Derive base stem from first segment (strip ".segNNN.nbin" and ".jsonl")
    {
        std::string first = segments[0];
        size_t sl = first.find_last_of("\\/");
        std::string fn = (sl != std::string::npos) ? first.substr(sl + 1) : first;
        size_t segPos = fn.find(".seg");
        if (segPos != std::string::npos) fn.resize(segPos);
        if (fn.size() >= 6 && fn.compare(fn.size() - 6, 6, ".jsonl") == 0) fn.resize(fn.size() - 6);
        baseStem = baseDir + "\\" + fn;
    }

    // Seed g_procs from processes.json if present (lightweight line/token scan for pid + image)
    {
        FILE* pf = fopen((baseDir + "\\processes.json").c_str(), "rb");
        if (pf) {
            fseek(pf, 0, SEEK_END);
            long sz = ftell(pf);
            fseek(pf, 0, SEEK_SET);
            if (sz > 0 && sz < 8 * 1024 * 1024) {
                std::string txt((size_t)sz, '\0');
                fread(&txt[0], 1, (size_t)sz, pf);
                size_t p = 0;
                while ((p = txt.find("\"pid\":", p)) != std::string::npos) {
                    DWORD pid = (DWORD)strtoul(txt.c_str() + p + 6, NULL, 10);
                    size_t imgP = txt.find("\"image\":", p);
                    size_t endObj = txt.find('}', p);
                    if (pid > 0 && imgP != std::string::npos && (endObj == std::string::npos || imgP < endObj)) {
                        size_t q1 = txt.find('"', imgP + 8);
                        size_t q2 = (q1 != std::string::npos) ? txt.find('"', q1 + 1) : std::string::npos;
                        if (q1 != std::string::npos && q2 != std::string::npos && q2 > q1 + 1) {
                            std::string name = txt.substr(q1 + 1, q2 - q1 - 1);
                            ProcInfo& info = g_procs[pid];
                            info.name = name;
                        }
                    }
                    p += 6;
                }
            }
            fclose(pf);
        }
    }

    // Parse optional --filter-pids CSV
    std::unordered_set<ULONG> filterPids;
    bool doFiltered = !filterPidsCsv.empty();
    if (doFiltered) {
        size_t pos = 0;
        while (pos < filterPidsCsv.size()) {
            size_t comma = filterPidsCsv.find(',', pos);
            std::string tok = (comma == std::string::npos) ? filterPidsCsv.substr(pos) : filterPidsCsv.substr(pos, comma - pos);
            ULONG p = (ULONG)strtoul(tok.c_str(), NULL, 10);
            if (p > 0) filterPids.insert(p);
            if (comma == std::string::npos) break;
            pos = comma + 1;
        }
        g_TargetChain.clear();
        for (ULONG p : filterPids) g_TargetChain.insert(p);
    }

    std::string rawOutPath = baseStem + "_raw.jsonl";
    g_AllRawJsonFile = fopen(rawOutPath.c_str(), "w");
    if (!g_AllRawJsonFile) {
        printf("[!] Failed to open %s for writing.\n", rawOutPath.c_str());
        DeleteCriticalSection(&g_JsonLock);
        return 1;
    }
    setvbuf(g_AllRawJsonFile, NULL, _IOFBF, 16 * 1024 * 1024);

    std::string filtOutPath = baseStem + "_filtered.jsonl";
    if (doFiltered) {
        g_JsonFile = fopen(filtOutPath.c_str(), "w");
        if (g_JsonFile) {
            setvbuf(g_JsonFile, NULL, _IOFBF, 16 * 1024 * 1024);
            g_RawJsonFile = g_JsonFile;
        }
    }

    g_PcapEnabled = FALSE;
    unsigned __int64 totalEntries = 0, rawWritten = 0, filtWritten = 0;
    ReplayNangaSegments(segments, [&](SYSCALL_LOG_ENTRY& rec, uint64_t /*logicalId*/) {
        totalEntries++;
        if (rec.SSN == 0) return;
        ULONG recRawSSN = rec.SSN & ~SSN_ALL_FLAGS_MASK;
        if (recRawSSN == 0x888 && doFiltered) {
            DWORD parentPid = (DWORD)rec.Param2;
            DWORD childPid  = (DWORD)rec.Param1;
            if (filterPids.count(parentPid)) {
                filterPids.insert(childPid);
                g_TargetChain.insert(childPid);
            }
        }
        BOOL isDriverAudit = (recRawSSN >= SSN_DRIVER_MIN && recRawSSN <= SSN_DRIVER_MAX)
                          || ((rec.SSN & SSN_FLAG_DRIVER_ORIGIN) != 0);
        BOOL isWfpNoPid = (recRawSSN >= 0x4E09 && recRawSSN <= 0x4E0E);
        BOOL isValidPid = (isWfpNoPid || isDriverAudit)
            ? TRUE : (rec.ProcessId > 0 && rec.ProcessId < 0x00100000);
        if (!isValidPid || rec.SSN == 0xFFFFFFFF || rec.SSN == 0xCCCCCCCC) return;

        BOOL keepFilt = doFiltered && (filterPids.count(rec.ProcessId) || isDriverAudit);
        ProcessEntry(&rec, keepFilt);
        rawWritten++;
        if (keepFilt) filtWritten++;
    });

    g_RawJsonFile = NULL;
    if (g_AllRawJsonFile) { fclose(g_AllRawJsonFile); g_AllRawJsonFile = NULL; }
    if (g_JsonFile) { fclose(g_JsonFile); g_JsonFile = NULL; }
    DeleteCriticalSection(&g_JsonLock);

    printf("[+] Offline .nbin replay complete: %I64u raw events written (from %I64u archived in %zu segment(s))\n",
           rawWritten, totalEntries, segments.size());
    printf("[+] Raw JSONL: %s\n", rawOutPath.c_str());
    if (doFiltered) {
        printf("[+] Filtered JSONL (%I64u events): %s\n", filtWritten, filtOutPath.c_str());
    }
    return 0;
}

int main(int argc, char* argv[]) {
    BOOL verboseMode = FALSE;
    BOOL lowLayers = FALSE;
    BOOL etwTiMode = FALSE;
    BOOL etwTiSystem = FALSE;
    BOOL spawnMode = FALSE;
    BOOL targetedKernelFilter = FALSE;
    BOOL dropNoisyQueries = FALSE;
    BOOL captureStacksAll = FALSE;
    BOOL deElevateTarget = FALSE;
    ULONG categoryMask = NANGA_CAT_DEFAULT;
    std::vector<std::string> excludedImages;
    ULONG targetPid = 0;
    std::string spawnCmdLine;
    std::string driverName;
    std::string stopEventName;
    std::string uiPipeName;
    std::string replayNbinTarget;
    std::string replayFilterPids;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-v") == 0 || strcmp(argv[i], "--verbose") == 0) {
            verboseMode = TRUE;
        } else if (strcmp(argv[i], "-l") == 0 || strcmp(argv[i], "--low-layers") == 0) {
            lowLayers = TRUE;
        } else if (strcmp(argv[i], "-e") == 0 || strcmp(argv[i], "--etw-ti") == 0) {
            etwTiMode = TRUE;
        } else if (strcmp(argv[i], "--etw-ti-system") == 0) {
            etwTiSystem = TRUE;
        } else if (strcmp(argv[i], "-i") == 0 || strcmp(argv[i], "--user-injection") == 0) {
            g_UserInjection = TRUE;
        } else if (strcmp(argv[i], "--edr") == 0 || strcmp(argv[i], "-E") == 0) {
            g_EdrMode = TRUE;
        } else if (strcmp(argv[i], "--targeted") == 0) {
            targetedKernelFilter = TRUE;
        } else if (strcmp(argv[i], "--drop-noisy-queries") == 0) {
            dropNoisyQueries = TRUE;
        } else if (strcmp(argv[i], "--stacks") == 0) {
            captureStacksAll = TRUE;
        } else if (strcmp(argv[i], "--no-compress") == 0) {
            g_CompressEnabled = FALSE;
        } else if (strcmp(argv[i], "--no-pcap") == 0) {
            g_PcapEnabled = FALSE;
        } else if (strcmp(argv[i], "--no-analyze") == 0) {
            g_AutoAnalyze = FALSE;
        } else if (strcmp(argv[i], "--de-elevate") == 0) {
            deElevateTarget = TRUE;
        } else if (strcmp(argv[i], "--stop-event") == 0 && i + 1 < argc) {
            stopEventName = argv[++i];
        } else if (strcmp(argv[i], "--ui-pipe") == 0 && i + 1 < argc) {
            uiPipeName = argv[++i];
        } else if (strcmp(argv[i], "--replay-nbin") == 0 && i + 1 < argc) {
            replayNbinTarget = argv[++i];
        } else if (strcmp(argv[i], "--filter-pids") == 0 && i + 1 < argc) {
            replayFilterPids = argv[++i];
        } else if (strcmp(argv[i], "--max-disk-mb") == 0 && i + 1 < argc) {
            g_MaxDiskMb = (uint64_t)_strtoui64(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--categories") == 0 && i + 1 < argc) {
            categoryMask = ParseCategoryMask(argv[++i]);
        } else if (strcmp(argv[i], "--exclude-image") == 0 && i + 1 < argc) {
            if (excludedImages.size() < MAX_EXCLUDED_IMAGES) excludedImages.push_back(argv[++i]);
            else i++;
        } else if (strcmp(argv[i], "-D") == 0 || strcmp(argv[i], "--driver") == 0) {
            if (i + 1 >= argc) {
                printf("[!] --driver requires a driver name (e.g. evil.sys).\n");
                return 1;
            }
            driverName = argv[i + 1];
            i++;
        } else if (strcmp(argv[i], "-s") == 0 || strcmp(argv[i], "--spawn") == 0) {
            spawnMode = TRUE;
            for (int j = i + 1; j < argc; j++) {
                if (!spawnCmdLine.empty()) spawnCmdLine += ' ';
                if (strchr(argv[j], ' ')) {
                    spawnCmdLine += '"'; spawnCmdLine += argv[j]; spawnCmdLine += '"';
                } else {
                    spawnCmdLine += argv[j];
                }
            }
            break;
        } else {
            targetPid = (ULONG)atoi(argv[i]);
        }
    }

    if (!replayNbinTarget.empty()) {
        return RunOfflineNbinReplay(replayNbinTarget, replayFilterPids);
    }

    if (driverName.empty() && !spawnMode && !g_EdrMode && targetPid == 0) { PrintUsage(); return 1; }
    if (spawnMode && spawnCmdLine.empty()) { printf("[!] -s requires a command.\n"); PrintUsage(); return 1; }
    if (g_EdrMode && (spawnMode || targetPid != 0)) {
        printf("[!] --edr is mutually exclusive with <PID> and -s/--spawn.\n");
        PrintUsage();
        return 1;
    }
    if (g_EdrMode && g_UserInjection) {
        printf("[!] --edr disables -i (no target chain to inject into).\n");
        g_UserInjection = FALSE;
    }

    g_Verbose = verboseMode;
    SetConsoleOutputCP(CP_UTF8);
    SetConsoleCtrlHandler(CtrlHandler, TRUE);
    InitializeSSNMap();
    InitializeCriticalSection(&g_JsonLock);
    InitializeCriticalSection(&g_TargetHandlesLock);
    g_TargetHandlesLockInit = TRUE;
    g_ProcEnricher.Init();
    InitializeCriticalSection(&g_DumpQueueLock);
    g_DumpLockInit = TRUE;
    g_DumpThreadRunning = TRUE;
    g_hDumpThread = CreateThread(NULL, 0, DumpWorkerThread, NULL, 0, NULL);
    g_procImages.reserve(8192);

    // Resolve sheldon_agent.dll alongside reader.exe if -i was requested.
    if (g_UserInjection) {
        DWORD n = GetModuleFileNameA(NULL, g_AgentDllPath, MAX_PATH);
        if (n == 0 || n >= MAX_PATH) {
            printf("[!] -i: failed to resolve reader.exe path; injection disabled\n");
            g_UserInjection = FALSE;
        } else {
            char* slash = strrchr(g_AgentDllPath, '\\');
            if (slash) {
                size_t room = MAX_PATH - (slash + 1 - g_AgentDllPath);
                strncpy_s(slash + 1, room, "sheldon_agent.dll", _TRUNCATE);
                // Also locate optional 32-bit WoW64 agent DLL alongside reader.exe
                strncpy_s(g_AgentDll32Path, MAX_PATH, g_AgentDllPath, _TRUNCATE);
                char* sl32 = strrchr(g_AgentDll32Path, '\\');
                if (sl32) {
                    size_t r32 = MAX_PATH - (sl32 + 1 - g_AgentDll32Path);
                    strncpy_s(sl32 + 1, r32, "sheldon_agent32.dll", _TRUNCATE);
                }
                if (GetFileAttributesA(g_AgentDll32Path) == INVALID_FILE_ATTRIBUTES) {
                    g_AgentDll32Path[0] = 0;
                } else {
                    ResolveSysWow64LoadLibraryARva();
                    printf("[i] WoW64 agent DLL path: %s\n", g_AgentDll32Path);
                }
            }
            if (GetFileAttributesA(g_AgentDllPath) == INVALID_FILE_ATTRIBUTES) {
                printf("[!] -i: %s not found; injection disabled\n", g_AgentDllPath);
                g_UserInjection = FALSE;
            } else {
                printf("[i] agent DLL path: %s\n", g_AgentDllPath);
            }
        }
    }

    // --- ETW-TI SYSTEM elevation ---
    // If --etw-ti is requested and we're not running as SYSTEM, try to elevate.
    // ElevateToSystem re-launches us as SYSTEM and this instance exits.
    if (etwTiMode && !IsRunningAsSystem() && !etwTiSystem) {
        printf("[*] ETW-TI requires SYSTEM privileges. Attempting elevation...\n");
        ElevateToSystem(argc, argv);
        // If ElevateToSystem succeeds, this process never reaches here.
        // If it fails, continue without ETW-TI.
        printf("[!] ETW-TI: Elevation failed. Threat Intelligence events will NOT be captured.\n");
        printf("[!] Run as SYSTEM (e.g., psexec -s) for ETW-TI coverage, or omit --etw-ti.\n");
        etwTiMode = FALSE;
    }

    // Single-consumer guard: prevent two concurrent reader instances from corrupting
    // the shared ring buffer cursors. Acquired after --etw-ti re-elevation check.
    NangaAdminSecAttr adminSa;
    adminSa.Init();
    HANDLE hCaptureMutex = CreateMutexW(adminSa.pSd ? &adminSa.sa : NULL, TRUE, L"Global\\NangaActiveCapture");
    if (hCaptureMutex && GetLastError() == ERROR_ALREADY_EXISTS) {
        printf("[!] Another Nanga capture session is already active.\n");
        CloseHandle(hCaptureMutex);
        return 2;
    }

    // Connect optional GUI telemetry pipe and open/create graceful stop event.
    if (!uiPipeName.empty()) {
        g_UiChannel.Connect(uiPipeName);
    }
    HANDLE hStopEvent = NULL;
    if (!stopEventName.empty()) {
        int wlen = MultiByteToWideChar(CP_ACP, 0, stopEventName.c_str(), -1, NULL, 0);
        if (wlen > 0) {
            std::vector<wchar_t> wname(wlen);
            MultiByteToWideChar(CP_ACP, 0, stopEventName.c_str(), -1, wname.data(), wlen);
            hStopEvent = CreateEventW(adminSa.pSd ? &adminSa.sa : NULL, TRUE, FALSE, wname.data());
        }
    }

    // Automatically exclude Nanga GUI / WebView2 processes when launched from UI
    // so EDR mode doesn't create a self-monitoring feedback storm.
    if (!uiPipeName.empty()) {
        auto addExcl = [&](const char* nm) {
            if (excludedImages.size() >= MAX_EXCLUDED_IMAGES) return;
            for (const auto& x : excludedImages) { if (_stricmp(x.c_str(), nm) == 0) return; }
            excludedImages.push_back(nm);
        };
        addExcl("nanga-ui.exe");
        addExcl("msedgewebview2");
    }

    // Map the kernel's shared ring buffer first — independent of target PID.
    HANDLE hSection = OpenFileMapping(FILE_MAP_READ | FILE_MAP_WRITE, FALSE, L"Global\\SyscallLog");
    if (!hSection) {
        printf("[!] Log section not found. Load Core Driver first.\n");
        g_UiChannel.SendPhase("ERROR", "", "Core Driver (Nanga_Core) is not running.");
        g_UiChannel.Close();
        if (hStopEvent) CloseHandle(hStopEvent);
        if (hCaptureMutex) { ReleaseMutex(hCaptureMutex); CloseHandle(hCaptureMutex); }
        return 1;
    }

    PSYSCALL_LOG_BUFFER buf = (PSYSCALL_LOG_BUFFER)MapViewOfFile(hSection, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, 0);
    if (!buf) { printf("[!] MapViewOfFile failed\n"); CloseHandle(hSection); return 1; }
    if (buf->Magic != NANGA_SHARED_MAGIC || buf->Version != NANGA_SHARED_VERSION) {
        printf("[!] Shared memory ABI mismatch (magic=0x%08lX ver=%lu, expected v%lu). Rebuild & reload drivers!\n",
               (unsigned long)buf->Magic, (unsigned long)buf->Version, (unsigned long)NANGA_SHARED_VERSION);
        UnmapViewOfFile(buf); CloseHandle(hSection); return 1;
    }
    g_LogBuf = buf;
    printf("[+] Kernel sensor v%lu ready: SSDT hooks %ld/%ld | health=0x%02lX\n",
           (unsigned long)buf->Version,
           (long)buf->ActiveSsdtHooks,
           (long)buf->ExpectedSsdtHooks,
           (unsigned long)buf->DriverHealthFlags);
    if (buf->ExpectedSsdtHooks > 0 && buf->ActiveSsdtHooks == 0) {
        printf("[!] WARNING: 0 SSDT hooks active! Run 'Nanga_Manager.ps1 ConfigureSsns' and restart Nanga_Core.\n");
    }

    // Configure kernel-side filter policy before enabling capture
    if (lowLayers) categoryMask |= NANGA_CAT_NETWORK_LOW;
    buf->Policy.CategoryMask       = categoryMask;
    buf->Policy.FilterMode         = (targetedKernelFilter && !g_EdrMode) ? NANGA_FILTER_TARGETED_ONLY : NANGA_FILTER_CAPTURE_ALL;
    buf->Policy.DropNoisyQueries   = dropNoisyQueries ? 1 : 0;
    buf->Policy.CaptureStackTraces = captureStacksAll ? 1 : 0;
    buf->Policy.ExcludedImageCount = (LONG)excludedImages.size();
    for (size_t ei = 0; ei < excludedImages.size() && ei < MAX_EXCLUDED_IMAGES; ei++) {
        memset((void*)buf->Policy.ExcludedImages[ei], 0, MAX_IMAGE_NAME);
        strncpy_s((char*)buf->Policy.ExcludedImages[ei], MAX_IMAGE_NAME, excludedImages[ei].c_str(), _TRUNCATE);
    }

    // Open kernel early-bird injection notification event (\BaseNamedObjects\NangaInjectEvent)
    HANDLE hInjectEvent = NULL;
    if (g_UserInjection) {
        hInjectEvent = OpenEventW(SYNCHRONIZE, FALSE, L"Global\\NangaInjectEvent");
        InterlockedExchange(&buf->EarlyInjectEnabled, 1);
    } else {
        InterlockedExchange(&buf->EarlyInjectEnabled, 0);
    }

    if (g_UserInjection || g_EdrMode) {
        // EDR mode reuses the InjectorPid suppression to keep the reader's
        // own syscalls out of the system-wide capture.
        buf->InjectorPid = GetCurrentProcessId();
    }

    // Reset the overflow counter so we only report THIS run's losses, then
    // enable kernel-wide capture BEFORE we spawn -s. The kernel begins
    // writing every PID's syscalls into the ring from this moment on.
    InterlockedExchange(&buf->DroppedEvents, 0);
    InterlockedExchange(&buf->CaptureEnabled, 1);

    // If we're spawning, do it now (CREATE_SUSPENDED) so we can register the
    // child PID with the kernel BEFORE its first instruction executes — that
    // way the very first syscall (image-load init) is captured.
    PROCESS_INFORMATION pi = { 0 };
    if (spawnMode) {
        BOOL spawnedOk = FALSE;
        if (deElevateTarget) {
            spawnedOk = SpawnMediumIntegritySuspended(spawnCmdLine, &pi);
            if (spawnedOk) {
                printf("[+] Spawned target at Medium integrity (de-elevated)\n");
                g_UiChannel.SendLog("Spawned target at Medium integrity (de-elevated)");
            } else {
                printf("[!] De-elevate spawn failed (err %lu); falling back to standard CreateProcess\n", GetLastError());
            }
        }
        if (!spawnedOk) {
            STARTUPINFOA si = { 0 };
            si.cb = sizeof(si);
            std::vector<char> cmdBuf(spawnCmdLine.begin(), spawnCmdLine.end());
            cmdBuf.push_back('\0');
            spawnedOk = CreateProcessA(NULL, cmdBuf.data(), NULL, NULL, FALSE,
                                       CREATE_SUSPENDED | CREATE_NEW_CONSOLE, NULL, NULL, &si, &pi);
        }
        if (!spawnedOk) {
            printf("[!] CreateProcess failed: error %lu\n", GetLastError());
            g_UiChannel.SendPhase("ERROR", "", "Failed to spawn target executable.");
            g_UiChannel.Close();
            if (hStopEvent) CloseHandle(hStopEvent);
            if (hCaptureMutex) { ReleaseMutex(hCaptureMutex); CloseHandle(hCaptureMutex); }
            UnmapViewOfFile(buf); CloseHandle(hSection); return 1;
        }
        targetPid = pi.dwProcessId;
        if (verboseMode) printf("[+] Spawned PID %u (suspended): %s\n", targetPid, spawnCmdLine.c_str());
    }

    // Build per-run output directory now that the PID (or EDR mode) is known.
    // Putting every run in its own subfolder keeps the .jsonl + .bin
    // intermediate + writevm_*.bin dumps from intermixing across analyses.
    //
    //   Targeted modes:   C:\NangaData\<PID>-<ProcessName>\<PID>_<TS>.jsonl
    //                     ProcessName via QueryFullProcessImageName (works on
    //                     the CREATE_SUSPENDED child) with cmdline fallback.
    //   EDR mode:         C:\NangaData\EDR-<TS>\EDR_<TS>.jsonl
    //                     No target PID at all — every process is captured.
    char filename[MAX_PATH];
    char rawFilename[MAX_PATH];
    {
        const char* root = "C:\\NangaData";
        CreateDirectoryA(root, NULL); // top-level no-op if it already exists

        SYSTEMTIME st; GetLocalTime(&st);
        char runDir[MAX_PATH];

        if (g_EdrMode) {
            snprintf(runDir, sizeof(runDir),
                     "%s\\EDR-%04d%02d%02d_%02d%02d%02d",
                     root,
                     st.wYear, st.wMonth, st.wDay,
                     st.wHour, st.wMinute, st.wSecond);
            CreateDirectoryA(runDir, NULL);
            g_DumpDir = runDir;
            snprintf(filename, sizeof(filename),
                     "%s\\EDR_%04d%02d%02d_%02d%02d%02d.jsonl",
                     runDir,
                     st.wYear, st.wMonth, st.wDay,
                     st.wHour, st.wMinute, st.wSecond);
        } else {
            std::string procName = FetchImageFromOs(targetPid);
            if (procName.empty() && spawnMode) procName = BasenameFromCmdline(spawnCmdLine);
            if (procName.empty() && !driverName.empty()) procName = driverName;
            if (procName.empty()) procName = "unknown";
            procName = SanitizeForPath(procName);

            // Driver-only runs (--driver without <PID>/-s) have no target
            // process — name the output dir after the audited driver.
            if (targetPid == 0 && !driverName.empty()) {
                snprintf(runDir, sizeof(runDir), "%s\\driver-%s",
                         root, procName.c_str());
                CreateDirectoryA(runDir, NULL);
                g_DumpDir = runDir;

                snprintf(filename, sizeof(filename),
                         "%s\\driver_%04d%02d%02d_%02d%02d%02d.jsonl",
                         runDir,
                         st.wYear, st.wMonth, st.wDay,
                         st.wHour, st.wMinute, st.wSecond);
            } else {
                snprintf(runDir, sizeof(runDir), "%s\\%u-%s",
                         root, targetPid, procName.c_str());
                CreateDirectoryA(runDir, NULL);
                g_DumpDir = runDir;

                snprintf(filename, sizeof(filename),
                         "%s\\%u_%04d%02d%02d_%02d%02d%02d.jsonl",
                         runDir, targetPid,
                         st.wYear, st.wMonth, st.wDay,
                         st.wHour, st.wMinute, st.wSecond);
            }
        }
    }
    g_JsonFile = fopen(filename, "w");
    if (!g_JsonFile) {
        printf("[!] Failed to create log file: %s\n", filename);
        if (spawnMode) {
            // Don't leave the child suspended forever.
            TerminateProcess(pi.hProcess, 1);
            CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        }
        UnmapViewOfFile(buf); CloseHandle(hSection); return 1;
    }
    setvbuf(g_JsonFile, NULL, _IOFBF, 16 * 1024 * 1024);

    // Derive unfiltered raw JSONL path (<base>_raw.jsonl) so all captured events
    // across every process are always preserved alongside the filtered target JSONL.
    std::string rawJsonFilenameStr(filename);
    if (rawJsonFilenameStr.size() >= 6 &&
        rawJsonFilenameStr.compare(rawJsonFilenameStr.size() - 6, 6, ".jsonl") == 0) {
        rawJsonFilenameStr.insert(rawJsonFilenameStr.size() - 6, "_raw");
    } else {
        rawJsonFilenameStr += "_raw.jsonl";
    }
    if (!g_EdrMode) {
        g_AllRawJsonFile = fopen(rawJsonFilenameStr.c_str(), "w");
        if (g_AllRawJsonFile) {
            setvbuf(g_AllRawJsonFile, NULL, _IOFBF, 16 * 1024 * 1024);
        } else {
            printf("[!] Warning: failed to create unfiltered raw log file: %s\n", rawJsonFilenameStr.c_str());
        }
    }

    // Open rotating LZ4-compressed binary archive, live detector, and PCAPNG writer.
    snprintf(rawFilename, sizeof(rawFilename), "%s", filename);
    if (!g_BinWriter.Open(rawFilename, g_MaxDiskMb, g_CompressEnabled != FALSE)) {
        printf("[!] Failed to create compressed binary archive: %s\n", rawFilename);
        if (g_AllRawJsonFile) { fclose(g_AllRawJsonFile); g_AllRawJsonFile = NULL; }
        fclose(g_JsonFile); g_JsonFile = NULL;
        if (spawnMode) {
            TerminateProcess(pi.hProcess, 1);
            CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        }
        UnmapViewOfFile(buf); CloseHandle(hSection); return 1;
    }

    g_Detector.Init(g_DumpDir + "\\alerts.jsonl");
    g_Detector.SetAlertCallback(OnLiveDetectorAlert);
    g_Detector.SetSsnMap(
        g_Map_NtAllocVM, g_Map_NtProtectVM, g_Map_NtWriteVM, g_Map_NtReadVM,
        g_Map_NtOpenProcess, g_Map_NtCreateThreadEx, g_Map_NtQueueApc,
        g_Map_NtSetCtx, g_Map_NtResume, g_Map_NtUnmapView,
        g_Map_NtLoadDrv, g_Map_NtAdjustPrivToken, g_Map_NtImpersonateAnonToken,
        g_Map_NtSetInfoToken, g_Map_NtSetInfoThread, g_Map_NtSetInfoProcess,
        g_Map_NtOpenSection, g_Map_NtTerminateProcess, g_Map_NtCreateNamedPipe);
    if (g_PcapEnabled) {
        g_PcapWriter.Open(g_DumpDir + "\\capture.pcapng");
    }

    // Wipe leftover state from any prior reader run before we register this
    // run's target. The driver is loaded once and stays resident across
    // multiple reader invocations, so PIDs added during a previous run linger
    // in TrackedPids until they happen to RemoveTrackedPid on process exit.
    // Stale entries would corrupt this run's tracked-chain semantics and
    // pull unrelated processes into the final JSONL. Zero the array under
    // the existing atomic protocol — the kernel's ProcessNotify can't race
    // here because CaptureEnabled was set just above but no spawn-target PID
    // is in the set yet for it to derive children from.
    for (LONG i = 0; i < MAX_TRACKED_PIDS; i++) buf->TrackedPids[i] = 0;
    InterlockedExchange(&buf->PidCount, 0);

    // Register target PID with the kernel using the same atomic protocol
    // (InterlockedIncrement + slot write) that the kernel's AddTrackedPid
    // uses. With TrackedPids freshly zeroed above, this lands in slot 0.
    //
    // EDR mode skips this — there's no target. The kernel's LOG_EVENT_START
    // only checks CaptureEnabled (not IsTrackedPid), so events for every PID
    // still flow into the ring. We also stub a sentinel slot with the reader's
    // own PID so the "driver liveness" check below (PidCount==0 => exit) does
    // not fire on the very first iteration. Reader-PID events are suppressed
    // by InjectorPid, so this sentinel costs nothing.
    if (g_EdrMode) {
        // Sentinel: push reader's own PID into TrackedPids so PidCount is
        // non-zero and the driver-liveness check below doesn't spuriously
        // exit. Reader's syscalls are already suppressed via InjectorPid
        // (set earlier), so this slot never produces output.
        LONG idx = InterlockedIncrement(&buf->PidCount) - 1;
        if (idx < MAX_TRACKED_PIDS) buf->TrackedPids[idx] = GetCurrentProcessId();
        else InterlockedDecrement(&buf->PidCount);
    } else {
        BOOL alreadyTracked = FALSE;
        for (LONG i = 0; i < buf->PidCount && i < MAX_TRACKED_PIDS; i++) {
            if (buf->TrackedPids[i] == targetPid) { alreadyTracked = TRUE; break; }
        }
        if (!alreadyTracked) {
            LONG idx = InterlockedIncrement(&buf->PidCount) - 1;
            if (idx < MAX_TRACKED_PIDS) buf->TrackedPids[idx] = targetPid;
            else InterlockedDecrement(&buf->PidCount);
        }
    }

    // Driver-audit handshake. Reset any state left by a previous reader run
    // (the driver stays loaded across runs), publish the requested target +
    // mode, then bump the sequence number so the kernel worker notices —
    // it polls DriverTrackSeq on its 1s tick. Mode 1 = explicit
    // --driver <name>; mode 2 = auto (any driver loaded by a tracked PID).
    InterlockedExchange(&buf->DriverAuditStatus, 0);
    InterlockedExchange(&buf->DriverTrackMode, 0);
    MemoryBarrier();
    ZeroMemory((PVOID)buf->TrackedDriverName, MAX_DRIVER_NAME);
    LONG driverTrackMode = 0;
    if (!driverName.empty()) driverTrackMode = 1;
    else if (!g_EdrMode && (spawnMode || targetPid != 0)) driverTrackMode = 2;
    if (!driverName.empty()) {
        size_t dn = driverName.size();
        if (dn > MAX_DRIVER_NAME - 1) dn = MAX_DRIVER_NAME - 1;
        memcpy((PVOID)buf->TrackedDriverName, driverName.c_str(), dn);
        buf->TrackedDriverName[dn] = 0;
    }
    if (driverTrackMode) {
        InterlockedExchange(&buf->DriverTrackMode, driverTrackMode);
        InterlockedIncrement(&buf->DriverTrackSeq);
        printf("[+] Driver audit: mode=%s target=%s\n",
               driverTrackMode == 1 ? "explicit" : "auto (drivers loaded by tracked PIDs)",
               driverName.empty() ? "<any>" : driverName.c_str());
    }

    // Auto-track the DNS Client service PID.  DNS queries on Windows are
    // typically sent by the DNS Client service (svchost.exe), not by the
    // application itself.  WFP attributes the query to the service PID,
    // so we must track it to see DNS/UDP events. EDR mode captures every
    // PID system-wide, so this auto-track is redundant there.
    if (!g_EdrMode) {
        SC_HANDLE hScm = OpenSCManagerA(NULL, NULL, SC_MANAGER_ENUMERATE_SERVICE);
        if (hScm) {
            SC_HANDLE hSvc = OpenServiceA(hScm, "Dnscache", SERVICE_QUERY_STATUS);
            if (hSvc) {
                SERVICE_STATUS_PROCESS ssp = {};
                DWORD bytesNeeded = 0;
                if (QueryServiceStatusEx(hSvc, SC_STATUS_PROCESS_INFO,
                        (LPBYTE)&ssp, sizeof(ssp), &bytesNeeded) && ssp.dwProcessId > 0) {
                    LONG idx = InterlockedIncrement(&buf->PidCount) - 1;
                    if (idx < MAX_TRACKED_PIDS) {
                        buf->TrackedPids[idx] = ssp.dwProcessId;
                        if (verboseMode) printf("[+] Auto-tracking DNS Client service PID %u\n", ssp.dwProcessId);
                    } else {
                        InterlockedDecrement(&buf->PidCount);
                    }
                }
                CloseServiceHandle(hSvc);
            }
            CloseServiceHandle(hScm);
        }
    }

    // Enable IP Packet and MAC Ethernet layer logging if requested.
    // These layers fire for every packet on the system (high volume) so
    // they are disabled by default to avoid overwhelming the ring buffer.
    buf->EnableLowLayers = lowLayers ? 1 : 0;
    if (verboseMode)
        printf("[*] Low-layer monitoring (IP Packet + MAC): %s\n",
               lowLayers ? "ENABLED" : "disabled (use --low-layers to enable)");

    // Start ETW-TI trace session if requested and running as SYSTEM.
    if (etwTiMode && (IsRunningAsSystem() || etwTiSystem)) {
        if (!IsProviderRegistered(&g_EtwTiGuid)) {
            printf("[!] ETW-TI: Provider GUID {F4E8887C-5CBE-49A4-8C7F-9E749E434BF7} not found.\n");
            printf("[!] ETW-TI: This provider is only available on Windows 10 Enterprise E5 / Education\n");
            printf("[!]          or with Microsoft Defender for Endpoint. ETW-TI events will NOT be captured.\n");
            g_EtwTiEnabled = FALSE;
        } else {
            g_EtwTiEnabled = StartEtwTiTrace();
            if (!g_EtwTiEnabled) {
                printf("[!] ETW-TI: Failed to start. Continuing without Threat Intelligence events.\n");
            }
        }
    } else if (etwTiMode) {
        printf("[!] ETW-TI: Not running as SYSTEM. Use --etw-ti with SYSTEM privileges.\n");
        g_EtwTiEnabled = FALSE;
    }

    // Spin up the dedicated drain thread BEFORE we resume the spawned child.
    // From here on, all ring-buffer drain + .bin fwrite + per-entry harvest
    // happens off the main thread; the main thread is free to stall in
    // injection without losing kernel events.
    InitializeCriticalSection(&g_ProcImagesLock);
    g_ProcImagesLockInit = TRUE;
    InitializeCriticalSection(&g_UiLiveLock);
    g_UiLiveLockInit = true;
    g_UiRootPid = (!g_EdrMode && targetPid > 4) ? targetPid : 0;
    if (g_UiRootPid) {
        g_UiLiveTreePids.insert(g_UiRootPid);
        g_UiLiveActivePids.insert(g_UiRootPid);
    }
    g_DrainExit = FALSE;
    g_hDrainThread = CreateThread(NULL, 0, DrainThread, buf, 0, NULL);
    if (!g_hDrainThread) {
        printf("[!] Failed to spawn drain thread (err %lu)\n", GetLastError());
        // Fall through — main thread will run with no drain; events will be lost.
    }

    // Seed the process table with the root PID so the tree always anchors.
    // EDR mode has no single root — the table populates organically from the
    // first event per PID, so the seed call is a no-op there.
    if (!g_EdrMode) {
        UpsertProc(targetPid, nullptr, 0);
        if (targetPid > 4) g_ProcEnricher.EnrichPidOnce(targetPid);
    }

    if (spawnMode) {
        // Now safe to release the child — every syscall from here is logged.
        ResumeThread(pi.hThread);
        CloseHandle(pi.hThread);
        pi.hThread = NULL;
    }

    if (verboseMode) {
        printf("[========================================================]\n");
        printf("    ULTIMATE Nanga DECODER (CORE + MINIFILTER)\n");
        if (g_EdrMode)
            printf("    Mode: EDR (system-wide capture)\n");
        else
            printf("    Root PID: %u%s\n", targetPid, spawnMode ? " (spawned)" : "");
        printf("    Logging to: %s\n", filename);
        printf("[========================================================]\n\n");
    } else {
        printf("[+] Logging to: %s%s\n", filename, g_EdrMode ? " (EDR mode)" : "");
    }

    g_UiChannel.SendPhase("CAPTURING", g_DumpDir, g_EdrMode ? "EDR System-Wide" : ("PID " + std::to_string(targetPid)));
    if (!g_EdrMode && targetPid > 4) {
        std::string rootImg = FetchImageFromOs(targetPid);
        if (rootImg.empty() && spawnMode) rootImg = BasenameFromCmdline(spawnCmdLine);
        g_UiChannel.SendProcess(targetPid, 0, rootImg, "root", spawnMode ? spawnCmdLine : "");
    }

    ULONGLONG lastUiStatsTick = GetTickCount64();
    ULONGLONG lastLivenessTick = GetTickCount64();
    uint64_t lastUiEvents = 0;

    while (g_KeepRunning) {
        if (hStopEvent && WaitForSingleObject(hStopEvent, 0) == WAIT_OBJECT_0) {
            g_KeepRunning = FALSE;
            break;
        }
        // Driver liveness check: if PidCount is 0, driver has stopped
        if (buf->PidCount == 0) {
            printf("[!] Driver stopped, exiting gracefully...\n");
            break;
        }

        // Push 4 Hz live aggregated stats over --ui-pipe
        if (g_UiChannel.IsConnected()) {
            ULONGLONG nowTick = GetTickCount64();
            if (nowTick - lastUiStatsTick >= 250) {
                uint64_t curEv = (uint64_t)InterlockedCompareExchange64(&g_TotalDrainedEvents, 0, 0);
                double dt = (double)(nowTick - lastUiStatsTick) / 1000.0;
                uint64_t eps = (dt > 0.01 && curEv >= lastUiEvents) ? (uint64_t)((curEv - lastUiEvents) / dt) : 0;
                size_t dumpCnt = 0;
                if (g_DumpLockInit) {
                    EnterCriticalSection(&g_DumpQueueLock);
                    dumpCnt = g_DumpPaths.size();
                    LeaveCriticalSection(&g_DumpQueueLock);
                }
                g_UiChannel.SendStats(
                    curEv, eps, (long)buf->DroppedEvents,
                    g_TrackedEver.size(), g_AgentSessions.size(),
                    dumpCnt, g_Detector.AlertCount(),
                    (long)buf->DriverAuditStatus, g_BinWriter.TotalDiskBytes());
                lastUiEvents = curEv;
                lastUiStatsTick = nowTick;
            }
            // Poll OS liveness every 750ms so any exited process (e.g. root target exiting
            // quickly while spawned children remain running) flips to EXITED in real time.
            if (g_UiLiveLockInit && nowTick - lastLivenessTick >= 750) {
                lastLivenessTick = nowTick;
                std::vector<DWORD> activeSnap;
                EnterCriticalSection(&g_UiLiveLock);
                activeSnap.assign(g_UiLiveActivePids.begin(), g_UiLiveActivePids.end());
                LeaveCriticalSection(&g_UiLiveLock);

                std::vector<DWORD> newlyExited;
                for (DWORD pid : activeSnap) {
                    if (!IsProcessStillAlive(pid)) {
                        newlyExited.push_back(pid);
                    }
                }
                if (!newlyExited.empty()) {
                    EnterCriticalSection(&g_UiLiveLock);
                    for (DWORD pid : newlyExited) {
                        g_UiLiveActivePids.erase(pid);
                        if (g_UiLiveExitedPids.insert(pid).second) {
                            g_UiChannel.SendProcessExit(pid);
                        }
                    }
                    LeaveCriticalSection(&g_UiLiveLock);
                }
            }
        }

        // Driver-audit status polling (console only — events reach the JSONL
        // through the ring regardless). The kernel worker updates
        // DriverAuditStatus on its 1s tick; print transitions once.
        {
            static LONG lastDaStatus = -1;
            LONG daStatus = buf->DriverAuditStatus;
            if (daStatus != lastDaStatus) {
                lastDaStatus = daStatus;
                switch (daStatus) {
                    case 0: printf("[i] Driver audit: idle\n"); break;
                    case 1: printf("[i] Driver audit: resolving target...\n"); break;
                    case 2:
                        printf("[+] Driver audit: ACTIVE\n");
                        for (LONG di = 0; di < buf->TrackedDriverCount && di < MAX_TRACKED_DRIVERS; di++) {
                            if (buf->TrackedDrivers[di][0])
                                printf("[+]   auditing: %s\n", buf->TrackedDrivers[di]);
                        }
                        break;
                    case 3: printf("[!] Driver audit: driver name not found (check spelling / is it loaded?)\n"); break;
                    case 4: printf("[!] Driver audit: hook installation failed\n"); break;
                    default: printf("[i] Driver audit: status=%ld\n", daStatus); break;
                }
            }
        }

        // Snapshot the kernel's TrackedPids into our user-mode "ever-tracked"
        // accumulator. Done unconditionally (not gated by -i) so the filter
        // at stop time can include short-lived processes (ipconfig.exe etc.)
        // that the kernel had already removed from TrackedPids on exit before
        // we got to snapshot at stop. Cheap — bounded by MAX_TRACKED_PIDS.
        {
            LONG cnt = buf->PidCount;
            if (cnt > MAX_TRACKED_PIDS) cnt = MAX_TRACKED_PIDS;
            for (LONG i = 0; i < cnt; i++) {
                ULONG p = buf->TrackedPids[i];
                if (p > 4) {
                    if (g_TrackedEver.insert(p).second) {
                        SubmitDumpRequest(DUMP_ENRICH_PID, p, 0, 0, 0, 0);
                    }
                }
            }
        }

        // Inject sheldon_agent.dll into newly tracked PIDs that pass the
        // critical-process denylist. Each PID is attempted once per
        // injection outcome; image-not-yet-resolved PIDs are NOT memoized
        // so they are retried on the next iteration (kernel events that
        // populate g_procs arrive asynchronously).
        if (g_UserInjection) {
            LONG cnt = buf->PidCount;
            if (cnt > MAX_TRACKED_PIDS) cnt = MAX_TRACKED_PIDS;
            for (LONG i = 0; i < cnt; i++) {
                // Bail out of the injection loop as soon as Ctrl+C arrives —
                // each iteration can stall up to ~5 s inside InjectIntoPid's
                // WaitForSingleObject on the remote LoadLibrary thread, which
                // otherwise makes shutdown feel hung.
                if (!g_KeepRunning) break;
                DWORD pid = buf->TrackedPids[i];
                if (!pid || g_InjectedPids.count(pid)) continue;

                // Need the image name before we can decide.  g_procImages is
                // populated by the drain thread from the kernel's 15-char
                // ImageName — fast, no OS lookup needed here. Denylist
                // strings are all <15 chars so truncation is harmless.
                std::string procImage;
                BOOL imgReady = FALSE;
                EnterCriticalSection(&g_ProcImagesLock);
                {
                    auto pit = g_procImages.find(pid);
                    if (pit != g_procImages.end() && !pit->second.empty()) {
                        procImage = pit->second;
                        imgReady = TRUE;
                    }
                }
                LeaveCriticalSection(&g_ProcImagesLock);

                if (!imgReady) continue;  // retry next iteration

                if (!IsSafeToInject(pid, procImage)) {
                    g_InjectedPids.insert(pid);
                    printf("[i] inject skip pid=%lu (%s) — denylist\n", (unsigned long)pid, procImage.c_str());
                    continue;
                }
                if (!g_AgentSessions.count(pid)) {
                    BOOL pipeOk = StartAgentPipeForPid(pid);
                    printf("[i] pipe for pid=%lu: %s\n", (unsigned long)pid, pipeOk ? "created" : "FAILED");
                }
                BOOL ok = InjectIntoPid(pid, g_AgentDllPath);
                if (ok) {
                    g_InjectedPids.insert(pid);
                    g_InjectAttempts.erase(pid);
                } else {
                    int attempts = ++g_InjectAttempts[pid];
                    if (attempts >= INJECT_MAX_ATTEMPTS) {
                        // Give up: memoize and tear down the orphan pipe so
                        // its worker thread (blocked in ConnectNamedPipe)
                        // exits and we don't leak handles.  Common when the
                        // target is short-lived (ping.exe) or has CIG /
                        // signature-mitigation enabled (refuses our unsigned
                        // DLL on LoadLibrary inside the remote thread).
                        g_InjectedPids.insert(pid);
                        auto sit = g_AgentSessions.find(pid);
                        if (sit != g_AgentSessions.end()) {
                            // Unblock the worker if it's stuck in
                            // synchronous ConnectNamedPipe (the FAIL path
                            // means no client will ever come).
                            if (sit->second.hThread) CancelSynchronousIo(sit->second.hThread);
                            if (sit->second.hPipe) {
                                DisconnectNamedPipe(sit->second.hPipe);
                                CloseHandle(sit->second.hPipe);
                            }
                            if (sit->second.hThread) {
                                WaitForSingleObject(sit->second.hThread, 2000);
                                CloseHandle(sit->second.hThread);
                            }
                            if (sit->second.hostLockInit) {
                                DeleteCriticalSection(&sit->second.hostLock);
                            }
                            g_AgentSessions.erase(sit);
                        }
                        g_InjectAttempts.erase(pid);
                    }
                }
                {
                    printf("[i] inject pid=%lu (%s): %s\n", (unsigned long)pid, procImage.c_str(), ok ? "OK" : "FAIL");
                }
            }
        }

        // Early-bird wakeup: wait on both NangaInjectEvent and GUI --stop-event
        // so Stop responds in <1 ms even without a console.
        if (hInjectEvent && hStopEvent) {
            HANDLE hs[2] = { hStopEvent, hInjectEvent };
            if (WaitForMultipleObjects(2, hs, FALSE, 10) == WAIT_OBJECT_0) {
                g_KeepRunning = FALSE;
            }
        } else if (hStopEvent) {
            if (WaitForSingleObject(hStopEvent, 10) == WAIT_OBJECT_0) {
                g_KeepRunning = FALSE;
            }
        } else if (hInjectEvent) {
            WaitForSingleObject(hInjectEvent, 10);
        } else {
            Sleep(10);
        }
    }
    g_UiChannel.SendPhase("REPLAYING", g_DumpDir, "Flushing ring buffer and replaying compressed archive...");
    // Clear capture FIRST so the kernel stops writing to the ring.
    // Any inflight hooks finish their current entry; we ignore those.
    InterlockedExchange(&buf->CaptureEnabled, 0);

    // Stop the drain thread *after* CaptureEnabled is cleared. Order matters:
    // the drain thread needs one more pass to flush whatever the kernel just
    // committed (or was mid-committing) before we tear down the .bin file.
    if (g_hDrainThread) {
        // Give the drain thread up to one full ring's worth of headroom to
        // catch the trailing edge, then signal exit and join.
        Sleep(20);
        g_DrainExit = TRUE;
        WaitForSingleObject(g_hDrainThread, 5000);
        CloseHandle(g_hDrainThread);
        g_hDrainThread = NULL;
    }
    if (g_ProcImagesLockInit) {
        DeleteCriticalSection(&g_ProcImagesLock);
        g_ProcImagesLockInit = FALSE;
    }

    // Surface ring-overflow loss. Non-zero here means the kernel produced
    // events faster than the reader could drain — affected entries were
    // overwritten before being read. If this is non-zero, bump RING_BUFFER_SIZE
    // in nanga_shared.h and rebuild the driver/minifilter/reader together.
    LONG dropped = buf->DroppedEvents;
    if (dropped > 0) {
        printf("[!] Ring overflow: %ld events lost (kernel out-paced reader drain).\n", (long)dropped);
        printf("[!] Bump RING_BUFFER_SIZE in nanga_shared.h or reduce capture scope.\n");
    } else if (g_Verbose) {
        printf("[+] Ring overflow: 0 events lost.\n");
    }

    // Wait for async NtWriteVM memory dumps to complete before replay.
    // The replay loop reads g_DumpPaths to inject paths into DataPayload.
    if (g_DumpThreadRunning) {
        g_DumpThreadRunning = FALSE;
        if (g_hDumpThread) {
            WaitForSingleObject(g_hDumpThread, 10000);
            CloseHandle(g_hDumpThread);
            g_hDumpThread = NULL;
        }
        EnterCriticalSection(&g_DumpQueueLock);
        SIZE_T dumpCount = g_DumpPaths.size();
        LeaveCriticalSection(&g_DumpQueueLock);
        if (g_Verbose && dumpCount > 0)
            printf("[+] Async dumps completed: %Iu paths captured\n", dumpCount);
        DeleteCriticalSection(&g_DumpQueueLock);
        g_DumpLockInit = FALSE;
    }

    // Final filter set: union of "every PID we ever observed in TrackedPids
    // during the run" (g_TrackedEver — accumulated each drain pass) AND the
    // current kernel-side TrackedPids (last-known live set). The union catches
    // both: long-lived processes still tracked at stop time AND short-lived
    // processes (ipconfig.exe, transient cmd children) that the kernel had
    // already removed from TrackedPids on exit before this final snapshot.
    std::unordered_set<ULONG> trackedSnapshot = g_TrackedEver;
    {
        LONG cnt = buf->PidCount;
        if (cnt > MAX_TRACKED_PIDS) cnt = MAX_TRACKED_PIDS;
        for (LONG i = 0; i < cnt; i++) {
            ULONG pid = buf->TrackedPids[i];
            if (pid > 4) trackedSnapshot.insert(pid);
        }
    }
    if (g_Verbose) printf("[+] Tracked PIDs at stop: %zu (incl. %zu ever-tracked)\n",
                          trackedSnapshot.size(), g_TrackedEver.size());

    // Close rotating compressed .nbin archive, then replay every segment through ProcessEntry.
    g_BinWriter.Close();
    {
        g_RawJsonFile = g_JsonFile;
        g_TargetChain.clear();
        if (!g_EdrMode) g_TargetChain.insert(targetPid);

        unsigned __int64 totalEntries = 0, keptEntries = 0, rawEntries = 0, incompleteEntries = 0;

        ULONG dedup_lastSsn = 0, dedup_lastPid = 0;
        ULONG64 dedup_lastP1=0, dedup_lastP2=0, dedup_lastP3=0;
        ULONG64 dedup_lastP4=0, dedup_lastP5=0;
        LONGLONG dedup_lastTs = 0;

        ReplayNangaSegments(g_BinWriter.Segments(), [&](SYSCALL_LOG_ENTRY& rec, uint64_t logicalId) {
            totalEntries++;

            auto dumpIt = g_DumpPaths.find(logicalId);
            if (dumpIt != g_DumpPaths.end() && !dumpIt->second.empty()) {
                strncpy_s((char*)rec.DataPayload, MAX_PAYLOAD, dumpIt->second.c_str(), _TRUNCATE);
            }

            if (rec.SSN == 0) { incompleteEntries++; return; }

            ULONG recRawSSN = rec.SSN & ~SSN_ALL_FLAGS_MASK;
            if (recRawSSN == 0x888) {
                DWORD parentPid = (DWORD)rec.Param2;
                DWORD childPid  = (DWORD)rec.Param1;
                if (g_TargetChain.count(parentPid)) g_TargetChain.insert(childPid);
                if (trackedSnapshot.count(parentPid)) trackedSnapshot.insert(childPid);
            }

            BOOL isDriverAuditEvent =
                (recRawSSN >= SSN_DRIVER_MIN && recRawSSN <= SSN_DRIVER_MAX)
                || ((rec.SSN & SSN_FLAG_DRIVER_ORIGIN) != 0);

            BOOL keepInFiltered = g_EdrMode || trackedSnapshot.count(rec.ProcessId) || isDriverAuditEvent;
            if (!keepInFiltered && !g_AllRawJsonFile) return;

            BOOL isWfpNoPid = (recRawSSN >= 0x4E09 && recRawSSN <= 0x4E0E);
            BOOL isValidPid = (isWfpNoPid || isDriverAuditEvent)
                ? TRUE
                : (rec.ProcessId > 0 && rec.ProcessId < 0x00100000);
            BOOL isValidSSN = (rec.SSN != 0xFFFFFFFF && rec.SSN != 0xCCCCCCCC);
            if (!isValidPid || !isValidSSN) return;

            if (recRawSSN >= 0x4E01 && recRawSSN <= 0x4E0E &&
                recRawSSN == dedup_lastSsn && rec.ProcessId == dedup_lastPid &&
                rec.Param1 == dedup_lastP1 && rec.Param2 == dedup_lastP2 &&
                rec.Param3 == dedup_lastP3 && rec.Param4 == dedup_lastP4 &&
                rec.Param5 == dedup_lastP5 &&
                rec.Timestamp.QuadPart == dedup_lastTs) {
                return;
            }
            dedup_lastSsn = recRawSSN; dedup_lastPid = rec.ProcessId;
            dedup_lastP1 = rec.Param1; dedup_lastP2 = rec.Param2;
            dedup_lastP3 = rec.Param3; dedup_lastP4 = rec.Param4;
            dedup_lastP5 = rec.Param5; dedup_lastTs = rec.Timestamp.QuadPart;

            ProcessEntry(&rec, keepInFiltered);
            rawEntries++;
            if (keepInFiltered) keptEntries++;
        });
        g_RawJsonFile = NULL;

        double ratio = g_BinWriter.TotalDiskBytes() > 0
            ? (double)g_BinWriter.TotalRawBytes() / (double)g_BinWriter.TotalDiskBytes() : 1.0;
        printf("[+] Replay: %I64u filtered / %I64u raw written (out of %I64u archived, archive: %.1f MB -> %.1f MB, %.1fx compression)\n",
               keptEntries, rawEntries, totalEntries,
               g_BinWriter.TotalRawBytes() / (1024.0 * 1024.0),
               g_BinWriter.TotalDiskBytes() / (1024.0 * 1024.0),
               ratio);
    }

    if (g_PcapEnabled) {
        g_PcapWriter.Close();
        if (g_PcapWriter.PacketCount() > 0) {
            printf("[+] PCAPNG saved: %s (%I64u packets)\n",
                   g_PcapWriter.Path().c_str(), (unsigned long long)g_PcapWriter.PacketCount());
        }
    }
    g_Detector.PrintSummary();
    g_Detector.Close();

    if (g_Verbose) printf("\n[+] Exiting...\n");
    if (g_EtwTiEnabled) StopEtwTiTrace();
    PrintProcessTree();

    // Print agent frame summary before tear-down.
    printf("\n[agent] ===== Agent Frame Summary =====\n");
    for (const auto& kv : g_AgentSessions) {
        const AgentSession& s = kv.second;
        if (s.frameCount == 0) continue;
        printf("[agent] pid=%lu: %lu frames total\n",
               (unsigned long)s.pid, (unsigned long)s.frameCount);
        const char* eventNames[] = {
            "?", "DLL_LOAD", "PROC_SPAWN", "TLS_OUT_PLAIN", "TLS_IN_PLAIN",
            "AGENT_ONLINE", "TLS_HOST", "WINHTTP_OUT", "WINHTTP_IN",
            "WININET_OUT", "WININET_IN", "SOCKET_OUT", "SOCKET_IN",
            "DNS_QUERY", "OPENSSL_OUT", "OPENSSL_IN"
        };
        for (int i = 1; i <= 15; i++) {
            if (s.frameCounts[i] > 0) {
                printf("[agent]   %-14s: %lu\n", eventNames[i],
                       (unsigned long)s.frameCounts[i]);
            }
        }
    }
    printf("[agent] ================================\n\n");

    // Tear down agent pipe sessions.
    //
    // CancelSynchronousIo unblocks workers stuck in ConnectNamedPipe (no
    // client ever connected — e.g. inject FAIL) or in ReadFile (idle pipe).
    // Once unblocked the worker checks g_KeepRunning=FALSE, exits its loop,
    // and cleans up its OWN pipe handle (DisconnectNamedPipe + CloseHandle).
    // We do NOT close the pipe from here — that would race the worker's own
    // cleanup and cause a double-close.
    for (auto& kv : g_AgentSessions) {
        if (kv.second.hThread) CancelSynchronousIo(kv.second.hThread);
    }
    for (auto& kv : g_AgentSessions) {
        if (kv.second.hThread) {
            DWORD waitRc = WaitForSingleObject(kv.second.hThread, 2000);
            if (waitRc == WAIT_TIMEOUT) {
                // Worker thread is truly stuck — force-close the pipe so it
                // unblocks, then wait once more.
                if (kv.second.hPipe) {
                    DisconnectNamedPipe(kv.second.hPipe);
                    CloseHandle(kv.second.hPipe);
                    kv.second.hPipe = NULL;
                }
                WaitForSingleObject(kv.second.hThread, 1000);
            }
            CloseHandle(kv.second.hThread);
        } else if (kv.second.hPipe) {
            // No worker thread ever started (unlikely) — clean up the orphan pipe.
            DisconnectNamedPipe(kv.second.hPipe);
            CloseHandle(kv.second.hPipe);
        }
        if (kv.second.hostLockInit) {
            DeleteCriticalSection(&kv.second.hostLock);
            kv.second.hostLockInit = FALSE;
        }
    }
    g_AgentSessions.clear();

    // Disarm injector-suppression atomically so concurrent SSDT-hook readers
    // in the driver see a consistent value (the macros read InjectorPid every
    // syscall).  Do NOT zero PidCount from user-mode — the kernel manages
    // TrackedPids[] atomically via AddTrackedPid / RemoveTrackedPid in
    // ProcessNotify; a non-atomic store here races those Interlocked* ops and
    // leaves the kernel's bookkeeping inconsistent.  Tracked PIDs will be
    // pruned naturally as their processes exit.
    if (g_UserInjection && buf) InterlockedExchange((LONG*)&buf->InjectorPid, 0);
    if (buf) InterlockedExchange(&buf->EarlyInjectEnabled, 0);
    if (hInjectEvent) { CloseHandle(hInjectEvent); hInjectEvent = NULL; }
    if (g_TargetHandlesLockInit) {
        EnterCriticalSection(&g_TargetHandlesLock);
        for (auto& kv : g_TargetHandles) { if (kv.second) CloseHandle(kv.second); }
        g_TargetHandles.clear();
        LeaveCriticalSection(&g_TargetHandlesLock);
        DeleteCriticalSection(&g_TargetHandlesLock);
        g_TargetHandlesLockInit = FALSE;
    }
    UnmapViewOfFile(buf); CloseHandle(hSection);
    g_ProcEnricher.ExportJson(g_DumpDir + "\\processes.json");
    g_ProcEnricher.Close();

    if (g_JsonFile) { fclose(g_JsonFile); g_JsonFile = NULL; }
    if (g_AllRawJsonFile) {
        fclose(g_AllRawJsonFile);
        g_AllRawJsonFile = NULL;
    } else if (g_EdrMode) {
        // In EDR mode the primary JSONL already holds all captured events; create a
        // zero-cost hardlink for *_raw.jsonl so the file layout is always consistent.
        DeleteFileA(rawJsonFilenameStr.c_str());
        CreateHardLinkA(rawJsonFilenameStr.c_str(), filename, NULL);
    }
    if (spawnMode && pi.hProcess) { CloseHandle(pi.hProcess); pi.hProcess = NULL; }
    DeleteCriticalSection(&g_JsonLock);

    printf("[+] Log saved to: %s\n", filename);
    if (GetFileAttributesA(rawJsonFilenameStr.c_str()) != INVALID_FILE_ATTRIBUTES) {
        printf("[+] Raw JSONL (all captured events): %s\n", rawJsonFilenameStr.c_str());
    }
    if (g_AutoAnalyze) {
        // Locate nanga_analyze.py next to reader.exe or in parent repo dirs.
        char exePath[MAX_PATH] = { 0 };
        GetModuleFileNameA(NULL, exePath, MAX_PATH);
        std::string exeDir(exePath);
        size_t sl = exeDir.find_last_of("\\/");
        if (sl != std::string::npos) exeDir.resize(sl);
        std::string candidates[] = {
            exeDir + "\\nanga_analyze.py",
            exeDir + "\\..\\..\\..\\nanga_analyze.py",
            "nanga_analyze.py"
        };
        std::string scriptPath;
        for (const auto& c : candidates) {
            if (GetFileAttributesA(c.c_str()) != INVALID_FILE_ATTRIBUTES) { scriptPath = c; break; }
        }
        if (!scriptPath.empty()) {
            g_UiChannel.SendPhase("ANALYZING", g_DumpDir, "Building summary, IOCs, STIX 2.1, SQLite DB, and HTML report...");
            std::string cmd = "python \"" + scriptPath + "\" \"" + g_DumpDir + "\"";
            printf("[*] Running post-capture analyzer: %s\n", scriptPath.c_str());
            if (g_UiChannel.IsConnected()) {
                RunHiddenCommand(cmd);
            } else {
                system(cmd.c_str());
            }
        }
    }
    g_UiChannel.SendPhase("DONE", g_DumpDir, filename);
    g_UiChannel.Close();
    if (hStopEvent) CloseHandle(hStopEvent);
    if (hCaptureMutex) { ReleaseMutex(hCaptureMutex); CloseHandle(hCaptureMutex); }
    printf("[+] Upload this jsonl file at https://nanga.psiberus.com for analysis\n");
    return 0;
}