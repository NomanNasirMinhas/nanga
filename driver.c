#include <ntifs.h>
#include <ntddk.h>
#include <intrin.h>
#define NDIS_SUPPORT_NDIS6 1
// INITGUID must be defined before including the WFP headers so the
// FWPM_LAYER_* / FWPM_CONDITION_* GUID symbols are *defined* in this
// translation unit (not just declared extern). Without it, the linker
// emits LNK2019 for FWPM_LAYER_ALE_AUTH_CONNECT_V4 / V6 / RECV_ACCEPT_*.
#define INITGUID
#include <guiddef.h>
#include <fwpsk.h>
#include <fwpmk.h>
#include "hde64.h"
#include "nanga_shared.h"
#include <ntimage.h>
#include <ndis.h>

#pragma warning(disable: 4996)
#pragma warning(disable: 4152)

// ===================================================================
// Core Structures & Globals
// ===================================================================
#pragma pack(push, 1)
typedef struct _SYSTEM_SERVICE_TABLE {
    PLONG  ServiceTableBase;
    PVOID  ServiceCounterTableBase;
    ULONG64 NumberOfServices;
    PVOID  ParamTableBase;
} SYSTEM_SERVICE_TABLE, *PSYSTEM_SERVICE_TABLE;
#pragma pack(pop)

PVOID g_RingBuffer = NULL;
HANDLE g_hSection = NULL;
PSYSTEM_SERVICE_TABLE g_SSDT = NULL;
PSYSTEM_SERVICE_TABLE g_Win32kSSDT = NULL;
LARGE_INTEGER g_RegCookie;

// Win32k SSDT hooks (shadow table for GUI syscalls)
static volatile BOOLEAN g_Win32kInitialized = FALSE;
ULONG g_SSN_NtUserSetWindowLongPtr = 0; LONG g_OrigEnt_NtUserSetWindowLongPtr = 0; PVOID g_OrigAddr_NtUserSetWindowLongPtr = NULL; PVOID g_Cave_NtUserSetWindowLongPtr = NULL;
ULONG g_SSN_NtUserSetProp = 0;          LONG g_OrigEnt_NtUserSetProp = 0;          PVOID g_OrigAddr_NtUserSetProp = NULL;          PVOID g_Cave_NtUserSetProp = NULL;
ULONG g_SSN_NtUserSendMessage = 0;       LONG g_OrigEnt_NtUserSendMessage = 0;       PVOID g_OrigAddr_NtUserSendMessage = NULL;       PVOID g_Cave_NtUserSendMessage = NULL;
ULONG g_SSN_NtUserPostMessage = 0;      LONG g_OrigEnt_NtUserPostMessage = 0;      PVOID g_OrigAddr_NtUserPostMessage = NULL;      PVOID g_Cave_NtUserPostMessage = NULL;
ULONG g_SSN_NtUserMessageCall = 0;      LONG g_OrigEnt_NtUserMessageCall = 0;      PVOID g_OrigAddr_NtUserMessageCall = NULL;      PVOID g_Cave_NtUserMessageCall = NULL;
#define WIN32K_MAX_RETRIES 30
#define WIN32K_RETRY_INTERVAL_MS 3000

// WFP deferred registration state
static volatile BOOLEAN g_WfpRegistered = FALSE;
static volatile BOOLEAN g_DriverUnloading = FALSE;
// Reference to the WFP retry thread + an event that DriverUnload sets so the
// thread wakes immediately out of its sleep instead of waiting for the next
// retry tick. Both populated only if a retry thread was spawned.
static PVOID g_WfpRetryThread = NULL;
static KEVENT g_UnloadEvent;   // initialized in DriverEntry
#define WFP_MAX_RETRIES 30
#define WFP_RETRY_INTERVAL_MS 2000

// SSN-override registry path cache.  DriverEntry copies the service path
// here so the install macros can read DWORD overrides from
//     HKLM\SYSTEM\CurrentControlSet\Services\Nanga_Core\Parameters\Ssns
// keyed by the Zw* name (e.g. "ZwWriteVirtualMemory" -> 0x003A).  Useful
// when a Windows update changes a syscall's SSN and we don't want to
// recompile the driver — drop the new value into the registry and reload.
#define NANGA_REGPATH_MAX 512
static WCHAR g_RegistryPathBuf[NANGA_REGPATH_MAX];
static UNICODE_STRING g_RegistryPath = { 0, 0, NULL };

// Direct-syscall detection: ntdll.dll is loaded at the same base address in
// ALL user-mode processes per boot session (ASLR is per-boot).  We resolve
// the range once (lazy) and cache it globally.  If the user-mode RIP stored
// in the trap frame is outside this range, the syscall was invoked directly
// from non-ntdll code (a "direct syscall").
static ULONG64 g_NtdllBase = 0;
static ULONG64 g_NtdllSize = 0;

// Undocumented but exported since Vista. Returns 15-byte short image name.
extern PCHAR PsGetProcessImageFileName(PEPROCESS Process);
// Undocumented but exported since Vista. Returns user-mode PEB address.
// Declared as PVOID return (WDK forward-declares PEB as incomplete type).
extern PVOID PsGetProcessPeb(PEPROCESS Process);
// The remaining Ps* exports vary by WDK / Windows build. Resolve them at
// runtime via MmGetSystemRoutineAddress so the driver still links on kits
// where the import library doesn't declare them.
typedef PEPROCESS (*PsGetNextProcess_t)(PEPROCESS Process);
typedef PVOID     (*PsGetProcessWin32Process_t)(PEPROCESS Process);
typedef HANDLE    (*PsGetProcessInheritedFromUniqueProcessId_t)(PEPROCESS Process);
static PsGetNextProcess_t                         g_PsGetNextProcess = NULL;
static PsGetProcessWin32Process_t                 g_PsGetProcessWin32Process = NULL;
static PsGetProcessInheritedFromUniqueProcessId_t g_PsGetProcessInheritedFromUniqueProcessId = NULL;
// RTL_ATOM / PRTL_ATOM are not always defined in kernel-mode WDK headers.
#ifndef RTL_ATOM
typedef USHORT RTL_ATOM;
#endif
#ifndef PRTL_ATOM
typedef RTL_ATOM *PRTL_ATOM;
#endif

// ===================================================================
// PID -> {PPID, ImageName} cache
// Populated by ProcessNotify on create; consulted on every event.
// All access at PASSIVE_LEVEL (FAST_MUTEX), matching every callsite.
// ===================================================================
typedef struct _PID_CACHE_ENTRY {
    ULONG   Pid;
    ULONG   Ppid;
    UCHAR   Image[MAX_IMAGE_NAME];
    BOOLEAN Valid;
} PID_CACHE_ENTRY;

static PID_CACHE_ENTRY g_PidCache[MAX_TRACKED_PIDS];
static FAST_MUTEX g_PidCacheLock;

static VOID CachePut(ULONG pid, ULONG ppid, PUCHAR image16) {
    if (pid == 0) return;
    ExAcquireFastMutex(&g_PidCacheLock);
    ULONG slot = MAX_TRACKED_PIDS, empty = MAX_TRACKED_PIDS;
    for (ULONG i = 0; i < MAX_TRACKED_PIDS; i++) {
        if (g_PidCache[i].Valid && g_PidCache[i].Pid == pid) { slot = i; break; }
        if (!g_PidCache[i].Valid && empty == MAX_TRACKED_PIDS) empty = i;
    }
    if (slot == MAX_TRACKED_PIDS) slot = empty;
    if (slot < MAX_TRACKED_PIDS) {
        g_PidCache[slot].Pid = pid;
        g_PidCache[slot].Ppid = ppid;
        if (image16) RtlCopyMemory(g_PidCache[slot].Image, image16, MAX_IMAGE_NAME);
        else RtlZeroMemory(g_PidCache[slot].Image, MAX_IMAGE_NAME);
        g_PidCache[slot].Valid = TRUE;
    }
    ExReleaseFastMutex(&g_PidCacheLock);
}

static VOID CacheRemove(ULONG pid) {
    if (pid == 0) return;
    ExAcquireFastMutex(&g_PidCacheLock);
    for (ULONG i = 0; i < MAX_TRACKED_PIDS; i++) {
        if (g_PidCache[i].Valid && g_PidCache[i].Pid == pid) {
            g_PidCache[i].Valid = FALSE;
            break;
        }
    }
    ExReleaseFastMutex(&g_PidCacheLock);
}

static BOOLEAN CacheGet(ULONG pid, PULONG outPpid, PUCHAR outImage16) {
    BOOLEAN found = FALSE;
    if (pid == 0) return FALSE;
    ExAcquireFastMutex(&g_PidCacheLock);
    for (ULONG i = 0; i < MAX_TRACKED_PIDS; i++) {
        if (g_PidCache[i].Valid && g_PidCache[i].Pid == pid) {
            if (outPpid) *outPpid = g_PidCache[i].Ppid;
            if (outImage16) RtlCopyMemory(outImage16, g_PidCache[i].Image, MAX_IMAGE_NAME);
            found = TRUE;
            break;
        }
    }
    ExReleaseFastMutex(&g_PidCacheLock);
    return found;
}

static VOID ResolvePidInfo(ULONG pid, PULONG outPpid, PUCHAR outImage16) {
    if (outPpid) *outPpid = 0;
    if (outImage16) RtlZeroMemory(outImage16, MAX_IMAGE_NAME);
    if (pid == 0) return;
    if (CacheGet(pid, outPpid, outImage16)) return;

    // Cache miss (pre-existing process or thread-create not yet observed).
    PEPROCESS ep = NULL;
    if (NT_SUCCESS(PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)pid, &ep))) {
        UCHAR localImg[MAX_IMAGE_NAME] = { 0 };
        PCHAR img = PsGetProcessImageFileName(ep);
        if (img) RtlCopyMemory(localImg, img, MAX_IMAGE_NAME - 1);
        // Also resolve the parent PID from the EPROCESS block so that
        // the reader always receives a real ppid instead of 0.
        ULONG localPpid = g_PsGetProcessInheritedFromUniqueProcessId
            ? (ULONG)(ULONG_PTR)g_PsGetProcessInheritedFromUniqueProcessId(ep)
            : 0;
        ObDereferenceObject(ep);
        if (outImage16) RtlCopyMemory(outImage16, localImg, MAX_IMAGE_NAME);
        if (outPpid) *outPpid = localPpid;
        CachePut(pid, localPpid, localImg);
    }
}

// ===================================================================
// Per-(caller PID, handle value) handle resolution cache.
//
// Hot syscalls (NtAllocateVirtualMemory, NtWriteVirtualMemory, ...) tend
// to be invoked over and over against the SAME ProcessHandle. Without a
// cache, every invocation pays for an ObReferenceObjectByHandle plus
// (for unnamed objects) an ObQueryNameString. With this cache, the
// second-and-onwards lookup of the same handle in the same caller is a
// single hash + compare.
//
// Direct-mapped 256-slot cache (one entry per bucket, hash collisions
// just evict). Keyed by (CallerPid, HandleValue). Each entry stores
// everything we ever pull from a handle:
//   - ResolvedPid + ResolvedImage  (process / thread handles)
//   - ObjectName                   (named objects: files, keys, sections, ...)
//
// Invalidation:
//   - NtClose hook calls HandleCacheInvalidate(caller, handle).
//   - ProcessNotify on exit calls HandleCacheInvalidateProcess(pid).
// ===================================================================
#define HANDLE_CACHE_BUCKETS 256
#define HANDLE_CACHE_NAME_SZ 200

typedef struct _HANDLE_CACHE_ENTRY {
    ULONG     CallerPid;
    ULONG_PTR HandleValue;
    ULONG     ResolvedPid;                       // 0 if not a proc/thread handle
    UCHAR     ResolvedImage[MAX_IMAGE_NAME];
    UCHAR     ObjectName[HANDLE_CACHE_NAME_SZ];
    BOOLEAN   Valid;
} HANDLE_CACHE_ENTRY;

static HANDLE_CACHE_ENTRY g_HandleCache[HANDLE_CACHE_BUCKETS];
static FAST_MUTEX g_HandleCacheLock;

static __forceinline ULONG HandleCacheHash(ULONG pid, ULONG_PTR handle) {
    // Knuth multiplicative + drop low 4 bits (handles are pointer-aligned).
    return (ULONG)((pid * 2654435761u) ^ (ULONG)(handle >> 4)) & (HANDLE_CACHE_BUCKETS - 1);
}

static BOOLEAN HandleCacheLookup(ULONG pid, ULONG_PTR h,
                                  PULONG outPid, PUCHAR outImage16,
                                  PUCHAR outName, ULONG nameSize) {
    BOOLEAN hit = FALSE;
    ExAcquireFastMutex(&g_HandleCacheLock);
    ULONG slot = HandleCacheHash(pid, h);
    HANDLE_CACHE_ENTRY* e = &g_HandleCache[slot];
    if (e->Valid && e->CallerPid == pid && e->HandleValue == h) {
        if (outPid) *outPid = e->ResolvedPid;
        if (outImage16) RtlCopyMemory(outImage16, e->ResolvedImage, MAX_IMAGE_NAME);
        if (outName && nameSize > 0) {
            ULONG i = 0;
            while (i < nameSize - 1 && e->ObjectName[i]) { outName[i] = e->ObjectName[i]; i++; }
            outName[i] = 0;
        }
        hit = TRUE;
    }
    ExReleaseFastMutex(&g_HandleCacheLock);
    return hit;
}

static VOID HandleCacheStore(ULONG pid, ULONG_PTR h, ULONG resolvedPid,
                             const UCHAR* resolvedImage, const UCHAR* objectName) {
    ExAcquireFastMutex(&g_HandleCacheLock);
    ULONG slot = HandleCacheHash(pid, h);
    HANDLE_CACHE_ENTRY* e = &g_HandleCache[slot];
    e->CallerPid    = pid;
    e->HandleValue  = h;
    e->ResolvedPid  = resolvedPid;
    if (resolvedImage) RtlCopyMemory(e->ResolvedImage, resolvedImage, MAX_IMAGE_NAME);
    else RtlZeroMemory(e->ResolvedImage, MAX_IMAGE_NAME);
    if (objectName) {
        ULONG i = 0;
        while (i < HANDLE_CACHE_NAME_SZ - 1 && objectName[i]) {
            e->ObjectName[i] = objectName[i]; i++;
        }
        e->ObjectName[i] = 0;
    } else {
        e->ObjectName[0] = 0;
    }
    e->Valid = TRUE;
    ExReleaseFastMutex(&g_HandleCacheLock);
}

static VOID HandleCacheInvalidate(ULONG pid, ULONG_PTR h) {
    ExAcquireFastMutex(&g_HandleCacheLock);
    ULONG slot = HandleCacheHash(pid, h);
    HANDLE_CACHE_ENTRY* e = &g_HandleCache[slot];
    if (e->Valid && e->CallerPid == pid && e->HandleValue == h) e->Valid = FALSE;
    ExReleaseFastMutex(&g_HandleCacheLock);
}

static VOID HandleCacheInvalidateProcess(ULONG pid) {
    if (pid == 0) return;
    ExAcquireFastMutex(&g_HandleCacheLock);
    for (ULONG i = 0; i < HANDLE_CACHE_BUCKETS; i++)
        if (g_HandleCache[i].Valid && g_HandleCache[i].CallerPid == pid)
            g_HandleCache[i].Valid = FALSE;
    ExReleaseFastMutex(&g_HandleCacheLock);
}

// Unified handle resolver. Fills any combination of {pid, image, name}
// based on the handle's underlying object type. Cached.
//   - process handle  -> outPid, outImage  (no name; processes have none)
//   - thread handle   -> outPid, outImage  (owning process info)
//   - named object    -> outName           (file path / key path / section name / ...)
//
// outPid / outImage / outName are independent — pass NULL if you don't want a field.
static VOID ResolveHandleAll(HANDLE h, PULONG outPid, PUCHAR outImage16,
                             PUCHAR outName, ULONG nameSize) {
    if (outPid) *outPid = 0;
    if (outImage16) RtlZeroMemory(outImage16, MAX_IMAGE_NAME);
    if (outName && nameSize > 0) outName[0] = 0;
    if (h == NULL) return;

    // Pseudo-handles short-circuit to "self" without touching the cache.
    if (h == NtCurrentProcess() || h == NtCurrentThread()) {
        ULONG pid = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
        if (outPid) *outPid = pid;
        if (outImage16) { ULONG _ppid; ResolvePidInfo(pid, &_ppid, outImage16); }
        return;
    }

    ULONG callerPid = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
    if (HandleCacheLookup(callerPid, (ULONG_PTR)h, outPid, outImage16, outName, nameSize))
        return;

    // Cache miss: do the actual work. NULL ObjectType => any object type.
    // Cache miss. Try typed lookups in order of likelihood for our hook
    // surface (process > thread > anything-named). Letting the kernel do
    // the type filter via ObReferenceObjectByHandle is more reliable than
    // a post-hoc `ObGetObjectType == *PsProcessType` compare — those two
    // pointers don't always match on some Windows kernel builds, which
    // would silently leave resolvedPid==0 and poison the cache.
    ULONG resolvedPid = 0;
    UCHAR resolvedImage[MAX_IMAGE_NAME] = { 0 };
    UCHAR objectName[HANDLE_CACHE_NAME_SZ] = { 0 };
    BOOLEAN resolved = FALSE;

    // Pass 1: process handle.
    PEPROCESS ep = NULL;
    if (NT_SUCCESS(ObReferenceObjectByHandle(h, 0, *PsProcessType, KernelMode, (PVOID*)&ep, NULL))) {
        resolvedPid = (ULONG)(ULONG_PTR)PsGetProcessId(ep);
        PCHAR img = PsGetProcessImageFileName(ep);
        if (img) RtlCopyMemory(resolvedImage, img, MAX_IMAGE_NAME - 1);
        ObDereferenceObject(ep);
        resolved = TRUE;
    }

    // Pass 2: thread handle (the owning process is what we surface).
    if (!resolved) {
        PETHREAD et = NULL;
        if (NT_SUCCESS(ObReferenceObjectByHandle(h, 0, *PsThreadType, KernelMode, (PVOID*)&et, NULL))) {
            PEPROCESS ep2 = IoThreadToProcess(et);
            if (ep2) {
                resolvedPid = (ULONG)(ULONG_PTR)PsGetProcessId(ep2);
                PCHAR img = PsGetProcessImageFileName(ep2);
                if (img) RtlCopyMemory(resolvedImage, img, MAX_IMAGE_NAME - 1);
            }
            ObDereferenceObject(et);
            resolved = TRUE;
        }
    }

    // Pass 3: any named object (file path, registry key, section name, ...).
    if (!resolved) {
        PVOID obj = NULL;
        if (!NT_SUCCESS(ObReferenceObjectByHandle(h, 0, NULL, KernelMode, &obj, NULL))) {
            // No type matched — bail without caching so the next event retries.
            return;
        }
        UCHAR rawBuf[1024];
        POBJECT_NAME_INFORMATION oni = (POBJECT_NAME_INFORMATION)rawBuf;
        ULONG returned = 0;
        if (NT_SUCCESS(ObQueryNameString(obj, oni, sizeof(rawBuf), &returned))
            && oni->Name.Buffer && oni->Name.Length > 0) {
            ULONG len = oni->Name.Length / sizeof(WCHAR);
            if (len > HANDLE_CACHE_NAME_SZ - 1) len = HANDLE_CACHE_NAME_SZ - 1;
            for (ULONG i = 0; i < len; i++) objectName[i] = (UCHAR)oni->Name.Buffer[i];
            objectName[len] = 0;
        }
        ObDereferenceObject(obj);
    }

    HandleCacheStore(callerPid, (ULONG_PTR)h, resolvedPid, resolvedImage, objectName);

    if (outPid) *outPid = resolvedPid;
    if (outImage16) RtlCopyMemory(outImage16, resolvedImage, MAX_IMAGE_NAME);
    if (outName && nameSize > 0) {
        ULONG i = 0;
        while (i < nameSize - 1 && objectName[i]) { outName[i] = objectName[i]; i++; }
        outName[i] = 0;
    }
}

// Resolve a process HANDLE arg to {pid, image}. Cached.
static ULONG ResolveProcHandleToPid(HANDLE h, PUCHAR outImage16) {
    ULONG pid = 0;
    ResolveHandleAll(h, &pid, outImage16, NULL, 0);
    return pid;
}

// Resolve a thread HANDLE arg to its owning {pid, image}. Cached.
static ULONG ResolveThreadHandleToPid(HANDLE h, PUCHAR outImage16) {
    ULONG pid = 0;
    ResolveHandleAll(h, &pid, outImage16, NULL, 0);
    return pid;
}

// Resolve any HANDLE (file, registry key, section, mutex, event, ...) to
// its kernel object name (e.g. \Device\HarddiskVolume3\..., \REGISTRY\...,
// \BaseNamedObjects\...). Process / thread handles return empty here —
// use Resolve{Proc,Thread}HandleToPid for those. Cached.
static VOID ResolveHandleNameKernel(HANDLE h, PUCHAR outName, ULONG outSize) {
    ResolveHandleAll(h, NULL, NULL, outName, outSize);
}

// Convenience: write a resolved object name into the entry's DataPayload,
// but ONLY if it's still empty — so hooks that already populate DataPayload
// (NtOpenProcess -> ObjectName, NtLoadDriver -> service name, registry
// callbacks -> key, minifilter -> file path) keep their content untouched.
static VOID StampHandleName(HANDLE h, PUCHAR payload) {
    if (!payload || payload[0]) return;
    ResolveHandleNameKernel(h, payload, MAX_PAYLOAD);
}

// Copy a NUL-terminated ASCII string into an entry's DataPayload, truncating
// if needed. Used by hooks that pre-resolve handle names before the original
// syscall is invoked (e.g. NtClose, where the handle is dead post-call).
static VOID CopyAsciiToPayload(PUCHAR dest, const UCHAR* src) {
    if (!dest || !src) return;
    ULONG i = 0;
    while (i < MAX_PAYLOAD - 1 && src[i]) { dest[i] = src[i]; i++; }
    dest[i] = 0;
}

// ===================================================================
// Direct Syscall Detection
//
// ntdll.dll is loaded at the same base address in ALL user-mode processes
// per boot session (ASLR randomizes once per boot).  When a syscall enters
// the kernel, the user-mode RIP in the trap frame points to the instruction
// after the SYSCALL instruction.  For normal calls through ntdll, this RIP
// is within ntdll's address range.  For direct syscalls (where user code
// executes SYSCALL directly without going through ntdll), the RIP is
// outside ntdll.  We detect this by comparing the trap-frame RIP against
// the cached ntdll range.
//
// The WDK declares PEB, KTHREAD, etc. as incomplete types, so we use
// offset-based field access throughout.
// ===================================================================

// Offsets for x64 Windows 10+ (build 19045 validated).
// PEB.Ldr                          = 0x18
// PEB_LDR_DATA.InMemoryOrderModuleList = 0x20
// LDR_DATA_TABLE_ENTRY layout (x64):
//   +0x00  InLoadOrderLinks
//   +0x10  InMemoryOrderLinks     ← LIST_ENTRY we walk
//   +0x20  InInitializationOrderLinks
//   +0x30  DllBase                (PVOID)
//   +0x38  EntryPoint             (PVOID)
//   +0x40  SizeOfImage            (ULONG)
//   +0x48  FullDllName            (UNICODE_STRING, 16 bytes)
//   +0x58  BaseDllName            (UNICODE_STRING, 16 bytes)
#define PEB_LDR_OFFSET             0x18
// In PEB_LDR_DATA, InMemoryOrderModuleList list head is at 0x20.
#define LDR_INMEMORDER_OFFSET      0x20
// In LDR_DATA_TABLE_ENTRY, the InMemoryOrderLinks field (the link that
// participates in the InMemoryOrderModuleList chain) sits at 0x10 — NOT
// 0x20 (which is InInitializationOrderLinks). Subtract this when going
// from a chain pointer back to the table entry base.
#define LDR_INMEMORDER_FIELD_OFFSET 0x10
#define LDR_MOD_DLLBASE_OFFSET     0x30
#define LDR_MOD_SIZE_OFFSET        0x40
#define LDR_MOD_BASEDLLNAME_OFFSET 0x58
// KTHREAD.TrapFrame on x64 Windows 10+
#define KTHREAD_TRAPFRAME_OFFSET    0x80

// Resolve ntdll.dll's user-mode base address and size by walking the PEB
// of the current process.  Must be called at PASSIVE_LEVEL from a user-mode
// process context (guaranteed inside SSDT hook callbacks for tracked PIDs).
static VOID ResolveNtdllRange(VOID) {
    if (g_NtdllBase != 0) return;  // Already resolved
    PEPROCESS ep = PsGetCurrentProcess();
    KAPC_STATE apcState;
    KeStackAttachProcess(ep, &apcState);
    __try {
        PVOID peb = PsGetProcessPeb(ep);
        if (!peb) goto detach;
        PVOID ldr = *(PVOID*)((PUCHAR)peb + PEB_LDR_OFFSET);
        if (!ldr) goto detach;
        PLIST_ENTRY head = (PLIST_ENTRY)((PUCHAR)ldr + LDR_INMEMORDER_OFFSET);
        PLIST_ENTRY curr = head->Flink;
        while (curr != head) {
            // curr points to InMemoryOrderLinks inside the LDR entry (offset
            // 0x10 within LDR_DATA_TABLE_ENTRY). Subtract to recover the entry.
            PUCHAR mod = (PUCHAR)curr - LDR_INMEMORDER_FIELD_OFFSET;
            PVOID dllBase = *(PVOID*)(mod + LDR_MOD_DLLBASE_OFFSET);
            ULONG  sizeOfImage = *(ULONG*)(mod + LDR_MOD_SIZE_OFFSET);
            UNICODE_STRING baseName = *(PUNICODE_STRING)(mod + LDR_MOD_BASEDLLNAME_OFFSET);
            if (baseName.Buffer && baseName.Length > 0) {
                UNICODE_STRING ntdllName;
                RtlInitUnicodeString(&ntdllName, L"ntdll.dll");
                if (RtlEqualUnicodeString(&baseName, &ntdllName, TRUE)) {
                    g_NtdllBase = (ULONG64)dllBase;
                    g_NtdllSize = (ULONG64)sizeOfImage;
                    break;
                }
            }
            curr = curr->Flink;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        g_NtdllBase = 0; g_NtdllSize = 0;
    }
detach:
    KeUnstackDetachProcess(&apcState);
}

// Returns TRUE if the current syscall was invoked via a direct syscall
// instruction (user-mode RIP outside ntdll.dll).  Returns FALSE for
// normal ntdll-mediated calls, or if ntdll range is not yet resolved.
static BOOLEAN IsDirectSyscall(VOID) {
    if (g_NtdllBase == 0) return FALSE;  // ntdll range not yet resolved
    // KTHREAD (Tcb) is at offset 0 of ETHREAD.  TrapFrame pointer is at
    // KTHREAD_TRAPFRAME_OFFSET within KTHREAD.  The WDK declares _KTHREAD
    // as incomplete so we access via raw offset.
    PKTRAP_FRAME trapFrame = *(PKTRAP_FRAME*)((PUCHAR)PsGetCurrentThread() + KTHREAD_TRAPFRAME_OFFSET);
    if (!trapFrame) return FALSE;
    ULONG64 userRip = 0;
    __try {
        userRip = trapFrame->Rip;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return FALSE;
    }
    if (userRip == 0) return FALSE;
    // Direct syscall: user RIP is OUTSIDE ntdll's range
    return (userRip < g_NtdllBase || userRip >= g_NtdllBase + g_NtdllSize);
}

// ===================================================================
// Dynamic Process Tree Engine
// ===================================================================
BOOLEAN IsTrackedPid(ULONG Pid) {
    if (!g_RingBuffer || Pid == 0) return FALSE;
    PSYSCALL_LOG_BUFFER logBuf = (PSYSCALL_LOG_BUFFER)g_RingBuffer;
    for (LONG i = 0; i < logBuf->PidCount && i < MAX_TRACKED_PIDS; i++) {
        if (logBuf->TrackedPids[i] == Pid) return TRUE;
    }
    return FALSE;
}

VOID AddTrackedPid(ULONG Pid) {
    if (!g_RingBuffer || Pid == 0 || IsTrackedPid(Pid)) return;
    PSYSCALL_LOG_BUFFER logBuf = (PSYSCALL_LOG_BUFFER)g_RingBuffer;
    LONG idx = InterlockedIncrement(&logBuf->PidCount) - 1;
    MemoryBarrier();
    if (idx < MAX_TRACKED_PIDS) logBuf->TrackedPids[idx] = Pid;
    else InterlockedDecrement(&logBuf->PidCount);
}

VOID RemoveTrackedPid(ULONG Pid) {
    if (!g_RingBuffer || Pid == 0) return;
    PSYSCALL_LOG_BUFFER logBuf = (PSYSCALL_LOG_BUFFER)g_RingBuffer;
    for (LONG i = 0; i < logBuf->PidCount && i < MAX_TRACKED_PIDS; i++) {
        if (logBuf->TrackedPids[i] == Pid) {
            // Swap-and-decrement: replace the removed slot with the last
            // valid entry, then shrink PidCount.  This avoids leaving holes
            // and prevents PidCount from growing without bound.
            LONG lastIdx = logBuf->PidCount - 1;
            if (i < lastIdx)
                logBuf->TrackedPids[i] = logBuf->TrackedPids[lastIdx];
            logBuf->TrackedPids[lastIdx] = 0;
            MemoryBarrier();
            InterlockedDecrement(&logBuf->PidCount);
            break;
        }
    }
}

// ===================================================================
// Macro Engine for Mass Hook Deployment
// ===================================================================
#define DEFINE_HOOK_GLOBALS(name) ULONG g_SSN_##name = 0; LONG g_OrigEnt_##name = 0; PVOID g_OrigAddr_##name = NULL; PVOID g_Cave_##name = NULL;

// Read a SSN override DWORD from
//   HKLM\SYSTEM\CurrentControlSet\Services\Nanga_Core\Parameters\Ssns\<valueName>
// Returns 0 (no override) if the key/value doesn't exist or is invalid.
// `valueName` is the Zw* name we already pass to GetSyscallNumber so users
// can grep the install macros to know what to populate.  Bounds-checked
// (< 0x1000) so a stale or fat-fingered registry value can't install a
// hook on a wild SSN.
static ULONG ReadSsnOverride(PCWSTR valueName) {
    if (g_RegistryPath.Length == 0 || !valueName) return 0;

    static const WCHAR kSuffix[] = L"\\Parameters\\Ssns";
    USHORT baseChars   = g_RegistryPath.Length / sizeof(WCHAR);
    USHORT suffixChars = (USHORT)(sizeof(kSuffix) / sizeof(WCHAR) - 1);  // exclude NUL
    if ((SIZE_T)baseChars + suffixChars >= NANGA_REGPATH_MAX) return 0;

    WCHAR fullPath[NANGA_REGPATH_MAX];
    RtlCopyMemory(fullPath, g_RegistryPath.Buffer, g_RegistryPath.Length);
    RtlCopyMemory(fullPath + baseChars, kSuffix, suffixChars * sizeof(WCHAR));

    UNICODE_STRING keyPath;
    keyPath.Buffer        = fullPath;
    keyPath.Length        = (USHORT)((baseChars + suffixChars) * sizeof(WCHAR));
    keyPath.MaximumLength = sizeof(fullPath);

    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &keyPath,
        OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);

    HANDLE hKey = NULL;
    if (!NT_SUCCESS(ZwOpenKey(&hKey, KEY_READ, &oa))) return 0;

    UNICODE_STRING valueNameUS;
    RtlInitUnicodeString(&valueNameUS, valueName);

    UCHAR buf[sizeof(KEY_VALUE_PARTIAL_INFORMATION) + sizeof(ULONG)];
    ULONG resultLen = 0;
    NTSTATUS s = ZwQueryValueKey(hKey, &valueNameUS,
        KeyValuePartialInformation, buf, sizeof(buf), &resultLen);

    ULONG ssn = 0;
    if (NT_SUCCESS(s)) {
        PKEY_VALUE_PARTIAL_INFORMATION pInfo = (PKEY_VALUE_PARTIAL_INFORMATION)buf;
        if (pInfo->Type == REG_DWORD && pInfo->DataLength == sizeof(ULONG)) {
            ULONG raw = *(ULONG*)pInfo->Data;
            if (raw > 0 && raw < 0x1000) ssn = raw;  // sanity bound
        }
    }

    ZwClose(hKey);
    if (ssn) DbgPrint("[SyscallLogger] reg-override SSN(%ws) = 0x%X\n", valueName, ssn);
    return ssn;
}

// Resolve via (1) registry override, then (2) ntoskrnl's Zw* export.
// Registry wins so an admin can patch a stale or wrong SSN at runtime
// without recompiling — drop a DWORD under Parameters\Ssns and reload.
#define INSTALL_HOOK(name, funcString) \
    g_SSN_##name = ReadSsnOverride(funcString); \
    if (!g_SSN_##name) g_SSN_##name = GetSyscallNumber(funcString); \
    if (g_SSN_##name) InstallSSDTHook(g_SSN_##name, &Hooked##name, &g_OrigEnt_##name, &g_OrigAddr_##name, &g_Cave_##name);

// Resolve via (1) registry override, then (2) user-mode ntdll, then (3) ntoskrnl.
//
// Why ntdll precedes ntoskrnl when no override exists: every NtXxx user-mode
// stub in ntdll has the same stable syscall-stub layout ("mov r10, rcx" then
// "mov eax, SSN" then "syscall") on every supported Windows build.  The
// ntoskrnl Zw* exports are far less stable — on Win11 24H2 (build 26100)
// ZwReadVirtualMemory and ZwWriteVirtualMemory are exported as `E9 rel32`
// jmp thunks, not syscall stubs.  Putting ntoskrnl first silently
// mis-resolved those two SSNs to whatever B8 byte the disasm happened to
// land on past the jmp.  See ReadSsnOverride() above for the registry path.
#define INSTALL_HOOK_UM(name, kernelString, ntdllString) \
    g_SSN_##name = ReadSsnOverride(kernelString); \
    if (!g_SSN_##name) g_SSN_##name = GetSyscallNumberFromNtdll(ntdllString); \
    if (!g_SSN_##name) g_SSN_##name = GetSyscallNumber(kernelString); \
    if (g_SSN_##name) InstallSSDTHook(g_SSN_##name, &Hooked##name, &g_OrigEnt_##name, &g_OrigAddr_##name, &g_Cave_##name);

#define REMOVE_HOOK(name) RemoveSSDTHook(g_SSN_##name, g_OrigEnt_##name, g_Cave_##name);

DEFINE_HOOK_GLOBALS(NtAllocVM) DEFINE_HOOK_GLOBALS(NtProtectVM) DEFINE_HOOK_GLOBALS(NtWriteVM) DEFINE_HOOK_GLOBALS(NtReadVM)
DEFINE_HOOK_GLOBALS(NtFreeVM) DEFINE_HOOK_GLOBALS(NtQueryVM) DEFINE_HOOK_GLOBALS(NtQueueApc) DEFINE_HOOK_GLOBALS(NtSetCtx)
DEFINE_HOOK_GLOBALS(NtGetCtx) DEFINE_HOOK_GLOBALS(NtLoadDrv) DEFINE_HOOK_GLOBALS(NtDupObj) DEFINE_HOOK_GLOBALS(NtSuspend)
DEFINE_HOOK_GLOBALS(NtResume) DEFINE_HOOK_GLOBALS(NtAlertResume) DEFINE_HOOK_GLOBALS(NtQuerySys) DEFINE_HOOK_GLOBALS(NtMapView)
DEFINE_HOOK_GLOBALS(NtUnmapView) DEFINE_HOOK_GLOBALS(NtOpenProcess) DEFINE_HOOK_GLOBALS(NtTerminateProcess)
DEFINE_HOOK_GLOBALS(NtTerminateThread) DEFINE_HOOK_GLOBALS(NtOpenProcessToken) DEFINE_HOOK_GLOBALS(NtOpenProcessTokenEx)
DEFINE_HOOK_GLOBALS(NtOpenThreadToken) DEFINE_HOOK_GLOBALS(NtOpenThreadTokenEx) DEFINE_HOOK_GLOBALS(NtSetInfoProcess)
DEFINE_HOOK_GLOBALS(NtQueryInfoProcess) DEFINE_HOOK_GLOBALS(NtSetInfoThread) DEFINE_HOOK_GLOBALS(NtQueryInfoThread)
DEFINE_HOOK_GLOBALS(NtClose) DEFINE_HOOK_GLOBALS(NtDelayExecution) DEFINE_HOOK_GLOBALS(NtCreateThreadEx)
DEFINE_HOOK_GLOBALS(NtCreateSection) DEFINE_HOOK_GLOBALS(NtOpenSection) DEFINE_HOOK_GLOBALS(NtCreateProcessEx)
// NtCreateUserProcess is the syscall every modern CreateProcessA/W actually
// invokes. We add it as a redundant capture point for command lines when the
// PsSetCreateProcessNotifyRoutineEx path is unavailable (driver not built
// with /INTEGRITYCHECK) — the RTL_USER_PROCESS_PARAMETERS pointer the caller
// passes us has ImagePathName at +0x60 and CommandLine at +0x70 (stable
// Win10/11 x64 layout) which we stamp into DataPayload.
DEFINE_HOOK_GLOBALS(NtCreateUserProcess)
DEFINE_HOOK_GLOBALS(NtAddAtom) DEFINE_HOOK_GLOBALS(NtQueryInfoAtom) DEFINE_HOOK_GLOBALS(NtOpenThread)

// Token / privilege manipulation
DEFINE_HOOK_GLOBALS(NtAdjustPrivToken) DEFINE_HOOK_GLOBALS(NtImpersonateAnonToken)
DEFINE_HOOK_GLOBALS(NtFilterToken) DEFINE_HOOK_GLOBALS(NtSetInfoToken)
// ALPC / legacy LPC / named pipe — C2 channel telemetry
DEFINE_HOOK_GLOBALS(NtAlpcConnect) DEFINE_HOOK_GLOBALS(NtSecureConnect)
DEFINE_HOOK_GLOBALS(NtAlpcSendRecv) DEFINE_HOOK_GLOBALS(NtCreateNamedPipe)
DEFINE_HOOK_GLOBALS(NtCreateWaitPort) DEFINE_HOOK_GLOBALS(NtReplyWaitRecvPort)
// System info / debug / hard error / symlink / job
DEFINE_HOOK_GLOBALS(NtSetSysInfo) DEFINE_HOOK_GLOBALS(NtSysDebugCtl)
DEFINE_HOOK_GLOBALS(NtRaiseHardErr) DEFINE_HOOK_GLOBALS(NtCreateSymLink)
DEFINE_HOOK_GLOBALS(NtAssignJob) DEFINE_HOOK_GLOBALS(NtCreateTxn)

typedef NTSTATUS (*NtAllocateVirtualMemory_t)(HANDLE, PVOID*, ULONG_PTR, PSIZE_T, ULONG, ULONG);
typedef NTSTATUS (*NtProtectVirtualMemory_t)(HANDLE, PVOID*, PSIZE_T, ULONG, PULONG);
typedef NTSTATUS (*NtWriteVirtualMemory_t)(HANDLE, PVOID, PVOID, SIZE_T, PSIZE_T);
typedef NTSTATUS (*NtReadVirtualMemory_t)(HANDLE, PVOID, PVOID, SIZE_T, PSIZE_T);
typedef NTSTATUS (*NtFreeVirtualMemory_t)(HANDLE, PVOID*, PSIZE_T, ULONG);
typedef NTSTATUS (*NtQueryVirtualMemory_t)(HANDLE, PVOID, ULONG, PVOID, SIZE_T, PSIZE_T);
typedef NTSTATUS (*NtQueueApcThread_t)(HANDLE, PVOID, PVOID, PVOID, PVOID);
typedef NTSTATUS (*NtSetContextThread_t)(HANDLE, PVOID);
typedef NTSTATUS (*NtGetContextThread_t)(HANDLE, PVOID);
typedef NTSTATUS (*NtLoadDriver_t)(PUNICODE_STRING);
typedef NTSTATUS (*NtDuplicateObject_t)(HANDLE, HANDLE, HANDLE, PHANDLE, ACCESS_MASK, ULONG, ULONG);
typedef NTSTATUS (*NtSuspendThread_t)(HANDLE, PULONG);
typedef NTSTATUS (*NtResumeThread_t)(HANDLE, PULONG);
typedef NTSTATUS (*NtAlertResumeThread_t)(HANDLE, PULONG);
typedef NTSTATUS (*NtQuerySystemInformation_t)(ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (*NtMapViewOfSection_t)(HANDLE, HANDLE, PVOID*, ULONG_PTR, SIZE_T, PLARGE_INTEGER, PSIZE_T, ULONG, ULONG, ULONG);
typedef NTSTATUS (*NtUnmapViewOfSection_t)(HANDLE, PVOID);
typedef NTSTATUS (*NtOpenProcess_t)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PVOID);
typedef NTSTATUS (*NtTerminateProcess_t)(HANDLE, NTSTATUS);
typedef NTSTATUS (*NtTerminateThread_t)(HANDLE, NTSTATUS);
typedef NTSTATUS (*NtOpenProcessToken_t)(HANDLE, ULONG, PHANDLE);
typedef NTSTATUS (*NtOpenProcessTokenEx_t)(HANDLE, ULONG, ULONG, PHANDLE);
typedef NTSTATUS (*NtOpenThreadToken_t)(HANDLE, ULONG, BOOLEAN, PHANDLE);
typedef NTSTATUS (*NtOpenThreadTokenEx_t)(HANDLE, ULONG, BOOLEAN, ULONG, PHANDLE);
typedef NTSTATUS (*NtSetInformationProcess_t)(HANDLE, ULONG, PVOID, ULONG);
typedef NTSTATUS (*NtQueryInformationProcess_t)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (*NtSetInformationThread_t)(HANDLE, ULONG, PVOID, ULONG);
typedef NTSTATUS (*NtQueryInformationThread_t)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (*NtClose_t)(HANDLE);
typedef NTSTATUS (*NtDelayExecution_t)(BOOLEAN, PLARGE_INTEGER);
typedef NTSTATUS (*NtCreateThreadEx_t)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, HANDLE, PVOID, PVOID, ULONG, SIZE_T, SIZE_T, SIZE_T, PVOID);
typedef NTSTATUS (*NtCreateSection_t)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PLARGE_INTEGER, ULONG, ULONG, HANDLE);
typedef NTSTATUS (*NtOpenSection_t)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES);
typedef NTSTATUS (*NtCreateProcessEx_t)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, HANDLE, ULONG, HANDLE, HANDLE, HANDLE, ULONG);
typedef NTSTATUS (*NtCreateUserProcess_t)(PHANDLE, PHANDLE, ACCESS_MASK, ACCESS_MASK,
    POBJECT_ATTRIBUTES, POBJECT_ATTRIBUTES, ULONG, ULONG, PVOID, PVOID, PVOID);
typedef NTSTATUS (*NtAddAtom_t)(PWSTR, ULONG, PRTL_ATOM);
typedef NTSTATUS (*NtQueryInformationAtom_t)(RTL_ATOM, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (*NtOpenThread_t)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PCLIENT_ID);

// Token / privilege
typedef NTSTATUS (*NtAdjustPrivilegesToken_t)(HANDLE, BOOLEAN, PVOID /*PTOKEN_PRIVILEGES*/, ULONG, PVOID, PULONG);
typedef NTSTATUS (*NtImpersonateAnonymousToken_t)(HANDLE /*ThreadHandle*/);
typedef NTSTATUS (*NtFilterToken_t)(HANDLE, ULONG, PVOID, PVOID, PVOID, PHANDLE);
typedef NTSTATUS (*NtSetInformationToken_t)(HANDLE, ULONG, PVOID, ULONG);
// ALPC / LPC / pipe — opaque struct pointers kept as PVOID; we don't deref them
typedef NTSTATUS (*NtAlpcConnectPort_t)(PHANDLE, PUNICODE_STRING, POBJECT_ATTRIBUTES,
                                       PVOID, ULONG, PVOID, PVOID, PSIZE_T,
                                       PVOID, PVOID, PLARGE_INTEGER);
typedef NTSTATUS (*NtSecureConnectPort_t)(PHANDLE, PUNICODE_STRING, PVOID, PVOID,
                                          PVOID, PVOID, PULONG, PVOID, PULONG);
typedef NTSTATUS (*NtAlpcSendWaitReceivePort_t)(HANDLE, ULONG, PVOID, PVOID, PVOID,
                                                PSIZE_T, PVOID, PLARGE_INTEGER);
typedef NTSTATUS (*NtCreateNamedPipeFile_t)(PHANDLE, ULONG, POBJECT_ATTRIBUTES,
                                            PIO_STATUS_BLOCK, ULONG, ULONG, ULONG, ULONG,
                                            ULONG, ULONG, ULONG, ULONG, ULONG, PLARGE_INTEGER);
typedef NTSTATUS (*NtCreateWaitablePort_t)(PHANDLE, POBJECT_ATTRIBUTES, ULONG, ULONG, ULONG);
typedef NTSTATUS (*NtReplyWaitReceivePort_t)(HANDLE, PVOID*, PVOID, PVOID);
// System / debug / error / symlink / job / transaction
typedef NTSTATUS (*NtSetSystemInformation_t)(ULONG, PVOID, ULONG);
typedef NTSTATUS (*NtSystemDebugControl_t)(ULONG, PVOID, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (*NtRaiseHardError_t)(NTSTATUS, ULONG, ULONG, PULONG_PTR, ULONG, PULONG);
typedef NTSTATUS (*NtCreateSymbolicLinkObject_t)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PUNICODE_STRING);
typedef NTSTATUS (*NtAssignProcessToJobObject_t)(HANDLE, HANDLE);
typedef NTSTATUS (*NtCreateTransaction_t)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PVOID /*Uow GUID*/, HANDLE,
                                          ULONG, ULONG, ULONG, PLARGE_INTEGER, PUNICODE_STRING);

// Win32k syscall function types (shadow SSDT)
typedef LONG_PTR (*NtUserSetWindowLongPtr_t)(HWND, int, LONG_PTR);
typedef BOOL     (*NtUserSetProp_t)(HWND, ATOM, HANDLE);
typedef LRESULT  (*NtUserSendMessage_t)(HWND, UINT, WPARAM, LPARAM);
typedef BOOL     (*NtUserPostMessage_t)(HWND, UINT, WPARAM, LPARAM);
typedef LRESULT  (*NtUserMessageCall_t)(HWND, UINT, WPARAM, LPARAM, ULONG_PTR, ULONG_PTR);

// ===================================================================
// Universal Logging Macros (Fixed Return Types)
// ===================================================================
#define LOG_EVENT_START \
    if (!g_RingBuffer) return status; \
    if (!((PSYSCALL_LOG_BUFFER)g_RingBuffer)->CaptureEnabled) return status; \
    { ULONG _inj = ((PSYSCALL_LOG_BUFFER)g_RingBuffer)->InjectorPid; \
      if (_inj && (ULONG)(ULONG_PTR)PsGetCurrentProcessId() == _inj) return status; } \
    if (g_NtdllBase == 0) ResolveNtdllRange(); \
    PSYSCALL_LOG_BUFFER logBuf = (PSYSCALL_LOG_BUFFER)g_RingBuffer; \
    __try { \
        LONG index = InterlockedIncrement(&logBuf->WriteIndex) - 1; \
        index &= (RING_BUFFER_SIZE - 1); \
        RtlZeroMemory(&logBuf->Entries[index], sizeof(SYSCALL_LOG_ENTRY)); \
        KeQueryTickCount(&logBuf->Entries[index].Timestamp); \
        logBuf->Entries[index].ProcessId = (ULONG)(ULONG_PTR)PsGetCurrentProcessId(); \
        logBuf->Entries[index].ThreadId = (ULONG)(ULONG_PTR)PsGetCurrentThreadId(); \
        ResolvePidInfo(logBuf->Entries[index].ProcessId, &logBuf->Entries[index].ParentProcessId, logBuf->Entries[index].ImageName);

// Extra SSN flag bits computed at commit time (driver_audit.c: origin flag
// for kernel Zw callers resolved to the audited driver's image). Declared
// here because hooks above the driver_audit.c include expand this.
ULONG DaComputeOriginFlags(VOID);

#define LOG_EVENT_END_EX(SsnId, ExtraFlags) \
        logBuf->Entries[index].Returns.ResultStatus = (ULONG64)status; \
        { ULONG _ssn_flags = (ULONG)((SsnId) | (ExtraFlags)); if (IsDirectSyscall()) _ssn_flags |= SSN_FLAG_DIRECT_SYSCALL; \
        MemoryBarrier(); \
        logBuf->Entries[index].SSN = _ssn_flags; } \
    } __except (EXCEPTION_EXECUTE_HANDLER) {}

#define LOG_EVENT_END(SsnId) LOG_EVENT_END_EX(SsnId, DaComputeOriginFlags())

#define LOG_CB_START_STATUS \
    if (!g_RingBuffer) return STATUS_SUCCESS; \
    { ULONG _inj = ((PSYSCALL_LOG_BUFFER)g_RingBuffer)->InjectorPid; \
      if (_inj && (ULONG)(ULONG_PTR)PsGetCurrentProcessId() == _inj) return STATUS_SUCCESS; } \
    PSYSCALL_LOG_BUFFER logBuf = (PSYSCALL_LOG_BUFFER)g_RingBuffer; \
    __try { \
        LONG index = InterlockedIncrement(&logBuf->WriteIndex) - 1; \
        index &= (RING_BUFFER_SIZE - 1); \
        RtlZeroMemory(&logBuf->Entries[index], sizeof(SYSCALL_LOG_ENTRY)); \
        KeQueryTickCount(&logBuf->Entries[index].Timestamp); \
        logBuf->Entries[index].ProcessId = (ULONG)(ULONG_PTR)PsGetCurrentProcessId(); \
        logBuf->Entries[index].ThreadId = (ULONG)(ULONG_PTR)PsGetCurrentThreadId(); \
        ResolvePidInfo(logBuf->Entries[index].ProcessId, &logBuf->Entries[index].ParentProcessId, logBuf->Entries[index].ImageName);

#define LOG_CB_START_VOID \
    if (!g_RingBuffer) return; \
    { ULONG _inj = ((PSYSCALL_LOG_BUFFER)g_RingBuffer)->InjectorPid; \
      if (_inj && (ULONG)(ULONG_PTR)PsGetCurrentProcessId() == _inj) return; } \
    PSYSCALL_LOG_BUFFER logBuf = (PSYSCALL_LOG_BUFFER)g_RingBuffer; \
    __try { \
        LONG index = InterlockedIncrement(&logBuf->WriteIndex) - 1; \
        index &= (RING_BUFFER_SIZE - 1); \
        RtlZeroMemory(&logBuf->Entries[index], sizeof(SYSCALL_LOG_ENTRY)); \
        KeQueryTickCount(&logBuf->Entries[index].Timestamp); \
        logBuf->Entries[index].ProcessId = (ULONG)(ULONG_PTR)PsGetCurrentProcessId(); \
        logBuf->Entries[index].ThreadId = (ULONG)(ULONG_PTR)PsGetCurrentThreadId(); \
        ResolvePidInfo(logBuf->Entries[index].ProcessId, &logBuf->Entries[index].ParentProcessId, logBuf->Entries[index].ImageName);

#define LOG_CB_END(SsnId) \
        MemoryBarrier(); \
        logBuf->Entries[index].SSN = SsnId; \
    } __except (EXCEPTION_EXECUTE_HANDLER) {} 

void CopyStringSafe(PUCHAR Dest, PCUNICODE_STRING Source) {
    if (Source && Source->Buffer) {
        ULONG len = Source->Length / sizeof(WCHAR);
        if (len > MAX_PAYLOAD - 1) len = MAX_PAYLOAD - 1;
        for (ULONG i = 0; i < len; i++) Dest[i] = (UCHAR)Source->Buffer[i];
        Dest[len] = '\0';
    }
}

// Case-insensitive ASCII compare of a UNICODE_STRING against a NUL-terminated
// ASCII literal. Returns TRUE on match.
static BOOLEAN UnicodeEqualsAsciiCI(PCUNICODE_STRING U, const char* A) {
    if (!U || !U->Buffer || !A) return FALSE;
    ULONG ulen = U->Length / sizeof(WCHAR);
    ULONG alen = 0; while (A[alen]) alen++;
    if (ulen != alen) return FALSE;
    for (ULONG i = 0; i < ulen; i++) {
        WCHAR uc = U->Buffer[i]; CHAR ac = A[i];
        if (uc >= L'A' && uc <= L'Z') uc = (WCHAR)(uc + 32);
        if (ac >= 'A'  && ac <= 'Z')  ac = (CHAR)(ac + 32);
        if ((WCHAR)ac != uc) return FALSE;
    }
    return TRUE;
}

// Suppress high-volume TCP/IP-stack value reads/writes that svchost spams
// continuously and which drown real security events.  Filtered kernel-side
// (before ring-slot claim) so the noise can't overflow the buffer.
static BOOLEAN IsNoisyRegValueName(PCUNICODE_STRING ValueName) {
    if (!ValueName || ValueName->Length == 0) return FALSE;
    static const char* kNoisy[] = {
        "NameServer",            "DhcpNameServer",     "DhcpDomain",
        "DhcpDefaultGateway",    "DhcpIPAddress",      "DhcpSubnetMask",
        "DhcpServer",            "RegistrationEnabled","EnableDHCP",
        "T1",                    "T2",                 "Lease",
        "LeaseObtainedTime",     "LeaseTerminatesTime","DhcpConnForceBroadcastFlag",
        "AddressType",           "IPAutoconfigurationAddress",
        "IPAutoconfigurationMask","IPAutoconfigurationSeed",
        "NTEContextList",        "DhcpInterfaceOptions",
        "DhcpGatewayHardware",   "DhcpGatewayHardwareCount",
    };
    for (ULONG i = 0; i < RTL_NUMBER_OF(kNoisy); i++)
        if (UnicodeEqualsAsciiCI(ValueName, kNoisy[i])) return TRUE;
    return FALSE;
}

// Resolve a registry KCB Object into "\REGISTRY\MACHINE\..." form and
// append "\<ValueName>" if supplied. Writes into the 256-byte DataPayload.
// Silently falls back to ValueName-only on path-resolution failure.
static VOID FormatKeyValuePath(PUCHAR Dest, PVOID KeyObject, PCUNICODE_STRING ValueName) {
    PCUNICODE_STRING keyName = NULL;
    NTSTATUS s = STATUS_UNSUCCESSFUL;
    if (KeyObject) {
        s = CmCallbackGetKeyObjectIDEx(&g_RegCookie, KeyObject, NULL, &keyName, 0);
    }
    ULONG written = 0;
    if (NT_SUCCESS(s) && keyName && keyName->Buffer) {
        ULONG klen = keyName->Length / sizeof(WCHAR);
        if (klen > MAX_PAYLOAD - 2) klen = MAX_PAYLOAD - 2;
        for (ULONG i = 0; i < klen; i++) Dest[written++] = (UCHAR)keyName->Buffer[i];
        CmCallbackReleaseKeyObjectIDEx(keyName);
    }
    if (ValueName && ValueName->Buffer && ValueName->Length > 0) {
        if (written > 0 && written < MAX_PAYLOAD - 1) Dest[written++] = '\\';
        ULONG vlen = ValueName->Length / sizeof(WCHAR);
        if (vlen > MAX_PAYLOAD - 1 - written) vlen = MAX_PAYLOAD - 1 - written;
        for (ULONG i = 0; i < vlen; i++) Dest[written++] = (UCHAR)ValueName->Buffer[i];
    }
    Dest[written] = '\0';
}

// ===================================================================
// Callbacks (Registry, Process, Thread)
// ===================================================================
// Registry callback. Pared down to four high-signal Pre-ops only — value
// read / value write / value delete / key delete. All other notify classes
// (Create, Open, Enumerate, QueryKey, KeyHandleClose, SetInformation, Load
// /Save/Restore, Rename, all Post-*) are pure noise for our use case and
// were the dominant source of ring-buffer overflow on idle systems.
//
// For each kept op the kernel resolves the full key path via
// CmCallbackGetKeyObjectIDEx() and formats DataPayload as
// "\REGISTRY\MACHINE\...\KeyName\ValueName" (or just "\REGISTRY\..." for
// RegNtPreDeleteKey). A ValueName blacklist suppresses the TCP/IP stack
// churn (NameServer, DhcpDomain, RegistrationEnabled, ...) before we even
// claim a ring slot.
NTSTATUS RegistryCallback(PVOID Context, PVOID RegClass, PVOID Arg2) {
    UNREFERENCED_PARAMETER(Context);
    if (!g_RingBuffer || !((PSYSCALL_LOG_BUFFER)g_RingBuffer)->CaptureEnabled) return STATUS_SUCCESS;
    REG_NOTIFY_CLASS NotifyClass = (REG_NOTIFY_CLASS)(ULONG_PTR)RegClass;
    if (!Arg2) return STATUS_SUCCESS;

    switch (NotifyClass) {
        case RegNtPreSetValueKey: {
            PREG_SET_VALUE_KEY_INFORMATION info = (PREG_SET_VALUE_KEY_INFORMATION)Arg2;
            if (IsNoisyRegValueName(info->ValueName)) return STATUS_SUCCESS;
            LOG_CB_START_STATUS
            logBuf->Entries[index].Param1 = (ULONG64)NotifyClass;
            logBuf->Entries[index].Param2 = (ULONG64)info->Object;
            logBuf->Entries[index].Param3 = (ULONG64)info->Type;
            logBuf->Entries[index].Param4 = (ULONG64)info->DataSize;
            FormatKeyValuePath(logBuf->Entries[index].DataPayload, info->Object, info->ValueName);
            {
                ULONG dataLen = info->DataSize;
                if (dataLen > MAX_WRITTEN_DATA) dataLen = MAX_WRITTEN_DATA;
                logBuf->Entries[index].WrittenDataLen = 0;
                __try {
                    if (info->Data && dataLen > 0) {
                        RtlCopyMemory(logBuf->Entries[index].WrittenData, info->Data, dataLen);
                        logBuf->Entries[index].WrittenDataLen = (USHORT)dataLen;
                    }
                } __except(EXCEPTION_EXECUTE_HANDLER) {}
            }
            LOG_CB_END(0x999)
            break;
        }
        case RegNtPreQueryValueKey: {
            PREG_QUERY_VALUE_KEY_INFORMATION info = (PREG_QUERY_VALUE_KEY_INFORMATION)Arg2;
            if (IsNoisyRegValueName(info->ValueName)) return STATUS_SUCCESS;
            LOG_CB_START_STATUS
            logBuf->Entries[index].Param1 = (ULONG64)NotifyClass;
            logBuf->Entries[index].Param2 = (ULONG64)info->Object;
            logBuf->Entries[index].Param3 = (ULONG64)info->KeyValueInformationClass;
            FormatKeyValuePath(logBuf->Entries[index].DataPayload, info->Object, info->ValueName);
            LOG_CB_END(0x999)
            break;
        }
        case RegNtPreDeleteValueKey: {
            PREG_DELETE_VALUE_KEY_INFORMATION info = (PREG_DELETE_VALUE_KEY_INFORMATION)Arg2;
            if (IsNoisyRegValueName(info->ValueName)) return STATUS_SUCCESS;
            LOG_CB_START_STATUS
            logBuf->Entries[index].Param1 = (ULONG64)NotifyClass;
            logBuf->Entries[index].Param2 = (ULONG64)info->Object;
            FormatKeyValuePath(logBuf->Entries[index].DataPayload, info->Object, info->ValueName);
            LOG_CB_END(0x999)
            break;
        }
        case RegNtPreDeleteKey: {
            PREG_DELETE_KEY_INFORMATION info = (PREG_DELETE_KEY_INFORMATION)Arg2;
            LOG_CB_START_STATUS
            logBuf->Entries[index].Param1 = (ULONG64)NotifyClass;
            logBuf->Entries[index].Param2 = (ULONG64)info->Object;
            FormatKeyValuePath(logBuf->Entries[index].DataPayload, info->Object, NULL);
            LOG_CB_END(0x999)
            break;
        }
        default: break;
    }
    return STATUS_SUCCESS;
}

// Process Tracker (Ex variant — gives us PPS_CREATE_NOTIFY_INFO with the
// full command line at creation time).  Requires the driver image to have
// IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY set (linker /INTEGRITYCHECK in
// Nanga_Manager.ps1), otherwise PsSetCreateProcessNotifyRoutineEx returns
// STATUS_ACCESS_DENIED.
//
// Why the Ex variant: the non-Ex callback only gives parent+child PIDs.
// User-mode injection cannot reliably catch CreateProcessInternalW in
// short-lived children like `cmd /c "ping …"` — by the time we inject and
// install MinHook trampolines, cmd has already spawned its grandchild.
// The kernel callback fires synchronously at create-time, so it wins.
void ProcessNotify(PEPROCESS Process, HANDLE ProcessId, PPS_CREATE_NOTIFY_INFO CreateInfo) {
    UNREFERENCED_PARAMETER(Process);
    ULONG newPid = (ULONG)(ULONG_PTR)ProcessId;

    if (CreateInfo) {
        // === Process creation ===
        ULONG parentPid = (ULONG)(ULONG_PTR)CreateInfo->ParentProcessId;

        // Always populate the cache for newly created processes — even ones we
        // don't track — so target-process resolution from a HANDLE arg in some
        // tracked process picks up the right ImageName.
        UCHAR childImg[MAX_IMAGE_NAME] = { 0 };
        PEPROCESS ep = NULL;
        if (NT_SUCCESS(PsLookupProcessByProcessId(ProcessId, &ep))) {
            PCHAR img = PsGetProcessImageFileName(ep);
            if (img) RtlCopyMemory(childImg, img, MAX_IMAGE_NAME - 1);
            ObDereferenceObject(ep);
        }
        CachePut(newPid, parentPid, childImg);

        if (IsTrackedPid(parentPid)) {
            AddTrackedPid(newPid);
        }
        if (g_RingBuffer && ((PSYSCALL_LOG_BUFFER)g_RingBuffer)->CaptureEnabled) {
            LOG_CB_START_VOID
            logBuf->Entries[index].Param1 = (ULONG64)newPid;
            logBuf->Entries[index].Param2 = (ULONG64)parentPid;
            // Also surface the resolved child image as the target so the reader
            // can render "cmd.exe -> notepad.exe" without a separate lookup.
            logBuf->Entries[index].TargetProcessId = newPid;
            RtlCopyMemory(logBuf->Entries[index].TargetImageName, childImg, MAX_IMAGE_NAME);

            // Capture the command line into DataPayload — wide → ASCII,
            // truncated to fit MAX_PAYLOAD (with room for a NUL).  The
            // reader's existing EscapeJsonString path will surface this as
            // the JSON "payload" field of the SSN 0x888 event automatically.
            // CommandLine can be NULL for kernel-spawned processes; guard.
            if (CreateInfo->CommandLine && CreateInfo->CommandLine->Buffer &&
                CreateInfo->CommandLine->Length > 0) {
                USHORT wchars = CreateInfo->CommandLine->Length / sizeof(WCHAR);
                ULONG cap = (ULONG)sizeof(logBuf->Entries[index].DataPayload) - 1;
                if (wchars > cap) wchars = (USHORT)cap;
                PWCHAR src = CreateInfo->CommandLine->Buffer;
                for (USHORT i = 0; i < wchars; i++) {
                    WCHAR w = src[i];
                    // Flatten to ASCII (the reader does its own JSON escape).
                    // Non-printables become '.' so the resulting string is a
                    // clean single-line payload.
                    UCHAR c;
                    if (w < 0x20 || w >= 0x7F) c = (w == 0x09) ? ' ' : '.';
                    else c = (UCHAR)w;
                    logBuf->Entries[index].DataPayload[i] = c;
                }
                logBuf->Entries[index].DataPayload[wchars] = 0;
            }

            LOG_CB_END(0x888)
        }
    } else {
        // === Process termination ===
        if (g_RingBuffer && ((PSYSCALL_LOG_BUFFER)g_RingBuffer)->CaptureEnabled) {
            LOG_CB_START_VOID
            logBuf->Entries[index].Param1 = (ULONG64)newPid;
            LOG_CB_END(0x889)
        }
        RemoveTrackedPid(newPid);
        CacheRemove(newPid);
        // The handle table belonging to this PID is gone — wipe any cached
        // resolutions for it so a brand-new PID with the same numeric value
        // doesn't reuse stale entries.
        HandleCacheInvalidateProcess(newPid);
    }
}

void ThreadNotify(HANDLE ProcessId, HANDLE ThreadId, BOOLEAN Create) {
    if (Create && g_RingBuffer && ((PSYSCALL_LOG_BUFFER)g_RingBuffer)->CaptureEnabled) {
        LOG_CB_START_VOID
        logBuf->Entries[index].Param1 = (ULONG64)ProcessId;
        logBuf->Entries[index].Param2 = (ULONG64)ThreadId;
        logBuf->Entries[index].TargetProcessId = (ULONG)(ULONG_PTR)ProcessId;
        PEPROCESS ep = NULL;
        if (NT_SUCCESS(PsLookupProcessByProcessId(ProcessId, &ep))) {
            PCHAR img = PsGetProcessImageFileName(ep);
            if (img && img[0])
                RtlCopyMemory(logBuf->Entries[index].TargetImageName, img, MAX_IMAGE_NAME - 1);
            ObDereferenceObject(ep);
        }
        LOG_CB_END(0x777)
    }
}

// ===================================================================
// SSDT Engine 
// ===================================================================
KIRQL DisableWP() { KIRQL irql = KeRaiseIrqlToDpcLevel(); UINT64 cr0 = __readcr0(); cr0 &= ~(1ULL << 16); __writecr0(cr0); return irql; }
void EnableWP(KIRQL irql) { UINT64 cr0 = __readcr0(); cr0 |= (1ULL << 16); __writecr0(cr0); KeLowerIrql(irql); }

// Forward declarations for the user-mode fallback path. These functions are
// defined further down (originally for the Win32k SSN resolver) but we want
// the NT SSN fallback above the INSTALL_HOOK callers.
static ULONG ExtractSSNFromStub(PUCHAR funcAddr);
static PVOID FindExportInModule(PVOID moduleBase, const CHAR* funcName);

// Cached referenced EPROCESS of a user-mode process that has ntdll.dll
// loaded, plus the ntdll base address in that process's address space.
// Populated lazily on the first call to GetSyscallNumberFromNtdll.
// Released in DriverUnload.
static PEPROCESS g_NtdllProc     = NULL;
static PVOID     g_NtdllBaseUser = NULL;

// Try to use Process as a host for ntdll SSN resolution. On success caches
// the (Process, ntdllBase) pair in g_NtdllProc / g_NtdllBaseUser and returns
// TRUE. Caller must hold a reference on Process for the duration of this call;
// the reference is transferred to g_NtdllProc on success.
static BOOLEAN TryCacheNtdllHost(PEPROCESS Process) {
    PVOID peb = PsGetProcessPeb(Process);
    if (!peb) return FALSE;
    UNICODE_STRING ntdllName;
    RtlInitUnicodeString(&ntdllName, L"ntdll.dll");
    PVOID foundBase = NULL;
    KAPC_STATE apc;
    KeStackAttachProcess(Process, &apc);
    __try {
        PVOID ldr = *(PVOID*)((PUCHAR)peb + PEB_LDR_OFFSET);
        if (ldr) {
            PLIST_ENTRY head = (PLIST_ENTRY)((PUCHAR)ldr + LDR_INMEMORDER_OFFSET);
            PLIST_ENTRY curr = head->Flink;
            ULONG safety = 0;
            while (curr != head && safety++ < 512) {
                PUCHAR mod = (PUCHAR)curr - LDR_INMEMORDER_FIELD_OFFSET;
                PVOID dllBase = *(PVOID*)(mod + LDR_MOD_DLLBASE_OFFSET);
                UNICODE_STRING baseName = *(PUNICODE_STRING)(mod + LDR_MOD_BASEDLLNAME_OFFSET);
                if (baseName.Buffer && baseName.Length > 0 &&
                    RtlEqualUnicodeString(&baseName, &ntdllName, TRUE)) {
                    foundBase = dllBase;
                    break;
                }
                curr = curr->Flink;
            }
        }
    } __except(EXCEPTION_EXECUTE_HANDLER) {}
    KeUnstackDetachProcess(&apc);
    if (!foundBase) return FALSE;
    g_NtdllProc     = Process;     // reference now owned by the cache
    g_NtdllBaseUser = foundBase;
    DbgPrint("[SyscallLogger] ntdll host cached: pid=%lu base=%p\n",
             (ULONG)(ULONG_PTR)PsGetProcessId(Process), foundBase);
    return TRUE;
}

// Find a user-mode process with ntdll loaded by brute-forcing PIDs via
// PsLookupProcessByProcessId (which IS reliably exported, unlike
// PsGetNextProcess). PIDs on Windows are 4-byte aligned.
static BOOLEAN AcquireNtdllHost(VOID) {
    if (g_NtdllProc) return TRUE;
    for (ULONG_PTR pid = 8; pid < 65536; pid += 4) {
        PEPROCESS ep = NULL;
        if (!NT_SUCCESS(PsLookupProcessByProcessId((HANDLE)pid, &ep))) continue;
        if (TryCacheNtdllHost(ep)) return TRUE;
        ObDereferenceObject(ep);
    }
    return FALSE;
}

// Resolve a syscall's SSN by reading the user-mode ntdll.dll stub. Used when
// ntoskrnl doesn't export the corresponding Zw* symbol — on Win10 19045+ this
// affects NtWriteVirtualMemory, NtReadVirtualMemory, NtCreateThreadEx, etc.
ULONG GetSyscallNumberFromNtdll(const CHAR* NtFuncName) {
    if (!AcquireNtdllHost()) return 0;
    ULONG ssn = 0;
    KAPC_STATE apc;
    KeStackAttachProcess(g_NtdllProc, &apc);
    __try {
        PUCHAR funcAddr = (PUCHAR)FindExportInModule(g_NtdllBaseUser, NtFuncName);
        if (funcAddr) ssn = ExtractSSNFromStub(funcAddr);
    } __except(EXCEPTION_EXECUTE_HANDLER) {}
    KeUnstackDetachProcess(&apc);
    DbgPrint("[SyscallLogger] ntdll SSN(%s) = %lu\n", NtFuncName, ssn);
    return ssn;
}

ULONG GetSyscallNumber(PCWSTR ZwFunctionName) {
    UNICODE_STRING funcName; RtlInitUnicodeString(&funcName, ZwFunctionName);
    PUCHAR pZwFunc = (PUCHAR)MmGetSystemRoutineAddress(&funcName);
    if (!pZwFunc) return 0;

    // Follow `E9 rel32` thunks once.  Win11 24H2 exports several Zw* as
    // jmp-thunks to their Nt* (Zw{Read,Write}VirtualMemory in particular).
    // Without following, the disasm scans past the jmp into adjacent code
    // and either finds F_ERROR or — worse — a spurious B8 byte that yields
    // a garbage SSN.
    __try {
        if (pZwFunc[0] == 0xE9) {
            LONG rel = *(LONG*)(pZwFunc + 1);
            pZwFunc = pZwFunc + 5 + rel;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) { return 0; }

    // Real syscall stubs always carry `B8 SSN` within the first 8 bytes
    // (after the 3-byte `4C 8B D1` mov r10,rcx prologue).  Scanning further
    // risks matching a B8 byte in unrelated adjacent code — the exact bug
    // that caused us to silently mis-hook Read/WriteVirtualMemory before.
    hde64s hs;
    ULONG offset = 0;
    while (offset < 8) {
        ULONG len = hde64_disasm(pZwFunc + offset, &hs);
        if (hs.flags & F_ERROR) break;
        if (pZwFunc[offset] == 0xB8) {
            ULONG ssn = (ULONG)hs.imm.imm32;
            // Sanity-check: real SSNs are bounded.  A garbage 32-bit
            // immediate (e.g. a pointer-low-half embedded in code) would
            // almost always blow this bound, so we reject rather than
            // installing a hook at SSN = 0x77f3a4c0 etc.
            if (ssn < 0x1000) return ssn;
            return 0;
        }
        offset += len;
    }
    return 0;
}

PSYSTEM_SERVICE_TABLE LocateSSDT() {
    PUCHAR pKiSystemCall64 = (PUCHAR)__readmsr(0xC0000082);
    for (ULONG i = 0; i < 512; i++) { if (pKiSystemCall64[i] == 0xE9) { pKiSystemCall64 += 5 + *(PLONG)(pKiSystemCall64 + i + 1); break; } }
    for (ULONG i = 0; i < 8192; i++) {
        if (pKiSystemCall64[i] == 0x4C && pKiSystemCall64[i+1] == 0x8D) {
            LONG offset = *(PLONG)(pKiSystemCall64 + i + 3);
            PSYSTEM_SERVICE_TABLE possibleSSDT = (PSYSTEM_SERVICE_TABLE)(pKiSystemCall64 + i + 7 + offset);
            __try { if (possibleSSDT->NumberOfServices > 100 && possibleSSDT->NumberOfServices < 1000) { if ((ULONG64)possibleSSDT->ServiceTableBase > 0xFFFFF80000000000) return possibleSSDT; } } __except (1) {}
        }
    } return NULL;
}

// SSDT entry encoding on x64 packs the offset into the upper 28 bits
// (entry = (offset << 4) | argcount_div_4). The offset is therefore a signed
// 28-bit value: ±0x0800_0000 (±128 MB) from the SSDT base.
#define SSDT_OFFSET_MAX  (0x07FFFFFFLL)
#define SSDT_OFFSET_MIN  (-0x08000000LL)

// Scan ±1 MB around an anchor address for >=14 consecutive 0xCC/0x90 bytes
// (function padding). The anchor must lie inside an executable module so
// that interfunction padding actually exists. Wrapped in __try to survive
// unmapped pages on either side of the search window.
PVOID FindCodeCaveNear(PVOID Anchor) {
    if (!Anchor) return NULL;
    PUCHAR pText = (PUCHAR)Anchor;
    if (pText[0] == 0xE9) pText += 5 + *(PLONG)(&pText[1]);
    ULONG matchCount = 0;
    __try { for (LONG i = 0; i > -1048576L; i--) { if (pText[i] == 0xCC || pText[i] == 0x90) { if (++matchCount == 14) return (PVOID)&pText[i]; } else matchCount = 0; } } __except (1) {}
    matchCount = 0;
    __try { for (LONG i = 0; i < 1048576L; i++) { if (pText[i] == 0xCC || pText[i] == 0x90) { if (++matchCount == 14) return (PVOID)(&pText[i] - 13); } else matchCount = 0; } } __except (1) {}
    return NULL;
}

// Back-compat: original caller used KiSystemCall64 as the anchor.
PVOID FindExecutableCodeCave() {
    return FindCodeCaveNear((PVOID)__readmsr(0xC0000082));
}

// Resolve the original handler of an SSDT entry (sign-extends the offset).
static PVOID DecodeSSDTEntry(PLONG ssdtBase, LONG entry) {
    return (PVOID)((PUCHAR)ssdtBase + (entry >> 4));
}

// Generic SSDT install for either the NT or Win32k descriptor. Encodes the
// hook offset safely: refuses to install (rather than silently truncating
// and corrupting the entry) if no reachable target can be encoded.
//
// The cave anchor is derived from an existing valid entry in the same SSDT
// so that the trampoline lands inside the same module as the SSDT — that
// guarantees the (cave - ssdtBase) offset fits in 28 bits.
static NTSTATUS InstallSSDTHookEx(PSYSTEM_SERVICE_TABLE table, ULONG SSN,
                                  PVOID HookRoutine, PLONG OutOrigEnt,
                                  PVOID* OutOrigAddr, PVOID* OutCaveAddr) {
    if (!table || SSN >= table->NumberOfServices) return STATUS_UNSUCCESSFUL;
    PLONG ssdtBase = table->ServiceTableBase;
    LONG oldEntry = ssdtBase[SSN];
    if (OutOrigEnt)  *OutOrigEnt  = oldEntry;
    if (OutOrigAddr) *OutOrigAddr = DecodeSSDTEntry(ssdtBase, oldEntry);
    if (OutCaveAddr) *OutCaveAddr = NULL;

    LONG64 offset64 = (LONG64)HookRoutine - (LONG64)ssdtBase;
    KIRQL irql;
    if (offset64 <= SSDT_OFFSET_MAX && offset64 >= SSDT_OFFSET_MIN) {
        irql = DisableWP();
        InterlockedExchange(&ssdtBase[SSN], (LONG)((offset64 << 4) | (oldEntry & 0xF)));
        EnableWP(irql);
        return STATUS_SUCCESS;
    }

    // Out of range — need a near trampoline. Anchor on an existing handler
    // so the cave is in the same module as the SSDT.
    PVOID anchor = DecodeSSDTEntry(ssdtBase, oldEntry);
    PVOID pCave  = FindCodeCaveNear(anchor);
    if (!pCave) return STATUS_UNSUCCESSFUL;

    LONG64 caveOffset = (LONG64)pCave - (LONG64)ssdtBase;
    if (caveOffset > SSDT_OFFSET_MAX || caveOffset < SSDT_OFFSET_MIN) {
        // Same-module assumption broken — refuse rather than corrupt the entry.
        return STATUS_UNSUCCESSFUL;
    }

    if (OutCaveAddr) *OutCaveAddr = pCave;
    UCHAR jmpAbsolute[14] = { 0xFF, 0x25, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
    *(PVOID*)&jmpAbsolute[6] = HookRoutine;
    irql = DisableWP();
    RtlCopyMemory(pCave, jmpAbsolute, 14);
    InterlockedExchange(&ssdtBase[SSN], (LONG)((caveOffset << 4) | (oldEntry & 0xF)));
    EnableWP(irql);
    return STATUS_SUCCESS;
}

NTSTATUS InstallSSDTHook(ULONG SSN, PVOID HookRoutine, PLONG OutOrigEnt, PVOID* OutOrigAddr, PVOID* OutCaveAddr) {
    return InstallSSDTHookEx(g_SSDT, SSN, HookRoutine, OutOrigEnt, OutOrigAddr, OutCaveAddr);
}

VOID RemoveSSDTHook(ULONG SSN, LONG OriginalEntry, PVOID CodeCaveAddress) {
    UNREFERENCED_PARAMETER(CodeCaveAddress);
    if (!g_SSDT || OriginalEntry == 0) return;
    KIRQL irql = DisableWP();
    InterlockedExchange(&g_SSDT->ServiceTableBase[SSN], OriginalEntry);
    EnableWP(irql);
    // Intentionally do NOT scribble 0xCC over the cave at unload.  The cave
    // sits in ntoskrnl's inter-function padding (see FindCodeCaveNear) — not
    // in our driver image — so leaving the stale `JMP [HookRoutine]` bytes
    // there is harmless once the SSDT entry is restored (no new syscall
    // reaches the trampoline).  Overwriting them races with any CPU mid-
    // decode of the trampoline's `FF 25 …` indirect jump on another core,
    // which can fault at a junk target → contributes to bugcheck 0xCE.
}

// No-op IPI target used by DriverUnload as a system-wide instruction-stream
// barrier between SSDT restore and the post-restore drain.  KeIpiGenericCall
// runs the routine on every logical processor and only returns once every
// CPU has executed it — guaranteeing no core is sitting on a stale RIP
// inside our (now-unhooked) trampoline path before we sleep.
static ULONG_PTR NangaUnloadIpiNoop(ULONG_PTR Context) {
    UNREFERENCED_PARAMETER(Context);
    return 0;
}

// ===================================================================
// SSDT Hook Callbacks (30 APIs)
// ===================================================================
// Resolve the handle's process target AND opportunistically auto-track the
// resolved PID — but ONLY when the CALLER is already tracked. With capture-all
// enabled, the hook body fires for every process in the system; if we promoted
// every handle-target unconditionally, explorer/cmd/powershell ancestors of
// reader.exe (and every random svchost) would pollute TrackedPids. Gating on
// IsTrackedPid(caller) keeps the tracked set rooted at the spawn target +
// genuine direct interactions from the target chain.
//
// AddTrackedPid is a no-op if the PID is already tracked, so spamming it from
// every hot syscall (NtAllocVM/NtWriteVM/...) is fine.  PID 0 (idle) and
// 4 (System) are filtered out to avoid drowning the ring in kernel-thread
// noise.
#define AUTO_TRACK_TARGET() \
    do { \
        if (IsTrackedPid((ULONG)(ULONG_PTR)PsGetCurrentProcessId())) { \
            ULONG _tp = logBuf->Entries[index].TargetProcessId; \
            if (_tp > 4) AddTrackedPid(_tp); \
        } \
    } while (0)

#define STAMP_PROC_TARGET(handle) \
    logBuf->Entries[index].TargetProcessId = ResolveProcHandleToPid((HANDLE)(handle), logBuf->Entries[index].TargetImageName); \
    AUTO_TRACK_TARGET();
#define STAMP_THREAD_TARGET(handle) \
    logBuf->Entries[index].TargetProcessId = ResolveThreadHandleToPid((HANDLE)(handle), logBuf->Entries[index].TargetImageName); \
    AUTO_TRACK_TARGET();
// Resolve the handle's underlying object name and stamp it into DataPayload
// (only when DataPayload is currently empty — see StampHandleName). For
// process/thread handles this is a no-op (those resolve to no name).
#define STAMP_HANDLE_NAME(handle) \
    StampHandleName((HANDLE)(handle), logBuf->Entries[index].DataPayload);

// Each hook below maps Param1..ParamN 1:1 to the syscall's argument list.
// Output values reachable via pointer args are mirrored into the named
// SYSCALL_RETURNS fields, so the userland reader can render the full
// signature (in + out + status) without guessing the layout.
//
// NTSTATUS NtAllocateVirtualMemory(HANDLE, PVOID*, ULONG_PTR, PSIZE_T, ULONG, ULONG)
NTSTATUS HookedNtAllocVM(HANDLE ProcessHandle, PVOID *BaseAddress, ULONG_PTR ZeroBits, PSIZE_T RegionSize, ULONG AllocationType, ULONG Protect) {
    NTSTATUS status = ((NtAllocateVirtualMemory_t)g_OrigAddr_NtAllocVM)(ProcessHandle, BaseAddress, ZeroBits, RegionSize, AllocationType, Protect);
    LOG_EVENT_START
    logBuf->Entries[index].Param1 = (ULONG64)ProcessHandle;
    logBuf->Entries[index].Param2 = (ULONG64)BaseAddress;
    logBuf->Entries[index].Param3 = (ULONG64)ZeroBits;
    logBuf->Entries[index].Param4 = (ULONG64)RegionSize;
    logBuf->Entries[index].Param5 = (ULONG64)AllocationType;
    logBuf->Entries[index].Param6 = (ULONG64)Protect;
    if (BaseAddress) { __try { logBuf->Entries[index].Returns.BaseAddress = (ULONG64)*BaseAddress; } __except(1){} }
    if (RegionSize) { __try { logBuf->Entries[index].Returns.RegionSize = (ULONG64)*RegionSize; } __except(1){} }
    logBuf->Entries[index].Returns.AllocationType = (ULONG64)AllocationType;
    logBuf->Entries[index].Returns.Protect = (ULONG64)Protect;
    logBuf->Entries[index].Returns.ZeroBits = (ULONG64)ZeroBits;
    STAMP_PROC_TARGET(ProcessHandle)
    LOG_EVENT_END(g_SSN_NtAllocVM)
    return status;
}

// NTSTATUS NtProtectVirtualMemory(HANDLE, PVOID*, PSIZE_T, ULONG, PULONG)
NTSTATUS HookedNtProtectVM(HANDLE ProcessHandle, PVOID *BaseAddress, PSIZE_T RegionSize, ULONG NewProtect, PULONG OldProtect) {
    NTSTATUS status = ((NtProtectVirtualMemory_t)g_OrigAddr_NtProtectVM)(ProcessHandle, BaseAddress, RegionSize, NewProtect, OldProtect);
    LOG_EVENT_START
    logBuf->Entries[index].Param1 = (ULONG64)ProcessHandle;
    logBuf->Entries[index].Param2 = (ULONG64)BaseAddress;
    logBuf->Entries[index].Param3 = (ULONG64)RegionSize;
    logBuf->Entries[index].Param4 = (ULONG64)NewProtect;
    logBuf->Entries[index].Param5 = (ULONG64)OldProtect;
    if (BaseAddress) { __try { logBuf->Entries[index].Returns.BaseAddress = (ULONG64)*BaseAddress; } __except(1){} }
    if (RegionSize) { __try { logBuf->Entries[index].Returns.RegionSize = (ULONG64)*RegionSize; } __except(1){} }
    if (OldProtect) { __try { logBuf->Entries[index].Returns.OldProtect = (ULONG64)*OldProtect; } __except(1){} }
    logBuf->Entries[index].Returns.NewProtect = (ULONG64)NewProtect;
    STAMP_PROC_TARGET(ProcessHandle)
    LOG_EVENT_END(g_SSN_NtProtectVM)
    return status;
}

// NTSTATUS NtWriteVirtualMemory(HANDLE, PVOID, PVOID, SIZE_T, PSIZE_T)
NTSTATUS HookedNtWriteVM(HANDLE ProcessHandle, PVOID BaseAddress, PVOID Buffer, SIZE_T NumberOfBytesToWrite, PSIZE_T NumberOfBytesWritten) {
    NTSTATUS status = ((NtWriteVirtualMemory_t)g_OrigAddr_NtWriteVM)(ProcessHandle, BaseAddress, Buffer, NumberOfBytesToWrite, NumberOfBytesWritten);
    LOG_EVENT_START
    logBuf->Entries[index].Param1 = (ULONG64)ProcessHandle;
    logBuf->Entries[index].Param2 = (ULONG64)BaseAddress;
    logBuf->Entries[index].Param3 = (ULONG64)Buffer;
    logBuf->Entries[index].Param4 = (ULONG64)NumberOfBytesToWrite;
    logBuf->Entries[index].Param5 = (ULONG64)NumberOfBytesWritten;
    if (NumberOfBytesWritten) { __try { logBuf->Entries[index].Returns.NumberOfBytesWritten = (ULONG64)*NumberOfBytesWritten; } __except(1){} }
    logBuf->Entries[index].Returns.NumberOfBytesToWrite = (ULONG64)NumberOfBytesToWrite;
    // Capture preview of written bytes. Strategy 1: read from caller's Buffer
    // (accessible in SSDT hook context since the caller thread's address space
    // is current). Strategy 2 (fallback): attach to target and read from
    // BaseAddress after the write completes.
    {
        SIZE_T copyLen = NumberOfBytesToWrite;
        if (copyLen > MAX_WRITTEN_DATA) copyLen = MAX_WRITTEN_DATA;
        logBuf->Entries[index].WrittenDataLen = 0;
        if (copyLen > 0 && NT_SUCCESS(status)) {
            BOOLEAN captured = FALSE;
            __try {
                if (Buffer) {
                    RtlCopyMemory(logBuf->Entries[index].WrittenData, Buffer, copyLen);
                    logBuf->Entries[index].WrittenDataLen = (USHORT)copyLen;
                    captured = TRUE;
                }
            } __except(EXCEPTION_EXECUTE_HANDLER) {}
            if (!captured && BaseAddress) {
                PEPROCESS targetEp = NULL;
                if (ProcessHandle == NtCurrentProcess()) {
                    targetEp = PsGetCurrentProcess();
                } else if (NT_SUCCESS(ObReferenceObjectByHandle(ProcessHandle, 0, *PsProcessType, KernelMode, (PVOID*)&targetEp, NULL))) {
                    // targetEp set, will detach below
                }
                if (targetEp && ProcessHandle != NtCurrentProcess()) {
                    KAPC_STATE apcState;
                    KeStackAttachProcess(targetEp, &apcState);
                    __try {
                        RtlCopyMemory(logBuf->Entries[index].WrittenData, BaseAddress, copyLen);
                        logBuf->Entries[index].WrittenDataLen = (USHORT)copyLen;
                    } __except(EXCEPTION_EXECUTE_HANDLER) {}
                    KeUnstackDetachProcess(&apcState);
                    ObDereferenceObject(targetEp);
                } else if (targetEp) {
                    __try {
                        RtlCopyMemory(logBuf->Entries[index].WrittenData, BaseAddress, copyLen);
                        logBuf->Entries[index].WrittenDataLen = (USHORT)copyLen;
                    } __except(EXCEPTION_EXECUTE_HANDLER) {}
                }
            }
        }
    }
    STAMP_PROC_TARGET(ProcessHandle)
    LOG_EVENT_END(g_SSN_NtWriteVM)
    return status;
}

// NTSTATUS NtReadVirtualMemory(HANDLE, PVOID, PVOID, SIZE_T, PSIZE_T)
NTSTATUS HookedNtReadVM(HANDLE ProcessHandle, PVOID BaseAddress, PVOID Buffer, SIZE_T NumberOfBytesToRead, PSIZE_T NumberOfBytesRead) {
    NTSTATUS status = ((NtReadVirtualMemory_t)g_OrigAddr_NtReadVM)(ProcessHandle, BaseAddress, Buffer, NumberOfBytesToRead, NumberOfBytesRead);
    LOG_EVENT_START
    logBuf->Entries[index].Param1 = (ULONG64)ProcessHandle;
    logBuf->Entries[index].Param2 = (ULONG64)BaseAddress;
    logBuf->Entries[index].Param3 = (ULONG64)Buffer;
    logBuf->Entries[index].Param4 = (ULONG64)NumberOfBytesToRead;
    logBuf->Entries[index].Param5 = (ULONG64)NumberOfBytesRead;
    if (NumberOfBytesRead) { __try { logBuf->Entries[index].Returns.NumberOfBytesRead = (ULONG64)*NumberOfBytesRead; } __except(1){} }
    logBuf->Entries[index].Returns.NumberOfBytesToRead = (ULONG64)NumberOfBytesToRead;
    STAMP_PROC_TARGET(ProcessHandle)
    LOG_EVENT_END(g_SSN_NtReadVM)
    return status;
}

// NTSTATUS NtFreeVirtualMemory(HANDLE, PVOID*, PSIZE_T, ULONG)
NTSTATUS HookedNtFreeVM(HANDLE ProcessHandle, PVOID *BaseAddress, PSIZE_T RegionSize, ULONG FreeType) {
    NTSTATUS status = ((NtFreeVirtualMemory_t)g_OrigAddr_NtFreeVM)(ProcessHandle, BaseAddress, RegionSize, FreeType);
    LOG_EVENT_START
    logBuf->Entries[index].Param1 = (ULONG64)ProcessHandle;
    logBuf->Entries[index].Param2 = (ULONG64)BaseAddress;
    logBuf->Entries[index].Param3 = (ULONG64)RegionSize;
    logBuf->Entries[index].Param4 = (ULONG64)FreeType;
    if (BaseAddress) { __try { logBuf->Entries[index].Returns.BaseAddress = (ULONG64)*BaseAddress; } __except(1){} }
    if (RegionSize) { __try { logBuf->Entries[index].Returns.RegionSize = (ULONG64)*RegionSize; } __except(1){} }
    logBuf->Entries[index].Returns.FreeType = (ULONG64)FreeType;
    STAMP_PROC_TARGET(ProcessHandle)
    LOG_EVENT_END(g_SSN_NtFreeVM)
    return status;
}

// NTSTATUS NtQueryVirtualMemory(HANDLE, PVOID, ULONG, PVOID, SIZE_T, PSIZE_T)
NTSTATUS HookedNtQueryVM(HANDLE ProcessHandle, PVOID BaseAddress, ULONG MemoryInformationClass, PVOID MemoryInformation, SIZE_T MemoryInformationLength, PSIZE_T ReturnLength) {
    NTSTATUS status = ((NtQueryVirtualMemory_t)g_OrigAddr_NtQueryVM)(ProcessHandle, BaseAddress, MemoryInformationClass, MemoryInformation, MemoryInformationLength, ReturnLength);
    LOG_EVENT_START
    logBuf->Entries[index].Param1 = (ULONG64)ProcessHandle;
    logBuf->Entries[index].Param2 = (ULONG64)BaseAddress;
    logBuf->Entries[index].Param3 = (ULONG64)MemoryInformationClass;
    logBuf->Entries[index].Param4 = (ULONG64)MemoryInformation;
    logBuf->Entries[index].Param5 = (ULONG64)MemoryInformationLength;
    logBuf->Entries[index].Param6 = (ULONG64)ReturnLength;
    logBuf->Entries[index].Returns.MemoryInformationClass = (ULONG64)MemoryInformationClass;
    if (ReturnLength) { __try { logBuf->Entries[index].Returns.ReturnLength = (ULONG64)*ReturnLength; } __except(1){} }
    STAMP_PROC_TARGET(ProcessHandle)
    LOG_EVENT_END(g_SSN_NtQueryVM)
    return status;
}

// NTSTATUS NtQueueApcThread(HANDLE, PVOID, PVOID, PVOID, PVOID)
NTSTATUS HookedNtQueueApc(HANDLE ThreadHandle, PVOID ApcRoutine, PVOID ApcArgument1, PVOID ApcArgument2, PVOID ApcArgument3) {
    NTSTATUS status = ((NtQueueApcThread_t)g_OrigAddr_NtQueueApc)(ThreadHandle, ApcRoutine, ApcArgument1, ApcArgument2, ApcArgument3);
    LOG_EVENT_START
    logBuf->Entries[index].Param1 = (ULONG64)ThreadHandle;
    logBuf->Entries[index].Param2 = (ULONG64)ApcRoutine;
    logBuf->Entries[index].Param3 = (ULONG64)ApcArgument1;
    logBuf->Entries[index].Param4 = (ULONG64)ApcArgument2;
    logBuf->Entries[index].Param5 = (ULONG64)ApcArgument3;
    STAMP_THREAD_TARGET(ThreadHandle)
    LOG_EVENT_END(g_SSN_NtQueueApc)
    return status;
}

// NTSTATUS NtSetContextThread(HANDLE, PVOID)
NTSTATUS HookedNtSetCtx(HANDLE ThreadHandle, PVOID Context) {
    NTSTATUS status = ((NtSetContextThread_t)g_OrigAddr_NtSetCtx)(ThreadHandle, Context);
    LOG_EVENT_START
    logBuf->Entries[index].Param1 = (ULONG64)ThreadHandle;
    logBuf->Entries[index].Param2 = (ULONG64)Context;
    // Capture CONTEXT structure for thread hijack detection (RIP/RSP mods).
    if (Context && NT_SUCCESS(status)) {
        __try {
            RtlCopyMemory(logBuf->Entries[index].WrittenData, Context, MAX_WRITTEN_DATA);
            logBuf->Entries[index].WrittenDataLen = MAX_WRITTEN_DATA;
        } __except(EXCEPTION_EXECUTE_HANDLER) {}
    }
    STAMP_THREAD_TARGET(ThreadHandle)
    LOG_EVENT_END(g_SSN_NtSetCtx)
    return status;
}

// NTSTATUS NtGetContextThread(HANDLE, PVOID)
NTSTATUS HookedNtGetCtx(HANDLE ThreadHandle, PVOID Context) {
    NTSTATUS status = ((NtGetContextThread_t)g_OrigAddr_NtGetCtx)(ThreadHandle, Context);
    LOG_EVENT_START
    logBuf->Entries[index].Param1 = (ULONG64)ThreadHandle;
    logBuf->Entries[index].Param2 = (ULONG64)Context;
    STAMP_THREAD_TARGET(ThreadHandle)
    LOG_EVENT_END(g_SSN_NtGetCtx)
    return status;
}

// ============================================================================
// driver_audit.c — behavioral monitoring of a loaded target kernel driver
// (IOCTLs received, IRPs, Zw calls, inline-hooked kernel APIs). Unity-included
// so everything stays static and the build's source list is unchanged. It
// must sit after the LOG macros / SSDT engine (it uses them) and before the
// hooks below (they reference DaComputeOriginFlags via LOG_EVENT_END and
// HookedNtLoadDrv calls DaOnLoadDriverRequest).
// ============================================================================
#include "driver_audit.c"

// NTSTATUS NtLoadDriver(PUNICODE_STRING)
NTSTATUS HookedNtLoadDrv(PUNICODE_STRING DriverServiceName) {
    NTSTATUS status = ((NtLoadDriver_t)g_OrigAddr_NtLoadDrv)(DriverServiceName);
    // Driver-audit auto-select: queue the service key for resolution when the
    // loader is a tracked PID (mode 2). No-op otherwise.
    DaOnLoadDriverRequest(DriverServiceName);
    LOG_EVENT_START
    logBuf->Entries[index].Param1 = (ULONG64)DriverServiceName;
    CopyStringSafe(logBuf->Entries[index].DataPayload, DriverServiceName);
    LOG_EVENT_END(g_SSN_NtLoadDrv)
    return status;
}

// NTSTATUS NtDuplicateObject(HANDLE, HANDLE, HANDLE, PHANDLE, ACCESS_MASK, ULONG, ULONG)
NTSTATUS HookedNtDupObj(HANDLE SourceProcessHandle, HANDLE SourceHandle, HANDLE TargetProcessHandle, PHANDLE TargetHandle, ACCESS_MASK DesiredAccess, ULONG HandleAttributes, ULONG Options) {
    NTSTATUS status = ((NtDuplicateObject_t)g_OrigAddr_NtDupObj)(SourceProcessHandle, SourceHandle, TargetProcessHandle, TargetHandle, DesiredAccess, HandleAttributes, Options);
    LOG_EVENT_START
    logBuf->Entries[index].Param1 = (ULONG64)SourceProcessHandle;
    logBuf->Entries[index].Param2 = (ULONG64)SourceHandle;
    logBuf->Entries[index].Param3 = (ULONG64)TargetProcessHandle;
    // Param4 is the PHANDLE output — store the dereferenced result handle
    // (matches the field name "TargetHandle"). The pointer itself is dropped.
    logBuf->Entries[index].Param5 = (ULONG64)DesiredAccess;
    logBuf->Entries[index].Param6 = (ULONG64)HandleAttributes;
    logBuf->Entries[index].Param7 = (ULONG64)Options;
    if (NT_SUCCESS(status) && TargetHandle) {
        __try {
            HANDLE outH = *TargetHandle;
            logBuf->Entries[index].Param4 = (ULONG64)outH;
            logBuf->Entries[index].Returns.TargetHandle = (ULONG64)outH;
        } __except(1){}
    }
    STAMP_PROC_TARGET(TargetProcessHandle)
    // Resolve SourceHandle's object name when the source is the caller — that
    // covers the common "duplicate one of my own handles" case (the cross-
    // process variant would require KeStackAttachProcess which we skip).
    if (SourceProcessHandle == NtCurrentProcess()) {
        ResolveHandleNameKernel(SourceHandle, logBuf->Entries[index].DataPayload, MAX_PAYLOAD);
    }
    LOG_EVENT_END(g_SSN_NtDupObj)
    return status;
}

// NTSTATUS NtSuspendThread(HANDLE, PULONG)
NTSTATUS HookedNtSuspend(HANDLE ThreadHandle, PULONG PreviousSuspendCount) {
    NTSTATUS status = ((NtSuspendThread_t)g_OrigAddr_NtSuspend)(ThreadHandle, PreviousSuspendCount);
    LOG_EVENT_START
    logBuf->Entries[index].Param1 = (ULONG64)ThreadHandle;
    logBuf->Entries[index].Param2 = (ULONG64)PreviousSuspendCount;
    if (PreviousSuspendCount) { __try { logBuf->Entries[index].Returns.PreviousSuspendCount = (ULONG64)*PreviousSuspendCount; } __except(1){} }
    STAMP_THREAD_TARGET(ThreadHandle)
    LOG_EVENT_END(g_SSN_NtSuspend)
    return status;
}

// NTSTATUS NtResumeThread(HANDLE, PULONG)
NTSTATUS HookedNtResume(HANDLE ThreadHandle, PULONG PreviousSuspendCount) {
    NTSTATUS status = ((NtResumeThread_t)g_OrigAddr_NtResume)(ThreadHandle, PreviousSuspendCount);
    LOG_EVENT_START
    logBuf->Entries[index].Param1 = (ULONG64)ThreadHandle;
    logBuf->Entries[index].Param2 = (ULONG64)PreviousSuspendCount;
    if (PreviousSuspendCount) { __try { logBuf->Entries[index].Returns.PreviousSuspendCount = (ULONG64)*PreviousSuspendCount; } __except(1){} }
    STAMP_THREAD_TARGET(ThreadHandle)
    LOG_EVENT_END(g_SSN_NtResume)
    return status;
}

// NTSTATUS NtAlertResumeThread(HANDLE, PULONG)
NTSTATUS HookedNtAlertResume(HANDLE ThreadHandle, PULONG PreviousSuspendCount) {
    NTSTATUS status = ((NtAlertResumeThread_t)g_OrigAddr_NtAlertResume)(ThreadHandle, PreviousSuspendCount);
    LOG_EVENT_START
    logBuf->Entries[index].Param1 = (ULONG64)ThreadHandle;
    logBuf->Entries[index].Param2 = (ULONG64)PreviousSuspendCount;
    if (PreviousSuspendCount) { __try { logBuf->Entries[index].Returns.PreviousSuspendCount = (ULONG64)*PreviousSuspendCount; } __except(1){} }
    STAMP_THREAD_TARGET(ThreadHandle)
    LOG_EVENT_END(g_SSN_NtAlertResume)
    return status;
}

// NTSTATUS NtQuerySystemInformation(ULONG, PVOID, ULONG, PULONG)
NTSTATUS HookedNtQuerySys(ULONG SystemInformationClass, PVOID SystemInformation, ULONG SystemInformationLength, PULONG ReturnLength) {
    NTSTATUS status = ((NtQuerySystemInformation_t)g_OrigAddr_NtQuerySys)(SystemInformationClass, SystemInformation, SystemInformationLength, ReturnLength);
    LOG_EVENT_START
    logBuf->Entries[index].Param1 = (ULONG64)SystemInformationClass;
    logBuf->Entries[index].Param2 = (ULONG64)SystemInformation;
    logBuf->Entries[index].Param3 = (ULONG64)SystemInformationLength;
    logBuf->Entries[index].Param4 = (ULONG64)ReturnLength;
    logBuf->Entries[index].Returns.SystemInformationClass = (ULONG64)SystemInformationClass;
    if (ReturnLength) { __try { logBuf->Entries[index].Returns.ReturnLength = (ULONG64)*ReturnLength; } __except(1){} }
    LOG_EVENT_END(g_SSN_NtQuerySys)
    return status;
}

// NTSTATUS NtMapViewOfSection(HANDLE, HANDLE, PVOID*, ULONG_PTR, SIZE_T, PLARGE_INTEGER, PSIZE_T, ULONG, ULONG, ULONG)
// 10 args -> first 8 in Param1..8, AllocationType + Win32Protect spill into Returns.
NTSTATUS HookedNtMapView(HANDLE SectionHandle, HANDLE ProcessHandle, PVOID *BaseAddress, ULONG_PTR ZeroBits, SIZE_T CommitSize, PLARGE_INTEGER SectionOffset, PSIZE_T ViewSize, ULONG InheritDisposition, ULONG AllocationType, ULONG Win32Protect) {
    NTSTATUS status = ((NtMapViewOfSection_t)g_OrigAddr_NtMapView)(SectionHandle, ProcessHandle, BaseAddress, ZeroBits, CommitSize, SectionOffset, ViewSize, InheritDisposition, AllocationType, Win32Protect);
    LOG_EVENT_START
    logBuf->Entries[index].Param1 = (ULONG64)SectionHandle;
    logBuf->Entries[index].Param2 = (ULONG64)ProcessHandle;
    logBuf->Entries[index].Param3 = (ULONG64)BaseAddress;
    logBuf->Entries[index].Param4 = (ULONG64)ZeroBits;
    logBuf->Entries[index].Param5 = (ULONG64)CommitSize;
    logBuf->Entries[index].Param6 = (ULONG64)SectionOffset;
    logBuf->Entries[index].Param7 = (ULONG64)ViewSize;
    logBuf->Entries[index].Param8 = (ULONG64)InheritDisposition;
    if (BaseAddress) { __try { logBuf->Entries[index].Returns.BaseAddress = (ULONG64)*BaseAddress; } __except(1){} }
    if (ViewSize)    { __try { logBuf->Entries[index].Returns.ViewSize    = (ULONG64)*ViewSize;    } __except(1){} }
    logBuf->Entries[index].Returns.ZeroBits           = (ULONG64)ZeroBits;
    logBuf->Entries[index].Returns.CommitSize         = (ULONG64)CommitSize;
    logBuf->Entries[index].Returns.InheritDisposition = (ULONG64)InheritDisposition;
    logBuf->Entries[index].Returns.AllocationType2    = (ULONG64)AllocationType;
    logBuf->Entries[index].Returns.Win32Protect       = (ULONG64)Win32Protect;
    STAMP_PROC_TARGET(ProcessHandle)
    // Resolve the section's underlying object — for file-backed sections this
    // surfaces the mapped image / data path (e.g. "...\ntdll.dll").
    ResolveHandleNameKernel(SectionHandle, logBuf->Entries[index].DataPayload, MAX_PAYLOAD);
    // Capture first bytes at mapped base for shellcode detection.
    {
        logBuf->Entries[index].WrittenDataLen = 0;
        if (NT_SUCCESS(status)) {
            PVOID mappedBase = NULL;
            __try { if (BaseAddress) mappedBase = *BaseAddress; } __except(1){}
            if (mappedBase) {
                PEPROCESS targetEp = NULL;
                if (ProcessHandle == NtCurrentProcess()) {
                    targetEp = PsGetCurrentProcess();
                } else if (NT_SUCCESS(ObReferenceObjectByHandle(ProcessHandle, 0, *PsProcessType, KernelMode, (PVOID*)&targetEp, NULL))) {
                    // targetEp set, will detach below
                }
                if (targetEp && ProcessHandle != NtCurrentProcess()) {
                    KAPC_STATE apcState;
                    KeStackAttachProcess(targetEp, &apcState);
                    __try {
                        RtlCopyMemory(logBuf->Entries[index].WrittenData, mappedBase, MAX_WRITTEN_DATA);
                        logBuf->Entries[index].WrittenDataLen = MAX_WRITTEN_DATA;
                    } __except(EXCEPTION_EXECUTE_HANDLER) {}
                    KeUnstackDetachProcess(&apcState);
                    ObDereferenceObject(targetEp);
                } else if (targetEp) {
                    __try {
                        RtlCopyMemory(logBuf->Entries[index].WrittenData, mappedBase, MAX_WRITTEN_DATA);
                        logBuf->Entries[index].WrittenDataLen = MAX_WRITTEN_DATA;
                    } __except(EXCEPTION_EXECUTE_HANDLER) {}
                }
            }
        }
    }
    LOG_EVENT_END(g_SSN_NtMapView)
    return status;
}

// NTSTATUS NtUnmapViewOfSection(HANDLE, PVOID)
NTSTATUS HookedNtUnmapView(HANDLE ProcessHandle, PVOID BaseAddress) {
    NTSTATUS status = ((NtUnmapViewOfSection_t)g_OrigAddr_NtUnmapView)(ProcessHandle, BaseAddress);
    LOG_EVENT_START
    logBuf->Entries[index].Param1 = (ULONG64)ProcessHandle;
    logBuf->Entries[index].Param2 = (ULONG64)BaseAddress;
    logBuf->Entries[index].Returns.BaseAddress = (ULONG64)BaseAddress;
    STAMP_PROC_TARGET(ProcessHandle)
    LOG_EVENT_END(g_SSN_NtUnmapView)
    return status;
}

// NTSTATUS NtOpenProcess(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PVOID)
NTSTATUS HookedNtOpenProcess(PHANDLE ProcessHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes, PVOID ClientId) {
    NTSTATUS status = ((NtOpenProcess_t)g_OrigAddr_NtOpenProcess)(ProcessHandle, DesiredAccess, ObjectAttributes, ClientId);
    LOG_EVENT_START
    // ProcessHandle is a PHANDLE (output) — a user-mode pointer is meaningless
    // to the consumer, so on success we dereference and store the actual
    // opened HANDLE into Param1 (matching the field name "ProcessHandle").
    // The pointer arg itself is dropped.
    logBuf->Entries[index].Param2 = (ULONG64)DesiredAccess;
    logBuf->Entries[index].Param3 = (ULONG64)ObjectAttributes;
    logBuf->Entries[index].Param4 = (ULONG64)ClientId;
    if (NT_SUCCESS(status) && ProcessHandle) {
        __try {
            HANDLE outH = *ProcessHandle;
            logBuf->Entries[index].Param1 = (ULONG64)outH;
            logBuf->Entries[index].Returns.TargetHandle = (ULONG64)outH;
            STAMP_PROC_TARGET(outH)
        } __except(1){}
    }
    if (ObjectAttributes) CopyStringSafe(logBuf->Entries[index].DataPayload, ObjectAttributes->ObjectName);
    LOG_EVENT_END(g_SSN_NtOpenProcess)
    return status;
}

// NTSTATUS NtTerminateProcess(HANDLE, NTSTATUS)
NTSTATUS HookedNtTerminateProcess(HANDLE ProcessHandle, NTSTATUS ExitStatus) {
    NTSTATUS status = ((NtTerminateProcess_t)g_OrigAddr_NtTerminateProcess)(ProcessHandle, ExitStatus);
    LOG_EVENT_START
    logBuf->Entries[index].Param1 = (ULONG64)ProcessHandle;
    logBuf->Entries[index].Param2 = (ULONG64)ExitStatus;
    logBuf->Entries[index].Returns.ExitStatus = (ULONG64)ExitStatus;
    STAMP_PROC_TARGET(ProcessHandle)
    LOG_EVENT_END(g_SSN_NtTerminateProcess)
    return status;
}

// NTSTATUS NtTerminateThread(HANDLE, NTSTATUS)
NTSTATUS HookedNtTerminateThread(HANDLE ThreadHandle, NTSTATUS ExitStatus) {
    NTSTATUS status = ((NtTerminateThread_t)g_OrigAddr_NtTerminateThread)(ThreadHandle, ExitStatus);
    LOG_EVENT_START
    logBuf->Entries[index].Param1 = (ULONG64)ThreadHandle;
    logBuf->Entries[index].Param2 = (ULONG64)ExitStatus;
    logBuf->Entries[index].Returns.ExitStatus = (ULONG64)ExitStatus;
    STAMP_THREAD_TARGET(ThreadHandle)
    LOG_EVENT_END(g_SSN_NtTerminateThread)
    return status;
}

// NTSTATUS NtOpenProcessToken(HANDLE, ULONG, PHANDLE)
NTSTATUS HookedNtOpenProcessToken(HANDLE ProcessHandle, ULONG DesiredAccess, PHANDLE TokenHandle) {
    NTSTATUS status = ((NtOpenProcessToken_t)g_OrigAddr_NtOpenProcessToken)(ProcessHandle, DesiredAccess, TokenHandle);
    LOG_EVENT_START
    logBuf->Entries[index].Param1 = (ULONG64)ProcessHandle;
    logBuf->Entries[index].Param2 = (ULONG64)DesiredAccess;
    if (NT_SUCCESS(status) && TokenHandle) {
        __try {
            HANDLE outH = *TokenHandle;
            logBuf->Entries[index].Param3 = (ULONG64)outH;        // resolved TokenHandle
            logBuf->Entries[index].Returns.TokenHandle = (ULONG64)outH;
        } __except(1){}
    }
    STAMP_PROC_TARGET(ProcessHandle)
    LOG_EVENT_END(g_SSN_NtOpenProcessToken)
    return status;
}

// NTSTATUS NtOpenProcessTokenEx(HANDLE, ULONG, ULONG, PHANDLE)
NTSTATUS HookedNtOpenProcessTokenEx(HANDLE ProcessHandle, ULONG DesiredAccess, ULONG HandleAttributes, PHANDLE TokenHandle) {
    NTSTATUS status = ((NtOpenProcessTokenEx_t)g_OrigAddr_NtOpenProcessTokenEx)(ProcessHandle, DesiredAccess, HandleAttributes, TokenHandle);
    LOG_EVENT_START
    logBuf->Entries[index].Param1 = (ULONG64)ProcessHandle;
    logBuf->Entries[index].Param2 = (ULONG64)DesiredAccess;
    logBuf->Entries[index].Param3 = (ULONG64)HandleAttributes;
    if (NT_SUCCESS(status) && TokenHandle) {
        __try {
            HANDLE outH = *TokenHandle;
            logBuf->Entries[index].Param4 = (ULONG64)outH;
            logBuf->Entries[index].Returns.TokenHandle = (ULONG64)outH;
        } __except(1){}
    }
    STAMP_PROC_TARGET(ProcessHandle)
    LOG_EVENT_END(g_SSN_NtOpenProcessTokenEx)
    return status;
}

// NTSTATUS NtOpenThreadToken(HANDLE, ULONG, BOOLEAN, PHANDLE)
NTSTATUS HookedNtOpenThreadToken(HANDLE ThreadHandle, ULONG DesiredAccess, BOOLEAN OpenAsSelf, PHANDLE TokenHandle) {
    NTSTATUS status = ((NtOpenThreadToken_t)g_OrigAddr_NtOpenThreadToken)(ThreadHandle, DesiredAccess, OpenAsSelf, TokenHandle);
    LOG_EVENT_START
    logBuf->Entries[index].Param1 = (ULONG64)ThreadHandle;
    logBuf->Entries[index].Param2 = (ULONG64)DesiredAccess;
    logBuf->Entries[index].Param3 = (ULONG64)OpenAsSelf;
    if (NT_SUCCESS(status) && TokenHandle) {
        __try {
            HANDLE outH = *TokenHandle;
            logBuf->Entries[index].Param4 = (ULONG64)outH;
            logBuf->Entries[index].Returns.TokenHandle = (ULONG64)outH;
        } __except(1){}
    }
    STAMP_THREAD_TARGET(ThreadHandle)
    LOG_EVENT_END(g_SSN_NtOpenThreadToken)
    return status;
}

// NTSTATUS NtOpenThreadTokenEx(HANDLE, ULONG, BOOLEAN, ULONG, PHANDLE)
NTSTATUS HookedNtOpenThreadTokenEx(HANDLE ThreadHandle, ULONG DesiredAccess, BOOLEAN OpenAsSelf, ULONG HandleAttributes, PHANDLE TokenHandle) {
    NTSTATUS status = ((NtOpenThreadTokenEx_t)g_OrigAddr_NtOpenThreadTokenEx)(ThreadHandle, DesiredAccess, OpenAsSelf, HandleAttributes, TokenHandle);
    LOG_EVENT_START
    logBuf->Entries[index].Param1 = (ULONG64)ThreadHandle;
    logBuf->Entries[index].Param2 = (ULONG64)DesiredAccess;
    logBuf->Entries[index].Param3 = (ULONG64)OpenAsSelf;
    logBuf->Entries[index].Param4 = (ULONG64)HandleAttributes;
    if (NT_SUCCESS(status) && TokenHandle) {
        __try {
            HANDLE outH = *TokenHandle;
            logBuf->Entries[index].Param5 = (ULONG64)outH;
            logBuf->Entries[index].Returns.TokenHandle = (ULONG64)outH;
        } __except(1){}
    }
    STAMP_THREAD_TARGET(ThreadHandle)
    LOG_EVENT_END(g_SSN_NtOpenThreadTokenEx)
    return status;
}

// NTSTATUS NtSetInformationProcess(HANDLE, ULONG, PVOID, ULONG)
NTSTATUS HookedNtSetInfoProcess(HANDLE ProcessHandle, ULONG ProcessInformationClass, PVOID ProcessInformation, ULONG ProcessInformationLength) {
    NTSTATUS status = ((NtSetInformationProcess_t)g_OrigAddr_NtSetInfoProcess)(ProcessHandle, ProcessInformationClass, ProcessInformation, ProcessInformationLength);
    LOG_EVENT_START
    logBuf->Entries[index].Param1 = (ULONG64)ProcessHandle;
    logBuf->Entries[index].Param2 = (ULONG64)ProcessInformationClass;
    logBuf->Entries[index].Param3 = (ULONG64)ProcessInformation;
    logBuf->Entries[index].Param4 = (ULONG64)ProcessInformationLength;
    logBuf->Entries[index].Returns.ProcessInformationClass = (ULONG64)ProcessInformationClass;
    STAMP_PROC_TARGET(ProcessHandle)
    LOG_EVENT_END(g_SSN_NtSetInfoProcess)
    return status;
}

// NTSTATUS NtQueryInformationProcess(HANDLE, ULONG, PVOID, ULONG, PULONG)
NTSTATUS HookedNtQueryInfoProcess(HANDLE ProcessHandle, ULONG ProcessInformationClass, PVOID ProcessInformation, ULONG ProcessInformationLength, PULONG ReturnLength) {
    NTSTATUS status = ((NtQueryInformationProcess_t)g_OrigAddr_NtQueryInfoProcess)(ProcessHandle, ProcessInformationClass, ProcessInformation, ProcessInformationLength, ReturnLength);
    LOG_EVENT_START
    logBuf->Entries[index].Param1 = (ULONG64)ProcessHandle;
    logBuf->Entries[index].Param2 = (ULONG64)ProcessInformationClass;
    logBuf->Entries[index].Param3 = (ULONG64)ProcessInformation;
    logBuf->Entries[index].Param4 = (ULONG64)ProcessInformationLength;
    logBuf->Entries[index].Param5 = (ULONG64)ReturnLength;
    logBuf->Entries[index].Returns.ProcessInformationClass = (ULONG64)ProcessInformationClass;
    if (ReturnLength) { __try { logBuf->Entries[index].Returns.ReturnLength = (ULONG64)*ReturnLength; } __except(1){} }
    STAMP_PROC_TARGET(ProcessHandle)
    LOG_EVENT_END(g_SSN_NtQueryInfoProcess)
    return status;
}

// NTSTATUS NtSetInformationThread(HANDLE, ULONG, PVOID, ULONG)
NTSTATUS HookedNtSetInfoThread(HANDLE ThreadHandle, ULONG ThreadInformationClass, PVOID ThreadInformation, ULONG ThreadInformationLength) {
    NTSTATUS status = ((NtSetInformationThread_t)g_OrigAddr_NtSetInfoThread)(ThreadHandle, ThreadInformationClass, ThreadInformation, ThreadInformationLength);
    LOG_EVENT_START
    logBuf->Entries[index].Param1 = (ULONG64)ThreadHandle;
    logBuf->Entries[index].Param2 = (ULONG64)ThreadInformationClass;
    logBuf->Entries[index].Param3 = (ULONG64)ThreadInformation;
    logBuf->Entries[index].Param4 = (ULONG64)ThreadInformationLength;
    logBuf->Entries[index].Returns.ThreadInformationClass = (ULONG64)ThreadInformationClass;
    STAMP_THREAD_TARGET(ThreadHandle)
    LOG_EVENT_END(g_SSN_NtSetInfoThread)
    return status;
}

// NTSTATUS NtQueryInformationThread(HANDLE, ULONG, PVOID, ULONG, PULONG)
NTSTATUS HookedNtQueryInfoThread(HANDLE ThreadHandle, ULONG ThreadInformationClass, PVOID ThreadInformation, ULONG ThreadInformationLength, PULONG ReturnLength) {
    NTSTATUS status = ((NtQueryInformationThread_t)g_OrigAddr_NtQueryInfoThread)(ThreadHandle, ThreadInformationClass, ThreadInformation, ThreadInformationLength, ReturnLength);
    LOG_EVENT_START
    logBuf->Entries[index].Param1 = (ULONG64)ThreadHandle;
    logBuf->Entries[index].Param2 = (ULONG64)ThreadInformationClass;
    logBuf->Entries[index].Param3 = (ULONG64)ThreadInformation;
    logBuf->Entries[index].Param4 = (ULONG64)ThreadInformationLength;
    logBuf->Entries[index].Param5 = (ULONG64)ReturnLength;
    logBuf->Entries[index].Returns.ThreadInformationClass = (ULONG64)ThreadInformationClass;
    if (ReturnLength) { __try { logBuf->Entries[index].Returns.ReturnLength = (ULONG64)*ReturnLength; } __except(1){} }
    STAMP_THREAD_TARGET(ThreadHandle)
    LOG_EVENT_END(g_SSN_NtQueryInfoThread)
    return status;
}

// NTSTATUS NtClose(HANDLE)
// The handle is dead the moment the original call returns, so resolve its
// object name BEFORE invoking the original — gives us a string like
// "\Device\HarddiskVolume3\..." for files, "\REGISTRY\..." for keys, etc.
// Also evicts the (caller_pid, handle) entry from the cache so the same
// handle value reused for a different object never returns a stale name.
NTSTATUS HookedNtClose(HANDLE Handle) {
    UCHAR resolvedName[MAX_PAYLOAD] = { 0 };
    ULONG callerPid = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
    BOOLEAN tracked = IsTrackedPid(callerPid);
    if (tracked) ResolveHandleNameKernel(Handle, resolvedName, MAX_PAYLOAD);

    NTSTATUS status = ((NtClose_t)g_OrigAddr_NtClose)(Handle);

    // Invalidate AFTER the original call so any concurrent use sees the same
    // (now-invalid) cache entry consistently. Cheap whether tracked or not.
    HandleCacheInvalidate(callerPid, (ULONG_PTR)Handle);

    LOG_EVENT_START
    logBuf->Entries[index].Param1 = (ULONG64)Handle;
    if (resolvedName[0]) CopyAsciiToPayload(logBuf->Entries[index].DataPayload, resolvedName);
    LOG_EVENT_END(g_SSN_NtClose)
    return status;
}

// NTSTATUS NtCreateThreadEx(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, HANDLE,
//                           PVOID StartRoutine, PVOID Argument, ULONG Flags,
//                           SIZE_T ZeroBits, SIZE_T StackSize, SIZE_T MaxStack,
//                           PPS_ATTRIBUTE_LIST AttributeList)
// This is what CreateRemoteThread / CreateThread land on. Hook it so remote
// thread creation in another process surfaces with target_pid set.
NTSTATUS HookedNtCreateThreadEx(PHANDLE ThreadHandle, ACCESS_MASK DesiredAccess,
                                POBJECT_ATTRIBUTES ObjectAttributes, HANDLE ProcessHandle,
                                PVOID StartRoutine, PVOID Argument, ULONG CreateFlags,
                                SIZE_T ZeroBits, SIZE_T StackSize, SIZE_T MaximumStackSize,
                                PVOID AttributeList) {
    NTSTATUS status = ((NtCreateThreadEx_t)g_OrigAddr_NtCreateThreadEx)(
        ThreadHandle, DesiredAccess, ObjectAttributes, ProcessHandle,
        StartRoutine, Argument, CreateFlags, ZeroBits, StackSize, MaximumStackSize, AttributeList);
    LOG_EVENT_START
    logBuf->Entries[index].Param2 = (ULONG64)DesiredAccess;
    logBuf->Entries[index].Param3 = (ULONG64)ObjectAttributes;
    logBuf->Entries[index].Param4 = (ULONG64)ProcessHandle;
    logBuf->Entries[index].Param5 = (ULONG64)StartRoutine;
    logBuf->Entries[index].Param6 = (ULONG64)Argument;
    logBuf->Entries[index].Param7 = (ULONG64)CreateFlags;
    logBuf->Entries[index].Param8 = (ULONG64)StackSize;
    if (NT_SUCCESS(status) && ThreadHandle) {
        __try {
            HANDLE outH = *ThreadHandle;
            logBuf->Entries[index].Param1 = (ULONG64)outH;
            logBuf->Entries[index].Returns.TargetHandle = (ULONG64)outH;
        } __except(1){}
    }
    // Resolve which process the new thread is being created in. Same-process
    // case (NtCurrentProcess) resolves to caller; remote injection resolves
    // to the victim and auto-tracks it via STAMP_PROC_TARGET.
    STAMP_PROC_TARGET(ProcessHandle)
    LOG_EVENT_END(g_SSN_NtCreateThreadEx)
    return status;
}

// NTSTATUS NtDelayExecution(BOOLEAN, PLARGE_INTEGER)
NTSTATUS HookedNtDelayExecution(BOOLEAN Alertable, PLARGE_INTEGER DelayInterval) {
    NTSTATUS status = ((NtDelayExecution_t)g_OrigAddr_NtDelayExecution)(Alertable, DelayInterval);
    LOG_EVENT_START
    logBuf->Entries[index].Param1 = (ULONG64)Alertable;
    logBuf->Entries[index].Param2 = (ULONG64)DelayInterval;
    if (DelayInterval) { __try { logBuf->Entries[index].Param3 = (ULONG64)DelayInterval->QuadPart; } __except(1){} }
    LOG_EVENT_END(g_SSN_NtDelayExecution)
    return status;
}

// NTSTATUS NtCreateSection(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PLARGE_INTEGER, ULONG, ULONG, HANDLE)
// Section creation — foundation for section-based injection and process hollowing.
// SEC_COMMIT + PAGE_EXECUTE_READWRITE is the classic shellcode-injection indicator.
NTSTATUS HookedNtCreateSection(PHANDLE SectionHandle, ACCESS_MASK DesiredAccess,
                                POBJECT_ATTRIBUTES ObjectAttributes, PLARGE_INTEGER MaximumSize,
                                ULONG SectionPageProtection, ULONG AllocationAttributes, HANDLE FileHandle) {
    NTSTATUS status = ((NtCreateSection_t)g_OrigAddr_NtCreateSection)(SectionHandle, DesiredAccess, ObjectAttributes, MaximumSize, SectionPageProtection, AllocationAttributes, FileHandle);
    LOG_EVENT_START
    logBuf->Entries[index].Param2 = (ULONG64)DesiredAccess;
    logBuf->Entries[index].Param3 = (ULONG64)ObjectAttributes;
    if (MaximumSize) { __try { logBuf->Entries[index].Param4 = (ULONG64)MaximumSize->QuadPart; } __except(1){} }
    logBuf->Entries[index].Param5 = (ULONG64)SectionPageProtection;
    logBuf->Entries[index].Param6 = (ULONG64)AllocationAttributes;
    logBuf->Entries[index].Param7 = (ULONG64)FileHandle;
    if (NT_SUCCESS(status) && SectionHandle) {
        __try {
            HANDLE outH = *SectionHandle;
            logBuf->Entries[index].Param1 = (ULONG64)outH;
            logBuf->Entries[index].Returns.TargetHandle = (ULONG64)outH;
        } __except(1){}
    }
    logBuf->Entries[index].Returns.Win32Protect = (ULONG64)SectionPageProtection;
    logBuf->Entries[index].Returns.AllocationType = (ULONG64)AllocationAttributes;
    if (MaximumSize) { __try { logBuf->Entries[index].Returns.ViewSize = (ULONG64)MaximumSize->QuadPart; } __except(1){} }
    // Surface section object name or backing file path
    if (ObjectAttributes && ObjectAttributes->ObjectName) {
        CopyStringSafe(logBuf->Entries[index].DataPayload, ObjectAttributes->ObjectName);
    } else {
        StampHandleName(FileHandle, logBuf->Entries[index].DataPayload);
    }
    LOG_EVENT_END(g_SSN_NtCreateSection)
    return status;
}

// NTSTATUS NtOpenSection(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES)
// Opening an existing section — used when mapping \KnownDlls\* or named sections.
NTSTATUS HookedNtOpenSection(PHANDLE SectionHandle, ACCESS_MASK DesiredAccess,
                             POBJECT_ATTRIBUTES ObjectAttributes) {
    NTSTATUS status = ((NtOpenSection_t)g_OrigAddr_NtOpenSection)(SectionHandle, DesiredAccess, ObjectAttributes);
    LOG_EVENT_START
    logBuf->Entries[index].Param2 = (ULONG64)DesiredAccess;
    logBuf->Entries[index].Param3 = (ULONG64)ObjectAttributes;
    if (NT_SUCCESS(status) && SectionHandle) {
        __try {
            HANDLE outH = *SectionHandle;
            logBuf->Entries[index].Param1 = (ULONG64)outH;
            logBuf->Entries[index].Returns.TargetHandle = (ULONG64)outH;
        } __except(1){}
    }
    if (ObjectAttributes && ObjectAttributes->ObjectName) {
        CopyStringSafe(logBuf->Entries[index].DataPayload, ObjectAttributes->ObjectName);
    }
    LOG_EVENT_END(g_SSN_NtOpenSection)
    return status;
}

// NTSTATUS NtCreateProcessEx(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, HANDLE, ULONG, HANDLE, HANDLE, HANDLE, ULONG)
// Process creation with optional section handle — the key hollowing primitive.
// SectionHandle != NULL means a custom PE image is being mapped as the process image.
NTSTATUS HookedNtCreateProcessEx(PHANDLE ProcessHandle, ACCESS_MASK DesiredAccess,
                                  POBJECT_ATTRIBUTES ObjectAttributes, HANDLE ParentProcess,
                                  ULONG Flags, HANDLE SectionHandle,
                                  HANDLE DebugPort, HANDLE ExceptionPort, ULONG InheritFlags) {
    NTSTATUS status = ((NtCreateProcessEx_t)g_OrigAddr_NtCreateProcessEx)(ProcessHandle, DesiredAccess, ObjectAttributes, ParentProcess, Flags, SectionHandle, DebugPort, ExceptionPort, InheritFlags);
    LOG_EVENT_START
    logBuf->Entries[index].Param2 = (ULONG64)DesiredAccess;
    logBuf->Entries[index].Param3 = (ULONG64)ObjectAttributes;
    logBuf->Entries[index].Param4 = (ULONG64)ParentProcess;
    logBuf->Entries[index].Param5 = (ULONG64)Flags;
    logBuf->Entries[index].Param6 = (ULONG64)SectionHandle;
    logBuf->Entries[index].Param7 = (ULONG64)DebugPort;
    logBuf->Entries[index].Param8 = (ULONG64)ExceptionPort;
    if (NT_SUCCESS(status) && ProcessHandle) {
        __try {
            HANDLE outH = *ProcessHandle;
            logBuf->Entries[index].Param1 = (ULONG64)outH;
            logBuf->Entries[index].Returns.TargetHandle = (ULONG64)outH;
        } __except(1){}
    }
    logBuf->Entries[index].Returns.ProcessInformationClass = (ULONG64)InheritFlags;
    // Resolve parent process for auto-tracking
    STAMP_PROC_TARGET(ParentProcess)
    // Surface the section's backing file (the PE being mapped) or ObjectAttributes name
    if (SectionHandle && SectionHandle != NtCurrentProcess()) {
        ResolveHandleNameKernel(SectionHandle, logBuf->Entries[index].DataPayload, MAX_PAYLOAD);
    } else if (ObjectAttributes && ObjectAttributes->ObjectName) {
        CopyStringSafe(logBuf->Entries[index].DataPayload, ObjectAttributes->ObjectName);
    }
    LOG_EVENT_END(g_SSN_NtCreateProcessEx)
    return status;
}

// NTSTATUS NtCreateUserProcess(PHANDLE, PHANDLE, ACCESS_MASK, ACCESS_MASK,
//     POBJECT_ATTRIBUTES, POBJECT_ATTRIBUTES, ULONG, ULONG,
//     PRTL_USER_PROCESS_PARAMETERS, PPS_CREATE_INFO, PPS_ATTRIBUTE_LIST)
//
// Defense-in-depth for command-line capture. ProcessNotify (if registered)
// already grabs the same CommandLine via CreateInfo->CommandLine, but we
// re-grab it here so the data still lands when:
//   - the driver wasn't linked with /INTEGRITYCHECK (Ex notify fails), or
//   - the caller bypasses kernel32!CreateProcess and goes through the syscall
//     stub directly (the shellcode-in-RuntimeBroker case).
//
// RTL_USER_PROCESS_PARAMETERS layout on x64 (stable Win10/11):
//   +0x60  UNICODE_STRING ImagePathName  (Length @ +0x60, Buffer @ +0x68)
//   +0x70  UNICODE_STRING CommandLine    (Length @ +0x70, Buffer @ +0x78)
NTSTATUS HookedNtCreateUserProcess(
    PHANDLE ProcessHandle, PHANDLE ThreadHandle,
    ACCESS_MASK ProcessDesiredAccess, ACCESS_MASK ThreadDesiredAccess,
    POBJECT_ATTRIBUTES ProcessObjectAttributes, POBJECT_ATTRIBUTES ThreadObjectAttributes,
    ULONG ProcessFlags, ULONG ThreadFlags,
    PVOID ProcessParameters, PVOID CreateInfo, PVOID AttributeList)
{
    NTSTATUS status = ((NtCreateUserProcess_t)g_OrigAddr_NtCreateUserProcess)(
        ProcessHandle, ThreadHandle, ProcessDesiredAccess, ThreadDesiredAccess,
        ProcessObjectAttributes, ThreadObjectAttributes, ProcessFlags, ThreadFlags,
        ProcessParameters, CreateInfo, AttributeList);
    LOG_EVENT_START
    logBuf->Entries[index].Param3 = (ULONG64)ProcessDesiredAccess;
    logBuf->Entries[index].Param4 = (ULONG64)ThreadDesiredAccess;
    logBuf->Entries[index].Param5 = (ULONG64)ProcessFlags;
    logBuf->Entries[index].Param6 = (ULONG64)ThreadFlags;
    logBuf->Entries[index].Param7 = (ULONG64)ProcessParameters;
    if (NT_SUCCESS(status) && ProcessHandle) {
        __try {
            HANDLE outH = *ProcessHandle;
            logBuf->Entries[index].Param1 = (ULONG64)outH;
            logBuf->Entries[index].Returns.TargetHandle = (ULONG64)outH;
            // Resolve the new process handle so TargetProcessId / TargetImageName
            // light up — AUTO_TRACK_TARGET inside this macro promotes the child
            // to TrackedPids regardless of the broken ProcessNotify path.
            STAMP_PROC_TARGET(outH)
        } __except(1){}
    }
    if (NT_SUCCESS(status) && ThreadHandle) {
        __try {
            HANDLE outT = *ThreadHandle;
            logBuf->Entries[index].Param2 = (ULONG64)outT;
        } __except(1){}
    }
    // Read CommandLine out of the user-mode RTL_USER_PROCESS_PARAMETERS buffer.
    // The pointer is in the CALLER's address space and we're still in the
    // caller's process context post-syscall, so __try-wrapped reads are safe.
    if (ProcessParameters) {
        __try {
            PUCHAR pParams = (PUCHAR)ProcessParameters;
            USHORT cmdLen = *(USHORT*)(pParams + 0x70);
            PWCHAR cmdBuf = *(PWCHAR*)(pParams + 0x78);
            if (cmdBuf && cmdLen > 0) {
                USHORT wchars = cmdLen / sizeof(WCHAR);
                ULONG cap = (ULONG)sizeof(logBuf->Entries[index].DataPayload) - 1;
                if (wchars > cap) wchars = (USHORT)cap;
                for (USHORT i = 0; i < wchars; i++) {
                    WCHAR w = cmdBuf[i];
                    UCHAR c;
                    if (w < 0x20 || w >= 0x7F) c = (w == 0x09) ? ' ' : '.';
                    else c = (UCHAR)w;
                    logBuf->Entries[index].DataPayload[i] = c;
                }
                logBuf->Entries[index].DataPayload[wchars] = 0;
            }
            // ImagePathName at +0x60 → stamp into WrittenData (we already use
            // DataPayload for the command line). USHORT len @ +0x60, PWCHAR
            // buffer @ +0x68. If ImagePathName fits, surface it for clarity.
            USHORT imgLen = *(USHORT*)(pParams + 0x60);
            PWCHAR imgBuf = *(PWCHAR*)(pParams + 0x68);
            if (imgBuf && imgLen > 0) {
                USHORT wchars = imgLen / sizeof(WCHAR);
                ULONG cap = MAX_WRITTEN_DATA - 1;
                if (wchars > cap) wchars = (USHORT)cap;
                for (USHORT i = 0; i < wchars; i++) {
                    WCHAR w = imgBuf[i];
                    UCHAR c;
                    if (w < 0x20 || w >= 0x7F) c = '.';
                    else c = (UCHAR)w;
                    logBuf->Entries[index].WrittenData[i] = c;
                }
                logBuf->Entries[index].WrittenData[wchars] = 0;
                logBuf->Entries[index].WrittenDataLen = (USHORT)(wchars + 1);
            }
        } __except(EXCEPTION_EXECUTE_HANDLER) {}
    }
    LOG_EVENT_END(g_SSN_NtCreateUserProcess)
    return status;
}

// NTSTATUS NtAddAtom(PWSTR, ULONG, PRTL_ATOM)
NTSTATUS HookedNtAddAtom(PWSTR AtomName, ULONG AtomNameLength, PRTL_ATOM Atom) {
    NTSTATUS status = ((NtAddAtom_t)g_OrigAddr_NtAddAtom)(AtomName, AtomNameLength, Atom);
    LOG_EVENT_START
    logBuf->Entries[index].Param1 = (ULONG64)AtomName;
    logBuf->Entries[index].Param2 = (ULONG64)AtomNameLength;
    if (NT_SUCCESS(status) && Atom) {
        __try { logBuf->Entries[index].Param3 = (ULONG64)*Atom; } __except(1){}
    }
    // Capture atom name bytes into WrittenData and ASCII name into DataPayload
    if (AtomName && AtomNameLength > 0) {
        __try {
            ULONG byteLen = AtomNameLength;
            if (byteLen > MAX_WRITTEN_DATA) byteLen = MAX_WRITTEN_DATA;
            RtlCopyMemory(logBuf->Entries[index].WrittenData, AtomName, byteLen);
            logBuf->Entries[index].WrittenDataLen = (USHORT)byteLen;
            ULONG charCount = (AtomNameLength / sizeof(WCHAR));
            if (charCount > MAX_PAYLOAD - 1) charCount = MAX_PAYLOAD - 1;
            for (ULONG i = 0; i < charCount; i++)
                logBuf->Entries[index].DataPayload[i] = (UCHAR)AtomName[i];
            logBuf->Entries[index].DataPayload[charCount] = '\0';
        } __except(EXCEPTION_EXECUTE_HANDLER) {}
    }
    LOG_EVENT_END(g_SSN_NtAddAtom)
    return status;
}

// NTSTATUS NtQueryInformationAtom(RTL_ATOM, ULONG, PVOID, ULONG, PULONG)
NTSTATUS HookedNtQueryInfoAtom(RTL_ATOM Atom, ULONG AtomInfoClass, PVOID AtomInfo, ULONG AtomInfoLength, PULONG ReturnLength) {
    NTSTATUS status = ((NtQueryInformationAtom_t)g_OrigAddr_NtQueryInfoAtom)(Atom, AtomInfoClass, AtomInfo, AtomInfoLength, ReturnLength);
    LOG_EVENT_START
    logBuf->Entries[index].Param1 = (ULONG64)Atom;
    logBuf->Entries[index].Param2 = (ULONG64)AtomInfoClass;
    logBuf->Entries[index].Param3 = (ULONG64)AtomInfoLength;
    if (ReturnLength) { __try { logBuf->Entries[index].Returns.ReturnLength = (ULONG64)*ReturnLength; } __except(1){} }
    // Capture returned atom info buffer
    if (NT_SUCCESS(status) && AtomInfo && AtomInfoLength > 0) {
        __try {
            ULONG copyLen = AtomInfoLength;
            if (copyLen > MAX_WRITTEN_DATA) copyLen = MAX_WRITTEN_DATA;
            RtlCopyMemory(logBuf->Entries[index].WrittenData, AtomInfo, copyLen);
            logBuf->Entries[index].WrittenDataLen = (USHORT)copyLen;
        } __except(EXCEPTION_EXECUTE_HANDLER) {}
    }
    LOG_EVENT_END(g_SSN_NtQueryInfoAtom)
    return status;
}

// NTSTATUS NtOpenThread(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PCLIENT_ID)
NTSTATUS HookedNtOpenThread(PHANDLE ThreadHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes, PCLIENT_ID ClientId) {
    NTSTATUS status = ((NtOpenThread_t)g_OrigAddr_NtOpenThread)(ThreadHandle, DesiredAccess, ObjectAttributes, ClientId);
    LOG_EVENT_START
    logBuf->Entries[index].Param2 = (ULONG64)DesiredAccess;
    logBuf->Entries[index].Param3 = (ULONG64)ObjectAttributes;
    logBuf->Entries[index].Param4 = (ULONG64)ClientId;
    if (ClientId) {
        __try {
            logBuf->Entries[index].Param5 = (ULONG64)ClientId->UniqueProcess;
            logBuf->Entries[index].Param6 = (ULONG64)ClientId->UniqueThread;
        } __except(1){}
    }
    if (NT_SUCCESS(status) && ThreadHandle) {
        __try {
            HANDLE outH = *ThreadHandle;
            logBuf->Entries[index].Param1 = (ULONG64)outH;
            logBuf->Entries[index].Returns.TargetHandle = (ULONG64)outH;
        } __except(1){}
    }
    if (ObjectAttributes) CopyStringSafe(logBuf->Entries[index].DataPayload, ObjectAttributes->ObjectName);
    LOG_EVENT_END(g_SSN_NtOpenThread)
    return status;
}

// -------------------------------------------------------------------
// Token / privilege manipulation
// -------------------------------------------------------------------

// NTSTATUS NtAdjustPrivilegesToken(HANDLE, BOOLEAN, PTOKEN_PRIVILEGES, ULONG, PTOKEN_PRIVILEGES, PULONG)
NTSTATUS HookedNtAdjustPrivToken(HANDLE TokenHandle, BOOLEAN DisableAllPrivileges,
                                 PVOID NewState, ULONG BufferLength,
                                 PVOID PreviousState, PULONG ReturnLength) {
    NTSTATUS status = ((NtAdjustPrivilegesToken_t)g_OrigAddr_NtAdjustPrivToken)(
        TokenHandle, DisableAllPrivileges, NewState, BufferLength, PreviousState, ReturnLength);
    LOG_EVENT_START
    logBuf->Entries[index].Param1 = (ULONG64)TokenHandle;
    logBuf->Entries[index].Param2 = (ULONG64)DisableAllPrivileges;
    logBuf->Entries[index].Param3 = (ULONG64)NewState;
    logBuf->Entries[index].Param4 = (ULONG64)BufferLength;
    if (ReturnLength) { __try { logBuf->Entries[index].Returns.ReturnLength = (ULONG64)*ReturnLength; } __except(1){} }
    LOG_EVENT_END(g_SSN_NtAdjustPrivToken)
    return status;
}

// NTSTATUS NtImpersonateAnonymousToken(HANDLE ThreadHandle)
NTSTATUS HookedNtImpersonateAnonToken(HANDLE ThreadHandle) {
    NTSTATUS status = ((NtImpersonateAnonymousToken_t)g_OrigAddr_NtImpersonateAnonToken)(ThreadHandle);
    LOG_EVENT_START
    logBuf->Entries[index].Param1 = (ULONG64)ThreadHandle;
    STAMP_THREAD_TARGET(ThreadHandle)
    LOG_EVENT_END(g_SSN_NtImpersonateAnonToken)
    return status;
}

// NTSTATUS NtFilterToken(HANDLE, ULONG Flags, PTOKEN_GROUPS, PTOKEN_PRIVILEGES, PTOKEN_GROUPS, PHANDLE)
NTSTATUS HookedNtFilterToken(HANDLE ExistingTokenHandle, ULONG Flags,
                             PVOID SidsToDisable, PVOID PrivilegesToDelete,
                             PVOID RestrictedSids, PHANDLE NewTokenHandle) {
    NTSTATUS status = ((NtFilterToken_t)g_OrigAddr_NtFilterToken)(
        ExistingTokenHandle, Flags, SidsToDisable, PrivilegesToDelete, RestrictedSids, NewTokenHandle);
    LOG_EVENT_START
    logBuf->Entries[index].Param1 = (ULONG64)ExistingTokenHandle;
    logBuf->Entries[index].Param2 = (ULONG64)Flags;
    logBuf->Entries[index].Param3 = (ULONG64)SidsToDisable;
    logBuf->Entries[index].Param4 = (ULONG64)PrivilegesToDelete;
    logBuf->Entries[index].Param5 = (ULONG64)RestrictedSids;
    if (NT_SUCCESS(status) && NewTokenHandle) {
        __try {
            HANDLE outH = *NewTokenHandle;
            logBuf->Entries[index].Param6 = (ULONG64)outH;
            logBuf->Entries[index].Returns.TokenHandle = (ULONG64)outH;
        } __except(1){}
    }
    LOG_EVENT_END(g_SSN_NtFilterToken)
    return status;
}

// NTSTATUS NtSetInformationToken(HANDLE, TOKEN_INFORMATION_CLASS, PVOID, ULONG)
NTSTATUS HookedNtSetInfoToken(HANDLE TokenHandle, ULONG TokenInformationClass,
                              PVOID TokenInformation, ULONG TokenInformationLength) {
    NTSTATUS status = ((NtSetInformationToken_t)g_OrigAddr_NtSetInfoToken)(
        TokenHandle, TokenInformationClass, TokenInformation, TokenInformationLength);
    LOG_EVENT_START
    logBuf->Entries[index].Param1 = (ULONG64)TokenHandle;
    logBuf->Entries[index].Param2 = (ULONG64)TokenInformationClass;
    logBuf->Entries[index].Param3 = (ULONG64)TokenInformation;
    logBuf->Entries[index].Param4 = (ULONG64)TokenInformationLength;
    LOG_EVENT_END(g_SSN_NtSetInfoToken)
    return status;
}

// -------------------------------------------------------------------
// ALPC / legacy LPC / named pipe — C2 channel telemetry
// -------------------------------------------------------------------

// NTSTATUS NtAlpcConnectPort(PHANDLE, PUNICODE_STRING PortName, ...)
NTSTATUS HookedNtAlpcConnect(PHANDLE PortHandle, PUNICODE_STRING PortName,
                             POBJECT_ATTRIBUTES ObjectAttributes, PVOID PortAttributes,
                             ULONG Flags, PVOID RequiredServerSid, PVOID ConnectionMessage,
                             PSIZE_T BufferLength, PVOID OutMessageAttributes,
                             PVOID InMessageAttributes, PLARGE_INTEGER Timeout) {
    NTSTATUS status = ((NtAlpcConnectPort_t)g_OrigAddr_NtAlpcConnect)(
        PortHandle, PortName, ObjectAttributes, PortAttributes, Flags,
        RequiredServerSid, ConnectionMessage, BufferLength, OutMessageAttributes,
        InMessageAttributes, Timeout);
    LOG_EVENT_START
    logBuf->Entries[index].Param2 = (ULONG64)Flags;
    if (NT_SUCCESS(status) && PortHandle) {
        __try {
            HANDLE outH = *PortHandle;
            logBuf->Entries[index].Param1 = (ULONG64)outH;
            logBuf->Entries[index].Returns.TargetHandle = (ULONG64)outH;
        } __except(1){}
    }
    if (PortName) CopyStringSafe(logBuf->Entries[index].DataPayload, PortName);
    LOG_EVENT_END(g_SSN_NtAlpcConnect)
    return status;
}

// NTSTATUS NtSecureConnectPort(PHANDLE, PUNICODE_STRING PortName, ...)
NTSTATUS HookedNtSecureConnect(PHANDLE PortHandle, PUNICODE_STRING PortName,
                               PVOID SecurityQos, PVOID ClientView, PVOID ServerSid,
                               PVOID ServerView, PULONG MaxMessageLength,
                               PVOID ConnectionInformation, PULONG ConnectionInformationLength) {
    NTSTATUS status = ((NtSecureConnectPort_t)g_OrigAddr_NtSecureConnect)(
        PortHandle, PortName, SecurityQos, ClientView, ServerSid, ServerView,
        MaxMessageLength, ConnectionInformation, ConnectionInformationLength);
    LOG_EVENT_START
    if (NT_SUCCESS(status) && PortHandle) {
        __try {
            HANDLE outH = *PortHandle;
            logBuf->Entries[index].Param1 = (ULONG64)outH;
            logBuf->Entries[index].Returns.TargetHandle = (ULONG64)outH;
        } __except(1){}
    }
    if (PortName) CopyStringSafe(logBuf->Entries[index].DataPayload, PortName);
    LOG_EVENT_END(g_SSN_NtSecureConnect)
    return status;
}

// NTSTATUS NtAlpcSendWaitReceivePort(HANDLE, ULONG Flags, PPORT_MESSAGE, ...)
// Very high volume — only log when caller is a tracked PID.
NTSTATUS HookedNtAlpcSendRecv(HANDLE PortHandle, ULONG Flags, PVOID SendMessage,
                              PVOID SendMessageAttributes, PVOID ReceiveMessage,
                              PSIZE_T ReceiveBufferLength, PVOID ReceiveMessageAttributes,
                              PLARGE_INTEGER Timeout) {
    NTSTATUS status = ((NtAlpcSendWaitReceivePort_t)g_OrigAddr_NtAlpcSendRecv)(
        PortHandle, Flags, SendMessage, SendMessageAttributes, ReceiveMessage,
        ReceiveBufferLength, ReceiveMessageAttributes, Timeout);
    if (!IsTrackedPid((ULONG)(ULONG_PTR)PsGetCurrentProcessId())) return status;
    LOG_EVENT_START
    logBuf->Entries[index].Param1 = (ULONG64)PortHandle;
    logBuf->Entries[index].Param2 = (ULONG64)Flags;
    LOG_EVENT_END(g_SSN_NtAlpcSendRecv)
    return status;
}

// NTSTATUS NtCreateNamedPipeFile(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES,
//                                PIO_STATUS_BLOCK, ULONG ShareAccess,
//                                ULONG CreateDisposition, ULONG CreateOptions, ...)
NTSTATUS HookedNtCreateNamedPipe(PHANDLE FileHandle, ULONG DesiredAccess,
                                 POBJECT_ATTRIBUTES ObjectAttributes,
                                 PIO_STATUS_BLOCK IoStatusBlock,
                                 ULONG ShareAccess, ULONG CreateDisposition,
                                 ULONG CreateOptions, ULONG NamedPipeType,
                                 ULONG ReadMode, ULONG CompletionMode,
                                 ULONG MaximumInstances, ULONG InboundQuota,
                                 ULONG OutboundQuota, PLARGE_INTEGER DefaultTimeout) {
    NTSTATUS status = ((NtCreateNamedPipeFile_t)g_OrigAddr_NtCreateNamedPipe)(
        FileHandle, DesiredAccess, ObjectAttributes, IoStatusBlock,
        ShareAccess, CreateDisposition, CreateOptions, NamedPipeType,
        ReadMode, CompletionMode, MaximumInstances, InboundQuota, OutboundQuota, DefaultTimeout);
    LOG_EVENT_START
    logBuf->Entries[index].Param2 = (ULONG64)DesiredAccess;
    logBuf->Entries[index].Param3 = (ULONG64)ShareAccess;
    logBuf->Entries[index].Param4 = (ULONG64)CreateDisposition;
    logBuf->Entries[index].Param5 = (ULONG64)CreateOptions;
    logBuf->Entries[index].Param6 = (ULONG64)NamedPipeType;
    logBuf->Entries[index].Param7 = (ULONG64)MaximumInstances;
    if (NT_SUCCESS(status) && FileHandle) {
        __try {
            HANDLE outH = *FileHandle;
            logBuf->Entries[index].Param1 = (ULONG64)outH;
            logBuf->Entries[index].Returns.TargetHandle = (ULONG64)outH;
        } __except(1){}
    }
    if (ObjectAttributes) CopyStringSafe(logBuf->Entries[index].DataPayload, ObjectAttributes->ObjectName);
    LOG_EVENT_END(g_SSN_NtCreateNamedPipe)
    return status;
}

// NTSTATUS NtCreateWaitablePort(PHANDLE, POBJECT_ATTRIBUTES, ULONG, ULONG, ULONG)
NTSTATUS HookedNtCreateWaitPort(PHANDLE PortHandle, POBJECT_ATTRIBUTES ObjectAttributes,
                                ULONG MaxConnectionInfoLength, ULONG MaxMessageLength,
                                ULONG MaxPoolUsage) {
    NTSTATUS status = ((NtCreateWaitablePort_t)g_OrigAddr_NtCreateWaitPort)(
        PortHandle, ObjectAttributes, MaxConnectionInfoLength, MaxMessageLength, MaxPoolUsage);
    LOG_EVENT_START
    logBuf->Entries[index].Param2 = (ULONG64)MaxConnectionInfoLength;
    logBuf->Entries[index].Param3 = (ULONG64)MaxMessageLength;
    logBuf->Entries[index].Param4 = (ULONG64)MaxPoolUsage;
    if (NT_SUCCESS(status) && PortHandle) {
        __try {
            HANDLE outH = *PortHandle;
            logBuf->Entries[index].Param1 = (ULONG64)outH;
            logBuf->Entries[index].Returns.TargetHandle = (ULONG64)outH;
        } __except(1){}
    }
    if (ObjectAttributes) CopyStringSafe(logBuf->Entries[index].DataPayload, ObjectAttributes->ObjectName);
    LOG_EVENT_END(g_SSN_NtCreateWaitPort)
    return status;
}

// NTSTATUS NtReplyWaitReceivePort(HANDLE, PVOID*, PVOID, PVOID)
// Server-side LPC receive — also high volume; tracked-PID gate.
NTSTATUS HookedNtReplyWaitRecvPort(HANDLE PortHandle, PVOID *PortContext,
                                   PVOID ReplyMessage, PVOID ReceiveMessage) {
    NTSTATUS status = ((NtReplyWaitReceivePort_t)g_OrigAddr_NtReplyWaitRecvPort)(
        PortHandle, PortContext, ReplyMessage, ReceiveMessage);
    if (!IsTrackedPid((ULONG)(ULONG_PTR)PsGetCurrentProcessId())) return status;
    LOG_EVENT_START
    logBuf->Entries[index].Param1 = (ULONG64)PortHandle;
    LOG_EVENT_END(g_SSN_NtReplyWaitRecvPort)
    return status;
}

// -------------------------------------------------------------------
// System / debug / hard error / symlink / job / transaction
// -------------------------------------------------------------------

// NTSTATUS NtSetSystemInformation(ULONG SystemInformationClass, PVOID, ULONG)
// Class 26 = SystemLoadGdiDriverInformation (classic ring-0 entry primitive).
NTSTATUS HookedNtSetSysInfo(ULONG SystemInformationClass, PVOID SystemInformation,
                            ULONG SystemInformationLength) {
    NTSTATUS status = ((NtSetSystemInformation_t)g_OrigAddr_NtSetSysInfo)(
        SystemInformationClass, SystemInformation, SystemInformationLength);
    LOG_EVENT_START
    logBuf->Entries[index].Param1 = (ULONG64)SystemInformationClass;
    logBuf->Entries[index].Param2 = (ULONG64)SystemInformation;
    logBuf->Entries[index].Param3 = (ULONG64)SystemInformationLength;
    logBuf->Entries[index].Returns.SystemInformationClass = (ULONG64)SystemInformationClass;
    LOG_EVENT_END(g_SSN_NtSetSysInfo)
    return status;
}

// NTSTATUS NtSystemDebugControl(ULONG Command, PVOID, ULONG, PVOID, ULONG, PULONG)
NTSTATUS HookedNtSysDebugCtl(ULONG Command, PVOID InputBuffer, ULONG InputBufferLength,
                             PVOID OutputBuffer, ULONG OutputBufferLength, PULONG ReturnLength) {
    NTSTATUS status = ((NtSystemDebugControl_t)g_OrigAddr_NtSysDebugCtl)(
        Command, InputBuffer, InputBufferLength, OutputBuffer, OutputBufferLength, ReturnLength);
    LOG_EVENT_START
    logBuf->Entries[index].Param1 = (ULONG64)Command;
    logBuf->Entries[index].Param2 = (ULONG64)InputBufferLength;
    logBuf->Entries[index].Param3 = (ULONG64)OutputBufferLength;
    if (ReturnLength) { __try { logBuf->Entries[index].Returns.ReturnLength = (ULONG64)*ReturnLength; } __except(1){} }
    LOG_EVENT_END(g_SSN_NtSysDebugCtl)
    return status;
}

// NTSTATUS NtRaiseHardError(NTSTATUS, ULONG NumberOfParameters, ULONG, PULONG_PTR, ULONG Response, PULONG)
NTSTATUS HookedNtRaiseHardErr(NTSTATUS ErrorStatus, ULONG NumberOfParameters,
                              ULONG UnicodeStringParameterMask, PULONG_PTR Parameters,
                              ULONG ValidResponseOptions, PULONG Response) {
    NTSTATUS status = ((NtRaiseHardError_t)g_OrigAddr_NtRaiseHardErr)(
        ErrorStatus, NumberOfParameters, UnicodeStringParameterMask, Parameters,
        ValidResponseOptions, Response);
    LOG_EVENT_START
    logBuf->Entries[index].Param1 = (ULONG64)ErrorStatus;
    logBuf->Entries[index].Param2 = (ULONG64)NumberOfParameters;
    logBuf->Entries[index].Param3 = (ULONG64)UnicodeStringParameterMask;
    logBuf->Entries[index].Param4 = (ULONG64)ValidResponseOptions;
    if (Response) { __try { logBuf->Entries[index].Param5 = (ULONG64)*Response; } __except(1){} }
    LOG_EVENT_END(g_SSN_NtRaiseHardErr)
    return status;
}

// NTSTATUS NtCreateSymbolicLinkObject(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PUNICODE_STRING LinkTarget)
NTSTATUS HookedNtCreateSymLink(PHANDLE LinkHandle, ACCESS_MASK DesiredAccess,
                               POBJECT_ATTRIBUTES ObjectAttributes, PUNICODE_STRING LinkTarget) {
    NTSTATUS status = ((NtCreateSymbolicLinkObject_t)g_OrigAddr_NtCreateSymLink)(
        LinkHandle, DesiredAccess, ObjectAttributes, LinkTarget);
    LOG_EVENT_START
    logBuf->Entries[index].Param2 = (ULONG64)DesiredAccess;
    if (NT_SUCCESS(status) && LinkHandle) {
        __try {
            HANDLE outH = *LinkHandle;
            logBuf->Entries[index].Param1 = (ULONG64)outH;
            logBuf->Entries[index].Returns.TargetHandle = (ULONG64)outH;
        } __except(1){}
    }
    // ObjectName -> DataPayload; LinkTarget -> WrittenData
    if (ObjectAttributes) CopyStringSafe(logBuf->Entries[index].DataPayload, ObjectAttributes->ObjectName);
    if (LinkTarget && LinkTarget->Buffer) {
        __try {
            ULONG wchars = LinkTarget->Length / sizeof(WCHAR);
            ULONG cap = MAX_WRITTEN_DATA - 1;
            if (wchars > cap) wchars = cap;
            for (ULONG i = 0; i < wchars; i++) {
                WCHAR w = LinkTarget->Buffer[i];
                logBuf->Entries[index].WrittenData[i] = (w < 0x20 || w >= 0x7F) ? '.' : (UCHAR)w;
            }
            logBuf->Entries[index].WrittenData[wchars] = 0;
            logBuf->Entries[index].WrittenDataLen = (USHORT)(wchars + 1);
        } __except(EXCEPTION_EXECUTE_HANDLER) {}
    }
    LOG_EVENT_END(g_SSN_NtCreateSymLink)
    return status;
}

// NTSTATUS NtAssignProcessToJobObject(HANDLE JobHandle, HANDLE ProcessHandle)
NTSTATUS HookedNtAssignJob(HANDLE JobHandle, HANDLE ProcessHandle) {
    NTSTATUS status = ((NtAssignProcessToJobObject_t)g_OrigAddr_NtAssignJob)(JobHandle, ProcessHandle);
    LOG_EVENT_START
    logBuf->Entries[index].Param1 = (ULONG64)JobHandle;
    logBuf->Entries[index].Param2 = (ULONG64)ProcessHandle;
    STAMP_PROC_TARGET(ProcessHandle)
    LOG_EVENT_END(g_SSN_NtAssignJob)
    return status;
}

// NTSTATUS NtCreateTransaction(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, GUID*, HANDLE, ULONG,
//                              ULONG, ULONG, PLARGE_INTEGER, PUNICODE_STRING Description)
// TxF process-hollowing primitive — Description string captured into payload.
NTSTATUS HookedNtCreateTxn(PHANDLE TransactionHandle, ACCESS_MASK DesiredAccess,
                           POBJECT_ATTRIBUTES ObjectAttributes, PVOID Uow,
                           HANDLE TmHandle, ULONG CreateOptions, ULONG IsolationLevel,
                           ULONG IsolationFlags, PLARGE_INTEGER Timeout,
                           PUNICODE_STRING Description) {
    NTSTATUS status = ((NtCreateTransaction_t)g_OrigAddr_NtCreateTxn)(
        TransactionHandle, DesiredAccess, ObjectAttributes, Uow, TmHandle,
        CreateOptions, IsolationLevel, IsolationFlags, Timeout, Description);
    LOG_EVENT_START
    logBuf->Entries[index].Param2 = (ULONG64)DesiredAccess;
    logBuf->Entries[index].Param3 = (ULONG64)TmHandle;
    logBuf->Entries[index].Param4 = (ULONG64)CreateOptions;
    logBuf->Entries[index].Param5 = (ULONG64)IsolationLevel;
    logBuf->Entries[index].Param6 = (ULONG64)IsolationFlags;
    if (NT_SUCCESS(status) && TransactionHandle) {
        __try {
            HANDLE outH = *TransactionHandle;
            logBuf->Entries[index].Param1 = (ULONG64)outH;
            logBuf->Entries[index].Returns.TargetHandle = (ULONG64)outH;
        } __except(1){}
    }
    if (Description) CopyStringSafe(logBuf->Entries[index].DataPayload, Description);
    else if (ObjectAttributes) CopyStringSafe(logBuf->Entries[index].DataPayload, ObjectAttributes->ObjectName);
    LOG_EVENT_END(g_SSN_NtCreateTxn)
    return status;
}

// ===================================================================
// Win32k SSDT Hooks (Shadow Table for GUI Injection Detection)
// ===================================================================

// Find the Win32k SSDT by scanning KeAddSystemServiceTable for the shadow
// descriptor array. Validation: candidate[0] must match the NT descriptor
// we already located (same ServiceTableBase, same NumberOfServices) AND
// candidate[1] must look SSDT-shaped — both checks together eliminate the
// false-positive arbitrary-kernel-pointer matches that the heuristic disasm
// scan could otherwise produce.
PSYSTEM_SERVICE_TABLE LocateWin32kSSDT() {
    if (!g_SSDT) return NULL;
    UNICODE_STRING name;
    RtlInitUnicodeString(&name, L"KeAddSystemServiceTable");
    PUCHAR pFunc = (PUCHAR)MmGetSystemRoutineAddress(&name);
    if (!pFunc) return NULL;

    PSYSTEM_SERVICE_TABLE shadowBase = NULL;
    __try {
        for (ULONG i = 0; i < 256; i++) {
            if (pFunc[i+1] == 0x8D && (pFunc[i] == 0x48 || pFunc[i] == 0x4C)) {
                hde64s hs;
                ULONG len = hde64_disasm(pFunc + i, &hs);
                if (hs.flags & F_ERROR) { i++; continue; }
                LONG offset = *(PLONG)(pFunc + i + 3);
                PSYSTEM_SERVICE_TABLE candidate = (PSYSTEM_SERVICE_TABLE)(pFunc + i + 7 + offset);
                if ((ULONG64)candidate > 0xFFFFF80000000000) {
                    // __try alone won't catch invalid *kernel* dereferences —
                    // those bugcheck (0x50). Verify the candidate's pages are
                    // actually resident before touching them.
                    PUCHAR pc = (PUCHAR)candidate;
                    if (!MmIsAddressValid(pc) ||
                        !MmIsAddressValid(pc + sizeof(SYSTEM_SERVICE_TABLE) - 1) ||
                        !MmIsAddressValid(pc + 2*sizeof(SYSTEM_SERVICE_TABLE) - 1)) {
                        i += (len ? len - 1 : 0);
                        continue;
                    }
                    __try {
                        PSYSTEM_SERVICE_TABLE ntDesc     = &candidate[0];
                        PSYSTEM_SERVICE_TABLE win32kDesc = &candidate[1];
                        BOOLEAN ntMatches =
                            ntDesc->ServiceTableBase  == g_SSDT->ServiceTableBase &&
                            ntDesc->NumberOfServices == g_SSDT->NumberOfServices;
                        BOOLEAN win32kPlausible =
                            win32kDesc->NumberOfServices > 0 &&
                            win32kDesc->NumberOfServices < 4000 &&
                            (ULONG64)win32kDesc->ServiceTableBase > 0xFFFFF80000000000;
                        if (ntMatches && win32kPlausible) {
                            shadowBase = candidate;
                            break;
                        }
                    } __except(EXCEPTION_EXECUTE_HANDLER) {}
                }
                i += (len ? len - 1 : 0);
            }
        }
    } __except(EXCEPTION_EXECUTE_HANDLER) {}

    if (!shadowBase) return NULL;
    return &shadowBase[1]; // Index 1 = Win32k descriptor
}

// Extract a Win32k SSN by reading the syscall stub from a user-mode DLL.
// Pattern: 4C 8B D1 B8 <SSN> (mov r10, rcx; mov eax, SSN)
static ULONG ExtractSSNFromStub(PUCHAR funcAddr) {
    __try {
        hde64s hs; ULONG offset = 0;
        while (offset < 32) {
            ULONG len = hde64_disasm(funcAddr + offset, &hs);
            if (hs.flags & F_ERROR) break;
            if (funcAddr[offset] == 0xB8) return (ULONG)hs.imm.imm32;
            offset += len;
        }
    } __except(EXCEPTION_EXECUTE_HANDLER) {}
    return 0;
}

// Find a DLL's export address by walking the PE export table from kernel mode.
static PVOID FindExportInModule(PVOID moduleBase, const CHAR* funcName) {
    __try {
        PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)moduleBase;
        if (dos->e_magic != IMAGE_DOS_SIGNATURE) return NULL;
        PIMAGE_NT_HEADERS64 nt = (PIMAGE_NT_HEADERS64)((PUCHAR)moduleBase + dos->e_lfanew);
        if (nt->Signature != IMAGE_NT_SIGNATURE) return NULL;
        PIMAGE_DATA_DIRECTORY exportDir = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
        if (exportDir->VirtualAddress == 0) return NULL;
        PIMAGE_EXPORT_DIRECTORY exports = (PIMAGE_EXPORT_DIRECTORY)((PUCHAR)moduleBase + exportDir->VirtualAddress);
        ULONG* nameRVAs  = (ULONG*)((PUCHAR)moduleBase + exports->AddressOfNames);
        USHORT* ordinals = (USHORT*)((PUCHAR)moduleBase + exports->AddressOfNameOrdinals);
        ULONG* funcRVAs  = (ULONG*)((PUCHAR)moduleBase + exports->AddressOfFunctions);
        ULONG nameLen = (ULONG)strlen(funcName);
        for (ULONG i = 0; i < exports->NumberOfNames; i++) {
            const CHAR* name = (const CHAR*)((PUCHAR)moduleBase + nameRVAs[i]);
            if (strncmp(name, funcName, nameLen) == 0 && name[nameLen] == '\0') {
                ULONG rva = funcRVAs[ordinals[i]];
                return (PUCHAR)moduleBase + rva;
            }
        }
    } __except(EXCEPTION_EXECUTE_HANDLER) {}
    return NULL;
}

// Resolve Win32k SSNs by attaching to a GUI process and reading win32u.dll.
typedef struct _WIN32K_SSN_RESOLVE {
    const CHAR* FuncName;   // "NtUserSetWindowLongPtr" etc.
    PULONG      OutSSN;     // output: resolved SSN
} WIN32K_SSN_RESOLVE;

static BOOLEAN ResolveWin32kSSNs(PSYSTEM_SERVICE_TABLE win32kSSDT) {
    if (!g_PsGetNextProcess || !g_PsGetProcessWin32Process) return FALSE;
    // Find a GUI process (has Win32k process info)
    PEPROCESS guiProcess = NULL;
    PEPROCESS proc = NULL;
    while ((proc = g_PsGetNextProcess(proc)) != NULL) {
        if (g_PsGetProcessWin32Process(proc) != NULL) {
            guiProcess = proc;
            break;
        }
    }
    if (!guiProcess) return FALSE;

    BOOLEAN result = FALSE;
    KAPC_STATE apcState;
    KeStackAttachProcess(guiProcess, &apcState);
    __try {
        // Walk PEB to find win32u.dll (same offset-based pattern as ResolveNtdllRange)
        PVOID peb = PsGetProcessPeb(guiProcess);
        if (!peb) goto win32k_detach;
        PVOID ldr = *(PVOID*)((PUCHAR)peb + PEB_LDR_OFFSET);
        if (!ldr) goto win32k_detach;
        PLIST_ENTRY head = (PLIST_ENTRY)((PUCHAR)ldr + LDR_INMEMORDER_OFFSET);
        PLIST_ENTRY curr = head->Flink;
        PVOID win32uBase = NULL;
        while (curr != head) {
            PUCHAR mod = (PUCHAR)curr - LDR_INMEMORDER_FIELD_OFFSET;
            PVOID dllBase = *(PVOID*)(mod + LDR_MOD_DLLBASE_OFFSET);
            UNICODE_STRING baseName = *(PUNICODE_STRING)(mod + LDR_MOD_BASEDLLNAME_OFFSET);
            if (baseName.Buffer && baseName.Length > 0) {
                UNICODE_STRING target;
                RtlInitUnicodeString(&target, L"win32u.dll");
                if (RtlEqualUnicodeString(&baseName, &target, TRUE)) {
                    win32uBase = dllBase;
                    break;
                }
            }
            curr = curr->Flink;
        }
        if (win32uBase) {
            WIN32K_SSN_RESOLVE resolves[] = {
                { "NtUserSetWindowLongPtr", &g_SSN_NtUserSetWindowLongPtr },
                { "NtUserSetProp",          &g_SSN_NtUserSetProp },
                { "NtUserSendMessage",      &g_SSN_NtUserSendMessage },
                { "NtUserPostMessage",      &g_SSN_NtUserPostMessage },
                { "NtUserMessageCall",     &g_SSN_NtUserMessageCall },
            };
            ULONG resolved = 0;
            for (ULONG i = 0; i < sizeof(resolves)/sizeof(resolves[0]); i++) {
                PUCHAR funcAddr = (PUCHAR)FindExportInModule(win32uBase, resolves[i].FuncName);
                if (funcAddr) {
                    ULONG ssn = ExtractSSNFromStub(funcAddr);
                    if (ssn > 0 && ssn < win32kSSDT->NumberOfServices) {
                        *resolves[i].OutSSN = ssn;
                        resolved++;
                    }
                }
            }
            if (resolved > 0) result = TRUE;
        }
    } __except(EXCEPTION_EXECUTE_HANDLER) {}
win32k_detach:
    KeUnstackDetachProcess(&apcState);
    if (guiProcess) ObDereferenceObject(guiProcess);
    return result;
}

// Install/Remove hooks on the Win32k SSDT. Delegates to the shared encoder,
// which derives a near-target trampoline cave from an existing handler in
// win32k.sys instead of the (potentially far) ntoskrnl code cave.
static NTSTATUS InstallWin32kSSDTHook(ULONG SSN, PVOID HookRoutine, PLONG OutOrigEnt, PVOID* OutOrigAddr, PVOID* OutCaveAddr) {
    return InstallSSDTHookEx(g_Win32kSSDT, SSN, HookRoutine, OutOrigEnt, OutOrigAddr, OutCaveAddr);
}

static VOID RemoveWin32kSSDTHook(ULONG SSN, LONG OriginalEntry, PVOID CodeCaveAddress) {
    UNREFERENCED_PARAMETER(CodeCaveAddress);
    if (!g_Win32kSSDT || OriginalEntry == 0) return;
    KIRQL irql = DisableWP();
    InterlockedExchange(&g_Win32kSSDT->ServiceTableBase[SSN], OriginalEntry);
    EnableWP(irql);
    // See RemoveSSDTHook: never scribble the cave at unload.  Same 0xCE risk.
}

// Forward declarations for Win32k hook functions (defined after InstallWin32kHooks)
LONG_PTR HookedNtUserSetWindowLongPtr(HWND hWnd, int nIndex, LONG_PTR dwNewLong);
BOOL HookedNtUserSetProp(HWND hWnd, ATOM atomOrName, HANDLE hData);
LRESULT HookedNtUserSendMessage(HWND hWnd, UINT Msg, WPARAM wParam, LPARAM lParam);
BOOL HookedNtUserPostMessage(HWND hWnd, UINT Msg, WPARAM wParam, LPARAM lParam);
LRESULT HookedNtUserMessageCall(HWND hWnd, UINT Msg, WPARAM wParam, LPARAM lParam, ULONG_PTR xParam, ULONG_PTR xpParam);

static VOID InstallWin32kHooks() {
    if (!g_Win32kSSDT) return;
    if (g_SSN_NtUserSetWindowLongPtr) InstallWin32kSSDTHook(g_SSN_NtUserSetWindowLongPtr, &HookedNtUserSetWindowLongPtr, &g_OrigEnt_NtUserSetWindowLongPtr, &g_OrigAddr_NtUserSetWindowLongPtr, &g_Cave_NtUserSetWindowLongPtr);
    if (g_SSN_NtUserSetProp)          InstallWin32kSSDTHook(g_SSN_NtUserSetProp,          &HookedNtUserSetProp,          &g_OrigEnt_NtUserSetProp,          &g_OrigAddr_NtUserSetProp,          &g_Cave_NtUserSetProp);
    if (g_SSN_NtUserSendMessage)      InstallWin32kSSDTHook(g_SSN_NtUserSendMessage,      &HookedNtUserSendMessage,      &g_OrigEnt_NtUserSendMessage,      &g_OrigAddr_NtUserSendMessage,      &g_Cave_NtUserSendMessage);
    if (g_SSN_NtUserPostMessage)      InstallWin32kSSDTHook(g_SSN_NtUserPostMessage,      &HookedNtUserPostMessage,      &g_OrigEnt_NtUserPostMessage,      &g_OrigAddr_NtUserPostMessage,      &g_Cave_NtUserPostMessage);
    if (g_SSN_NtUserMessageCall)      InstallWin32kSSDTHook(g_SSN_NtUserMessageCall,      &HookedNtUserMessageCall,      &g_OrigEnt_NtUserMessageCall,      &g_OrigAddr_NtUserMessageCall,      &g_Cave_NtUserMessageCall);
    g_Win32kInitialized = TRUE;
    DbgPrint("[SyscallLogger] Win32k SSDT hooks installed (%lu/%lu resolved).\n",
        (g_SSN_NtUserSetWindowLongPtr?1:0)+(g_SSN_NtUserSetProp?1:0)+(g_SSN_NtUserSendMessage?1:0)+(g_SSN_NtUserPostMessage?1:0)+(g_SSN_NtUserMessageCall?1:0), 5);
}

// --- Win32k Hook Implementations ---

LONG_PTR HookedNtUserSetWindowLongPtr(HWND hWnd, int nIndex, LONG_PTR dwNewLong) {
    LONG_PTR result = ((NtUserSetWindowLongPtr_t)g_OrigAddr_NtUserSetWindowLongPtr)(hWnd, nIndex, dwNewLong);
    if (!g_RingBuffer || !((PSYSCALL_LOG_BUFFER)g_RingBuffer)->CaptureEnabled) return result;
    PSYSCALL_LOG_BUFFER logBuf = (PSYSCALL_LOG_BUFFER)g_RingBuffer;
    __try {
        LONG index = InterlockedIncrement(&logBuf->WriteIndex) - 1;
        index &= (RING_BUFFER_SIZE - 1);
        RtlZeroMemory(&logBuf->Entries[index], sizeof(SYSCALL_LOG_ENTRY));
        KeQueryTickCount(&logBuf->Entries[index].Timestamp);
        logBuf->Entries[index].ProcessId = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
        logBuf->Entries[index].ThreadId = (ULONG)(ULONG_PTR)PsGetCurrentThreadId();
        ResolvePidInfo(logBuf->Entries[index].ProcessId, &logBuf->Entries[index].ParentProcessId, logBuf->Entries[index].ImageName);
        logBuf->Entries[index].Param1 = (ULONG64)hWnd;
        logBuf->Entries[index].Param2 = (ULONG64)(LONG64)nIndex;
        logBuf->Entries[index].Param3 = (ULONG64)dwNewLong;
        // If setting a window procedure (GWLP_WNDPROC = -4), capture code at newLong
        if ((nIndex == (-4)) && dwNewLong) {
            __try {
                RtlCopyMemory(logBuf->Entries[index].WrittenData, (PVOID)dwNewLong, MAX_WRITTEN_DATA);
                logBuf->Entries[index].WrittenDataLen = MAX_WRITTEN_DATA;
            } __except(EXCEPTION_EXECUTE_HANDLER) {}
        }
        logBuf->Entries[index].Returns.ResultStatus = 0;
        { ULONG ssn = 0xA01; if (IsDirectSyscall()) ssn |= SSN_FLAG_DIRECT_SYSCALL; MemoryBarrier(); logBuf->Entries[index].SSN = ssn; }
    } __except(EXCEPTION_EXECUTE_HANDLER) {}
    return result;
}

BOOL HookedNtUserSetProp(HWND hWnd, ATOM atomOrName, HANDLE hData) {
    BOOL result = ((NtUserSetProp_t)g_OrigAddr_NtUserSetProp)(hWnd, atomOrName, hData);
    if (!g_RingBuffer || !((PSYSCALL_LOG_BUFFER)g_RingBuffer)->CaptureEnabled) return result;
    PSYSCALL_LOG_BUFFER logBuf = (PSYSCALL_LOG_BUFFER)g_RingBuffer;
    __try {
        LONG index = InterlockedIncrement(&logBuf->WriteIndex) - 1;
        index &= (RING_BUFFER_SIZE - 1);
        RtlZeroMemory(&logBuf->Entries[index], sizeof(SYSCALL_LOG_ENTRY));
        KeQueryTickCount(&logBuf->Entries[index].Timestamp);
        logBuf->Entries[index].ProcessId = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
        logBuf->Entries[index].ThreadId = (ULONG)(ULONG_PTR)PsGetCurrentThreadId();
        ResolvePidInfo(logBuf->Entries[index].ProcessId, &logBuf->Entries[index].ParentProcessId, logBuf->Entries[index].ImageName);
        logBuf->Entries[index].Param1 = (ULONG64)hWnd;
        logBuf->Entries[index].Param2 = (ULONG64)atomOrName;
        logBuf->Entries[index].Param3 = (ULONG64)hData;
        // If hData looks like a code pointer, capture first bytes for injection detection
        if (hData && (ULONG64)hData > 0x10000) {
            __try {
                RtlCopyMemory(logBuf->Entries[index].WrittenData, (PVOID)hData, MAX_WRITTEN_DATA);
                logBuf->Entries[index].WrittenDataLen = MAX_WRITTEN_DATA;
            } __except(EXCEPTION_EXECUTE_HANDLER) {}
        }
        logBuf->Entries[index].Returns.ResultStatus = 0;
        { ULONG ssn = 0xA02; if (IsDirectSyscall()) ssn |= SSN_FLAG_DIRECT_SYSCALL; MemoryBarrier(); logBuf->Entries[index].SSN = ssn; }
    } __except(EXCEPTION_EXECUTE_HANDLER) {}
    return result;
}

LRESULT HookedNtUserSendMessage(HWND hWnd, UINT Msg, WPARAM wParam, LPARAM lParam) {
    LRESULT result = ((NtUserSendMessage_t)g_OrigAddr_NtUserSendMessage)(hWnd, Msg, wParam, lParam);
    if (!g_RingBuffer || !((PSYSCALL_LOG_BUFFER)g_RingBuffer)->CaptureEnabled) return result;
    PSYSCALL_LOG_BUFFER logBuf = (PSYSCALL_LOG_BUFFER)g_RingBuffer;
    __try {
        LONG index = InterlockedIncrement(&logBuf->WriteIndex) - 1;
        index &= (RING_BUFFER_SIZE - 1);
        RtlZeroMemory(&logBuf->Entries[index], sizeof(SYSCALL_LOG_ENTRY));
        KeQueryTickCount(&logBuf->Entries[index].Timestamp);
        logBuf->Entries[index].ProcessId = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
        logBuf->Entries[index].ThreadId = (ULONG)(ULONG_PTR)PsGetCurrentThreadId();
        ResolvePidInfo(logBuf->Entries[index].ProcessId, &logBuf->Entries[index].ParentProcessId, logBuf->Entries[index].ImageName);
        logBuf->Entries[index].Param1 = (ULONG64)hWnd;
        logBuf->Entries[index].Param2 = (ULONG64)Msg;
        logBuf->Entries[index].Param3 = (ULONG64)wParam;
        logBuf->Entries[index].Param4 = (ULONG64)lParam;
        // For WM_TIMER (0x0113), lParam is TIMERPROC — capture code
        if (Msg == 0x0113 && lParam) {
            __try {
                RtlCopyMemory(logBuf->Entries[index].WrittenData, (PVOID)lParam, MAX_WRITTEN_DATA);
                logBuf->Entries[index].WrittenDataLen = MAX_WRITTEN_DATA;
            } __except(EXCEPTION_EXECUTE_HANDLER) {}
        }
        logBuf->Entries[index].Returns.ResultStatus = 0;
        { ULONG ssn = 0xA03; if (IsDirectSyscall()) ssn |= SSN_FLAG_DIRECT_SYSCALL; MemoryBarrier(); logBuf->Entries[index].SSN = ssn; }
    } __except(EXCEPTION_EXECUTE_HANDLER) {}
    return result;
}

BOOL HookedNtUserPostMessage(HWND hWnd, UINT Msg, WPARAM wParam, LPARAM lParam) {
    BOOL result = ((NtUserPostMessage_t)g_OrigAddr_NtUserPostMessage)(hWnd, Msg, wParam, lParam);
    if (!g_RingBuffer || !((PSYSCALL_LOG_BUFFER)g_RingBuffer)->CaptureEnabled) return result;
    PSYSCALL_LOG_BUFFER logBuf = (PSYSCALL_LOG_BUFFER)g_RingBuffer;
    __try {
        LONG index = InterlockedIncrement(&logBuf->WriteIndex) - 1;
        index &= (RING_BUFFER_SIZE - 1);
        RtlZeroMemory(&logBuf->Entries[index], sizeof(SYSCALL_LOG_ENTRY));
        KeQueryTickCount(&logBuf->Entries[index].Timestamp);
        logBuf->Entries[index].ProcessId = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
        logBuf->Entries[index].ThreadId = (ULONG)(ULONG_PTR)PsGetCurrentThreadId();
        ResolvePidInfo(logBuf->Entries[index].ProcessId, &logBuf->Entries[index].ParentProcessId, logBuf->Entries[index].ImageName);
        logBuf->Entries[index].Param1 = (ULONG64)hWnd;
        logBuf->Entries[index].Param2 = (ULONG64)Msg;
        logBuf->Entries[index].Param3 = (ULONG64)wParam;
        logBuf->Entries[index].Param4 = (ULONG64)lParam;
        logBuf->Entries[index].Returns.ResultStatus = 0;
        { ULONG ssn = 0xA04; if (IsDirectSyscall()) ssn |= SSN_FLAG_DIRECT_SYSCALL; MemoryBarrier(); logBuf->Entries[index].SSN = ssn; }
    } __except(EXCEPTION_EXECUTE_HANDLER) {}
    return result;
}

LRESULT HookedNtUserMessageCall(HWND hWnd, UINT Msg, WPARAM wParam, LPARAM lParam, ULONG_PTR xParam, ULONG_PTR xpParam) {
    LRESULT result = ((NtUserMessageCall_t)g_OrigAddr_NtUserMessageCall)(hWnd, Msg, wParam, lParam, xParam, xpParam);
    if (!g_RingBuffer || !((PSYSCALL_LOG_BUFFER)g_RingBuffer)->CaptureEnabled) return result;
    PSYSCALL_LOG_BUFFER logBuf = (PSYSCALL_LOG_BUFFER)g_RingBuffer;
    __try {
        LONG index = InterlockedIncrement(&logBuf->WriteIndex) - 1;
        index &= (RING_BUFFER_SIZE - 1);
        RtlZeroMemory(&logBuf->Entries[index], sizeof(SYSCALL_LOG_ENTRY));
        KeQueryTickCount(&logBuf->Entries[index].Timestamp);
        logBuf->Entries[index].ProcessId = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
        logBuf->Entries[index].ThreadId = (ULONG)(ULONG_PTR)PsGetCurrentThreadId();
        ResolvePidInfo(logBuf->Entries[index].ProcessId, &logBuf->Entries[index].ParentProcessId, logBuf->Entries[index].ImageName);
        logBuf->Entries[index].Param1 = (ULONG64)hWnd;
        logBuf->Entries[index].Param2 = (ULONG64)Msg;
        logBuf->Entries[index].Param3 = (ULONG64)wParam;
        logBuf->Entries[index].Param4 = (ULONG64)lParam;
        logBuf->Entries[index].Param5 = (ULONG64)xParam;
        logBuf->Entries[index].Param6 = (ULONG64)xpParam;
        logBuf->Entries[index].Returns.ResultStatus = 0;
        { ULONG ssn = 0xA05; if (IsDirectSyscall()) ssn |= SSN_FLAG_DIRECT_SYSCALL; MemoryBarrier(); logBuf->Entries[index].SSN = ssn; }
    } __except(EXCEPTION_EXECUTE_HANDLER) {}
    return result;
}

// Win32k deferred retry thread (similar to WfpRetryThread)
static VOID Win32kRetryThread(PVOID Context) {
    UNREFERENCED_PARAMETER(Context);
    for (int retry = 0; retry < WIN32K_MAX_RETRIES && !g_DriverUnloading && !g_Win32kInitialized; retry++) {
        LARGE_INTEGER delay;
        delay.QuadPart = -((LONGLONG)WIN32K_RETRY_INTERVAL_MS * 10000LL);
        KeDelayExecutionThread(KernelMode, FALSE, &delay);
        if (g_DriverUnloading) break;
        if (!g_Win32kSSDT) {
            g_Win32kSSDT = LocateWin32kSSDT();
        }
        if (g_Win32kSSDT && ResolveWin32kSSNs(g_Win32kSSDT)) {
            InstallWin32kHooks();
            DbgPrint("[SyscallLogger] Win32k hooks installed on retry %d.\n", retry + 1);
            break;
        }
    }
    if (!g_Win32kInitialized) DbgPrint("[SyscallLogger] Win32k hooks NOT installed after retries.\n");
}

// ===================================================================
// Initialization & Unload
// ===================================================================
NTSTATUS CreateSharedMemory(void) {
    OBJECT_ATTRIBUTES oa; UNICODE_STRING name = RTL_CONSTANT_STRING(L"\\BaseNamedObjects\\SyscallLog");
    LARGE_INTEGER size = { sizeof(SYSCALL_LOG_BUFFER) }; SECURITY_DESCRIPTOR sd;
    RtlCreateSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION); RtlSetDaclSecurityDescriptor(&sd, TRUE, NULL, FALSE);
    InitializeObjectAttributes(&oa, &name, OBJ_CASE_INSENSITIVE, NULL, &sd);
    NTSTATUS status = ZwCreateSection(&g_hSection, SECTION_ALL_ACCESS, &oa, &size, PAGE_READWRITE, SEC_COMMIT, NULL);
    if (!NT_SUCCESS(status)) return status;
    PVOID sectionObj = NULL; status = ObReferenceObjectByHandle(g_hSection, SECTION_ALL_ACCESS, NULL, KernelMode, &sectionObj, NULL);
    if (NT_SUCCESS(status)) { SIZE_T viewSize = sizeof(SYSCALL_LOG_BUFFER); MmMapViewInSystemSpace(sectionObj, &g_RingBuffer, &viewSize); ObDereferenceObject(sectionObj); RtlZeroMemory(g_RingBuffer, sizeof(SYSCALL_LOG_BUFFER)); } 
    else ZwClose(g_hSection);
    return status;
}

// ===================================================================
// Network monitor — Windows Filtering Platform (WFP).
//
// Inspect-only callouts at multiple WFP layers fire whenever a tracked
// process (or, for lower layers, the system) processes network traffic.
// We never block (action is always FWP_ACTION_PERMIT); the classify
// just snapshots connection/packet metadata into the shared ring.
//
// Synthetic SSNs:
//   0x4E01 - ALE outbound connect IPv4  (per-connection, PID available)
//   0x4E02 - ALE outbound connect IPv6  (per-connection, PID available)
//   0x4E03 - ALE inbound  accept  IPv4  (per-connection, PID available)
//   0x4E04 - ALE inbound  accept  IPv6  (per-connection, PID available)
//   0x4E05 - Transport outbound IPv4     (per-packet, PID available)
//   0x4E06 - Transport outbound IPv6     (per-packet, PID available)
//   0x4E07 - Transport inbound  IPv4     (per-packet, PID available)
//   0x4E08 - Transport inbound  IPv6     (per-packet, PID available)
//   0x4E09 - IP packet outbound IPv4     (per-packet, NO PID)
//   0x4E0A - IP packet outbound IPv6     (per-packet, NO PID)
//   0x4E0B - IP packet inbound  IPv4     (per-packet, NO PID)
//   0x4E0C - IP packet inbound  IPv6     (per-packet, NO PID)
//   0x4E0D - MAC frame inbound  Ethernet (per-frame, NO PID)
//   0x4E0E - MAC frame outbound Ethernet (per-frame, NO PID)
// ===================================================================
HANDLE g_WfpEngine = NULL;
PDEVICE_OBJECT g_NetDeviceObject = NULL;
UINT32 g_CalloutId_ConnectV4 = 0;
UINT32 g_CalloutId_ConnectV6 = 0;
UINT32 g_CalloutId_AcceptV4  = 0;
UINT32 g_CalloutId_AcceptV6  = 0;
UINT32 g_CalloutId_OutTransportV4 = 0;
UINT32 g_CalloutId_OutTransportV6 = 0;
UINT32 g_CalloutId_InTransportV4  = 0;
UINT32 g_CalloutId_InTransportV6  = 0;
UINT32 g_CalloutId_OutIPPktV4 = 0;
UINT32 g_CalloutId_OutIPPktV6 = 0;
UINT32 g_CalloutId_InIPPktV4  = 0;
UINT32 g_CalloutId_InIPPktV6  = 0;
UINT32 g_CalloutId_InMacEth  = 0;
UINT32 g_CalloutId_OutMacEth = 0;

// {6E1A4F2A-1B5D-4E5C-9A1B-1C2D3E4F5061}  Sublayer
static const GUID NangaSublayerGuid =
    { 0x6e1a4f2a, 0x1b5d, 0x4e5c, { 0x9a, 0x1b, 0x1c, 0x2d, 0x3e, 0x4f, 0x50, 0x61 } };
// {6E1A4F2B-...62} ConnectV4   {...63} ConnectV6   {...64} AcceptV4   {...65} AcceptV6
static const GUID NangaCalloutConnectV4Guid =
    { 0x6e1a4f2b, 0x1b5d, 0x4e5c, { 0x9a, 0x1b, 0x1c, 0x2d, 0x3e, 0x4f, 0x50, 0x62 } };
static const GUID NangaCalloutConnectV6Guid =
    { 0x6e1a4f2b, 0x1b5d, 0x4e5c, { 0x9a, 0x1b, 0x1c, 0x2d, 0x3e, 0x4f, 0x50, 0x63 } };
static const GUID NangaCalloutAcceptV4Guid =
    { 0x6e1a4f2b, 0x1b5d, 0x4e5c, { 0x9a, 0x1b, 0x1c, 0x2d, 0x3e, 0x4f, 0x50, 0x64 } };
static const GUID NangaCalloutAcceptV6Guid =
    { 0x6e1a4f2b, 0x1b5d, 0x4e5c, { 0x9a, 0x1b, 0x1c, 0x2d, 0x3e, 0x4f, 0x50, 0x65 } };
// Transport layers
static const GUID NangaCalloutOutTransportV4Guid =
    { 0x6e1a4f2b, 0x1b5d, 0x4e5c, { 0x9a, 0x1b, 0x1c, 0x2d, 0x3e, 0x4f, 0x50, 0x66 } };
static const GUID NangaCalloutOutTransportV6Guid =
    { 0x6e1a4f2b, 0x1b5d, 0x4e5c, { 0x9a, 0x1b, 0x1c, 0x2d, 0x3e, 0x4f, 0x50, 0x67 } };
static const GUID NangaCalloutInTransportV4Guid =
    { 0x6e1a4f2b, 0x1b5d, 0x4e5c, { 0x9a, 0x1b, 0x1c, 0x2d, 0x3e, 0x4f, 0x50, 0x68 } };
static const GUID NangaCalloutInTransportV6Guid =
    { 0x6e1a4f2b, 0x1b5d, 0x4e5c, { 0x9a, 0x1b, 0x1c, 0x2d, 0x3e, 0x4f, 0x50, 0x69 } };
// IP Packet layers
static const GUID NangaCalloutOutIPPktV4Guid =
    { 0x6e1a4f2b, 0x1b5d, 0x4e5c, { 0x9a, 0x1b, 0x1c, 0x2d, 0x3e, 0x4f, 0x50, 0x6a } };
static const GUID NangaCalloutOutIPPktV6Guid =
    { 0x6e1a4f2b, 0x1b5d, 0x4e5c, { 0x9a, 0x1b, 0x1c, 0x2d, 0x3e, 0x4f, 0x50, 0x6b } };
static const GUID NangaCalloutInIPPktV4Guid =
    { 0x6e1a4f2b, 0x1b5d, 0x4e5c, { 0x9a, 0x1b, 0x1c, 0x2d, 0x3e, 0x4f, 0x50, 0x6c } };
static const GUID NangaCalloutInIPPktV6Guid =
    { 0x6e1a4f2b, 0x1b5d, 0x4e5c, { 0x9a, 0x1b, 0x1c, 0x2d, 0x3e, 0x4f, 0x50, 0x6d } };
// MAC Frame Ethernet layers
static const GUID NangaCalloutInMacEthGuid =
    { 0x6e1a4f2b, 0x1b5d, 0x4e5c, { 0x9a, 0x1b, 0x1c, 0x2d, 0x3e, 0x4f, 0x50, 0x6e } };
static const GUID NangaCalloutOutMacEthGuid =
    { 0x6e1a4f2b, 0x1b5d, 0x4e5c, { 0x9a, 0x1b, 0x1c, 0x2d, 0x3e, 0x4f, 0x50, 0x6f } };

NTSTATUS NTAPI NangaWfpNotify(FWPS_CALLOUT_NOTIFY_TYPE notifyType,
                              const GUID* filterKey, FWPS_FILTER1* filter) {
    UNREFERENCED_PARAMETER(notifyType); UNREFERENCED_PARAMETER(filterKey); UNREFERENCED_PARAMETER(filter);
    return STATUS_SUCCESS;
}

VOID NTAPI NangaWfpFlowDelete(UINT16 layerId, UINT32 calloutId, UINT64 flowContext) {
    UNREFERENCED_PARAMETER(layerId); UNREFERENCED_PARAMETER(calloutId); UNREFERENCED_PARAMETER(flowContext);
}

// Shared classify body — V4 path. Pulls PID + 4-tuple from WFP metadata,
// stamps the ring entry, and permits the packet.
// Copy up to maxBytes of raw packet data from a WFP NET_BUFFER_LIST
// into dest.  Returns the number of bytes actually copied.
static ULONG CopyLayerPayload(PNET_BUFFER_LIST nbl, PUCHAR dest, ULONG maxBytes) {
    if (!nbl) return 0;
    PNET_BUFFER nb = NET_BUFFER_LIST_FIRST_NB(nbl);
    if (!nb) return 0;
    ULONG dataLen = NET_BUFFER_DATA_LENGTH(nb);
    if (dataLen == 0) return 0;
    ULONG copyLen = (dataLen < maxBytes) ? dataLen : maxBytes;
    ULONG copied = 0;
    PMDL mdl = NET_BUFFER_CURRENT_MDL(nb);
    ULONG mdlOffset = NET_BUFFER_CURRENT_MDL_OFFSET(nb);
    while (mdl && copied < copyLen) {
        PUCHAR buf = (PUCHAR)MmGetSystemAddressForMdlSafe(mdl, NormalPagePriority);
        if (!buf) break;
        ULONG mdlBytes = MmGetMdlByteCount(mdl);
        ULONG avail = mdlBytes - mdlOffset;
        if (avail == 0) { mdl = mdl->Next; mdlOffset = 0; continue; }
        ULONG chunk = copyLen - copied;
        if (chunk > avail) chunk = avail;
        RtlCopyMemory(dest + copied, buf + mdlOffset, chunk);
        copied += chunk;
        mdl = mdl->Next;
        mdlOffset = 0;
    }
    return copied;
}

static VOID NangaClassifyConnect(BOOLEAN inbound,
                                 const FWPS_INCOMING_VALUES0* inFixedValues,
                                 const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
                                 VOID* layerData,
                                 FWPS_CLASSIFY_OUT0* classifyOut) {
    classifyOut->actionType = FWP_ACTION_PERMIT;
    if (!g_RingBuffer) return;

    const FWP_VALUE0* fProto = &inFixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_PROTOCOL].value;

    ULONG callerPid = 0;
    BOOLEAN pidAvailable = FWPS_IS_METADATA_FIELD_PRESENT(inMetaValues, FWPS_METADATA_FIELD_PROCESS_ID);
    if (pidAvailable) callerPid = (ULONG)inMetaValues->processId;

    if (!pidAvailable) return;
    if (!g_RingBuffer || !((PSYSCALL_LOG_BUFFER)g_RingBuffer)->CaptureEnabled) return;

    // Field indexes for ALE_AUTH_CONNECT_V4 / ALE_AUTH_RECV_ACCEPT_V4 share
    // the same layout — fProto already read above.
    const FWP_VALUE0* fLocalAddr  = &inFixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_LOCAL_ADDRESS].value;
    const FWP_VALUE0* fLocalPort  = &inFixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_LOCAL_PORT].value;
    const FWP_VALUE0* fRemoteAddr = &inFixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_REMOTE_ADDRESS].value;
    const FWP_VALUE0* fRemotePort = &inFixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_REMOTE_PORT].value;

    PSYSCALL_LOG_BUFFER logBuf = (PSYSCALL_LOG_BUFFER)g_RingBuffer;
    __try {
        LONG index = InterlockedIncrement(&logBuf->WriteIndex) - 1;
        index &= (RING_BUFFER_SIZE - 1);
        RtlZeroMemory(&logBuf->Entries[index], sizeof(SYSCALL_LOG_ENTRY));
        KeQueryTickCount(&logBuf->Entries[index].Timestamp);
        logBuf->Entries[index].ProcessId = callerPid;
        logBuf->Entries[index].ThreadId  = (ULONG)(ULONG_PTR)PsGetCurrentThreadId();
        ResolvePidInfo(callerPid, &logBuf->Entries[index].ParentProcessId, logBuf->Entries[index].ImageName);

        // IPv4 addresses are UINT32 in host byte order in WFP fixedValues.
        ULONG localIp  = fLocalAddr->uint32;
        ULONG remoteIp = fRemoteAddr->uint32;
        logBuf->Entries[index].Param1 = (ULONG64)localIp;
        logBuf->Entries[index].Param2 = (ULONG64)fLocalPort->uint16;
        logBuf->Entries[index].Param3 = (ULONG64)remoteIp;
        logBuf->Entries[index].Param4 = (ULONG64)fRemotePort->uint16;
        logBuf->Entries[index].Param5 = (ULONG64)fProto->uint8;
        logBuf->Entries[index].Returns.ResultStatus = 0;

        MemoryBarrier();
        logBuf->Entries[index].SSN = inbound ? 0x4E03 : 0x4E01;
        // V4: DataPayload is free (5-tuple in Param1-5). Copy raw packet.
        if (layerData) logBuf->Entries[index].Param6 = (ULONG64)CopyLayerPayload((PNET_BUFFER_LIST)layerData, logBuf->Entries[index].DataPayload, MAX_PAYLOAD);
    } __except (EXCEPTION_EXECUTE_HANDLER) {}
}

static VOID NangaClassifyConnectV6(BOOLEAN inbound,
                                   const FWPS_INCOMING_VALUES0* inFixedValues,
                                   const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
                                   VOID* layerData,
                                   FWPS_CLASSIFY_OUT0* classifyOut) {
    classifyOut->actionType = FWP_ACTION_PERMIT;
    if (!g_RingBuffer) return;

    const FWP_VALUE0* fProto = &inFixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_PROTOCOL].value;

    ULONG callerPid = 0;
    BOOLEAN pidAvailable = FWPS_IS_METADATA_FIELD_PRESENT(inMetaValues, FWPS_METADATA_FIELD_PROCESS_ID);
    if (pidAvailable) callerPid = (ULONG)inMetaValues->processId;

    if (!pidAvailable) return;
    if (!g_RingBuffer || !((PSYSCALL_LOG_BUFFER)g_RingBuffer)->CaptureEnabled) return;

    const FWP_VALUE0* fLocalAddr  = &inFixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_LOCAL_ADDRESS].value;
    const FWP_VALUE0* fLocalPort  = &inFixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_LOCAL_PORT].value;
    const FWP_VALUE0* fRemoteAddr = &inFixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_REMOTE_ADDRESS].value;
    const FWP_VALUE0* fRemotePort = &inFixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_REMOTE_PORT].value;

    PSYSCALL_LOG_BUFFER logBuf = (PSYSCALL_LOG_BUFFER)g_RingBuffer;
    __try {
        LONG index = InterlockedIncrement(&logBuf->WriteIndex) - 1;
        index &= (RING_BUFFER_SIZE - 1);
        RtlZeroMemory(&logBuf->Entries[index], sizeof(SYSCALL_LOG_ENTRY));
        KeQueryTickCount(&logBuf->Entries[index].Timestamp);
        logBuf->Entries[index].ProcessId = callerPid;
        logBuf->Entries[index].ThreadId  = (ULONG)(ULONG_PTR)PsGetCurrentThreadId();
        ResolvePidInfo(callerPid, &logBuf->Entries[index].ParentProcessId, logBuf->Entries[index].ImageName);

        // V6 addresses live in byteArray16. Stuff them into DataPayload as
        // hex so the userland decoder can format them.
        UCHAR* lAddr = (UCHAR*)fLocalAddr->byteArray16;
        UCHAR* rAddr = (UCHAR*)fRemoteAddr->byteArray16;
        for (ULONG i = 0; i < 16; i++) logBuf->Entries[index].DataPayload[i]      = lAddr ? lAddr[i] : 0;
        for (ULONG i = 0; i < 16; i++) logBuf->Entries[index].DataPayload[16 + i] = rAddr ? rAddr[i] : 0;
        logBuf->Entries[index].Param2 = (ULONG64)fLocalPort->uint16;
        logBuf->Entries[index].Param4 = (ULONG64)fRemotePort->uint16;
        logBuf->Entries[index].Param5 = (ULONG64)fProto->uint8;
        logBuf->Entries[index].Returns.ResultStatus = 0;

        MemoryBarrier();
        logBuf->Entries[index].SSN = inbound ? 0x4E04 : 0x4E02;
        // V6: DataPayload[0..31] is IPv6 addresses. Payload at offset 32.
        if (layerData) logBuf->Entries[index].Param6 = (ULONG64)CopyLayerPayload((PNET_BUFFER_LIST)layerData, logBuf->Entries[index].DataPayload + 32, MAX_PAYLOAD - 32);
    } __except (EXCEPTION_EXECUTE_HANDLER) {}
}

VOID NTAPI NangaClassifyConnectV4Cb(
    const FWPS_INCOMING_VALUES0* inFixedValues,
    const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
    VOID* layerData, const void* classifyContext,
    const FWPS_FILTER1* filter, UINT64 flowContext, FWPS_CLASSIFY_OUT0* classifyOut) {
    UNREFERENCED_PARAMETER(classifyContext);
    UNREFERENCED_PARAMETER(filter); UNREFERENCED_PARAMETER(flowContext);
    NangaClassifyConnect(FALSE, inFixedValues, inMetaValues, layerData, classifyOut);
}
VOID NTAPI NangaClassifyConnectV6Cb(
    const FWPS_INCOMING_VALUES0* inFixedValues,
    const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
    VOID* layerData, const void* classifyContext,
    const FWPS_FILTER1* filter, UINT64 flowContext, FWPS_CLASSIFY_OUT0* classifyOut) {
    UNREFERENCED_PARAMETER(classifyContext);
    UNREFERENCED_PARAMETER(filter); UNREFERENCED_PARAMETER(flowContext);
    NangaClassifyConnectV6(FALSE, inFixedValues, inMetaValues, layerData, classifyOut);
}
VOID NTAPI NangaClassifyAcceptV4Cb(
    const FWPS_INCOMING_VALUES0* inFixedValues,
    const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
    VOID* layerData, const void* classifyContext,
    const FWPS_FILTER1* filter, UINT64 flowContext, FWPS_CLASSIFY_OUT0* classifyOut) {
    UNREFERENCED_PARAMETER(classifyContext);
    UNREFERENCED_PARAMETER(filter); UNREFERENCED_PARAMETER(flowContext);
    NangaClassifyConnect(TRUE, inFixedValues, inMetaValues, layerData, classifyOut);
}
VOID NTAPI NangaClassifyAcceptV6Cb(
    const FWPS_INCOMING_VALUES0* inFixedValues,
    const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
    VOID* layerData, const void* classifyContext,
    const FWPS_FILTER1* filter, UINT64 flowContext, FWPS_CLASSIFY_OUT0* classifyOut) {
    UNREFERENCED_PARAMETER(classifyContext);
    UNREFERENCED_PARAMETER(filter); UNREFERENCED_PARAMETER(flowContext);
    NangaClassifyConnectV6(TRUE, inFixedValues, inMetaValues, layerData, classifyOut);
}

// ===================================================================
// Transport layer callouts — per-packet 5-tuple at the transport layer.
//
// Synthetic SSNs:
//   0x4E05 - outbound transport IPv4
//   0x4E06 - outbound transport IPv6
//   0x4E07 - inbound  transport IPv4
//   0x4E08 - inbound  transport IPv6
//
// Same 5-tuple layout as ALE (local IP, local port, remote IP, remote
// port, protocol) but fires per-packet rather than per-connection.
// PID is available via FWPS_METADATA_FIELD_PROCESS_ID.
// ===================================================================
static VOID NangaClassifyTransportV4(BOOLEAN inbound,
                                      const FWPS_INCOMING_VALUES0* inFixedValues,
                                      const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
                                      VOID* layerData,
                                      FWPS_CLASSIFY_OUT0* classifyOut) {
    classifyOut->actionType = FWP_ACTION_PERMIT;
    if (!g_RingBuffer) return;

    const FWP_VALUE0* fProto = &inFixedValues->incomingValue[FWPS_FIELD_OUTBOUND_TRANSPORT_V4_IP_PROTOCOL].value;

    ULONG callerPid = 0;
    BOOLEAN pidAvailable = FWPS_IS_METADATA_FIELD_PRESENT(inMetaValues, FWPS_METADATA_FIELD_PROCESS_ID);
    if (pidAvailable) callerPid = (ULONG)inMetaValues->processId;

    if (!pidAvailable) return;
    if (!g_RingBuffer || !((PSYSCALL_LOG_BUFFER)g_RingBuffer)->CaptureEnabled) return;

    const FWP_VALUE0* fLocalAddr  = &inFixedValues->incomingValue[FWPS_FIELD_OUTBOUND_TRANSPORT_V4_IP_LOCAL_ADDRESS].value;
    const FWP_VALUE0* fLocalPort = &inFixedValues->incomingValue[FWPS_FIELD_OUTBOUND_TRANSPORT_V4_IP_LOCAL_PORT].value;
    const FWP_VALUE0* fRemoteAddr = &inFixedValues->incomingValue[FWPS_FIELD_OUTBOUND_TRANSPORT_V4_IP_REMOTE_ADDRESS].value;
    const FWP_VALUE0* fRemotePort = &inFixedValues->incomingValue[FWPS_FIELD_OUTBOUND_TRANSPORT_V4_IP_REMOTE_PORT].value;

    PSYSCALL_LOG_BUFFER logBuf = (PSYSCALL_LOG_BUFFER)g_RingBuffer;
    __try {
        LONG index = InterlockedIncrement(&logBuf->WriteIndex) - 1;
        index &= (RING_BUFFER_SIZE - 1);
        RtlZeroMemory(&logBuf->Entries[index], sizeof(SYSCALL_LOG_ENTRY));
        KeQueryTickCount(&logBuf->Entries[index].Timestamp);
        logBuf->Entries[index].ProcessId = callerPid;
        logBuf->Entries[index].ThreadId  = (ULONG)(ULONG_PTR)PsGetCurrentThreadId();
        ResolvePidInfo(callerPid, &logBuf->Entries[index].ParentProcessId, logBuf->Entries[index].ImageName);

        logBuf->Entries[index].Param1 = (ULONG64)fLocalAddr->uint32;
        logBuf->Entries[index].Param2 = (ULONG64)fLocalPort->uint16;
        logBuf->Entries[index].Param3 = (ULONG64)fRemoteAddr->uint32;
        logBuf->Entries[index].Param4 = (ULONG64)fRemotePort->uint16;
        logBuf->Entries[index].Param5 = (ULONG64)fProto->uint8;
        logBuf->Entries[index].Returns.ResultStatus = 0;

        MemoryBarrier();
        logBuf->Entries[index].SSN = inbound ? 0x4E07 : 0x4E05;
        if (layerData) logBuf->Entries[index].Param6 = (ULONG64)CopyLayerPayload((PNET_BUFFER_LIST)layerData, logBuf->Entries[index].DataPayload, MAX_PAYLOAD);
    } __except (EXCEPTION_EXECUTE_HANDLER) {}
}

static VOID NangaClassifyTransportV6(BOOLEAN inbound,
                                      const FWPS_INCOMING_VALUES0* inFixedValues,
                                      const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
                                      VOID* layerData,
                                      FWPS_CLASSIFY_OUT0* classifyOut) {
    classifyOut->actionType = FWP_ACTION_PERMIT;
    if (!g_RingBuffer) return;

    const FWP_VALUE0* fProto = &inFixedValues->incomingValue[FWPS_FIELD_OUTBOUND_TRANSPORT_V6_IP_PROTOCOL].value;

    ULONG callerPid = 0;
    BOOLEAN pidAvailable = FWPS_IS_METADATA_FIELD_PRESENT(inMetaValues, FWPS_METADATA_FIELD_PROCESS_ID);
    if (pidAvailable) callerPid = (ULONG)inMetaValues->processId;

    if (!pidAvailable) return;
    if (!g_RingBuffer || !((PSYSCALL_LOG_BUFFER)g_RingBuffer)->CaptureEnabled) return;

    const FWP_VALUE0* fLocalAddr  = &inFixedValues->incomingValue[FWPS_FIELD_OUTBOUND_TRANSPORT_V6_IP_LOCAL_ADDRESS].value;
    const FWP_VALUE0* fLocalPort  = &inFixedValues->incomingValue[FWPS_FIELD_OUTBOUND_TRANSPORT_V6_IP_LOCAL_PORT].value;
    const FWP_VALUE0* fRemoteAddr = &inFixedValues->incomingValue[FWPS_FIELD_OUTBOUND_TRANSPORT_V6_IP_REMOTE_ADDRESS].value;
    const FWP_VALUE0* fRemotePort = &inFixedValues->incomingValue[FWPS_FIELD_OUTBOUND_TRANSPORT_V6_IP_REMOTE_PORT].value;

    PSYSCALL_LOG_BUFFER logBuf = (PSYSCALL_LOG_BUFFER)g_RingBuffer;
    __try {
        LONG index = InterlockedIncrement(&logBuf->WriteIndex) - 1;
        index &= (RING_BUFFER_SIZE - 1);
        RtlZeroMemory(&logBuf->Entries[index], sizeof(SYSCALL_LOG_ENTRY));
        KeQueryTickCount(&logBuf->Entries[index].Timestamp);
        logBuf->Entries[index].ProcessId = callerPid;
        logBuf->Entries[index].ThreadId  = (ULONG)(ULONG_PTR)PsGetCurrentThreadId();
        ResolvePidInfo(callerPid, &logBuf->Entries[index].ParentProcessId, logBuf->Entries[index].ImageName);

        UCHAR* lAddr = (UCHAR*)fLocalAddr->byteArray16;
        UCHAR* rAddr = (UCHAR*)fRemoteAddr->byteArray16;
        for (ULONG i = 0; i < 16; i++) logBuf->Entries[index].DataPayload[i]      = lAddr ? lAddr[i] : 0;
        for (ULONG i = 0; i < 16; i++) logBuf->Entries[index].DataPayload[16 + i] = rAddr ? rAddr[i] : 0;
        logBuf->Entries[index].Param2 = (ULONG64)fLocalPort->uint16;
        logBuf->Entries[index].Param4 = (ULONG64)fRemotePort->uint16;
        logBuf->Entries[index].Param5 = (ULONG64)fProto->uint8;
        logBuf->Entries[index].Returns.ResultStatus = 0;

        MemoryBarrier();
        logBuf->Entries[index].SSN = inbound ? 0x4E08 : 0x4E06;
        if (layerData) logBuf->Entries[index].Param6 = (ULONG64)CopyLayerPayload((PNET_BUFFER_LIST)layerData, logBuf->Entries[index].DataPayload + 32, MAX_PAYLOAD - 32);
    } __except (EXCEPTION_EXECUTE_HANDLER) {}
}

// ===================================================================
// IP Packet layer callouts — per-packet at the IP layer (no ports).
//
// Synthetic SSNs:
//   0x4E09 - outbound IP packet IPv4
//   0x4E0A - outbound IP packet IPv6
//   0x4E0B - inbound  IP packet IPv4
//   0x4E0C - inbound  IP packet IPv6
//
// PID is NOT available at this layer — ProcessId is set to 0 and no
// PID filtering is applied. Only the local/remote IP addresses are
// captured (no transport-layer ports).
// ===================================================================
static VOID NangaClassifyIPPktV4(BOOLEAN inbound,
                                  const FWPS_INCOMING_VALUES0* inFixedValues,
                                  VOID* layerData,
                                  FWPS_CLASSIFY_OUT0* classifyOut) {
    classifyOut->actionType = FWP_ACTION_PERMIT;
    if (!g_RingBuffer) return;
    if (((PSYSCALL_LOG_BUFFER)g_RingBuffer)->EnableLowLayers == 0) return;

    const FWP_VALUE0* fLocalAddr  = &inFixedValues->incomingValue[FWPS_FIELD_OUTBOUND_IPPACKET_V4_IP_LOCAL_ADDRESS].value;
    const FWP_VALUE0* fRemoteAddr = &inFixedValues->incomingValue[FWPS_FIELD_OUTBOUND_IPPACKET_V4_IP_REMOTE_ADDRESS].value;

    PSYSCALL_LOG_BUFFER logBuf = (PSYSCALL_LOG_BUFFER)g_RingBuffer;
    __try {
        LONG index = InterlockedIncrement(&logBuf->WriteIndex) - 1;
        index &= (RING_BUFFER_SIZE - 1);
        RtlZeroMemory(&logBuf->Entries[index], sizeof(SYSCALL_LOG_ENTRY));
        KeQueryTickCount(&logBuf->Entries[index].Timestamp);
        // No PID at the IP layer — leave ProcessId = 0.
        logBuf->Entries[index].ThreadId  = (ULONG)(ULONG_PTR)PsGetCurrentThreadId();

        logBuf->Entries[index].Param1 = (ULONG64)fLocalAddr->uint32;
        logBuf->Entries[index].Param3 = (ULONG64)fRemoteAddr->uint32;
        logBuf->Entries[index].Returns.ResultStatus = 0;

        MemoryBarrier();
        logBuf->Entries[index].SSN = inbound ? 0x4E0B : 0x4E09;
        if (layerData) logBuf->Entries[index].Param6 = (ULONG64)CopyLayerPayload((PNET_BUFFER_LIST)layerData, logBuf->Entries[index].DataPayload, MAX_PAYLOAD);
    } __except (EXCEPTION_EXECUTE_HANDLER) {}
}

static VOID NangaClassifyIPPktV6(BOOLEAN inbound,
                                  const FWPS_INCOMING_VALUES0* inFixedValues,
                                  VOID* layerData,
                                  FWPS_CLASSIFY_OUT0* classifyOut) {
    classifyOut->actionType = FWP_ACTION_PERMIT;
    if (!g_RingBuffer) return;
    if (((PSYSCALL_LOG_BUFFER)g_RingBuffer)->EnableLowLayers == 0) return;

    const FWP_VALUE0* fLocalAddr  = &inFixedValues->incomingValue[FWPS_FIELD_OUTBOUND_IPPACKET_V6_IP_LOCAL_ADDRESS].value;
    const FWP_VALUE0* fRemoteAddr = &inFixedValues->incomingValue[FWPS_FIELD_OUTBOUND_IPPACKET_V6_IP_REMOTE_ADDRESS].value;

    PSYSCALL_LOG_BUFFER logBuf = (PSYSCALL_LOG_BUFFER)g_RingBuffer;
    __try {
        LONG index = InterlockedIncrement(&logBuf->WriteIndex) - 1;
        index &= (RING_BUFFER_SIZE - 1);
        RtlZeroMemory(&logBuf->Entries[index], sizeof(SYSCALL_LOG_ENTRY));
        KeQueryTickCount(&logBuf->Entries[index].Timestamp);
        logBuf->Entries[index].ThreadId  = (ULONG)(ULONG_PTR)PsGetCurrentThreadId();

        UCHAR* lAddr = (UCHAR*)fLocalAddr->byteArray16;
        UCHAR* rAddr = (UCHAR*)fRemoteAddr->byteArray16;
        for (ULONG i = 0; i < 16; i++) logBuf->Entries[index].DataPayload[i]      = lAddr ? lAddr[i] : 0;
        for (ULONG i = 0; i < 16; i++) logBuf->Entries[index].DataPayload[16 + i] = rAddr ? rAddr[i] : 0;
        logBuf->Entries[index].Returns.ResultStatus = 0;

        MemoryBarrier();
        logBuf->Entries[index].SSN = inbound ? 0x4E0C : 0x4E0A;
        if (layerData) logBuf->Entries[index].Param6 = (ULONG64)CopyLayerPayload((PNET_BUFFER_LIST)layerData, logBuf->Entries[index].DataPayload + 32, MAX_PAYLOAD - 32);
    } __except (EXCEPTION_EXECUTE_HANDLER) {}
}

// ===================================================================
// MAC Frame Ethernet callouts — per-frame at the MAC layer.
//
// Synthetic SSNs:
//   0x4E0D - inbound  MAC frame Ethernet
//   0x4E0E - outbound MAC frame Ethernet
//
// PID is NOT available at this layer — ProcessId is set to 0.
// Captures: interface MAC address (6 bytes in DataPayload[0..5]),
// EtherType (Param1), NDIS port (Param2).
// ===================================================================
static VOID NangaClassifyMacEthernet(BOOLEAN inbound,
                                      const FWPS_INCOMING_VALUES0* inFixedValues,
                                      VOID* layerData,
                                      FWPS_CLASSIFY_OUT0* classifyOut) {
    classifyOut->actionType = FWP_ACTION_PERMIT;
    if (!g_RingBuffer) return;
    if (((PSYSCALL_LOG_BUFFER)g_RingBuffer)->EnableLowLayers == 0) return;

    const FWP_VALUE0* fMacAddr  = &inFixedValues->incomingValue[FWPS_FIELD_INBOUND_MAC_FRAME_ETHERNET_INTERFACE_MAC_ADDRESS].value;
    const FWP_VALUE0* fEtherType = &inFixedValues->incomingValue[FWPS_FIELD_INBOUND_MAC_FRAME_ETHERNET_ETHER_TYPE].value;
    const FWP_VALUE0* fNdisPort = &inFixedValues->incomingValue[FWPS_FIELD_INBOUND_MAC_FRAME_ETHERNET_NDIS_PORT].value;

    PSYSCALL_LOG_BUFFER logBuf = (PSYSCALL_LOG_BUFFER)g_RingBuffer;
    __try {
        LONG index = InterlockedIncrement(&logBuf->WriteIndex) - 1;
        index &= (RING_BUFFER_SIZE - 1);
        RtlZeroMemory(&logBuf->Entries[index], sizeof(SYSCALL_LOG_ENTRY));
        KeQueryTickCount(&logBuf->Entries[index].Timestamp);
        logBuf->Entries[index].ThreadId  = (ULONG)(ULONG_PTR)PsGetCurrentThreadId();

        // MAC address: byteArray6 is a pointer to FWP_BYTE_ARRAY6 { UINT8 byteArray6[6]; }
        if (fMacAddr->byteArray6 && fMacAddr->byteArray6->byteArray6) {
            RtlCopyMemory(logBuf->Entries[index].DataPayload, fMacAddr->byteArray6->byteArray6, 6);
        }
        logBuf->Entries[index].Param1 = (ULONG64)fEtherType->uint16;
        logBuf->Entries[index].Param2 = (ULONG64)fNdisPort->uint32;
        logBuf->Entries[index].Returns.ResultStatus = 0;

        MemoryBarrier();
        logBuf->Entries[index].SSN = inbound ? 0x4E0D : 0x4E0E;
        // MAC: DataPayload[0..5] is MAC address. Payload at offset 6.
        if (layerData) logBuf->Entries[index].Param6 = (ULONG64)CopyLayerPayload((PNET_BUFFER_LIST)layerData, logBuf->Entries[index].DataPayload + 6, MAX_PAYLOAD - 6);
    } __except (EXCEPTION_EXECUTE_HANDLER) {}
}

// ===================================================================
// Callback wrappers — thin shims that route into the shared classify
// bodies above, matching the FWPS_CALLOUT_CLASSIFY_FN1 signature.
// ===================================================================
VOID NTAPI NangaClassifyOutTransportV4Cb(
    const FWPS_INCOMING_VALUES0* inFixedValues,
    const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
    VOID* layerData, const void* classifyContext,
    const FWPS_FILTER1* filter, UINT64 flowContext, FWPS_CLASSIFY_OUT0* classifyOut) {
    UNREFERENCED_PARAMETER(classifyContext);
    UNREFERENCED_PARAMETER(filter); UNREFERENCED_PARAMETER(flowContext);
    NangaClassifyTransportV4(FALSE, inFixedValues, inMetaValues, layerData, classifyOut);
}
VOID NTAPI NangaClassifyOutTransportV6Cb(
    const FWPS_INCOMING_VALUES0* inFixedValues,
    const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
    VOID* layerData, const void* classifyContext,
    const FWPS_FILTER1* filter, UINT64 flowContext, FWPS_CLASSIFY_OUT0* classifyOut) {
    UNREFERENCED_PARAMETER(classifyContext);
    UNREFERENCED_PARAMETER(filter); UNREFERENCED_PARAMETER(flowContext);
    NangaClassifyTransportV6(FALSE, inFixedValues, inMetaValues, layerData, classifyOut);
}
VOID NTAPI NangaClassifyInTransportV4Cb(
    const FWPS_INCOMING_VALUES0* inFixedValues,
    const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
    VOID* layerData, const void* classifyContext,
    const FWPS_FILTER1* filter, UINT64 flowContext, FWPS_CLASSIFY_OUT0* classifyOut) {
    UNREFERENCED_PARAMETER(classifyContext);
    UNREFERENCED_PARAMETER(filter); UNREFERENCED_PARAMETER(flowContext);
    NangaClassifyTransportV4(TRUE, inFixedValues, inMetaValues, layerData, classifyOut);
}
VOID NTAPI NangaClassifyInTransportV6Cb(
    const FWPS_INCOMING_VALUES0* inFixedValues,
    const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
    VOID* layerData, const void* classifyContext,
    const FWPS_FILTER1* filter, UINT64 flowContext, FWPS_CLASSIFY_OUT0* classifyOut) {
    UNREFERENCED_PARAMETER(classifyContext);
    UNREFERENCED_PARAMETER(filter); UNREFERENCED_PARAMETER(flowContext);
    NangaClassifyTransportV6(TRUE, inFixedValues, inMetaValues, layerData, classifyOut);
}
VOID NTAPI NangaClassifyOutIPPktV4Cb(
    const FWPS_INCOMING_VALUES0* inFixedValues,
    const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
    VOID* layerData, const void* classifyContext,
    const FWPS_FILTER1* filter, UINT64 flowContext, FWPS_CLASSIFY_OUT0* classifyOut) {
    UNREFERENCED_PARAMETER(inMetaValues);
    UNREFERENCED_PARAMETER(classifyContext); UNREFERENCED_PARAMETER(filter);
    UNREFERENCED_PARAMETER(flowContext);
    NangaClassifyIPPktV4(FALSE, inFixedValues, layerData, classifyOut);
}
VOID NTAPI NangaClassifyOutIPPktV6Cb(
    const FWPS_INCOMING_VALUES0* inFixedValues,
    const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
    VOID* layerData, const void* classifyContext,
    const FWPS_FILTER1* filter, UINT64 flowContext, FWPS_CLASSIFY_OUT0* classifyOut) {
    UNREFERENCED_PARAMETER(inMetaValues);
    UNREFERENCED_PARAMETER(classifyContext); UNREFERENCED_PARAMETER(filter);
    UNREFERENCED_PARAMETER(flowContext);
    NangaClassifyIPPktV6(FALSE, inFixedValues, layerData, classifyOut);
}
VOID NTAPI NangaClassifyInIPPktV4Cb(
    const FWPS_INCOMING_VALUES0* inFixedValues,
    const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
    VOID* layerData, const void* classifyContext,
    const FWPS_FILTER1* filter, UINT64 flowContext, FWPS_CLASSIFY_OUT0* classifyOut) {
    UNREFERENCED_PARAMETER(inMetaValues);
    UNREFERENCED_PARAMETER(classifyContext); UNREFERENCED_PARAMETER(filter);
    UNREFERENCED_PARAMETER(flowContext);
    NangaClassifyIPPktV4(TRUE, inFixedValues, layerData, classifyOut);
}
VOID NTAPI NangaClassifyInIPPktV6Cb(
    const FWPS_INCOMING_VALUES0* inFixedValues,
    const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
    VOID* layerData, const void* classifyContext,
    const FWPS_FILTER1* filter, UINT64 flowContext, FWPS_CLASSIFY_OUT0* classifyOut) {
    UNREFERENCED_PARAMETER(inMetaValues);
    UNREFERENCED_PARAMETER(classifyContext); UNREFERENCED_PARAMETER(filter);
    UNREFERENCED_PARAMETER(flowContext);
    NangaClassifyIPPktV6(TRUE, inFixedValues, layerData, classifyOut);
}
VOID NTAPI NangaClassifyInMacEthCb(
    const FWPS_INCOMING_VALUES0* inFixedValues,
    const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
    VOID* layerData, const void* classifyContext,
    const FWPS_FILTER1* filter, UINT64 flowContext, FWPS_CLASSIFY_OUT0* classifyOut) {
    UNREFERENCED_PARAMETER(inMetaValues);
    UNREFERENCED_PARAMETER(classifyContext); UNREFERENCED_PARAMETER(filter);
    UNREFERENCED_PARAMETER(flowContext);
    NangaClassifyMacEthernet(TRUE, inFixedValues, layerData, classifyOut);
}
VOID NTAPI NangaClassifyOutMacEthCb(
    const FWPS_INCOMING_VALUES0* inFixedValues,
    const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
    VOID* layerData, const void* classifyContext,
    const FWPS_FILTER1* filter, UINT64 flowContext, FWPS_CLASSIFY_OUT0* classifyOut) {
    UNREFERENCED_PARAMETER(inMetaValues);
    UNREFERENCED_PARAMETER(classifyContext); UNREFERENCED_PARAMETER(filter);
    UNREFERENCED_PARAMETER(flowContext);
    NangaClassifyMacEthernet(FALSE, inFixedValues, layerData, classifyOut);
}

static NTSTATUS RegisterOneCallout(PDEVICE_OBJECT dev,
                                   const GUID* calloutKey,
                                   const GUID* layerKey,
                                   FWPS_CALLOUT_CLASSIFY_FN1 classifyFn,
                                   PCWSTR name,
                                   UINT32* outId) {
    FWPS_CALLOUT1 cb = { 0 };
    cb.calloutKey = *calloutKey;
    cb.classifyFn = classifyFn;
    cb.notifyFn   = NangaWfpNotify;
    cb.flowDeleteFn = NangaWfpFlowDelete;
    NTSTATUS s = FwpsCalloutRegister1(dev, &cb, outId);
    if (!NT_SUCCESS(s)) return s;

    FWPM_CALLOUT0 mc = { 0 };
    mc.calloutKey = *calloutKey;
    mc.displayData.name = (PWSTR)name;
    mc.displayData.description = (PWSTR)name;
    mc.applicableLayer = *layerKey;
    s = FwpmCalloutAdd0(g_WfpEngine, &mc, NULL, NULL);
    if (!NT_SUCCESS(s) && s != STATUS_FWP_ALREADY_EXISTS) return s;

    FWPM_FILTER0 fl = { 0 };
    fl.layerKey = *layerKey;
    fl.subLayerKey = NangaSublayerGuid;
    fl.displayData.name = (PWSTR)name;
    fl.displayData.description = (PWSTR)name;
    fl.action.type = FWP_ACTION_CALLOUT_INSPECTION;
    fl.action.calloutKey = *calloutKey;
    fl.weight.type = FWP_EMPTY;
    return FwpmFilterAdd0(g_WfpEngine, &fl, NULL, NULL);
}

// Forward declaration (defined after WfpRetryThread)
NTSTATUS RegisterWfp(PDRIVER_OBJECT driverObj);

static VOID WfpRetryThread(PVOID Context) {
    PDRIVER_OBJECT driverObj = (PDRIVER_OBJECT)Context;
    LONG attempts = 0;
    while (!g_WfpRegistered && !g_DriverUnloading && attempts < WFP_MAX_RETRIES) {
        // Sleep on the unload event so DriverUnload can break us out of the
        // retry tick immediately instead of waiting up to WFP_RETRY_INTERVAL_MS.
        LARGE_INTEGER delay;
        delay.QuadPart = WFP_RETRY_INTERVAL_MS * -10000LL;
        NTSTATUS waitS = KeWaitForSingleObject(&g_UnloadEvent, Executive, KernelMode, FALSE, &delay);
        if (waitS == STATUS_SUCCESS || g_DriverUnloading) break;
        NTSTATUS s = RegisterWfp(driverObj);
        attempts++;
        DbgPrint("[SyscallLogger] WFP retry #%ld: 0x%08X\n", attempts, s);
        if (NT_SUCCESS(s)) {
            g_WfpRegistered = TRUE;
            DbgPrint("[SyscallLogger] WFP registered on attempt %ld.\n", attempts);
            break;
        }
    }
    if (!g_WfpRegistered && !g_DriverUnloading)
        DbgPrint("[SyscallLogger] WFP gave up after %d attempts.\n", WFP_MAX_RETRIES);
    PsTerminateSystemThread(STATUS_SUCCESS);
}

NTSTATUS RegisterWfp(PDRIVER_OBJECT driverObj) {
    UNICODE_STRING devName = RTL_CONSTANT_STRING(L"\\Device\\NangaNetMon");
    NTSTATUS s = IoCreateDevice(driverObj, 0, &devName, FILE_DEVICE_UNKNOWN, 0, FALSE, &g_NetDeviceObject);
    if (!NT_SUCCESS(s)) return s;

    // CRITICAL: open a DYNAMIC session. In a dynamic session, every filter,
    // management-callout, and sublayer added via this engine handle is
    // automatically deleted by WFP when FwpmEngineClose0 is called. Without
    // this flag, those objects persist after our driver unloads — packets
    // matching them then invoke a dangling callout reference and the system
    // bugchecks 0xCE (DRIVER_UNLOADED_WITHOUT_CANCELLING_PENDING_OPERATIONS).
    FWPM_SESSION0 session = { 0 };
    session.flags = FWPM_SESSION_FLAG_DYNAMIC;
    s = FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, &session, &g_WfpEngine);
    if (!NT_SUCCESS(s)) { IoDeleteDevice(g_NetDeviceObject); g_NetDeviceObject = NULL; return s; }

    FwpmTransactionBegin0(g_WfpEngine, 0);

    FWPM_SUBLAYER0 sub = { 0 };
    sub.subLayerKey = NangaSublayerGuid;
    sub.displayData.name = (PWSTR)L"NangaSublayer";
    sub.displayData.description = (PWSTR)L"Nanga EDR sublayer";
    sub.weight = 0x100;
    s = FwpmSubLayerAdd0(g_WfpEngine, &sub, NULL);
    if (!NT_SUCCESS(s) && s != STATUS_FWP_ALREADY_EXISTS) goto fail;

    s = RegisterOneCallout(g_NetDeviceObject, &NangaCalloutConnectV4Guid,
        &FWPM_LAYER_ALE_AUTH_CONNECT_V4, NangaClassifyConnectV4Cb,
        L"NangaConnectV4", &g_CalloutId_ConnectV4);
    if (!NT_SUCCESS(s)) goto fail;

    s = RegisterOneCallout(g_NetDeviceObject, &NangaCalloutConnectV6Guid,
        &FWPM_LAYER_ALE_AUTH_CONNECT_V6, NangaClassifyConnectV6Cb,
        L"NangaConnectV6", &g_CalloutId_ConnectV6);
    if (!NT_SUCCESS(s)) goto fail;

    s = RegisterOneCallout(g_NetDeviceObject, &NangaCalloutAcceptV4Guid,
        &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, NangaClassifyAcceptV4Cb,
        L"NangaAcceptV4", &g_CalloutId_AcceptV4);
    if (!NT_SUCCESS(s)) goto fail;

    s = RegisterOneCallout(g_NetDeviceObject, &NangaCalloutAcceptV6Guid,
        &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, NangaClassifyAcceptV6Cb,
        L"NangaAcceptV6", &g_CalloutId_AcceptV6);
    if (!NT_SUCCESS(s)) goto fail;

    // --- Transport layers (per-packet, PID available) ---
    s = RegisterOneCallout(g_NetDeviceObject, &NangaCalloutOutTransportV4Guid,
        &FWPM_LAYER_OUTBOUND_TRANSPORT_V4, NangaClassifyOutTransportV4Cb,
        L"NangaOutTransportV4", &g_CalloutId_OutTransportV4);
    if (!NT_SUCCESS(s)) goto fail;

    s = RegisterOneCallout(g_NetDeviceObject, &NangaCalloutOutTransportV6Guid,
        &FWPM_LAYER_OUTBOUND_TRANSPORT_V6, NangaClassifyOutTransportV6Cb,
        L"NangaOutTransportV6", &g_CalloutId_OutTransportV6);
    if (!NT_SUCCESS(s)) goto fail;

    s = RegisterOneCallout(g_NetDeviceObject, &NangaCalloutInTransportV4Guid,
        &FWPM_LAYER_INBOUND_TRANSPORT_V4, NangaClassifyInTransportV4Cb,
        L"NangaInTransportV4", &g_CalloutId_InTransportV4);
    if (!NT_SUCCESS(s)) goto fail;

    s = RegisterOneCallout(g_NetDeviceObject, &NangaCalloutInTransportV6Guid,
        &FWPM_LAYER_INBOUND_TRANSPORT_V6, NangaClassifyInTransportV6Cb,
        L"NangaInTransportV6", &g_CalloutId_InTransportV6);
    if (!NT_SUCCESS(s)) goto fail;

    // --- IP Packet layers (per-packet, NO PID available) ---
    s = RegisterOneCallout(g_NetDeviceObject, &NangaCalloutOutIPPktV4Guid,
        &FWPM_LAYER_OUTBOUND_IPPACKET_V4, NangaClassifyOutIPPktV4Cb,
        L"NangaOutIPPktV4", &g_CalloutId_OutIPPktV4);
    if (!NT_SUCCESS(s)) goto fail;

    s = RegisterOneCallout(g_NetDeviceObject, &NangaCalloutOutIPPktV6Guid,
        &FWPM_LAYER_OUTBOUND_IPPACKET_V6, NangaClassifyOutIPPktV6Cb,
        L"NangaOutIPPktV6", &g_CalloutId_OutIPPktV6);
    if (!NT_SUCCESS(s)) goto fail;

    s = RegisterOneCallout(g_NetDeviceObject, &NangaCalloutInIPPktV4Guid,
        &FWPM_LAYER_INBOUND_IPPACKET_V4, NangaClassifyInIPPktV4Cb,
        L"NangaInIPPktV4", &g_CalloutId_InIPPktV4);
    if (!NT_SUCCESS(s)) goto fail;

    s = RegisterOneCallout(g_NetDeviceObject, &NangaCalloutInIPPktV6Guid,
        &FWPM_LAYER_INBOUND_IPPACKET_V6, NangaClassifyInIPPktV6Cb,
        L"NangaInIPPktV6", &g_CalloutId_InIPPktV6);
    if (!NT_SUCCESS(s)) goto fail;

    // --- MAC Frame Ethernet layers (per-frame, NO PID available) ---
    s = RegisterOneCallout(g_NetDeviceObject, &NangaCalloutInMacEthGuid,
        &FWPM_LAYER_INBOUND_MAC_FRAME_ETHERNET, NangaClassifyInMacEthCb,
        L"NangaInMacEth", &g_CalloutId_InMacEth);
    if (!NT_SUCCESS(s)) goto fail;

    s = RegisterOneCallout(g_NetDeviceObject, &NangaCalloutOutMacEthGuid,
        &FWPM_LAYER_OUTBOUND_MAC_FRAME_ETHERNET, NangaClassifyOutMacEthCb,
        L"NangaOutMacEth", &g_CalloutId_OutMacEth);
    if (!NT_SUCCESS(s)) goto fail;

    s = FwpmTransactionCommit0(g_WfpEngine);
    if (!NT_SUCCESS(s)) goto fail;
    return STATUS_SUCCESS;

fail:
    FwpmTransactionAbort0(g_WfpEngine);
    if (g_CalloutId_ConnectV4) { FwpsCalloutUnregisterById0(g_CalloutId_ConnectV4); g_CalloutId_ConnectV4 = 0; }
    if (g_CalloutId_ConnectV6) { FwpsCalloutUnregisterById0(g_CalloutId_ConnectV6); g_CalloutId_ConnectV6 = 0; }
    if (g_CalloutId_AcceptV4)  { FwpsCalloutUnregisterById0(g_CalloutId_AcceptV4);  g_CalloutId_AcceptV4  = 0; }
    if (g_CalloutId_AcceptV6)  { FwpsCalloutUnregisterById0(g_CalloutId_AcceptV6);  g_CalloutId_AcceptV6  = 0; }
    if (g_CalloutId_OutTransportV4) { FwpsCalloutUnregisterById0(g_CalloutId_OutTransportV4); g_CalloutId_OutTransportV4 = 0; }
    if (g_CalloutId_OutTransportV6) { FwpsCalloutUnregisterById0(g_CalloutId_OutTransportV6); g_CalloutId_OutTransportV6 = 0; }
    if (g_CalloutId_InTransportV4)  { FwpsCalloutUnregisterById0(g_CalloutId_InTransportV4);  g_CalloutId_InTransportV4  = 0; }
    if (g_CalloutId_InTransportV6)  { FwpsCalloutUnregisterById0(g_CalloutId_InTransportV6);  g_CalloutId_InTransportV6  = 0; }
    if (g_CalloutId_OutIPPktV4) { FwpsCalloutUnregisterById0(g_CalloutId_OutIPPktV4); g_CalloutId_OutIPPktV4 = 0; }
    if (g_CalloutId_OutIPPktV6) { FwpsCalloutUnregisterById0(g_CalloutId_OutIPPktV6); g_CalloutId_OutIPPktV6 = 0; }
    if (g_CalloutId_InIPPktV4)  { FwpsCalloutUnregisterById0(g_CalloutId_InIPPktV4);  g_CalloutId_InIPPktV4  = 0; }
    if (g_CalloutId_InIPPktV6)  { FwpsCalloutUnregisterById0(g_CalloutId_InIPPktV6);  g_CalloutId_InIPPktV6  = 0; }
    if (g_CalloutId_InMacEth)   { FwpsCalloutUnregisterById0(g_CalloutId_InMacEth);   g_CalloutId_InMacEth   = 0; }
    if (g_CalloutId_OutMacEth)  { FwpsCalloutUnregisterById0(g_CalloutId_OutMacEth);  g_CalloutId_OutMacEth  = 0; }
    if (g_WfpEngine) { FwpmEngineClose0(g_WfpEngine); g_WfpEngine = NULL; }
    if (g_NetDeviceObject) { IoDeleteDevice(g_NetDeviceObject); g_NetDeviceObject = NULL; }
    return s;
}

// Unregister a single kernel callout, retrying on STATUS_DEVICE_BUSY while
// any in-flight classify completes. WFP guarantees in-flight count drops to
// zero shortly after the filter referencing the callout is removed.
// Without this retry, unregister returns STATUS_DEVICE_BUSY, we ignore it,
// and the still-registered callout fires after our driver image is unloaded
// (bugcheck 0xCE).
static VOID UnregisterCalloutWithRetry(UINT32* id) {
    if (*id == 0) return;
    for (int attempt = 0; attempt < 50; attempt++) {
        NTSTATUS s = FwpsCalloutUnregisterById0(*id);
        if (s != STATUS_DEVICE_BUSY) break;
        LARGE_INTEGER d; d.QuadPart = -1000000LL;   // 100 ms
        KeDelayExecutionThread(KernelMode, FALSE, &d);
    }
    *id = 0;
}

VOID UnregisterWfp(VOID) {
    // Step 1: close the management session FIRST. Because the session was
    // opened FWPM_SESSION_FLAG_DYNAMIC, WFP atomically removes every filter,
    // management-callout, and sublayer we added. New packets stop being
    // routed to our callouts the moment this returns.
    if (g_WfpEngine) { FwpmEngineClose0(g_WfpEngine); g_WfpEngine = NULL; }

    // Step 2: now that no new invocations can start, unregister the kernel
    // callouts. With-retry handles the brief window in which an already-
    // running classify is still executing.
    UnregisterCalloutWithRetry(&g_CalloutId_ConnectV4);
    UnregisterCalloutWithRetry(&g_CalloutId_ConnectV6);
    UnregisterCalloutWithRetry(&g_CalloutId_AcceptV4);
    UnregisterCalloutWithRetry(&g_CalloutId_AcceptV6);
    UnregisterCalloutWithRetry(&g_CalloutId_OutTransportV4);
    UnregisterCalloutWithRetry(&g_CalloutId_OutTransportV6);
    UnregisterCalloutWithRetry(&g_CalloutId_InTransportV4);
    UnregisterCalloutWithRetry(&g_CalloutId_InTransportV6);
    UnregisterCalloutWithRetry(&g_CalloutId_OutIPPktV4);
    UnregisterCalloutWithRetry(&g_CalloutId_OutIPPktV6);
    UnregisterCalloutWithRetry(&g_CalloutId_InIPPktV4);
    UnregisterCalloutWithRetry(&g_CalloutId_InIPPktV6);
    UnregisterCalloutWithRetry(&g_CalloutId_InMacEth);
    UnregisterCalloutWithRetry(&g_CalloutId_OutMacEth);

    // Step 3: only now is it safe to delete the device object the callouts
    // were registered against.
    if (g_NetDeviceObject) { IoDeleteDevice(g_NetDeviceObject); g_NetDeviceObject = NULL; }
}

VOID DriverUnload(PDRIVER_OBJECT DriverObject) {
    UNREFERENCED_PARAMETER(DriverObject);
    g_DriverUnloading = TRUE;
    // Wake any retry threads sleeping in KeWaitForSingleObject(&g_UnloadEvent).
    KeSetEvent(&g_UnloadEvent, IO_NO_INCREMENT, FALSE);
    // Wait for the WFP retry thread to actually exit before we tear down WFP
    // state — otherwise it could be mid-RegisterWfp while we Unregister, or
    // touch driver code after we return (bugcheck 0xCE).
    if (g_WfpRetryThread) {
        KeWaitForSingleObject(g_WfpRetryThread, Executive, KernelMode, FALSE, NULL);
        ObDereferenceObject(g_WfpRetryThread);
        g_WfpRetryThread = NULL;
    }
    UnregisterWfp();
    // Driver-audit teardown BEFORE any SSDT hook is removed: the worker
    // queries the module list through the saved original
    // NtQuerySystemInformation, and the inline trampolines live in our
    // image. This also restores dispatch-table entries and inline patches.
    DriverAuditShutdown();
    CmUnRegisterCallback(g_RegCookie);
    PsSetCreateProcessNotifyRoutineEx(ProcessNotify, TRUE);
    PsRemoveCreateThreadNotifyRoutine(ThreadNotify);
    
    if (g_SSDT) {
        REMOVE_HOOK(NtAllocVM) REMOVE_HOOK(NtProtectVM) REMOVE_HOOK(NtWriteVM) REMOVE_HOOK(NtReadVM)
        REMOVE_HOOK(NtFreeVM) REMOVE_HOOK(NtQueryVM) REMOVE_HOOK(NtQueueApc) REMOVE_HOOK(NtSetCtx)
        REMOVE_HOOK(NtGetCtx) REMOVE_HOOK(NtLoadDrv) REMOVE_HOOK(NtDupObj) REMOVE_HOOK(NtSuspend)
        REMOVE_HOOK(NtResume) REMOVE_HOOK(NtAlertResume) REMOVE_HOOK(NtQuerySys) REMOVE_HOOK(NtMapView)
        REMOVE_HOOK(NtUnmapView) REMOVE_HOOK(NtOpenProcess) REMOVE_HOOK(NtTerminateProcess)
        REMOVE_HOOK(NtTerminateThread) REMOVE_HOOK(NtOpenProcessToken) REMOVE_HOOK(NtOpenProcessTokenEx)
        REMOVE_HOOK(NtOpenThreadToken) REMOVE_HOOK(NtOpenThreadTokenEx) REMOVE_HOOK(NtSetInfoProcess)
        REMOVE_HOOK(NtQueryInfoProcess) REMOVE_HOOK(NtSetInfoThread) REMOVE_HOOK(NtQueryInfoThread)
        REMOVE_HOOK(NtClose) REMOVE_HOOK(NtDelayExecution) REMOVE_HOOK(NtCreateThreadEx)
        REMOVE_HOOK(NtCreateSection) REMOVE_HOOK(NtOpenSection) REMOVE_HOOK(NtCreateProcessEx)
        REMOVE_HOOK(NtCreateUserProcess)
        REMOVE_HOOK(NtAddAtom) REMOVE_HOOK(NtQueryInfoAtom) REMOVE_HOOK(NtOpenThread)
        REMOVE_HOOK(NtAdjustPrivToken) REMOVE_HOOK(NtImpersonateAnonToken)
        REMOVE_HOOK(NtFilterToken) REMOVE_HOOK(NtSetInfoToken)
        REMOVE_HOOK(NtAlpcConnect) REMOVE_HOOK(NtSecureConnect)
        REMOVE_HOOK(NtAlpcSendRecv) REMOVE_HOOK(NtCreateNamedPipe)
        REMOVE_HOOK(NtCreateWaitPort) REMOVE_HOOK(NtReplyWaitRecvPort)
        REMOVE_HOOK(NtSetSysInfo) REMOVE_HOOK(NtSysDebugCtl)
        REMOVE_HOOK(NtRaiseHardErr) REMOVE_HOOK(NtCreateSymLink)
        REMOVE_HOOK(NtAssignJob) REMOVE_HOOK(NtCreateTxn)
        // Driver-audit round: file / registry / event / directory hooks.
        REMOVE_HOOK(NtOpenFile) REMOVE_HOOK(NtCreateFile)
        REMOVE_HOOK(NtReadFile) REMOVE_HOOK(NtWriteFile)
        REMOVE_HOOK(NtDevIoCtlFile) REMOVE_HOOK(NtFsCtlFile)
        REMOVE_HOOK(NtQueryInfoFile) REMOVE_HOOK(NtSetInfoFile)
        REMOVE_HOOK(NtOpenKey) REMOVE_HOOK(NtCreateKey)
        REMOVE_HOOK(NtQueryValueKey) REMOVE_HOOK(NtSetValueKey)
        REMOVE_HOOK(NtDeleteValueKey) REMOVE_HOOK(NtDeleteKey)
        REMOVE_HOOK(NtUnloadDrv) REMOVE_HOOK(NtCreateEvent)
        REMOVE_HOOK(NtOpenEvent) REMOVE_HOOK(NtSetEvent)
        REMOVE_HOOK(NtOpenDirObj)
    }
#if defined(NANGA_ENABLE_WIN32K_HOOKS)
    // Remove Win32k SSDT hooks
    if (g_Win32kSSDT && g_Win32kInitialized) {
        if (g_SSN_NtUserSetWindowLongPtr) RemoveWin32kSSDTHook(g_SSN_NtUserSetWindowLongPtr, g_OrigEnt_NtUserSetWindowLongPtr, g_Cave_NtUserSetWindowLongPtr);
        if (g_SSN_NtUserSetProp)          RemoveWin32kSSDTHook(g_SSN_NtUserSetProp,          g_OrigEnt_NtUserSetProp,          g_Cave_NtUserSetProp);
        if (g_SSN_NtUserSendMessage)      RemoveWin32kSSDTHook(g_SSN_NtUserSendMessage,      g_OrigEnt_NtUserSendMessage,      g_Cave_NtUserSendMessage);
        if (g_SSN_NtUserPostMessage)      RemoveWin32kSSDTHook(g_SSN_NtUserPostMessage,      g_OrigEnt_NtUserPostMessage,      g_Cave_NtUserPostMessage);
        if (g_SSN_NtUserMessageCall)      RemoveWin32kSSDTHook(g_SSN_NtUserMessageCall,      g_OrigEnt_NtUserMessageCall,      g_Cave_NtUserMessageCall);
        DbgPrint("[SyscallLogger] Win32k hooks removed.\n");
    }
#endif
    // SSDT entries are restored.  Force every logical processor through a
    // synchronisation point so no core is left mid-decode of an instruction
    // stream that crossed the (now-deactivated) trampoline path — without
    // this, the subsequent delay is just a hopeful sleep, not a barrier.
    KeIpiGenericCall(NangaUnloadIpiNoop, 0);

    // Now give any thread parked inside a *blocking original syscall* —
    // called via our hook — time to wake, return through our short epilogue
    // (LOG_EVENT_END), and exit driver memory.  15 s covers realistic
    // NtDelayExecution / NtWaitForSingleObject windows bounded by callers,
    // while keeping `sc.exe stop` responsive.  Threads parked indefinitely
    // (e.g. KeWaitForSingleObject with no timeout) cannot be handled here;
    // that is a fundamental limitation of SSDT patching, not a bug.
    LARGE_INTEGER delay; delay.QuadPart = -150000000LL;   // 15 s (100ns units)
    KeDelayExecutionThread(KernelMode, FALSE, &delay);

    if (g_NtdllProc) { ObDereferenceObject(g_NtdllProc); g_NtdllProc = NULL; }

    // CRITICAL: null g_RingBuffer atomically BEFORE the unmap call.  All
    // hook macros early-out on `!g_RingBuffer`; without nulling first, a
    // straggler hook that passed the check pre-drain (yet got descheduled
    // before its first store) would touch unmapped memory when it resumes
    // after MmUnmapViewInSystemSpace.  MemoryBarrier makes the NULL visible
    // to all cores before we release the VA range to the OS.
    PVOID rb = InterlockedExchangePointer((PVOID*)&g_RingBuffer, NULL);
    MemoryBarrier();
    if (rb) MmUnmapViewInSystemSpace(rb);
    if (g_hSection) { ZwClose(g_hSection); g_hSection = NULL; }
    DbgPrint("[SyscallLogger] [-] Process Tree Nanga Sensor Unloaded.\n");
}

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath) {
    DriverObject->DriverUnload = DriverUnload;

    // Cache the service registry path so ReadSsnOverride() can resolve
    // <ServicePath>\Parameters\Ssns at hook-install time.  The IO manager
    // owns RegistryPath and frees it after DriverEntry returns, so we
    // must deep-copy into a driver-owned buffer.
    if (RegistryPath && RegistryPath->Buffer && RegistryPath->Length > 0 &&
        RegistryPath->Length < sizeof(g_RegistryPathBuf)) {
        RtlCopyMemory(g_RegistryPathBuf, RegistryPath->Buffer, RegistryPath->Length);
        g_RegistryPath.Buffer        = g_RegistryPathBuf;
        g_RegistryPath.Length        = RegistryPath->Length;
        g_RegistryPath.MaximumLength = sizeof(g_RegistryPathBuf);
        DbgPrint("[SyscallLogger] Service registry path: %wZ\n", &g_RegistryPath);
    }
    // Manual-reset, initially non-signaled. DriverUnload sets it to wake any
    // sleeping retry thread immediately.
    KeInitializeEvent(&g_UnloadEvent, NotificationEvent, FALSE);
    ExInitializeFastMutex(&g_PidCacheLock);
    RtlZeroMemory(g_PidCache, sizeof(g_PidCache));
    ExInitializeFastMutex(&g_HandleCacheLock);
    RtlZeroMemory(g_HandleCache, sizeof(g_HandleCache));
    if (!NT_SUCCESS(CreateSharedMemory())) return STATUS_UNSUCCESSFUL;

    // Resolve optional Ps* exports at runtime so the driver links cleanly
    // across WDK versions where these names aren't in the import lib.
    {
        UNICODE_STRING n;
        RtlInitUnicodeString(&n, L"PsGetNextProcess");
        g_PsGetNextProcess = (PsGetNextProcess_t)MmGetSystemRoutineAddress(&n);
        RtlInitUnicodeString(&n, L"PsGetProcessWin32Process");
        g_PsGetProcessWin32Process = (PsGetProcessWin32Process_t)MmGetSystemRoutineAddress(&n);
        RtlInitUnicodeString(&n, L"PsGetProcessInheritedFromUniqueProcessId");
        g_PsGetProcessInheritedFromUniqueProcessId = (PsGetProcessInheritedFromUniqueProcessId_t)MmGetSystemRoutineAddress(&n);
    }

    UNICODE_STRING altitude = RTL_CONSTANT_STRING(L"320000");
    CmRegisterCallbackEx(RegistryCallback, &altitude, DriverObject, NULL, &g_RegCookie, NULL);
    {
        // Ex variant requires IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY in the
        // PE header (linker /INTEGRITYCHECK).  If we got built without it,
        // the call returns STATUS_ACCESS_DENIED and we lose command-line
        // capture for child processes — log loudly so it's not a silent gap.
        NTSTATUS pn = PsSetCreateProcessNotifyRoutineEx(ProcessNotify, FALSE);
        if (!NT_SUCCESS(pn)) {
            DbgPrint("[SyscallLogger] PsSetCreateProcessNotifyRoutineEx FAILED 0x%08X — "
                     "rebuild with /INTEGRITYCHECK to capture child command lines.\n", pn);
        }
    }
    PsSetCreateThreadNotifyRoutine(ThreadNotify);

    g_SSDT = LocateSSDT();
    if (g_SSDT) {
        INSTALL_HOOK(NtAllocVM, L"ZwAllocateVirtualMemory") INSTALL_HOOK(NtProtectVM, L"ZwProtectVirtualMemory")
        // NtWriteVM/NtReadVM Zw stubs are NOT name-exported by ntoskrnl on
        // Win10 19045+ — must fall back to ntdll's user-mode stub.
        INSTALL_HOOK_UM(NtWriteVM, L"ZwWriteVirtualMemory", "NtWriteVirtualMemory")
        INSTALL_HOOK_UM(NtReadVM,  L"ZwReadVirtualMemory",  "NtReadVirtualMemory")
        INSTALL_HOOK(NtFreeVM, L"ZwFreeVirtualMemory") INSTALL_HOOK(NtQueryVM, L"ZwQueryVirtualMemory")
        // The following Zw* stubs are NOT name-exported by ntoskrnl on
        // Win10 19045+/Win11 — must fall back to user-mode ntdll resolution.
        INSTALL_HOOK_UM(NtQueueApc,    L"ZwQueueApcThread",       "NtQueueApcThread")
        INSTALL_HOOK_UM(NtSetCtx,      L"ZwSetContextThread",     "NtSetContextThread")
        INSTALL_HOOK_UM(NtGetCtx,      L"ZwGetContextThread",     "NtGetContextThread")
        INSTALL_HOOK(NtLoadDrv, L"ZwLoadDriver")
        INSTALL_HOOK(NtDupObj, L"ZwDuplicateObject")
        INSTALL_HOOK_UM(NtSuspend,     L"ZwSuspendThread",        "NtSuspendThread")
        INSTALL_HOOK_UM(NtResume,      L"ZwResumeThread",         "NtResumeThread")
        INSTALL_HOOK_UM(NtAlertResume, L"ZwAlertResumeThread",    "NtAlertResumeThread")
        INSTALL_HOOK(NtQuerySys, L"ZwQuerySystemInformation") INSTALL_HOOK(NtMapView, L"ZwMapViewOfSection")
        INSTALL_HOOK(NtUnmapView, L"ZwUnmapViewOfSection") INSTALL_HOOK(NtOpenProcess, L"ZwOpenProcess")
        INSTALL_HOOK(NtTerminateProcess, L"ZwTerminateProcess")
        INSTALL_HOOK_UM(NtTerminateThread, L"ZwTerminateThread",  "NtTerminateThread")
        INSTALL_HOOK(NtOpenProcessToken, L"ZwOpenProcessToken") INSTALL_HOOK(NtOpenProcessTokenEx, L"ZwOpenProcessTokenEx")
        INSTALL_HOOK(NtOpenThreadToken, L"ZwOpenThreadToken") INSTALL_HOOK(NtOpenThreadTokenEx, L"ZwOpenThreadTokenEx")
        INSTALL_HOOK(NtSetInfoProcess, L"ZwSetInformationProcess") INSTALL_HOOK(NtQueryInfoProcess, L"ZwQueryInformationProcess")
        INSTALL_HOOK(NtSetInfoThread, L"ZwSetInformationThread") INSTALL_HOOK(NtQueryInfoThread, L"ZwQueryInformationThread")
        INSTALL_HOOK(NtClose, L"ZwClose")
        INSTALL_HOOK_UM(NtDelayExecution, L"ZwDelayExecution",    "NtDelayExecution")
        // ZwCreateThreadEx is not name-exported from ntoskrnl on most
        // Win10/Win11 builds — INSTALL_HOOK_UM falls back to ntdll.
        INSTALL_HOOK_UM(NtCreateThreadEx, L"ZwCreateThreadEx",    "NtCreateThreadEx")
        INSTALL_HOOK(NtCreateSection, L"ZwCreateSection")
        INSTALL_HOOK(NtOpenSection, L"ZwOpenSection")
        INSTALL_HOOK(NtCreateProcessEx, L"ZwCreateProcessEx")
        // ZwCreateUserProcess is not name-exported by ntoskrnl on most builds;
        // INSTALL_HOOK_UM falls back to the ntdll user-mode stub.
        INSTALL_HOOK_UM(NtCreateUserProcess, L"ZwCreateUserProcess", "NtCreateUserProcess")
        INSTALL_HOOK_UM(NtAddAtom,        L"ZwAddAtom",                "NtAddAtom")
        INSTALL_HOOK_UM(NtQueryInfoAtom,  L"ZwQueryInformationAtom",   "NtQueryInformationAtom")
        INSTALL_HOOK(NtOpenThread, L"ZwOpenThread")
        // Token / privilege manipulation — ntdll fallback for stubs not name-
        // exported by ntoskrnl on Win10 19045+.
        INSTALL_HOOK_UM(NtAdjustPrivToken,    L"ZwAdjustPrivilegesToken",    "NtAdjustPrivilegesToken")
        INSTALL_HOOK_UM(NtImpersonateAnonToken,L"ZwImpersonateAnonymousToken","NtImpersonateAnonymousToken")
        INSTALL_HOOK_UM(NtFilterToken,        L"ZwFilterToken",              "NtFilterToken")
        INSTALL_HOOK_UM(NtSetInfoToken,       L"ZwSetInformationToken",      "NtSetInformationToken")
        // ALPC / legacy LPC / named pipe — C2 channel telemetry
        INSTALL_HOOK_UM(NtAlpcConnect,        L"ZwAlpcConnectPort",          "NtAlpcConnectPort")
        INSTALL_HOOK_UM(NtSecureConnect,      L"ZwSecureConnectPort",        "NtSecureConnectPort")
        INSTALL_HOOK_UM(NtAlpcSendRecv,       L"ZwAlpcSendWaitReceivePort",  "NtAlpcSendWaitReceivePort")
        INSTALL_HOOK_UM(NtCreateNamedPipe,    L"ZwCreateNamedPipeFile",      "NtCreateNamedPipeFile")
        INSTALL_HOOK_UM(NtCreateWaitPort,     L"ZwCreateWaitablePort",       "NtCreateWaitablePort")
        INSTALL_HOOK_UM(NtReplyWaitRecvPort,  L"ZwReplyWaitReceivePort",     "NtReplyWaitReceivePort")
        // System info / debug / hard error / symlink / job / TxF
        INSTALL_HOOK_UM(NtSetSysInfo,         L"ZwSetSystemInformation",     "NtSetSystemInformation")
        INSTALL_HOOK_UM(NtSysDebugCtl,        L"ZwSystemDebugControl",       "NtSystemDebugControl")
        INSTALL_HOOK_UM(NtRaiseHardErr,       L"ZwRaiseHardError",           "NtRaiseHardError")
        INSTALL_HOOK_UM(NtCreateSymLink,      L"ZwCreateSymbolicLinkObject", "NtCreateSymbolicLinkObject")
        INSTALL_HOOK_UM(NtAssignJob,          L"ZwAssignProcessToJobObject", "NtAssignProcessToJobObject")
        INSTALL_HOOK_UM(NtCreateTxn,          L"ZwCreateTransaction",        "NtCreateTransaction")
        // Driver-audit round: file / registry / event / directory hooks.
        // These fire system-wide at very high rates, so every body carries a
        // hard volume gate (driver-origin or tracked PID) before logging —
        // see driver_audit.c.
        INSTALL_HOOK(NtOpenFile,        L"ZwOpenFile")
        INSTALL_HOOK(NtCreateFile,      L"ZwCreateFile")
        INSTALL_HOOK(NtReadFile,        L"ZwReadFile")
        INSTALL_HOOK(NtWriteFile,       L"ZwWriteFile")
        INSTALL_HOOK(NtDevIoCtlFile,    L"ZwDeviceIoControlFile")
        INSTALL_HOOK(NtFsCtlFile,       L"ZwFsControlFile")
        INSTALL_HOOK(NtQueryInfoFile,   L"ZwQueryInformationFile")
        INSTALL_HOOK(NtSetInfoFile,     L"ZwSetInformationFile")
        INSTALL_HOOK(NtOpenKey,         L"ZwOpenKey")
        INSTALL_HOOK(NtCreateKey,       L"ZwCreateKey")
        INSTALL_HOOK(NtQueryValueKey,   L"ZwQueryValueKey")
        INSTALL_HOOK(NtSetValueKey,     L"ZwSetValueKey")
        INSTALL_HOOK(NtDeleteValueKey,  L"ZwDeleteValueKey")
        INSTALL_HOOK(NtDeleteKey,       L"ZwDeleteKey")
        INSTALL_HOOK(NtUnloadDrv,       L"ZwUnloadDriver")
        INSTALL_HOOK(NtCreateEvent,     L"ZwCreateEvent")
        INSTALL_HOOK(NtOpenEvent,       L"ZwOpenEvent")
        INSTALL_HOOK(NtSetEvent,        L"ZwSetEvent")
        INSTALL_HOOK(NtOpenDirObj,      L"ZwOpenDirectoryObject")
#if defined(NANGA_ENABLE_WIN32K_HOOKS)
        // Win32k SSDT hooks (GUI injection detection). Deferred if no GUI process exists yet.
        g_Win32kSSDT = LocateWin32kSSDT();
        if (g_Win32kSSDT && ResolveWin32kSSNs(g_Win32kSSDT)) {
            InstallWin32kHooks();
        }
#endif
    }
#if defined(NANGA_ENABLE_WIN32K_HOOKS)
    // If Win32k hooks not installed yet, spawn retry thread (GUI processes may not exist at boot)
    if (!g_Win32kInitialized) {
        HANDLE hWin32kThread = NULL;
        NTSTATUS ts = PsCreateSystemThread(&hWin32kThread, THREAD_ALL_ACCESS, NULL, NULL, NULL, Win32kRetryThread, NULL);
        if (NT_SUCCESS(ts)) ZwClose(hWin32kThread);
    }
#endif
    // Driver-audit worker (target resolution, unload detection, inline-hook
    // install). Must run AFTER the INSTALL_HOOK block above: the worker
    // queries the module list through the saved original
    // NtQuerySystemInformation.
    NTSTATUS da = DriverAuditInit();
    if (!NT_SUCCESS(da)) DbgPrint("[SyscallLogger] driver-audit init failed 0x%08X\n", da);

    // Network monitoring is best-effort — if BFE isn't ready yet (boot
    // ordering) we spawn a retry thread so WFP callouts register once
    // BFE comes online. The SSDT/registry sensor works immediately.
    NTSTATUS wfp = RegisterWfp(DriverObject);
    if (NT_SUCCESS(wfp)) {
        g_WfpRegistered = TRUE;
        DbgPrint("[SyscallLogger] WFP registered on first attempt.\n");
    } else {
        DbgPrint("[SyscallLogger] WFP initial reg failed (0x%08X), spawning retry thread.\n", wfp);
        HANDLE hThread = NULL;
        NTSTATUS ts = PsCreateSystemThread(&hThread, THREAD_ALL_ACCESS, NULL, NULL, NULL, WfpRetryThread, DriverObject);
        if (NT_SUCCESS(ts)) {
            // Take a referenced pointer so DriverUnload can KeWait on it.
            // The thread keeps running after we close the handle.
            ObReferenceObjectByHandle(hThread, SYNCHRONIZE, *PsThreadType,
                                      KernelMode, &g_WfpRetryThread, NULL);
            ZwClose(hThread);
        }
    }
    DbgPrint("[SyscallLogger] [+] Process Tree Nanga Sensor Active.\n"); return STATUS_SUCCESS;
}