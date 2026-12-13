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
// Core Structures, Dynamic Offsets & Synchronization Globals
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
static EX_RUNDOWN_REF g_RingRundown;
static volatile BOOLEAN g_RingRundownInit = FALSE;
#define NANGA_RING_MDL_CHUNK_SIZE (4U * 1024U * 1024U)
#define NANGA_MAX_RING_MDLS       32
static PMDL  g_RingMdls[NANGA_MAX_RING_MDLS];
static ULONG g_RingMdlCount = 0;

PSYSTEM_SERVICE_TABLE g_SSDT = NULL;
PSYSTEM_SERVICE_TABLE g_Win32kSSDT = NULL;
LARGE_INTEGER g_RegCookie;
static BOOLEAN g_RegCallbackRegistered = FALSE;
static BOOLEAN g_ProcessNotifyRegistered = FALSE;
static BOOLEAN g_ThreadNotifyRegistered = FALSE;

// Active hook & async completion counters for deterministic DriverUnload draining.
static volatile LONG g_ActiveHookCalls = 0;
static volatile LONG g_DaPendingCompletions = 0;

// Early-bird injection notification event (\BaseNamedObjects\NangaInjectEvent).
static HANDLE  g_hInjectEvent = NULL;
static PKEVENT g_InjectEvent  = NULL;

// Win32k SSDT hooks (shadow table for GUI syscalls)
static volatile BOOLEAN g_Win32kInitialized = FALSE;
static PVOID g_Win32kRetryThread = NULL;
ULONG g_SSN_NtUserSetWindowLongPtr = 0; LONG g_OrigEnt_NtUserSetWindowLongPtr = 0; PVOID g_OrigAddr_NtUserSetWindowLongPtr = NULL; PVOID g_Cave_NtUserSetWindowLongPtr = NULL;
ULONG g_SSN_NtUserSetProp = 0;          LONG g_OrigEnt_NtUserSetProp = 0;          PVOID g_OrigAddr_NtUserSetProp = NULL;          PVOID g_Cave_NtUserSetProp = NULL;
ULONG g_SSN_NtUserSendMessage = 0;      LONG g_OrigEnt_NtUserSendMessage = 0;      PVOID g_OrigAddr_NtUserSendMessage = NULL;      PVOID g_Cave_NtUserSendMessage = NULL;
ULONG g_SSN_NtUserPostMessage = 0;      LONG g_OrigEnt_NtUserPostMessage = 0;      PVOID g_OrigAddr_NtUserPostMessage = NULL;      PVOID g_Cave_NtUserPostMessage = NULL;
ULONG g_SSN_NtUserMessageCall = 0;      LONG g_OrigEnt_NtUserMessageCall = 0;      PVOID g_OrigAddr_NtUserMessageCall = NULL;      PVOID g_Cave_NtUserMessageCall = NULL;
#define WIN32K_MAX_RETRIES 30
#define WIN32K_RETRY_INTERVAL_MS 3000

// WFP deferred registration state
static volatile BOOLEAN g_WfpRegistered = FALSE;
static volatile BOOLEAN g_DriverUnloading = FALSE;
static PVOID g_WfpRetryThread = NULL;
static KEVENT g_UnloadEvent;
#define WFP_MAX_RETRIES 30
#define WFP_RETRY_INTERVAL_MS 2000

// Service registry path cache (Parameters\Ssns and Parameters\Offsets).
#define NANGA_REGPATH_MAX 512
static WCHAR g_RegistryPathBuf[NANGA_REGPATH_MAX];
static UNICODE_STRING g_RegistryPath = { 0, 0, NULL };

// Dynamic OS structure offsets (populated in DriverEntry via RtlGetVersion +
// optional HKLM\...\Nanga_Core\Parameters\Offsets overrides).
static ULONG g_OffKthreadTrapFrame   = 0x90; // Win10 1903+ / Win11 x64 default (0x80 on older builds)
static ULONG g_OffPebLdr             = 0x18;
static ULONG g_OffLdrInMemOrder      = 0x20;
static ULONG g_OffLdrInMemField      = 0x10;
static ULONG g_OffLdrDllBase         = 0x30;
static ULONG g_OffLdrSize            = 0x40;
static ULONG g_OffLdrBaseName        = 0x58;
static ULONG g_OffKldrDllBase        = 0x30;
static ULONG g_OffKldrSize           = 0x40;

// Cached per-boot ntdll.dll user-mode base & size for direct/indirect syscall detection.
static ULONG64 g_NtdllBase = 0;
static ULONG64 g_NtdllSize = 0;

extern PCHAR PsGetProcessImageFileName(PEPROCESS Process);
extern PVOID PsGetProcessPeb(PEPROCESS Process);
NTKERNELAPI POBJECT_TYPE ObGetObjectType(PVOID Object);
typedef PEPROCESS (*PsGetNextProcess_t)(PEPROCESS Process);
typedef PVOID     (*PsGetProcessWin32Process_t)(PEPROCESS Process);
typedef HANDLE    (*PsGetProcessInheritedFromUniqueProcessId_t)(PEPROCESS Process);
typedef PVOID     (*PsGetProcessWow64Process_t)(PEPROCESS Process);
static PsGetNextProcess_t                         g_PsGetNextProcess = NULL;
static PsGetProcessWin32Process_t                 g_PsGetProcessWin32Process = NULL;
static PsGetProcessInheritedFromUniqueProcessId_t g_PsGetProcessInheritedFromUniqueProcessId = NULL;
static PsGetProcessWow64Process_t                 g_PsGetProcessWow64Process = NULL;

#ifndef RTL_ATOM
typedef USHORT RTL_ATOM;
#endif
#ifndef PRTL_ATOM
typedef RTL_ATOM *PRTL_ATOM;
#endif

// ===================================================================
// Dynamic OS Offset Discovery (RtlGetVersion + Registry Overrides)
// ===================================================================
static ULONG ReadRegDwordParam(PCWSTR subKey, PCWSTR valueName, ULONG fallback) {
    if (g_RegistryPath.Length == 0 || !subKey || !valueName) return fallback;
    USHORT baseChars = g_RegistryPath.Length / sizeof(WCHAR);
    ULONG subChars = 0; while (subKey[subChars]) subChars++;
    if ((SIZE_T)baseChars + subChars >= NANGA_REGPATH_MAX) return fallback;

    WCHAR fullPath[NANGA_REGPATH_MAX];
    RtlCopyMemory(fullPath, g_RegistryPath.Buffer, g_RegistryPath.Length);
    RtlCopyMemory(fullPath + baseChars, subKey, subChars * sizeof(WCHAR));

    UNICODE_STRING keyPath;
    keyPath.Buffer        = fullPath;
    keyPath.Length        = (USHORT)((baseChars + subChars) * sizeof(WCHAR));
    keyPath.MaximumLength = sizeof(fullPath);

    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &keyPath, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    HANDLE hKey = NULL;
    if (!NT_SUCCESS(ZwOpenKey(&hKey, KEY_READ, &oa))) return fallback;

    UNICODE_STRING valNameUS;
    RtlInitUnicodeString(&valNameUS, valueName);
    UCHAR buf[sizeof(KEY_VALUE_PARTIAL_INFORMATION) + sizeof(ULONG)];
    ULONG resultLen = 0;
    ULONG out = fallback;
    if (NT_SUCCESS(ZwQueryValueKey(hKey, &valNameUS, KeyValuePartialInformation, buf, sizeof(buf), &resultLen))) {
        PKEY_VALUE_PARTIAL_INFORMATION pi = (PKEY_VALUE_PARTIAL_INFORMATION)buf;
        if (pi->Type == REG_DWORD && pi->DataLength == sizeof(ULONG)) {
            out = *(ULONG*)pi->Data;
        }
    }
    ZwClose(hKey);
    return out;
}

static VOID InitDynamicOffsets(VOID) {
    RTL_OSVERSIONINFOW ver;
    RtlZeroMemory(&ver, sizeof(ver));
    ver.dwOSVersionInfoSize = sizeof(ver);
    if (NT_SUCCESS(RtlGetVersion(&ver))) {
        // KTHREAD.TrapFrame is 0x90 across all x64 Windows 10/11 builds (14393..26100+).
        g_OffKthreadTrapFrame = 0x90;
        DbgPrint("[SyscallLogger] OS Build %lu.%lu.%lu -> KTHREAD.TrapFrame=0x%X\n",
                 ver.dwMajorVersion, ver.dwMinorVersion, ver.dwBuildNumber, g_OffKthreadTrapFrame);
    }
    g_OffKthreadTrapFrame = ReadRegDwordParam(L"\\Parameters\\Offsets", L"KthreadTrapFrame", g_OffKthreadTrapFrame);
    g_OffPebLdr           = ReadRegDwordParam(L"\\Parameters\\Offsets", L"PebLdr",           g_OffPebLdr);
    g_OffLdrInMemOrder    = ReadRegDwordParam(L"\\Parameters\\Offsets", L"LdrInMemOrder",    g_OffLdrInMemOrder);
    g_OffLdrInMemField    = ReadRegDwordParam(L"\\Parameters\\Offsets", L"LdrInMemField",    g_OffLdrInMemField);
    g_OffLdrDllBase       = ReadRegDwordParam(L"\\Parameters\\Offsets", L"LdrDllBase",       g_OffLdrDllBase);
    g_OffLdrSize          = ReadRegDwordParam(L"\\Parameters\\Offsets", L"LdrSize",          g_OffLdrSize);
    g_OffLdrBaseName      = ReadRegDwordParam(L"\\Parameters\\Offsets", L"LdrBaseName",      g_OffLdrBaseName);
    g_OffKldrDllBase      = ReadRegDwordParam(L"\\Parameters\\Offsets", L"KldrDllBase",      g_OffKldrDllBase);
    g_OffKldrSize         = ReadRegDwordParam(L"\\Parameters\\Offsets", L"KldrSize",         g_OffKldrSize);
}

// ===================================================================
// Safe User/Kernel Memory Read Helpers (ProbeForRead + MmCopyMemory)
// ===================================================================
static BOOLEAN SafeCopyKernel(PVOID dst, const VOID* src, SIZE_T len) {
    if (!dst || !src || len == 0) return FALSE;
    if (KeGetCurrentIrql() <= APC_LEVEL) {
        MM_COPY_ADDRESS mmAddr;
        mmAddr.VirtualAddress = (PVOID)src;
        SIZE_T copied = 0;
        return NT_SUCCESS(MmCopyMemory(dst, mmAddr, len, MM_COPY_MEMORY_VIRTUAL, &copied)) && copied == len;
    }
    ULONG_PTR cur = (ULONG_PTR)src;
    ULONG_PTR end = cur + len - 1;
    if (end < cur) return FALSE;
    for (ULONG_PTR p = cur & ~(ULONG_PTR)(PAGE_SIZE - 1);
         p <= (end & ~(ULONG_PTR)(PAGE_SIZE - 1));
         p += PAGE_SIZE) {
        if (!MmIsAddressValid((PVOID)p)) return FALSE;
        if (p + PAGE_SIZE < p) break;
    }
    RtlCopyMemory(dst, src, len);
    return TRUE;
}

static BOOLEAN SafeReadUserMemory(PVOID dst, const VOID* src, SIZE_T len) {
    if (!dst || !src || len == 0) return FALSE;
    if (KeGetCurrentIrql() > APC_LEVEL) return FALSE;
    __try {
        ProbeForRead((PVOID)src, len, 1);
        RtlCopyMemory(dst, src, len);
        return TRUE;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return FALSE;
    }
}

static BOOLEAN SafeCopyFromUser(PVOID dst, const VOID* src, SIZE_T len) {
    if (!dst || !src || len == 0) return FALSE;
    if (ExGetPreviousMode() == UserMode) {
        return SafeReadUserMemory(dst, src, len);
    }
    return SafeCopyKernel(dst, src, len);
}

static PSYSCALL_LOG_BUFFER NangaAcquireRing(VOID) {
    if (!g_RingRundownInit) return NULL;
    if (!ExAcquireRundownProtection(&g_RingRundown)) return NULL;
    PSYSCALL_LOG_BUFFER lb = (PSYSCALL_LOG_BUFFER)g_RingBuffer;
    if (!lb) {
        ExReleaseRundownProtection(&g_RingRundown);
        return NULL;
    }
    return lb;
}

static __forceinline VOID NangaReleaseRing(VOID) {
    ExReleaseRundownProtection(&g_RingRundown);
}

static VOID CopyStringSafe(PUCHAR Dest, PCUNICODE_STRING Source) {
    if (!Dest || !Source) return;
    UNICODE_STRING localUs = { 0 };
    if (!SafeCopyFromUser(&localUs, (PVOID)Source, sizeof(UNICODE_STRING))) return;
    if (!localUs.Buffer || localUs.Length == 0) return;

    ULONG wchars = localUs.Length / sizeof(WCHAR);
    if (wchars > MAX_PAYLOAD - 1) wchars = MAX_PAYLOAD - 1;
    WCHAR wbuf[MAX_PAYLOAD];
    if (!SafeCopyFromUser(wbuf, localUs.Buffer, wchars * sizeof(WCHAR))) return;

    for (ULONG i = 0; i < wchars; i++) {
        WCHAR w = wbuf[i];
        Dest[i] = (w >= 0x20 && w < 0x7F) ? (UCHAR)w : ((w == 0x09) ? ' ' : '.');
    }
    Dest[wchars] = '\0';
}

static VOID CopyObjectAttributesNameSafe(PUCHAR Dest, POBJECT_ATTRIBUTES ObjectAttributes) {
    if (!Dest || !ObjectAttributes) return;
    OBJECT_ATTRIBUTES localOa;
    if (!SafeCopyFromUser(&localOa, ObjectAttributes, sizeof(OBJECT_ATTRIBUTES))) return;
    if (localOa.ObjectName) CopyStringSafe(Dest, localOa.ObjectName);
}

// ===================================================================
// IRQL-Safe Sharded Hash Table: PID -> {PPID, ImageName, IsWow64}
// Legal at DISPATCH_LEVEL (used by WFP callouts + all hooks).
// ===================================================================
#define PID_CACHE_BUCKETS 4096
typedef struct _PID_CACHE_ENTRY {
    ULONG   Pid;
    ULONG   Ppid;
    UCHAR   Image[MAX_IMAGE_NAME];
    BOOLEAN IsWow64;
    BOOLEAN Valid;
} PID_CACHE_ENTRY;

static PID_CACHE_ENTRY g_PidCache[PID_CACHE_BUCKETS];
static EX_SPIN_LOCK    g_PidCacheLock = 0;

static __forceinline ULONG PidCacheHash(ULONG pid) {
    return ((pid >> 2) * 2654435761u) & (PID_CACHE_BUCKETS - 1);
}

static VOID CachePut(ULONG pid, ULONG ppid, const UCHAR* image16, BOOLEAN isWow64) {
    if (pid == 0) return;
    ULONG slot = PidCacheHash(pid);
    KIRQL irql = ExAcquireSpinLockExclusive(&g_PidCacheLock);
    for (ULONG probe = 0; probe < 8; probe++) {
        ULONG idx = (slot + probe) & (PID_CACHE_BUCKETS - 1);
        if (!g_PidCache[idx].Valid || g_PidCache[idx].Pid == pid || probe == 7) {
            g_PidCache[idx].Pid     = pid;
            g_PidCache[idx].Ppid    = ppid;
            g_PidCache[idx].IsWow64 = isWow64;
            if (image16) RtlCopyMemory(g_PidCache[idx].Image, image16, MAX_IMAGE_NAME);
            else RtlZeroMemory(g_PidCache[idx].Image, MAX_IMAGE_NAME);
            g_PidCache[idx].Valid   = TRUE;
            break;
        }
    }
    ExReleaseSpinLockExclusive(&g_PidCacheLock, irql);
}

static VOID CacheRemove(ULONG pid) {
    if (pid == 0) return;
    ULONG slot = PidCacheHash(pid);
    KIRQL irql = ExAcquireSpinLockExclusive(&g_PidCacheLock);
    for (ULONG probe = 0; probe < 8; probe++) {
        ULONG idx = (slot + probe) & (PID_CACHE_BUCKETS - 1);
        if (g_PidCache[idx].Valid && g_PidCache[idx].Pid == pid) {
            g_PidCache[idx].Valid = FALSE;
            break;
        }
    }
    ExReleaseSpinLockExclusive(&g_PidCacheLock, irql);
}

static BOOLEAN CacheGet(ULONG pid, PULONG outPpid, PUCHAR outImage16, PBOOLEAN outWow64) {
    if (pid == 0) return FALSE;
    BOOLEAN found = FALSE;
    ULONG slot = PidCacheHash(pid);
    KIRQL irql = ExAcquireSpinLockShared(&g_PidCacheLock);
    for (ULONG probe = 0; probe < 8; probe++) {
        ULONG idx = (slot + probe) & (PID_CACHE_BUCKETS - 1);
        if (g_PidCache[idx].Valid && g_PidCache[idx].Pid == pid) {
            if (outPpid)    *outPpid = g_PidCache[idx].Ppid;
            if (outImage16) RtlCopyMemory(outImage16, g_PidCache[idx].Image, MAX_IMAGE_NAME);
            if (outWow64)   *outWow64 = g_PidCache[idx].IsWow64;
            found = TRUE;
            break;
        }
    }
    ExReleaseSpinLockShared(&g_PidCacheLock, irql);
    return found;
}

static VOID ResolvePidInfoEx(ULONG pid, PULONG outPpid, PUCHAR outImage16, PBOOLEAN outWow64) {
    if (outPpid)    *outPpid = 0;
    if (outImage16) RtlZeroMemory(outImage16, MAX_IMAGE_NAME);
    if (outWow64)   *outWow64 = FALSE;
    if (pid == 0) return;
    if (CacheGet(pid, outPpid, outImage16, outWow64)) return;

    // PsLookupProcessByProcessId requires IRQL <= APC_LEVEL.
    if (KeGetCurrentIrql() > APC_LEVEL) return;

    PEPROCESS ep = NULL;
    if (NT_SUCCESS(PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)pid, &ep))) {
        UCHAR localImg[MAX_IMAGE_NAME] = { 0 };
        PCHAR img = PsGetProcessImageFileName(ep);
        if (img) RtlCopyMemory(localImg, img, MAX_IMAGE_NAME - 1);
        ULONG localPpid = g_PsGetProcessInheritedFromUniqueProcessId
            ? (ULONG)(ULONG_PTR)g_PsGetProcessInheritedFromUniqueProcessId(ep)
            : 0;
        BOOLEAN isWow64 = (g_PsGetProcessWow64Process && g_PsGetProcessWow64Process(ep) != NULL);
        ObDereferenceObject(ep);

        if (outImage16) RtlCopyMemory(outImage16, localImg, MAX_IMAGE_NAME);
        if (outPpid)    *outPpid = localPpid;
        if (outWow64)   *outWow64 = isWow64;
        CachePut(pid, localPpid, localImg, isWow64);
    }
}

static VOID ResolvePidInfo(ULONG pid, PULONG outPpid, PUCHAR outImage16) {
    ResolvePidInfoEx(pid, outPpid, outImage16, NULL);
}

// ===================================================================
// Sharded IRQL-Safe Handle Resolution Cache (16 shards x 256 buckets = 4096)
// ===================================================================
#define HANDLE_CACHE_SHARDS  16
#define HANDLE_CACHE_BUCKETS 256
#define HANDLE_CACHE_NAME_SZ 200

typedef struct _HANDLE_CACHE_ENTRY {
    ULONG     CallerPid;
    ULONG_PTR HandleValue;
    ULONG     ResolvedPid;
    UCHAR     ResolvedImage[MAX_IMAGE_NAME];
    UCHAR     ObjectName[HANDLE_CACHE_NAME_SZ];
    BOOLEAN   Valid;
} HANDLE_CACHE_ENTRY;

static HANDLE_CACHE_ENTRY g_HandleCache[HANDLE_CACHE_SHARDS][HANDLE_CACHE_BUCKETS];
static EX_SPIN_LOCK       g_HandleCacheLocks[HANDLE_CACHE_SHARDS];

static __forceinline ULONG HandleCacheShard(ULONG pid) {
    return (pid >> 2) & (HANDLE_CACHE_SHARDS - 1);
}

static __forceinline ULONG HandleCacheBucket(ULONG pid, ULONG_PTR handle) {
    return (ULONG)((pid * 2654435761u) ^ (ULONG)(handle >> 2)) & (HANDLE_CACHE_BUCKETS - 1);
}

static BOOLEAN HandleCacheLookup(ULONG pid, ULONG_PTR h,
                                 PULONG outPid, PUCHAR outImage16,
                                 PUCHAR outName, ULONG nameSize) {
    BOOLEAN hit = FALSE;
    ULONG shard = HandleCacheShard(pid);
    ULONG slot  = HandleCacheBucket(pid, h);
    KIRQL irql  = ExAcquireSpinLockShared(&g_HandleCacheLocks[shard]);
    HANDLE_CACHE_ENTRY* e = &g_HandleCache[shard][slot];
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
    ExReleaseSpinLockShared(&g_HandleCacheLocks[shard], irql);
    return hit;
}

static VOID HandleCacheStore(ULONG pid, ULONG_PTR h, ULONG resolvedPid,
                             const UCHAR* resolvedImage, const UCHAR* objectName) {
    ULONG shard = HandleCacheShard(pid);
    ULONG slot  = HandleCacheBucket(pid, h);
    KIRQL irql  = ExAcquireSpinLockExclusive(&g_HandleCacheLocks[shard]);
    HANDLE_CACHE_ENTRY* e = &g_HandleCache[shard][slot];
    e->CallerPid   = pid;
    e->HandleValue = h;
    e->ResolvedPid = resolvedPid;
    if (resolvedImage) RtlCopyMemory(e->ResolvedImage, resolvedImage, MAX_IMAGE_NAME);
    else RtlZeroMemory(e->ResolvedImage, MAX_IMAGE_NAME);
    if (objectName) {
        ULONG i = 0;
        while (i < HANDLE_CACHE_NAME_SZ - 1 && objectName[i]) { e->ObjectName[i] = objectName[i]; i++; }
        e->ObjectName[i] = 0;
    } else {
        e->ObjectName[0] = 0;
    }
    e->Valid = TRUE;
    ExReleaseSpinLockExclusive(&g_HandleCacheLocks[shard], irql);
}

static VOID HandleCacheInvalidate(ULONG pid, ULONG_PTR h) {
    ULONG shard = HandleCacheShard(pid);
    ULONG slot  = HandleCacheBucket(pid, h);
    KIRQL irql  = ExAcquireSpinLockExclusive(&g_HandleCacheLocks[shard]);
    HANDLE_CACHE_ENTRY* e = &g_HandleCache[shard][slot];
    if (e->Valid && e->CallerPid == pid && e->HandleValue == h) e->Valid = FALSE;
    ExReleaseSpinLockExclusive(&g_HandleCacheLocks[shard], irql);
}

static VOID HandleCacheInvalidateProcess(ULONG pid) {
    if (pid == 0) return;
    ULONG shard = HandleCacheShard(pid);
    KIRQL irql  = ExAcquireSpinLockExclusive(&g_HandleCacheLocks[shard]);
    for (ULONG i = 0; i < HANDLE_CACHE_BUCKETS; i++) {
        if (g_HandleCache[shard][i].Valid && g_HandleCache[shard][i].CallerPid == pid)
            g_HandleCache[shard][i].Valid = FALSE;
    }
    ExReleaseSpinLockExclusive(&g_HandleCacheLocks[shard], irql);
}

static VOID ResolveHandleAll(HANDLE h, PULONG outPid, PUCHAR outImage16,
                             PUCHAR outName, ULONG nameSize) {
    if (outPid) *outPid = 0;
    if (outImage16) RtlZeroMemory(outImage16, MAX_IMAGE_NAME);
    if (outName && nameSize > 0) outName[0] = 0;
    if (h == NULL) return;

    if (h == NtCurrentProcess() || h == NtCurrentThread()) {
        ULONG pid = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
        if (outPid) *outPid = pid;
        if (outImage16) { ULONG _ppid; ResolvePidInfo(pid, &_ppid, outImage16); }
        return;
    }

    ULONG callerPid = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
    if (HandleCacheLookup(callerPid, (ULONG_PTR)h, outPid, outImage16, outName, nameSize))
        return;

    if (KeGetCurrentIrql() != PASSIVE_LEVEL || KeAreAllApcsDisabled()) return;

    KPROCESSOR_MODE accessMode = ExGetPreviousMode();
    ULONG resolvedPid = 0;
    UCHAR resolvedImage[MAX_IMAGE_NAME] = { 0 };
    UCHAR objectName[HANDLE_CACHE_NAME_SZ] = { 0 };
    BOOLEAN resolved = FALSE;

    PEPROCESS ep = NULL;
    if (NT_SUCCESS(ObReferenceObjectByHandle(h, 0, *PsProcessType, accessMode, (PVOID*)&ep, NULL))) {
        resolvedPid = (ULONG)(ULONG_PTR)PsGetProcessId(ep);
        PCHAR img = PsGetProcessImageFileName(ep);
        if (img) RtlCopyMemory(resolvedImage, img, MAX_IMAGE_NAME - 1);
        ObDereferenceObject(ep);
        resolved = TRUE;
    }

    if (!resolved) {
        PETHREAD et = NULL;
        if (NT_SUCCESS(ObReferenceObjectByHandle(h, 0, *PsThreadType, accessMode, (PVOID*)&et, NULL))) {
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

    if (!resolved) {
        PVOID obj = NULL;
        if (!NT_SUCCESS(ObReferenceObjectByHandle(h, 0, NULL, accessMode, &obj, NULL))) return;
        // Skip ObQueryNameString on FILE_OBJECTs: querying a synchronous named pipe or
        // busy file handle inside NtClose/hooks deadlocks on FileObject->Lock in npfs/NTFS.
        // File paths are already captured safely by the minifilter stream context.
        if (ObGetObjectType(obj) != *IoFileObjectType) {
            PUCHAR rawBuf = (PUCHAR)ExAllocatePoolWithTag(NonPagedPoolNx, 1024, 'mNgN');
            if (rawBuf) {
                POBJECT_NAME_INFORMATION oni = (POBJECT_NAME_INFORMATION)rawBuf;
                ULONG returned = 0;
                if (NT_SUCCESS(ObQueryNameString(obj, oni, 1024, &returned))
                    && oni->Name.Buffer && oni->Name.Length > 0) {
                    ULONG len = oni->Name.Length / sizeof(WCHAR);
                    if (len > HANDLE_CACHE_NAME_SZ - 1) len = HANDLE_CACHE_NAME_SZ - 1;
                    for (ULONG i = 0; i < len; i++) objectName[i] = (UCHAR)oni->Name.Buffer[i];
                    objectName[len] = 0;
                }
                ExFreePoolWithTag(rawBuf, 'mNgN');
            }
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

static ULONG ResolveProcHandleToPid(HANDLE h, PUCHAR outImage16) {
    ULONG pid = 0;
    ResolveHandleAll(h, &pid, outImage16, NULL, 0);
    return pid;
}

static ULONG ResolveThreadHandleToPid(HANDLE h, PUCHAR outImage16) {
    ULONG pid = 0;
    ResolveHandleAll(h, &pid, outImage16, NULL, 0);
    return pid;
}

static VOID ResolveHandleNameKernel(HANDLE h, PUCHAR outName, ULONG outSize) {
    ResolveHandleAll(h, NULL, NULL, outName, outSize);
}

static VOID StampHandleName(HANDLE h, PUCHAR payload) {
    if (!payload || payload[0]) return;
    ResolveHandleNameKernel(h, payload, MAX_PAYLOAD);
}

static VOID CopyAsciiToPayload(PUCHAR dest, const UCHAR* src) {
    if (!dest || !src) return;
    ULONG i = 0;
    while (i < MAX_PAYLOAD - 1 && src[i]) { dest[i] = src[i]; i++; }
    dest[i] = 0;
}

// ===================================================================
// Direct + Indirect Syscall Detection & User-Mode Stack Capture
// ===================================================================
static VOID ResolveNtdllRange(VOID) {
    if (g_NtdllBase != 0) return;
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) return;
    PEPROCESS ep = PsGetCurrentProcess();
    PVOID peb = PsGetProcessPeb(ep);
    if (!peb) return;
    KAPC_STATE apcState;
    KeStackAttachProcess(ep, &apcState);
    {
        PVOID ldr = NULL;
        if (SafeReadUserMemory(&ldr, (PUCHAR)peb + g_OffPebLdr, sizeof(ldr)) && ldr) {
            PLIST_ENTRY head = (PLIST_ENTRY)((PUCHAR)ldr + g_OffLdrInMemOrder);
            PLIST_ENTRY curr = NULL;
            if (SafeReadUserMemory(&curr, &head->Flink, sizeof(curr))) {
                UNICODE_STRING ntdllName;
                RtlInitUnicodeString(&ntdllName, L"ntdll.dll");
                ULONG safety = 0;
                while (curr && curr != head && safety++ < 256) {
                    PUCHAR mod = (PUCHAR)curr - g_OffLdrInMemField;
                    PVOID dllBase = NULL;
                    ULONG sizeOfImage = 0;
                    UNICODE_STRING baseName = { 0 };
                    PLIST_ENTRY next = NULL;
                    if (!SafeReadUserMemory(&next, &curr->Flink, sizeof(next))) break;
                    if (SafeReadUserMemory(&dllBase, mod + g_OffLdrDllBase, sizeof(dllBase)) &&
                        SafeReadUserMemory(&sizeOfImage, mod + g_OffLdrSize, sizeof(sizeOfImage)) &&
                        SafeReadUserMemory(&baseName, mod + g_OffLdrBaseName, sizeof(baseName)) &&
                        baseName.Buffer && baseName.Length > 0 && baseName.Length <= 512) {
                        WCHAR nameBuf[256];
                        if (SafeReadUserMemory(nameBuf, baseName.Buffer, baseName.Length)) {
                            UNICODE_STRING localName;
                            localName.Buffer        = nameBuf;
                            localName.Length        = baseName.Length;
                            localName.MaximumLength = sizeof(nameBuf);
                            if (RtlEqualUnicodeString(&localName, &ntdllName, TRUE)) {
                                g_NtdllBase = (ULONG64)dllBase;
                                g_NtdllSize = (ULONG64)sizeOfImage;
                                break;
                            }
                        }
                    }
                    curr = next;
                }
            }
        }
    }
    KeUnstackDetachProcess(&apcState);
}

static PKTRAP_FRAME SafeGetCurrentTrapFrame(VOID) {
    ULONG_PTR low = 0, high = 0;
    IoGetStackLimits(&low, &high);
    PKTRAP_FRAME tf = *(PKTRAP_FRAME*)((PUCHAR)PsGetCurrentThread() + g_OffKthreadTrapFrame);
    if (!tf) return NULL;
    ULONG_PTR addr = (ULONG_PTR)tf;
    if (addr < low || addr + sizeof(KTRAP_FRAME) > high || addr + sizeof(KTRAP_FRAME) < addr)
        return NULL;
    return tf;
}

static BOOLEAN IsDirectSyscall(VOID) {
    if (g_NtdllBase == 0 || ExGetPreviousMode() != UserMode) return FALSE;
    PKTRAP_FRAME trapFrame = SafeGetCurrentTrapFrame();
    if (!trapFrame) return FALSE;
    ULONG64 userRip = trapFrame->Rip;
    if (userRip == 0) return FALSE;
    return (userRip < g_NtdllBase || userRip >= g_NtdllBase + g_NtdllSize);
}

// Inspect trapFrame->Rip and user stack:
//   1. UserRip outside ntdll -> SSN_FLAG_DIRECT_SYSCALL.
//   2. UserRip inside ntdll, but the stub's `4C 8B D1 B8 <stubSsn>` before
//      UserRip has stubSsn != actualSsn -> SSN_FLAG_INDIRECT_SYSCALL (e.g.
//      malware jumping to another Nt*'s `syscall; ret` gadget!).
//   3. On high-signal hooks (or when Policy.CaptureStackTraces==1), capture
//      up to MAX_STACK_FRAMES plausible user return addresses from trapFrame->Rsp.
static VOID AnalyzeUserCallAndStack(PSYSCALL_LOG_ENTRY entry, ULONG actualSsn,
                                    BOOLEAN captureStack, PULONG extraFlags) {
    if (!entry || ExGetPreviousMode() != UserMode) return;
    PKTRAP_FRAME trapFrame = SafeGetCurrentTrapFrame();
    if (!trapFrame) return;

    ULONG64 userRip = trapFrame->Rip;
    ULONG64 userRsp = trapFrame->Rsp;
    entry->UserRip = userRip;

    if (g_NtdllBase != 0 && userRip != 0) {
        if (userRip < g_NtdllBase || userRip >= g_NtdllBase + g_NtdllSize) {
            *extraFlags |= SSN_FLAG_DIRECT_SYSCALL;
        } else if (actualSsn > 0 && actualSsn < 0x1000 && userRip >= g_NtdllBase + 24) {
            // Indirect syscall check: inspect 24 bytes preceding userRip in ntdll.
            UCHAR stubBytes[24];
            if (SafeCopyFromUser(stubBytes, (PVOID)(userRip - 24), sizeof(stubBytes))) {
                for (LONG off = 0; off <= 16; off++) {
                    if (stubBytes[off] == 0x4C && stubBytes[off + 1] == 0x8B &&
                        stubBytes[off + 2] == 0xD1 && stubBytes[off + 3] == 0xB8) {
                        ULONG stubSsn = *(ULONG*)(stubBytes + off + 4);
                        if (stubSsn < 0x1000 && stubSsn != actualSsn) {
                            *extraFlags |= SSN_FLAG_INDIRECT_SYSCALL;
                            entry->EntryFlags |= ENTRY_FLAG_INDIRECT_SYSCALL;
                        }
                        break;
                    }
                }
            }
        }
    }

    PSYSCALL_LOG_BUFFER lb = (PSYSCALL_LOG_BUFFER)g_RingBuffer;
    if ((captureStack || (lb && lb->Policy.CaptureStackTraces)) &&
        userRsp > 0x10000 && userRsp < 0x7FFFFFFF0000ULL) {
        ULONG64 stackWords[48];
        if (SafeCopyFromUser(stackWords, (PVOID)userRsp, sizeof(stackWords))) {
            UCHAR depth = 0;
            // Frame 0 is the immediate return address pushed by `call NtXxx`.
            if (stackWords[0] > 0x10000 && stackWords[0] < 0x7FFFFFFFFFFFULL) {
                entry->StackFrames[depth++] = stackWords[0];
            }
            for (ULONG i = 1; i < 48 && depth < MAX_STACK_FRAMES; i++) {
                ULONG64 v = stackWords[i];
                // Heuristic: plausible user-mode code pointers (skip obvious small ints / stack ptrs).
                if (v > 0x10000 && v < 0x7FFFFFFFFFFFULL &&
                    (v < userRsp - 0x40000 || v > userRsp + 0x40000)) {
                    // Prefer frames outside ntdll after frame 0 to surface the real caller.
                    if (g_NtdllBase != 0 && v >= g_NtdllBase && v < g_NtdllBase + g_NtdllSize) continue;
                    // Avoid adjacent duplicates
                    if (depth > 0 && entry->StackFrames[depth - 1] == v) continue;
                    entry->StackFrames[depth++] = v;
                }
            }
            entry->StackDepth = depth;
        }
    }
}

// ===================================================================
// Lock-Protected Dynamic Process Tree Engine + Early-Bird Injection Signal
// ===================================================================
static EX_SPIN_LOCK g_TrackedPidLock = 0;

BOOLEAN IsTrackedPid(ULONG Pid) {
    if (Pid == 0) return FALSE;
    PSYSCALL_LOG_BUFFER logBuf = NangaAcquireRing();
    if (!logBuf) return FALSE;
    BOOLEAN found = FALSE;
    KIRQL irql = ExAcquireSpinLockShared(&g_TrackedPidLock);
    LONG cnt = logBuf->PidCount;
    if (cnt < 0) cnt = 0;
    if (cnt > MAX_TRACKED_PIDS) cnt = MAX_TRACKED_PIDS;
    for (LONG i = 0; i < cnt; i++) {
        if (logBuf->TrackedPids[i] == Pid) { found = TRUE; break; }
    }
    ExReleaseSpinLockShared(&g_TrackedPidLock, irql);
    NangaReleaseRing();
    return found;
}

VOID AddTrackedPid(ULONG Pid) {
    if (Pid == 0) return;
    PSYSCALL_LOG_BUFFER logBuf = NangaAcquireRing();
    if (!logBuf) return;
    BOOLEAN added = FALSE;
    BOOLEAN shouldSignal = FALSE;
    KIRQL irql = ExAcquireSpinLockExclusive(&g_TrackedPidLock);
    LONG cnt = logBuf->PidCount;
    if (cnt < 0) cnt = 0;
    if (cnt > MAX_TRACKED_PIDS) cnt = MAX_TRACKED_PIDS;
    BOOLEAN exists = FALSE;
    for (LONG i = 0; i < cnt; i++) {
        if (logBuf->TrackedPids[i] == Pid) { exists = TRUE; break; }
    }
    if (!exists && cnt < MAX_TRACKED_PIDS) {
        logBuf->TrackedPids[cnt] = Pid;
        MemoryBarrier();
        logBuf->PidCount = cnt + 1;
        added = TRUE;
        shouldSignal = (logBuf->EarlyInjectEnabled != 0);
    }
    ExReleaseSpinLockExclusive(&g_TrackedPidLock, irql);

    // Wake reader's injector immediately while holding g_RingRundown so g_InjectEvent
    // cannot be dereferenced/freed concurrently by DriverUnload.
    PKEVENT ev = g_InjectEvent;
    if (added && shouldSignal && ev && KeGetCurrentIrql() <= DISPATCH_LEVEL) {
        KeSetEvent(ev, IO_NO_INCREMENT, FALSE);
    }
    NangaReleaseRing();
}

VOID RemoveTrackedPid(ULONG Pid) {
    if (Pid == 0) return;
    PSYSCALL_LOG_BUFFER logBuf = NangaAcquireRing();
    if (!logBuf) return;
    KIRQL irql = ExAcquireSpinLockExclusive(&g_TrackedPidLock);
    LONG cnt = logBuf->PidCount;
    if (cnt < 0) cnt = 0;
    if (cnt > MAX_TRACKED_PIDS) cnt = MAX_TRACKED_PIDS;
    for (LONG i = 0; i < cnt; i++) {
        if (logBuf->TrackedPids[i] == Pid) {
            LONG lastIdx = cnt - 1;
            if (i < lastIdx) logBuf->TrackedPids[i] = logBuf->TrackedPids[lastIdx];
            logBuf->TrackedPids[lastIdx] = 0;
            MemoryBarrier();
            logBuf->PidCount = lastIdx;
            break;
        }
    }
    ExReleaseSpinLockExclusive(&g_TrackedPidLock, irql);
    NangaReleaseRing();
}

// ===================================================================
// Kernel-Side Policy Gate + Per-CPU Lock-Free Ring Claim/Commit
// ===================================================================
static BOOLEAN NangaStrEqualsCI(const UCHAR* a, const UCHAR* b) {
    for (ULONG i = 0; i < MAX_IMAGE_NAME; i++) {
        CHAR ca = (CHAR)a[i], cb = (CHAR)b[i];
        if (ca >= 'A' && ca <= 'Z') ca = (CHAR)(ca + 32);
        if (cb >= 'A' && cb <= 'Z') cb = (CHAR)(cb + 32);
        if (ca != cb) return FALSE;
        if (ca == 0) return TRUE;
    }
    return TRUE;
}

static BOOLEAN NangaIsExcludedImage(PSYSCALL_LOG_BUFFER logBuf, const UCHAR* image16) {
    if (!logBuf || !image16 || !image16[0]) return FALSE;
    LONG cnt = logBuf->Policy.ExcludedImageCount;
    if (cnt <= 0) return FALSE;
    if (cnt > MAX_EXCLUDED_IMAGES) cnt = MAX_EXCLUDED_IMAGES;
    for (LONG i = 0; i < cnt; i++) {
        if (logBuf->Policy.ExcludedImages[i][0] &&
            NangaStrEqualsCI(image16, logBuf->Policy.ExcludedImages[i])) {
            return TRUE;
        }
    }
    return FALSE;
}

static BOOLEAN NangaShouldLog(PSYSCALL_LOG_BUFFER logBuf, ULONG catBit, ULONG callerPid,
                              BOOLEAN isNoisyQuery, PULONG outPpid, PUCHAR outImage16,
                              PBOOLEAN outWow64) {
    if (!logBuf || !logBuf->CaptureEnabled) return FALSE;
    if (!(logBuf->Policy.CategoryMask & catBit)) return FALSE;
    ULONG inj = logBuf->InjectorPid;
    if (inj && callerPid == inj) return FALSE;
    if (logBuf->Policy.FilterMode == NANGA_FILTER_TARGETED_ONLY) {
        if (!IsTrackedPid(callerPid)) return FALSE;
    } else if (isNoisyQuery && logBuf->Policy.DropNoisyQueries) {
        if (!IsTrackedPid(callerPid)) return FALSE;
    }
    ResolvePidInfoEx(callerPid, outPpid, outImage16, outWow64);
    if (NangaIsExcludedImage(logBuf, outImage16)) return FALSE;
    return TRUE;
}

static PSYSCALL_LOG_ENTRY NangaClaimEntry(PSYSCALL_LOG_BUFFER logBuf, ULONG callerPid,
                                          ULONG ppid, const UCHAR* image16, PULONG outSeq) {
    ULONG cpu = KeGetCurrentProcessorNumberEx(NULL) & (RING_CPU_LANES - 1);
    PCPU_RING_BUFFER lane = &logBuf->Lanes[cpu];
    LONG rawIdx = InterlockedIncrement(&lane->WriteIndex) - 1;
    ULONG slot = (ULONG)rawIdx & (PER_CPU_RING_SIZE - 1);
    PSYSCALL_LOG_ENTRY e = &lane->Entries[slot];

    e->Sequence = 0;
    MemoryBarrier();

    LARGE_INTEGER ts;
    KeQuerySystemTimePrecise(&ts);
    e->Timestamp       = ts;
    e->ProcessId       = callerPid;
    e->ParentProcessId = ppid;
    e->ThreadId        = (ULONG)(ULONG_PTR)PsGetCurrentThreadId();
    e->TargetProcessId = 0;
    e->SSN             = 0;
    if (image16) RtlCopyMemory(e->ImageName, image16, MAX_IMAGE_NAME);
    else RtlZeroMemory(e->ImageName, MAX_IMAGE_NAME);
    RtlZeroMemory(e->TargetImageName, MAX_IMAGE_NAME);
    e->Param1 = e->Param2 = e->Param3 = e->Param4 = 0;
    e->Param5 = e->Param6 = e->Param7 = e->Param8 = 0;
    e->UserRip        = 0;
    e->StackDepth     = 0;
    e->EntryFlags     = 0;
    e->WrittenDataLen = 0;
    e->DataPayload[0] = 0;
    RtlZeroMemory(&e->Returns, sizeof(SYSCALL_RETURNS));

    *outSeq = (ULONG)rawIdx + 1;
    return e;
}

static __forceinline VOID NangaCommitEntry(PSYSCALL_LOG_ENTRY e, ULONG ssn, ULONG seq) {
    e->SSN = ssn;
    MemoryBarrier();
    e->Sequence = seq;
}

// ===================================================================
// Macro Engine for Mass Hook Deployment
// ===================================================================
#define DEFINE_HOOK_GLOBALS(name) ULONG g_SSN_##name = 0; LONG g_OrigEnt_##name = 0; PVOID g_OrigAddr_##name = NULL; PVOID g_Cave_##name = NULL;

static ULONG ReadSsnOverride(PCWSTR valueName) {
    ULONG raw = ReadRegDwordParam(L"\\Parameters\\Ssns", valueName, 0);
    if (raw > 0 && raw < 0x1000) {
        DbgPrint("[SyscallLogger] reg-override SSN(%ws) = 0x%X\n", valueName, raw);
        return raw;
    }
    return 0;
}

static volatile LONG g_ActiveSsdtHooks = 0;
static volatile LONG g_ExpectedSsdtHooks = 0;

#define INSTALL_HOOK(name, funcString) \
    InterlockedIncrement(&g_ExpectedSsdtHooks); \
    g_SSN_##name = ReadSsnOverride(funcString); \
    if (!g_SSN_##name) g_SSN_##name = GetSyscallNumber(funcString); \
    if (g_SSN_##name && NT_SUCCESS(InstallSSDTHook(g_SSN_##name, &Hooked##name, &g_OrigEnt_##name, &g_OrigAddr_##name, &g_Cave_##name))) { \
        InterlockedIncrement(&g_ActiveSsdtHooks); \
    }

#define INSTALL_HOOK_UM(name, kernelString, ntdllString) \
    InterlockedIncrement(&g_ExpectedSsdtHooks); \
    g_SSN_##name = ReadSsnOverride(kernelString); \
    if (!g_SSN_##name) g_SSN_##name = GetSyscallNumberFromNtdll(ntdllString); \
    if (!g_SSN_##name) g_SSN_##name = GetSyscallNumber(kernelString); \
    if (g_SSN_##name && NT_SUCCESS(InstallSSDTHook(g_SSN_##name, &Hooked##name, &g_OrigEnt_##name, &g_OrigAddr_##name, &g_Cave_##name))) { \
        InterlockedIncrement(&g_ActiveSsdtHooks); \
    }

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
DEFINE_HOOK_GLOBALS(NtCreateUserProcess)
DEFINE_HOOK_GLOBALS(NtAddAtom) DEFINE_HOOK_GLOBALS(NtQueryInfoAtom) DEFINE_HOOK_GLOBALS(NtOpenThread)
DEFINE_HOOK_GLOBALS(NtAdjustPrivToken) DEFINE_HOOK_GLOBALS(NtImpersonateAnonToken)
DEFINE_HOOK_GLOBALS(NtFilterToken) DEFINE_HOOK_GLOBALS(NtSetInfoToken)
DEFINE_HOOK_GLOBALS(NtAlpcConnect) DEFINE_HOOK_GLOBALS(NtSecureConnect)
DEFINE_HOOK_GLOBALS(NtAlpcSendRecv) DEFINE_HOOK_GLOBALS(NtCreateNamedPipe)
DEFINE_HOOK_GLOBALS(NtCreateWaitPort) DEFINE_HOOK_GLOBALS(NtReplyWaitRecvPort)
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
typedef NTSTATUS (*NtAdjustPrivilegesToken_t)(HANDLE, BOOLEAN, PVOID, ULONG, PVOID, PULONG);
typedef NTSTATUS (*NtImpersonateAnonymousToken_t)(HANDLE);
typedef NTSTATUS (*NtFilterToken_t)(HANDLE, ULONG, PVOID, PVOID, PVOID, PHANDLE);
typedef NTSTATUS (*NtSetInformationToken_t)(HANDLE, ULONG, PVOID, ULONG);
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
typedef NTSTATUS (*NtSetSystemInformation_t)(ULONG, PVOID, ULONG);
typedef NTSTATUS (*NtSystemDebugControl_t)(ULONG, PVOID, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (*NtRaiseHardError_t)(NTSTATUS, ULONG, ULONG, PULONG_PTR, ULONG, PULONG);
typedef NTSTATUS (*NtCreateSymbolicLinkObject_t)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PUNICODE_STRING);
typedef NTSTATUS (*NtAssignProcessToJobObject_t)(HANDLE, HANDLE);
typedef NTSTATUS (*NtCreateTransaction_t)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PVOID, HANDLE,
                                          ULONG, ULONG, ULONG, PLARGE_INTEGER, PUNICODE_STRING);

typedef LONG_PTR (*NtUserSetWindowLongPtr_t)(HWND, int, LONG_PTR, BOOL);
typedef BOOL     (*NtUserSetProp_t)(HWND, ATOM, HANDLE);
typedef LRESULT  (*NtUserSendMessage_t)(HWND, UINT, WPARAM, LPARAM);
typedef BOOL     (*NtUserPostMessage_t)(HWND, UINT, WPARAM, LPARAM);
typedef LRESULT  (*NtUserMessageCall_t)(HWND, UINT, WPARAM, LPARAM, ULONG_PTR, ULONG, BOOLEAN);

ULONG DaComputeOriginFlags(VOID);

// ===================================================================
// Universal Block-Scoped Logging Macros (No Hidden Returns!)
// ===================================================================
#define LOG_EVENT_START_EX(CatBit, IsNoisy) \
    { \
        PSYSCALL_LOG_BUFFER _lb = NangaAcquireRing(); \
        if (_lb) { \
            ULONG _callerPid = (ULONG)(ULONG_PTR)PsGetCurrentProcessId(); \
            ULONG _ppid = 0; UCHAR _img[MAX_IMAGE_NAME]; BOOLEAN _isWow64 = FALSE; \
            if (NangaShouldLog(_lb, (CatBit), _callerPid, (IsNoisy), &_ppid, _img, &_isWow64)) { \
                if (g_NtdllBase == 0) ResolveNtdllRange(); \
                ULONG _seq = 0; \
                PSYSCALL_LOG_ENTRY entry = NangaClaimEntry(_lb, _callerPid, _ppid, _img, &_seq); \
                if (entry) { \
                    __try {

#define LOG_EVENT_END(SsnId, CaptureStack) \
                        entry->Returns.ResultStatus = (ULONG64)status; \
                        { \
                            ULONG _extra = DaComputeOriginFlags(); \
                            if (_isWow64) { _extra |= SSN_FLAG_WOW64; entry->EntryFlags |= ENTRY_FLAG_WOW64; } \
                            AnalyzeUserCallAndStack(entry, (ULONG)(SsnId), (CaptureStack), &_extra); \
                            NangaCommitEntry(entry, (ULONG)(SsnId) | _extra, _seq); \
                        } \
                    } __except (EXCEPTION_EXECUTE_HANDLER) { \
                        NangaCommitEntry(entry, (ULONG)(SsnId), _seq); \
                    } \
                } \
            } \
            NangaReleaseRing(); \
        } \
    }

#define LOG_CB_START(CatBit) \
    { \
        PSYSCALL_LOG_BUFFER _lb = NangaAcquireRing(); \
        if (_lb) { \
            ULONG _callerPid = (ULONG)(ULONG_PTR)PsGetCurrentProcessId(); \
            ULONG _ppid = 0; UCHAR _img[MAX_IMAGE_NAME]; BOOLEAN _isWow64 = FALSE; \
            if (NangaShouldLog(_lb, (CatBit), _callerPid, FALSE, &_ppid, _img, &_isWow64)) { \
                ULONG _seq = 0; \
                PSYSCALL_LOG_ENTRY entry = NangaClaimEntry(_lb, _callerPid, _ppid, _img, &_seq); \
                if (entry) { \
                    if (_isWow64) entry->EntryFlags |= ENTRY_FLAG_WOW64; \
                    __try {

#define LOG_CB_END(SsnId) \
                        NangaCommitEntry(entry, (ULONG)(SsnId), _seq); \
                    } __except (EXCEPTION_EXECUTE_HANDLER) { \
                        NangaCommitEntry(entry, (ULONG)(SsnId), _seq); \
                    } \
                } \
            } \
            NangaReleaseRing(); \
        } \
    }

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

static BOOLEAN IsNoisyRegValueName(PCUNICODE_STRING ValueName) {
    if (!ValueName || ValueName->Length == 0) return FALSE;
    static const char* kNoisy[] = {
        "NameServer", "DhcpNameServer", "DhcpDomain",
        "DhcpDefaultGateway", "DhcpIPAddress", "DhcpSubnetMask",
        "DhcpServer", "RegistrationEnabled", "EnableDHCP",
        "T1", "T2", "Lease", "LeaseObtainedTime", "LeaseTerminatesTime",
        "DhcpConnForceBroadcastFlag", "AddressType", "IPAutoconfigurationAddress",
        "IPAutoconfigurationMask", "IPAutoconfigurationSeed",
        "NTEContextList", "DhcpInterfaceOptions",
        "DhcpGatewayHardware", "DhcpGatewayHardwareCount",
    };
    for (ULONG i = 0; i < RTL_NUMBER_OF(kNoisy); i++)
        if (UnicodeEqualsAsciiCI(ValueName, kNoisy[i])) return TRUE;
    return FALSE;
}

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
NTSTATUS RegistryCallback(PVOID Context, PVOID RegClass, PVOID Arg2) {
    UNREFERENCED_PARAMETER(Context);
    if (!Arg2) return STATUS_SUCCESS;
    PSYSCALL_LOG_BUFFER lbCheck = NangaAcquireRing();
    if (!lbCheck) return STATUS_SUCCESS;
    BOOLEAN enabled = (lbCheck->CaptureEnabled != 0);
    NangaReleaseRing();
    if (!enabled) return STATUS_SUCCESS;

    REG_NOTIFY_CLASS NotifyClass = (REG_NOTIFY_CLASS)(ULONG_PTR)RegClass;
    switch (NotifyClass) {
        case RegNtPreSetValueKey: {
            PREG_SET_VALUE_KEY_INFORMATION info = (PREG_SET_VALUE_KEY_INFORMATION)Arg2;
            if (IsNoisyRegValueName(info->ValueName)) return STATUS_SUCCESS;
            LOG_CB_START(NANGA_CAT_REGISTRY)
            entry->Param1 = (ULONG64)NotifyClass;
            entry->Param2 = (ULONG64)info->Object;
            entry->Param3 = (ULONG64)info->Type;
            entry->Param4 = (ULONG64)info->DataSize;
            FormatKeyValuePath(entry->DataPayload, info->Object, info->ValueName);
            if (info->Data && info->DataSize > 0) {
                ULONG dataLen = info->DataSize > MAX_WRITTEN_DATA ? MAX_WRITTEN_DATA : info->DataSize;
                if (SafeCopyFromUser(entry->WrittenData, info->Data, dataLen))
                    entry->WrittenDataLen = (USHORT)dataLen;
            }
            LOG_CB_END(0x999)
            break;
        }
        case RegNtPreQueryValueKey: {
            PREG_QUERY_VALUE_KEY_INFORMATION info = (PREG_QUERY_VALUE_KEY_INFORMATION)Arg2;
            if (IsNoisyRegValueName(info->ValueName)) return STATUS_SUCCESS;
            LOG_CB_START(NANGA_CAT_REGISTRY)
            entry->Param1 = (ULONG64)NotifyClass;
            entry->Param2 = (ULONG64)info->Object;
            entry->Param3 = (ULONG64)info->KeyValueInformationClass;
            FormatKeyValuePath(entry->DataPayload, info->Object, info->ValueName);
            LOG_CB_END(0x999)
            break;
        }
        case RegNtPreDeleteValueKey: {
            PREG_DELETE_VALUE_KEY_INFORMATION info = (PREG_DELETE_VALUE_KEY_INFORMATION)Arg2;
            if (IsNoisyRegValueName(info->ValueName)) return STATUS_SUCCESS;
            LOG_CB_START(NANGA_CAT_REGISTRY)
            entry->Param1 = (ULONG64)NotifyClass;
            entry->Param2 = (ULONG64)info->Object;
            FormatKeyValuePath(entry->DataPayload, info->Object, info->ValueName);
            LOG_CB_END(0x999)
            break;
        }
        case RegNtPreDeleteKey: {
            PREG_DELETE_KEY_INFORMATION info = (PREG_DELETE_KEY_INFORMATION)Arg2;
            LOG_CB_START(NANGA_CAT_REGISTRY)
            entry->Param1 = (ULONG64)NotifyClass;
            entry->Param2 = (ULONG64)info->Object;
            FormatKeyValuePath(entry->DataPayload, info->Object, NULL);
            LOG_CB_END(0x999)
            break;
        }
        default: break;
    }
    return STATUS_SUCCESS;
}

void ProcessNotify(PEPROCESS Process, HANDLE ProcessId, PPS_CREATE_NOTIFY_INFO CreateInfo) {
    ULONG newPid = (ULONG)(ULONG_PTR)ProcessId;
    if (CreateInfo) {
        ULONG parentPid = (ULONG)(ULONG_PTR)CreateInfo->ParentProcessId;
        UCHAR childImg[MAX_IMAGE_NAME] = { 0 };
        BOOLEAN isWow64 = FALSE;
        if (Process) {
            PCHAR img = PsGetProcessImageFileName(Process);
            if (img) RtlCopyMemory(childImg, img, MAX_IMAGE_NAME - 1);
            isWow64 = (g_PsGetProcessWow64Process && g_PsGetProcessWow64Process(Process) != NULL);
        }
        CachePut(newPid, parentPid, childImg, isWow64);

        if (IsTrackedPid(parentPid)) {
            AddTrackedPid(newPid);
        }

        LOG_CB_START(NANGA_CAT_PROCESS)
        entry->Param1 = (ULONG64)newPid;
        entry->Param2 = (ULONG64)parentPid;
        // Real creator PID vs declared ParentProcessId: a mismatch (when
        // creatorPid > 4) detects PPID spoofing (PROC_THREAD_ATTRIBUTE_PARENT_PROCESS).
        ULONG creatorPid = (ULONG)(ULONG_PTR)CreateInfo->CreatingThreadId.UniqueProcess;
        entry->Param3 = (ULONG64)creatorPid;
        if (creatorPid > 4 && parentPid > 4 && creatorPid != parentPid) {
            entry->EntryFlags |= ENTRY_FLAG_PPID_SPOOFED;
            if (IsTrackedPid(creatorPid)) AddTrackedPid(newPid);
        }
        entry->TargetProcessId = newPid;
        RtlCopyMemory(entry->TargetImageName, childImg, MAX_IMAGE_NAME);
        if (isWow64) entry->EntryFlags |= ENTRY_FLAG_WOW64;

        if (CreateInfo->CommandLine && CreateInfo->CommandLine->Buffer && CreateInfo->CommandLine->Length > 0) {
            USHORT wchars = CreateInfo->CommandLine->Length / sizeof(WCHAR);
            ULONG cap = MAX_PAYLOAD - 1;
            if (wchars > cap) wchars = (USHORT)cap;
            PWCHAR src = CreateInfo->CommandLine->Buffer;
            for (USHORT i = 0; i < wchars; i++) {
                WCHAR w = src[i];
                entry->DataPayload[i] = (w < 0x20 || w >= 0x7F) ? ((w == 0x09) ? ' ' : '.') : (UCHAR)w;
            }
            entry->DataPayload[wchars] = 0;
        }
        LOG_CB_END(0x888)
    } else {
        LOG_CB_START(NANGA_CAT_PROCESS)
        entry->Param1 = (ULONG64)newPid;
        LOG_CB_END(0x889)

        RemoveTrackedPid(newPid);
        CacheRemove(newPid);
        HandleCacheInvalidateProcess(newPid);
    }
}

void ThreadNotify(HANDLE ProcessId, HANDLE ThreadId, BOOLEAN Create) {
    if (!Create) return;
    LOG_CB_START(NANGA_CAT_THREAD)
    entry->Param1 = (ULONG64)ProcessId;
    entry->Param2 = (ULONG64)ThreadId;
    entry->TargetProcessId = (ULONG)(ULONG_PTR)ProcessId;
    ULONG dummyPpid = 0;
    ResolvePidInfo(entry->TargetProcessId, &dummyPpid, entry->TargetImageName);
    LOG_CB_END(0x777)
}

// ===================================================================
// Safe Kernel Memory Patching (MDL Remap + IPI Stop-The-World Barrier)
// ===================================================================
typedef struct _IPI_PATCH_CTX {
    PVOID          Dest;
    const VOID*    Src;
    SIZE_T         Len;
    BOOLEAN        UseCr0Fallback;
    volatile LONG  Leader;
    volatile LONG  Arrived;
    volatile LONG  Done;
    ULONG          CpuCount;
} IPI_PATCH_CTX;

static ULONG_PTR IpiPatchCallback(ULONG_PTR Context) {
    IPI_PATCH_CTX* ctx = (IPI_PATCH_CTX*)Context;
    BOOLEAN isLeader = (InterlockedCompareExchange(&ctx->Leader, 1, 0) == 0);
    InterlockedIncrement(&ctx->Arrived);

    if (isLeader) {
        while (ctx->Arrived < (LONG)ctx->CpuCount) { _mm_pause(); }
        if (ctx->UseCr0Fallback) {
            UINT64 cr0 = __readcr0();
            __writecr0(cr0 & ~(1ULL << 16));
            RtlCopyMemory(ctx->Dest, ctx->Src, ctx->Len);
            __writecr0(cr0);
        } else {
            RtlCopyMemory(ctx->Dest, ctx->Src, ctx->Len);
        }
        MemoryBarrier();
        InterlockedExchange(&ctx->Done, 1);
    } else {
        while (!ctx->Done) { _mm_pause(); }
    }
    int regs[4];
    __cpuid(regs, 0); // serialize instruction fetch pipeline on every core
    return 0;
}

static BOOLEAN SafeWriteKernelMemory(PVOID dest, const VOID* src, SIZE_T len) {
    if (!dest || !src || len == 0) return FALSE;

    // Preferred path: MDL remap + PAGE_READWRITE + IPI stop-the-world write.
    PMDL mdl = IoAllocateMdl(dest, (ULONG)len, FALSE, FALSE, NULL);
    if (mdl) {
        BOOLEAN locked = FALSE;
        PVOID mapped = NULL;
        __try {
            MmProbeAndLockPages(mdl, KernelMode, IoReadAccess);
            locked = TRUE;
            mapped = MmMapLockedPagesSpecifyCache(mdl, KernelMode, MmCached, NULL, FALSE,
                                                  NormalPagePriority | MdlMappingNoExecute);
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            mapped = NULL;
        }
        if (mapped) {
            NTSTATUS st = MmProtectMdlSystemAddress(mdl, PAGE_READWRITE);
            if (NT_SUCCESS(st)) {
                IPI_PATCH_CTX ctx = { 0 };
                ctx.Dest           = mapped;
                ctx.Src            = src;
                ctx.Len            = len;
                ctx.UseCr0Fallback = FALSE;
                ctx.CpuCount       = KeQueryActiveProcessorCountEx(ALL_PROCESSOR_GROUPS);
                KeIpiGenericCall(IpiPatchCallback, (ULONG_PTR)&ctx);
                MmUnmapLockedPages(mapped, mdl);
                MmUnlockPages(mdl);
                IoFreeMdl(mdl);
                return TRUE;
            }
            MmUnmapLockedPages(mapped, mdl);
        }
        if (locked) MmUnlockPages(mdl);
        IoFreeMdl(mdl);
    }

    // Fallback: IPI-synchronized CR0.WP write — ONLY safe if Kernel CET (CR4.CET bit 23)
    // is disabled (clearing CR0.WP with CR4.CET=1 raises #GP(0)) and all target pages
    // are currently resident (touching paged/session memory at IPI_LEVEL bugchecks 0x0A/0x50).
    if ((__readcr4() & (1ULL << 23)) != 0) return FALSE;
    if (!MmIsAddressValid(dest) || !MmIsAddressValid((PUCHAR)dest + len - 1)) return FALSE;

    IPI_PATCH_CTX ctx = { 0 };
    ctx.Dest           = dest;
    ctx.Src            = src;
    ctx.Len            = len;
    ctx.UseCr0Fallback = TRUE;
    ctx.CpuCount       = KeQueryActiveProcessorCountEx(ALL_PROCESSOR_GROUPS);
    KeIpiGenericCall(IpiPatchCallback, (ULONG_PTR)&ctx);
    return TRUE;
}

static ULONG ExtractSSNFromStub(PUCHAR funcAddr);
static PVOID FindExportInModule(PVOID moduleBase, const CHAR* funcName);

static PEPROCESS g_NtdllProc     = NULL;
static PVOID     g_NtdllBaseUser = NULL;

static BOOLEAN TryCacheNtdllHost(PEPROCESS Process) {
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) return FALSE;
    PVOID peb = PsGetProcessPeb(Process);
    if (!peb) return FALSE;
    UNICODE_STRING ntdllName;
    RtlInitUnicodeString(&ntdllName, L"ntdll.dll");
    PVOID foundBase = NULL;
    KAPC_STATE apc;
    KeStackAttachProcess(Process, &apc);
    {
        PVOID ldr = NULL;
        if (SafeReadUserMemory(&ldr, (PUCHAR)peb + g_OffPebLdr, sizeof(ldr)) && ldr) {
            PLIST_ENTRY head = (PLIST_ENTRY)((PUCHAR)ldr + g_OffLdrInMemOrder);
            PLIST_ENTRY curr = NULL;
            if (SafeReadUserMemory(&curr, &head->Flink, sizeof(curr))) {
                ULONG safety = 0;
                while (curr && curr != head && safety++ < 512) {
                    PUCHAR mod = (PUCHAR)curr - g_OffLdrInMemField;
                    PVOID dllBase = NULL;
                    UNICODE_STRING baseName = { 0 };
                    PLIST_ENTRY next = NULL;
                    if (!SafeReadUserMemory(&next, &curr->Flink, sizeof(next))) break;
                    if (SafeReadUserMemory(&dllBase, mod + g_OffLdrDllBase, sizeof(dllBase)) &&
                        SafeReadUserMemory(&baseName, mod + g_OffLdrBaseName, sizeof(baseName)) &&
                        baseName.Buffer && baseName.Length > 0 && baseName.Length <= 512) {
                        WCHAR nameBuf[256];
                        if (SafeReadUserMemory(nameBuf, baseName.Buffer, baseName.Length)) {
                            UNICODE_STRING localName;
                            localName.Buffer        = nameBuf;
                            localName.Length        = baseName.Length;
                            localName.MaximumLength = sizeof(nameBuf);
                            if (RtlEqualUnicodeString(&localName, &ntdllName, TRUE)) {
                                if ((ULONG_PTR)dllBase < (ULONG_PTR)MmUserProbeAddress) {
                                    foundBase = dllBase;
                                }
                                break;
                            }
                        }
                    }
                    curr = next;
                }
            }
        }
    }
    KeUnstackDetachProcess(&apc);
    if (!foundBase) return FALSE;
    g_NtdllProc     = Process;
    g_NtdllBaseUser = foundBase;
    return TRUE;
}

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

ULONG GetSyscallNumberFromNtdll(const CHAR* NtFuncName) {
    if (!AcquireNtdllHost()) return 0;
    ULONG ssn = 0;
    KAPC_STATE apc;
    KeStackAttachProcess(g_NtdllProc, &apc);
    __try {
        PUCHAR funcAddr = (PUCHAR)FindExportInModule(g_NtdllBaseUser, NtFuncName);
        if (funcAddr) ssn = ExtractSSNFromStub(funcAddr);
    } __except (EXCEPTION_EXECUTE_HANDLER) {}
    KeUnstackDetachProcess(&apc);
    return ssn;
}

ULONG GetSyscallNumber(PCWSTR ZwFunctionName) {
    UNICODE_STRING funcName; RtlInitUnicodeString(&funcName, ZwFunctionName);
    PUCHAR pZwFunc = (PUCHAR)MmGetSystemRoutineAddress(&funcName);
    if (!pZwFunc) return 0;

    __try {
        if (pZwFunc[0] == 0xE9) {
            LONG rel = *(LONG*)(pZwFunc + 1);
            pZwFunc = pZwFunc + 5 + rel;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) { return 0; }

    hde64s hs;
    ULONG offset = 0;
    while (offset < 8) {
        ULONG len = hde64_disasm(pZwFunc + offset, &hs);
        if (hs.flags & F_ERROR) break;
        if (pZwFunc[offset] == 0xB8) {
            ULONG ssn = (ULONG)hs.imm.imm32;
            if (ssn < 0x1000) return ssn;
            return 0;
        }
        offset += len;
    }
    return 0;
}

PSYSTEM_SERVICE_TABLE LocateSSDT(VOID) {
    PUCHAR pKiSystemCall64 = (PUCHAR)__readmsr(0xC0000082);
    if (!pKiSystemCall64 || !MmIsAddressValid(pKiSystemCall64)) return NULL;

    // Decode instructions properly so an immediate byte == 0xE9 isn't mistaken for JMP rel32.
    hde64s hs;
    ULONG off = 0;
    while (off < 512) {
        if (!MmIsAddressValid(pKiSystemCall64 + off) || !MmIsAddressValid(pKiSystemCall64 + off + 15)) break;
        ULONG len = hde64_disasm(pKiSystemCall64 + off, &hs);
        if ((hs.flags & F_ERROR) || len == 0) break;
        if (pKiSystemCall64[off] == 0xE9 && len == 5) {
            PUCHAR target = pKiSystemCall64 + off + 5 + *(PLONG)(pKiSystemCall64 + off + 1);
            if (MmIsAddressValid(target)) {
                pKiSystemCall64 = target;
            }
            break;
        }
        off += len;
    }

    for (ULONG i = 0; i < 8192; i++) {
        if (!MmIsAddressValid(pKiSystemCall64 + i) || !MmIsAddressValid(pKiSystemCall64 + i + 7)) break;
        if (pKiSystemCall64[i] == 0x4C && pKiSystemCall64[i + 1] == 0x8D) {
            LONG offset = *(PLONG)(pKiSystemCall64 + i + 3);
            PSYSTEM_SERVICE_TABLE possibleSSDT = (PSYSTEM_SERVICE_TABLE)(pKiSystemCall64 + i + 7 + offset);
            PUCHAR pc = (PUCHAR)possibleSSDT;
            if ((ULONG64)pc < 0xFFFFF80000000000ULL) continue;
            if (!MmIsAddressValid(pc) || !MmIsAddressValid(pc + sizeof(SYSTEM_SERVICE_TABLE) - 1)) continue;
            if (possibleSSDT->NumberOfServices > 100 && possibleSSDT->NumberOfServices < 1000 &&
                (ULONG64)possibleSSDT->ServiceTableBase > 0xFFFFF80000000000ULL &&
                MmIsAddressValid(possibleSSDT->ServiceTableBase)) {
                return possibleSSDT;
            }
        }
    }
    return NULL;
}

#define SSDT_OFFSET_MAX  (0x07FFFFFFLL)
#define SSDT_OFFSET_MIN  (-0x08000000LL)

#define MAX_CLAIMED_CAVES 128
static PVOID g_ClaimedCaves[MAX_CLAIMED_CAVES];
static ULONG g_ClaimedCaveCount = 0;

static BOOLEAN IsCaveClaimed(PVOID addr) {
    ULONG_PTR a = (ULONG_PTR)addr;
    for (ULONG i = 0; i < g_ClaimedCaveCount; i++) {
        ULONG_PTR c = (ULONG_PTR)g_ClaimedCaves[i];
        // Require 16-byte isolation so adjacent 14-byte trampolines never overlap.
        if (a < c + 16 && c < a + 16) return TRUE;
    }
    return FALSE;
}

typedef PVOID (*RtlPcToFileHeader_t)(PVOID PcValue, PVOID* BaseOfImage);

static BOOLEAN GetExecutableSectionBounds(PVOID addr, PUCHAR* outStart, PUCHAR* outEnd) {
    *outStart = NULL;
    *outEnd   = NULL;
    UNICODE_STRING fn = RTL_CONSTANT_STRING(L"RtlPcToFileHeader");
    RtlPcToFileHeader_t pRtlPcToFileHeader = (RtlPcToFileHeader_t)MmGetSystemRoutineAddress(&fn);
    if (!pRtlPcToFileHeader) return FALSE;
    PVOID imgBase = NULL;
    if (!pRtlPcToFileHeader(addr, &imgBase) || !imgBase) return FALSE;

    IMAGE_DOS_HEADER dos = { 0 };
    if (!SafeCopyKernel(&dos, imgBase, sizeof(dos)) || dos.e_magic != IMAGE_DOS_SIGNATURE) return FALSE;
    if (dos.e_lfanew < 0 || dos.e_lfanew > 0x10000) return FALSE;

    IMAGE_NT_HEADERS64 nt = { 0 };
    if (!SafeCopyKernel(&nt, (PUCHAR)imgBase + dos.e_lfanew, sizeof(nt)) ||
        nt.Signature != IMAGE_NT_SIGNATURE) return FALSE;

    ULONG numSec = nt.FileHeader.NumberOfSections;
    if (numSec == 0 || numSec > 64) return FALSE;
    PUCHAR secPtr = (PUCHAR)imgBase + dos.e_lfanew + FIELD_OFFSET(IMAGE_NT_HEADERS64, OptionalHeader) +
                    nt.FileHeader.SizeOfOptionalHeader;
    ULONG_PTR targetRva = (ULONG_PTR)addr - (ULONG_PTR)imgBase;

    for (ULONG s = 0; s < numSec; s++) {
        IMAGE_SECTION_HEADER sh = { 0 };
        if (!SafeCopyKernel(&sh, secPtr + s * sizeof(IMAGE_SECTION_HEADER), sizeof(sh))) break;
        ULONG vSize = sh.Misc.VirtualSize ? sh.Misc.VirtualSize : sh.SizeOfRawData;
        if (targetRva >= sh.VirtualAddress && targetRva < sh.VirtualAddress + vSize) {
            // Only permit non-discardable, executable, non-writable sections (never .rdata/.data/INIT).
            if ((sh.Characteristics & IMAGE_SCN_MEM_EXECUTE) &&
                !(sh.Characteristics & IMAGE_SCN_MEM_DISCARDABLE) &&
                !(sh.Characteristics & IMAGE_SCN_MEM_WRITE)) {
                *outStart = (PUCHAR)imgBase + sh.VirtualAddress;
                *outEnd   = (PUCHAR)imgBase + sh.VirtualAddress + vSize;
                return TRUE;
            }
            return FALSE;
        }
    }
    return FALSE;
}

PVOID FindCodeCaveNear(PVOID Anchor) {
    if (!Anchor) return NULL;
    PUCHAR pText = (PUCHAR)Anchor;
    if (MmIsAddressValid(pText) && MmIsAddressValid(pText + 4) && pText[0] == 0xE9) {
        PUCHAR target = pText + 5 + *(PLONG)(&pText[1]);
        if (MmIsAddressValid(target)) pText = target;
    }

    PUCHAR secStart = NULL, secEnd = NULL;
    if (!GetExecutableSectionBounds(pText, &secStart, &secEnd)) return NULL;

    // Search backward within the executable section (up to 1 MB) for 14 bytes of 0xCC/0x90.
    PUCHAR backLimit = (pText - secStart > 1048576L) ? (pText - 1048576L) : secStart;
    ULONG matchCount = 0;
    for (PUCHAR p = pText; p > backLimit; p--) {
        if (!MmIsAddressValid(p)) { matchCount = 0; continue; }
        if (*p == 0xCC || *p == 0x90) {
            if (++matchCount == 14) {
                if (!IsCaveClaimed(p) && g_ClaimedCaveCount < MAX_CLAIMED_CAVES) {
                    g_ClaimedCaves[g_ClaimedCaveCount++] = p;
                    return (PVOID)p;
                }
                matchCount = 0;
            }
        } else {
            matchCount = 0;
        }
    }

    // Search forward within the executable section (up to 1 MB).
    PUCHAR fwdLimit = (secEnd - pText > 1048576L) ? (pText + 1048576L) : secEnd;
    matchCount = 0;
    for (PUCHAR p = pText; p < fwdLimit; p++) {
        if (!MmIsAddressValid(p)) { matchCount = 0; continue; }
        if (*p == 0xCC || *p == 0x90) {
            if (++matchCount == 14) {
                PUCHAR cave = p - 13;
                if (!IsCaveClaimed(cave) && g_ClaimedCaveCount < MAX_CLAIMED_CAVES) {
                    g_ClaimedCaves[g_ClaimedCaveCount++] = cave;
                    return (PVOID)cave;
                }
                matchCount = 0;
            }
        } else {
            matchCount = 0;
        }
    }
    return NULL;
}

static PVOID DecodeSSDTEntry(PLONG ssdtBase, LONG entry) {
    return (PVOID)((PUCHAR)ssdtBase + (entry >> 4));
}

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
    if (offset64 <= SSDT_OFFSET_MAX && offset64 >= SSDT_OFFSET_MIN) {
        LONG newEnt = (LONG)((offset64 << 4) | (oldEntry & 0xF));
        return SafeWriteKernelMemory(&ssdtBase[SSN], &newEnt, sizeof(LONG))
            ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL;
    }

    PVOID anchor = DecodeSSDTEntry(ssdtBase, oldEntry);
    PVOID pCave  = FindCodeCaveNear(anchor);
    if (!pCave) return STATUS_UNSUCCESSFUL;

    LONG64 caveOffset = (LONG64)pCave - (LONG64)ssdtBase;
    if (caveOffset > SSDT_OFFSET_MAX || caveOffset < SSDT_OFFSET_MIN) return STATUS_UNSUCCESSFUL;

    if (OutCaveAddr) *OutCaveAddr = pCave;
    UCHAR jmpAbsolute[14] = { 0xFF, 0x25, 0x00, 0x00, 0x00, 0x00, 0,0,0,0,0,0,0,0 };
    *(PVOID*)&jmpAbsolute[6] = HookRoutine;
    if (!SafeWriteKernelMemory(pCave, jmpAbsolute, 14)) return STATUS_UNSUCCESSFUL;

    LONG newEnt = (LONG)((caveOffset << 4) | (oldEntry & 0xF));
    return SafeWriteKernelMemory(&ssdtBase[SSN], &newEnt, sizeof(LONG))
        ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL;
}

NTSTATUS InstallSSDTHook(ULONG SSN, PVOID HookRoutine, PLONG OutOrigEnt, PVOID* OutOrigAddr, PVOID* OutCaveAddr) {
    return InstallSSDTHookEx(g_SSDT, SSN, HookRoutine, OutOrigEnt, OutOrigAddr, OutCaveAddr);
}

VOID RemoveSSDTHook(ULONG SSN, LONG OriginalEntry, PVOID CodeCaveAddress) {
    UNREFERENCED_PARAMETER(CodeCaveAddress);
    if (!g_SSDT || OriginalEntry == 0) return;
    SafeWriteKernelMemory(&g_SSDT->ServiceTableBase[SSN], &OriginalEntry, sizeof(LONG));
}

static ULONG_PTR NangaUnloadIpiNoop(ULONG_PTR Context) {
    UNREFERENCED_PARAMETER(Context);
    int regs[4];
    __cpuid(regs, 0);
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
            ULONG _tp = entry->TargetProcessId; \
            if (_tp > 4) AddTrackedPid(_tp); \
        } \
    } while (0)

#define STAMP_PROC_TARGET(handle) \
    entry->TargetProcessId = ResolveProcHandleToPid((HANDLE)(handle), entry->TargetImageName); \
    AUTO_TRACK_TARGET();
#define STAMP_THREAD_TARGET(handle) \
    entry->TargetProcessId = ResolveThreadHandleToPid((HANDLE)(handle), entry->TargetImageName); \
    AUTO_TRACK_TARGET();
// Resolve the handle's underlying object name and stamp it into DataPayload
// (only when DataPayload is currently empty — see StampHandleName). For
// process/thread handles this is a no-op (those resolve to no name).
#define STAMP_HANDLE_NAME(handle) \
    StampHandleName((HANDLE)(handle), entry->DataPayload);

// Each hook below maps Param1..ParamN 1:1 to the syscall's argument list.
// Output values reachable via pointer args are mirrored into the named
// SYSCALL_RETURNS fields, so the userland reader can render the full
// signature (in + out + status) without guessing the layout.
//
// NTSTATUS NtAllocateVirtualMemory(HANDLE, PVOID*, ULONG_PTR, PSIZE_T, ULONG, ULONG)
NTSTATUS HookedNtAllocVM(HANDLE ProcessHandle, PVOID *BaseAddress, ULONG_PTR ZeroBits, PSIZE_T RegionSize, ULONG AllocationType, ULONG Protect) {
    InterlockedIncrement(&g_ActiveHookCalls);
    NTSTATUS status = ((NtAllocateVirtualMemory_t)g_OrigAddr_NtAllocVM)(ProcessHandle, BaseAddress, ZeroBits, RegionSize, AllocationType, Protect);
    LOG_EVENT_START_EX(NANGA_CAT_KERNEL, FALSE)
    entry->Param1 = (ULONG64)ProcessHandle;
    entry->Param2 = (ULONG64)BaseAddress;
    entry->Param3 = (ULONG64)ZeroBits;
    entry->Param4 = (ULONG64)RegionSize;
    entry->Param5 = (ULONG64)AllocationType;
    entry->Param6 = (ULONG64)Protect;
    if (BaseAddress) { PVOID _v = NULL; if (SafeCopyFromUser(&_v, BaseAddress, sizeof(_v))) entry->Returns.BaseAddress = (ULONG64)_v; }
    if (RegionSize)  { SIZE_T _v = 0;   if (SafeCopyFromUser(&_v, RegionSize,  sizeof(_v))) entry->Returns.RegionSize  = (ULONG64)_v; }
    entry->Returns.AllocationType = (ULONG64)AllocationType;
    entry->Returns.Protect = (ULONG64)Protect;
    entry->Returns.ZeroBits = (ULONG64)ZeroBits;
    STAMP_PROC_TARGET(ProcessHandle)
    LOG_EVENT_END(g_SSN_NtAllocVM, TRUE)
    InterlockedDecrement(&g_ActiveHookCalls);
    return status;
}

// NTSTATUS NtProtectVirtualMemory(HANDLE, PVOID*, PSIZE_T, ULONG, PULONG)
NTSTATUS HookedNtProtectVM(HANDLE ProcessHandle, PVOID *BaseAddress, PSIZE_T RegionSize, ULONG NewProtect, PULONG OldProtect) {
    InterlockedIncrement(&g_ActiveHookCalls);
    NTSTATUS status = ((NtProtectVirtualMemory_t)g_OrigAddr_NtProtectVM)(ProcessHandle, BaseAddress, RegionSize, NewProtect, OldProtect);
    LOG_EVENT_START_EX(NANGA_CAT_KERNEL, FALSE)
    entry->Param1 = (ULONG64)ProcessHandle;
    entry->Param2 = (ULONG64)BaseAddress;
    entry->Param3 = (ULONG64)RegionSize;
    entry->Param4 = (ULONG64)NewProtect;
    entry->Param5 = (ULONG64)OldProtect;
    if (BaseAddress) { PVOID _v = NULL; if (SafeCopyFromUser(&_v, BaseAddress, sizeof(_v))) entry->Returns.BaseAddress = (ULONG64)_v; }
    if (RegionSize)  { SIZE_T _v = 0;   if (SafeCopyFromUser(&_v, RegionSize,  sizeof(_v))) entry->Returns.RegionSize  = (ULONG64)_v; }
    if (OldProtect)  { ULONG _v = 0;    if (SafeCopyFromUser(&_v, OldProtect,  sizeof(_v))) entry->Returns.OldProtect  = (ULONG64)_v; }
    entry->Returns.NewProtect = (ULONG64)NewProtect;
    STAMP_PROC_TARGET(ProcessHandle)
    LOG_EVENT_END(g_SSN_NtProtectVM, TRUE)
    InterlockedDecrement(&g_ActiveHookCalls);
    return status;
}

// NTSTATUS NtWriteVirtualMemory(HANDLE, PVOID, PVOID, SIZE_T, PSIZE_T)
NTSTATUS HookedNtWriteVM(HANDLE ProcessHandle, PVOID BaseAddress, PVOID Buffer, SIZE_T NumberOfBytesToWrite, PSIZE_T NumberOfBytesWritten) {
    InterlockedIncrement(&g_ActiveHookCalls);
    NTSTATUS status = ((NtWriteVirtualMemory_t)g_OrigAddr_NtWriteVM)(ProcessHandle, BaseAddress, Buffer, NumberOfBytesToWrite, NumberOfBytesWritten);
    LOG_EVENT_START_EX(NANGA_CAT_KERNEL, FALSE)
    entry->Param1 = (ULONG64)ProcessHandle;
    entry->Param2 = (ULONG64)BaseAddress;
    entry->Param3 = (ULONG64)Buffer;
    entry->Param4 = (ULONG64)NumberOfBytesToWrite;
    entry->Param5 = (ULONG64)NumberOfBytesWritten;
    if (NumberOfBytesWritten) { SIZE_T _v = 0; if (SafeCopyFromUser(&_v, NumberOfBytesWritten, sizeof(_v))) entry->Returns.NumberOfBytesWritten = (ULONG64)_v; }
    entry->Returns.NumberOfBytesToWrite = (ULONG64)NumberOfBytesToWrite;
    // Capture preview of written bytes. Strategy 1: read from caller's Buffer
    // (accessible in SSDT hook context since the caller thread's address space
    // is current). Strategy 2 (fallback): attach to target and read from
    // BaseAddress after the write completes (strictly probed as user-mode VA).
    {
        SIZE_T copyLen = NumberOfBytesToWrite;
        if (copyLen > MAX_WRITTEN_DATA) copyLen = MAX_WRITTEN_DATA;
        entry->WrittenDataLen = 0;
        if (copyLen > 0 && NT_SUCCESS(status)) {
            BOOLEAN captured = FALSE;
            if (Buffer && SafeCopyFromUser(entry->WrittenData, Buffer, copyLen)) {
                entry->WrittenDataLen = (USHORT)copyLen;
                captured = TRUE;
            }
            if (!captured && BaseAddress && (ULONG_PTR)BaseAddress < (ULONG_PTR)MmUserProbeAddress &&
                KeGetCurrentIrql() <= APC_LEVEL) {
                PEPROCESS targetEp = NULL;
                if (ProcessHandle == NtCurrentProcess()) {
                    targetEp = PsGetCurrentProcess();
                } else if (NT_SUCCESS(ObReferenceObjectByHandle(ProcessHandle, 0, *PsProcessType, ExGetPreviousMode(), (PVOID*)&targetEp, NULL))) {
                    // targetEp set, will detach below
                }
                if (targetEp && ProcessHandle != NtCurrentProcess()) {
                    KAPC_STATE apcState;
                    KeStackAttachProcess(targetEp, &apcState);
                    if (SafeReadUserMemory(entry->WrittenData, BaseAddress, copyLen)) {
                        entry->WrittenDataLen = (USHORT)copyLen;
                    }
                    KeUnstackDetachProcess(&apcState);
                    ObDereferenceObject(targetEp);
                } else if (targetEp) {
                    if (SafeReadUserMemory(entry->WrittenData, BaseAddress, copyLen)) {
                        entry->WrittenDataLen = (USHORT)copyLen;
                    }
                }
            }
        }
    }
    STAMP_PROC_TARGET(ProcessHandle)
    LOG_EVENT_END(g_SSN_NtWriteVM, TRUE)
    InterlockedDecrement(&g_ActiveHookCalls);
    return status;
}

// NTSTATUS NtReadVirtualMemory(HANDLE, PVOID, PVOID, SIZE_T, PSIZE_T)
NTSTATUS HookedNtReadVM(HANDLE ProcessHandle, PVOID BaseAddress, PVOID Buffer, SIZE_T NumberOfBytesToRead, PSIZE_T NumberOfBytesRead) {
    InterlockedIncrement(&g_ActiveHookCalls);
    NTSTATUS status = ((NtReadVirtualMemory_t)g_OrigAddr_NtReadVM)(ProcessHandle, BaseAddress, Buffer, NumberOfBytesToRead, NumberOfBytesRead);
    LOG_EVENT_START_EX(NANGA_CAT_KERNEL, FALSE)
    entry->Param1 = (ULONG64)ProcessHandle;
    entry->Param2 = (ULONG64)BaseAddress;
    entry->Param3 = (ULONG64)Buffer;
    entry->Param4 = (ULONG64)NumberOfBytesToRead;
    entry->Param5 = (ULONG64)NumberOfBytesRead;
    if (NumberOfBytesRead) { SIZE_T _v = 0; if (SafeCopyFromUser(&_v, NumberOfBytesRead, sizeof(_v))) entry->Returns.NumberOfBytesRead = (ULONG64)_v; }
    entry->Returns.NumberOfBytesToRead = (ULONG64)NumberOfBytesToRead;
    STAMP_PROC_TARGET(ProcessHandle)
    LOG_EVENT_END(g_SSN_NtReadVM, FALSE)
    InterlockedDecrement(&g_ActiveHookCalls);
    return status;
}

// NTSTATUS NtFreeVirtualMemory(HANDLE, PVOID*, PSIZE_T, ULONG)
NTSTATUS HookedNtFreeVM(HANDLE ProcessHandle, PVOID *BaseAddress, PSIZE_T RegionSize, ULONG FreeType) {
    InterlockedIncrement(&g_ActiveHookCalls);
    NTSTATUS status = ((NtFreeVirtualMemory_t)g_OrigAddr_NtFreeVM)(ProcessHandle, BaseAddress, RegionSize, FreeType);
    LOG_EVENT_START_EX(NANGA_CAT_KERNEL, FALSE)
    entry->Param1 = (ULONG64)ProcessHandle;
    entry->Param2 = (ULONG64)BaseAddress;
    entry->Param3 = (ULONG64)RegionSize;
    entry->Param4 = (ULONG64)FreeType;
    if (BaseAddress) { PVOID _v = NULL; if (SafeCopyFromUser(&_v, BaseAddress, sizeof(_v))) entry->Returns.BaseAddress = (ULONG64)_v; }
    if (RegionSize)  { SIZE_T _v = 0;   if (SafeCopyFromUser(&_v, RegionSize,  sizeof(_v))) entry->Returns.RegionSize  = (ULONG64)_v; }
    entry->Returns.FreeType = (ULONG64)FreeType;
    STAMP_PROC_TARGET(ProcessHandle)
    LOG_EVENT_END(g_SSN_NtFreeVM, FALSE)
    InterlockedDecrement(&g_ActiveHookCalls);
    return status;
}

// NTSTATUS NtQueryVirtualMemory(HANDLE, PVOID, ULONG, PVOID, SIZE_T, PSIZE_T)
NTSTATUS HookedNtQueryVM(HANDLE ProcessHandle, PVOID BaseAddress, ULONG MemoryInformationClass, PVOID MemoryInformation, SIZE_T MemoryInformationLength, PSIZE_T ReturnLength) {
    InterlockedIncrement(&g_ActiveHookCalls);
    NTSTATUS status = ((NtQueryVirtualMemory_t)g_OrigAddr_NtQueryVM)(ProcessHandle, BaseAddress, MemoryInformationClass, MemoryInformation, MemoryInformationLength, ReturnLength);
    LOG_EVENT_START_EX(NANGA_CAT_KERNEL, TRUE)
    entry->Param1 = (ULONG64)ProcessHandle;
    entry->Param2 = (ULONG64)BaseAddress;
    entry->Param3 = (ULONG64)MemoryInformationClass;
    entry->Param4 = (ULONG64)MemoryInformation;
    entry->Param5 = (ULONG64)MemoryInformationLength;
    entry->Param6 = (ULONG64)ReturnLength;
    entry->Returns.MemoryInformationClass = (ULONG64)MemoryInformationClass;
    if (ReturnLength) { SIZE_T _v = 0; if (SafeCopyFromUser(&_v, ReturnLength, sizeof(_v))) entry->Returns.ReturnLength = (ULONG64)_v; }
    STAMP_PROC_TARGET(ProcessHandle)
    LOG_EVENT_END(g_SSN_NtQueryVM, FALSE)
    InterlockedDecrement(&g_ActiveHookCalls);
    return status;
}

// NTSTATUS NtQueueApcThread(HANDLE, PVOID, PVOID, PVOID, PVOID)
NTSTATUS HookedNtQueueApc(HANDLE ThreadHandle, PVOID ApcRoutine, PVOID ApcArgument1, PVOID ApcArgument2, PVOID ApcArgument3) {
    InterlockedIncrement(&g_ActiveHookCalls);
    NTSTATUS status = ((NtQueueApcThread_t)g_OrigAddr_NtQueueApc)(ThreadHandle, ApcRoutine, ApcArgument1, ApcArgument2, ApcArgument3);
    LOG_EVENT_START_EX(NANGA_CAT_KERNEL, FALSE)
    entry->Param1 = (ULONG64)ThreadHandle;
    entry->Param2 = (ULONG64)ApcRoutine;
    entry->Param3 = (ULONG64)ApcArgument1;
    entry->Param4 = (ULONG64)ApcArgument2;
    entry->Param5 = (ULONG64)ApcArgument3;
    STAMP_THREAD_TARGET(ThreadHandle)
    LOG_EVENT_END(g_SSN_NtQueueApc, TRUE)
    InterlockedDecrement(&g_ActiveHookCalls);
    return status;
}

// NTSTATUS NtSetContextThread(HANDLE, PVOID)
NTSTATUS HookedNtSetCtx(HANDLE ThreadHandle, PVOID Context) {
    InterlockedIncrement(&g_ActiveHookCalls);
    NTSTATUS status = ((NtSetContextThread_t)g_OrigAddr_NtSetCtx)(ThreadHandle, Context);
    LOG_EVENT_START_EX(NANGA_CAT_KERNEL, FALSE)
    entry->Param1 = (ULONG64)ThreadHandle;
    entry->Param2 = (ULONG64)Context;
    // Capture CONTEXT structure for thread hijack detection (RIP/RSP mods).
    if (Context && NT_SUCCESS(status)) {
        __try {
            if (SafeCopyFromUser(entry->WrittenData, Context, MAX_WRITTEN_DATA)) entry->WrittenDataLen = MAX_WRITTEN_DATA;
        } __except(EXCEPTION_EXECUTE_HANDLER) {}
    }
    STAMP_THREAD_TARGET(ThreadHandle)
    LOG_EVENT_END(g_SSN_NtSetCtx, TRUE)
    InterlockedDecrement(&g_ActiveHookCalls);
    return status;
}

// NTSTATUS NtGetContextThread(HANDLE, PVOID)
NTSTATUS HookedNtGetCtx(HANDLE ThreadHandle, PVOID Context) {
    InterlockedIncrement(&g_ActiveHookCalls);
    NTSTATUS status = ((NtGetContextThread_t)g_OrigAddr_NtGetCtx)(ThreadHandle, Context);
    LOG_EVENT_START_EX(NANGA_CAT_KERNEL, FALSE)
    entry->Param1 = (ULONG64)ThreadHandle;
    entry->Param2 = (ULONG64)Context;
    STAMP_THREAD_TARGET(ThreadHandle)
    LOG_EVENT_END(g_SSN_NtGetCtx, FALSE)
    InterlockedDecrement(&g_ActiveHookCalls);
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
    InterlockedIncrement(&g_ActiveHookCalls);
    NTSTATUS status = ((NtLoadDriver_t)g_OrigAddr_NtLoadDrv)(DriverServiceName);
    // Driver-audit auto-select: queue the service key for resolution when the
    // loader is a tracked PID (mode 2). No-op otherwise.
    DaOnLoadDriverRequest(DriverServiceName);
    LOG_EVENT_START_EX(NANGA_CAT_KERNEL, FALSE)
    entry->Param1 = (ULONG64)DriverServiceName;
    CopyStringSafe(entry->DataPayload, DriverServiceName);
    LOG_EVENT_END(g_SSN_NtLoadDrv, TRUE)
    InterlockedDecrement(&g_ActiveHookCalls);
    return status;
}

// NTSTATUS NtDuplicateObject(HANDLE, HANDLE, HANDLE, PHANDLE, ACCESS_MASK, ULONG, ULONG)
NTSTATUS HookedNtDupObj(HANDLE SourceProcessHandle, HANDLE SourceHandle, HANDLE TargetProcessHandle, PHANDLE TargetHandle, ACCESS_MASK DesiredAccess, ULONG HandleAttributes, ULONG Options) {
    InterlockedIncrement(&g_ActiveHookCalls);
    NTSTATUS status = ((NtDuplicateObject_t)g_OrigAddr_NtDupObj)(SourceProcessHandle, SourceHandle, TargetProcessHandle, TargetHandle, DesiredAccess, HandleAttributes, Options);
    LOG_EVENT_START_EX(NANGA_CAT_KERNEL, FALSE)
    entry->Param1 = (ULONG64)SourceProcessHandle;
    entry->Param2 = (ULONG64)SourceHandle;
    entry->Param3 = (ULONG64)TargetProcessHandle;
    // Param4 is the PHANDLE output — store the dereferenced result handle
    // (matches the field name "TargetHandle"). The pointer itself is dropped.
    entry->Param5 = (ULONG64)DesiredAccess;
    entry->Param6 = (ULONG64)HandleAttributes;
    entry->Param7 = (ULONG64)Options;
    if (NT_SUCCESS(status) && TargetHandle) {
        HANDLE outH = NULL;
        if (SafeCopyFromUser(&outH, TargetHandle, sizeof(outH))) {
            entry->Param4 = (ULONG64)outH;
            entry->Returns.TargetHandle = (ULONG64)outH;
        }
    }
    STAMP_PROC_TARGET(TargetProcessHandle)
    // Resolve SourceHandle's object name when the source is the caller — that
    // covers the common "duplicate one of my own handles" case (the cross-
    // process variant would require KeStackAttachProcess which we skip).
    if (SourceProcessHandle == NtCurrentProcess()) {
        ResolveHandleNameKernel(SourceHandle, entry->DataPayload, MAX_PAYLOAD);
    }
    LOG_EVENT_END(g_SSN_NtDupObj, FALSE)
    InterlockedDecrement(&g_ActiveHookCalls);
    return status;
}

// NTSTATUS NtSuspendThread(HANDLE, PULONG)
NTSTATUS HookedNtSuspend(HANDLE ThreadHandle, PULONG PreviousSuspendCount) {
    InterlockedIncrement(&g_ActiveHookCalls);
    NTSTATUS status = ((NtSuspendThread_t)g_OrigAddr_NtSuspend)(ThreadHandle, PreviousSuspendCount);
    LOG_EVENT_START_EX(NANGA_CAT_KERNEL, FALSE)
    entry->Param1 = (ULONG64)ThreadHandle;
    entry->Param2 = (ULONG64)PreviousSuspendCount;
    if (PreviousSuspendCount) { ULONG _v = 0; if (SafeCopyFromUser(&_v, PreviousSuspendCount, sizeof(_v))) entry->Returns.PreviousSuspendCount = (ULONG64)_v; }
    STAMP_THREAD_TARGET(ThreadHandle)
    LOG_EVENT_END(g_SSN_NtSuspend, FALSE)
    InterlockedDecrement(&g_ActiveHookCalls);
    return status;
}

// NTSTATUS NtResumeThread(HANDLE, PULONG)
NTSTATUS HookedNtResume(HANDLE ThreadHandle, PULONG PreviousSuspendCount) {
    InterlockedIncrement(&g_ActiveHookCalls);
    NTSTATUS status = ((NtResumeThread_t)g_OrigAddr_NtResume)(ThreadHandle, PreviousSuspendCount);
    LOG_EVENT_START_EX(NANGA_CAT_KERNEL, FALSE)
    entry->Param1 = (ULONG64)ThreadHandle;
    entry->Param2 = (ULONG64)PreviousSuspendCount;
    if (PreviousSuspendCount) { ULONG _v = 0; if (SafeCopyFromUser(&_v, PreviousSuspendCount, sizeof(_v))) entry->Returns.PreviousSuspendCount = (ULONG64)_v; }
    STAMP_THREAD_TARGET(ThreadHandle)
    LOG_EVENT_END(g_SSN_NtResume, FALSE)
    InterlockedDecrement(&g_ActiveHookCalls);
    return status;
}

// NTSTATUS NtAlertResumeThread(HANDLE, PULONG)
NTSTATUS HookedNtAlertResume(HANDLE ThreadHandle, PULONG PreviousSuspendCount) {
    InterlockedIncrement(&g_ActiveHookCalls);
    NTSTATUS status = ((NtAlertResumeThread_t)g_OrigAddr_NtAlertResume)(ThreadHandle, PreviousSuspendCount);
    LOG_EVENT_START_EX(NANGA_CAT_KERNEL, FALSE)
    entry->Param1 = (ULONG64)ThreadHandle;
    entry->Param2 = (ULONG64)PreviousSuspendCount;
    if (PreviousSuspendCount) { ULONG _v = 0; if (SafeCopyFromUser(&_v, PreviousSuspendCount, sizeof(_v))) entry->Returns.PreviousSuspendCount = (ULONG64)_v; }
    STAMP_THREAD_TARGET(ThreadHandle)
    LOG_EVENT_END(g_SSN_NtAlertResume, FALSE)
    InterlockedDecrement(&g_ActiveHookCalls);
    return status;
}

// NTSTATUS NtQuerySystemInformation(ULONG, PVOID, ULONG, PULONG)
NTSTATUS HookedNtQuerySys(ULONG SystemInformationClass, PVOID SystemInformation, ULONG SystemInformationLength, PULONG ReturnLength) {
    InterlockedIncrement(&g_ActiveHookCalls);
    NTSTATUS status = ((NtQuerySystemInformation_t)g_OrigAddr_NtQuerySys)(SystemInformationClass, SystemInformation, SystemInformationLength, ReturnLength);
    LOG_EVENT_START_EX(NANGA_CAT_KERNEL, TRUE)
    entry->Param1 = (ULONG64)SystemInformationClass;
    entry->Param2 = (ULONG64)SystemInformation;
    entry->Param3 = (ULONG64)SystemInformationLength;
    entry->Param4 = (ULONG64)ReturnLength;
    entry->Returns.SystemInformationClass = (ULONG64)SystemInformationClass;
    if (ReturnLength) { ULONG _v = 0; if (SafeCopyFromUser(&_v, ReturnLength, sizeof(_v))) entry->Returns.ReturnLength = (ULONG64)_v; }
    LOG_EVENT_END(g_SSN_NtQuerySys, FALSE)
    InterlockedDecrement(&g_ActiveHookCalls);
    return status;
}

// NTSTATUS NtMapViewOfSection(HANDLE, HANDLE, PVOID*, ULONG_PTR, SIZE_T, PLARGE_INTEGER, PSIZE_T, ULONG, ULONG, ULONG)
// 10 args -> first 8 in Param1..8, AllocationType + Win32Protect spill into Returns.
NTSTATUS HookedNtMapView(HANDLE SectionHandle, HANDLE ProcessHandle, PVOID *BaseAddress, ULONG_PTR ZeroBits, SIZE_T CommitSize, PLARGE_INTEGER SectionOffset, PSIZE_T ViewSize, ULONG InheritDisposition, ULONG AllocationType, ULONG Win32Protect) {
    InterlockedIncrement(&g_ActiveHookCalls);
    NTSTATUS status = ((NtMapViewOfSection_t)g_OrigAddr_NtMapView)(SectionHandle, ProcessHandle, BaseAddress, ZeroBits, CommitSize, SectionOffset, ViewSize, InheritDisposition, AllocationType, Win32Protect);
    LOG_EVENT_START_EX(NANGA_CAT_KERNEL, FALSE)
    entry->Param1 = (ULONG64)SectionHandle;
    entry->Param2 = (ULONG64)ProcessHandle;
    entry->Param3 = (ULONG64)BaseAddress;
    entry->Param4 = (ULONG64)ZeroBits;
    entry->Param5 = (ULONG64)CommitSize;
    entry->Param6 = (ULONG64)SectionOffset;
    entry->Param7 = (ULONG64)ViewSize;
    entry->Param8 = (ULONG64)InheritDisposition;
    PVOID mappedBase = NULL;
    if (BaseAddress && SafeCopyFromUser(&mappedBase, BaseAddress, sizeof(mappedBase))) {
        entry->Returns.BaseAddress = (ULONG64)mappedBase;
    }
    if (ViewSize) { SIZE_T _v = 0; if (SafeCopyFromUser(&_v, ViewSize, sizeof(_v))) entry->Returns.ViewSize = (ULONG64)_v; }
    entry->Returns.ZeroBits           = (ULONG64)ZeroBits;
    entry->Returns.CommitSize         = (ULONG64)CommitSize;
    entry->Returns.InheritDisposition = (ULONG64)InheritDisposition;
    entry->Returns.AllocationType2    = (ULONG64)AllocationType;
    entry->Returns.Win32Protect       = (ULONG64)Win32Protect;
    STAMP_PROC_TARGET(ProcessHandle)
    // Resolve the section's underlying object — for file-backed sections this
    // surfaces the mapped image / data path (e.g. "...\ntdll.dll").
    ResolveHandleNameKernel(SectionHandle, entry->DataPayload, MAX_PAYLOAD);
    // Capture first bytes at mapped base for shellcode detection (strictly probed as user VA).
    {
        entry->WrittenDataLen = 0;
        if (NT_SUCCESS(status) && mappedBase &&
            (ULONG_PTR)mappedBase < (ULONG_PTR)MmUserProbeAddress &&
            KeGetCurrentIrql() <= APC_LEVEL) {
            PEPROCESS targetEp = NULL;
            if (ProcessHandle == NtCurrentProcess()) {
                targetEp = PsGetCurrentProcess();
            } else if (NT_SUCCESS(ObReferenceObjectByHandle(ProcessHandle, 0, *PsProcessType, ExGetPreviousMode(), (PVOID*)&targetEp, NULL))) {
                // targetEp set, will detach below
            }
            if (targetEp && ProcessHandle != NtCurrentProcess()) {
                KAPC_STATE apcState;
                KeStackAttachProcess(targetEp, &apcState);
                if (SafeReadUserMemory(entry->WrittenData, mappedBase, MAX_WRITTEN_DATA)) {
                    entry->WrittenDataLen = MAX_WRITTEN_DATA;
                }
                KeUnstackDetachProcess(&apcState);
                ObDereferenceObject(targetEp);
            } else if (targetEp) {
                if (SafeReadUserMemory(entry->WrittenData, mappedBase, MAX_WRITTEN_DATA)) {
                    entry->WrittenDataLen = MAX_WRITTEN_DATA;
                }
            }
        }
    }
    LOG_EVENT_END(g_SSN_NtMapView, TRUE)
    InterlockedDecrement(&g_ActiveHookCalls);
    return status;
}

// NTSTATUS NtUnmapViewOfSection(HANDLE, PVOID)
NTSTATUS HookedNtUnmapView(HANDLE ProcessHandle, PVOID BaseAddress) {
    InterlockedIncrement(&g_ActiveHookCalls);
    NTSTATUS status = ((NtUnmapViewOfSection_t)g_OrigAddr_NtUnmapView)(ProcessHandle, BaseAddress);
    LOG_EVENT_START_EX(NANGA_CAT_KERNEL, FALSE)
    entry->Param1 = (ULONG64)ProcessHandle;
    entry->Param2 = (ULONG64)BaseAddress;
    entry->Returns.BaseAddress = (ULONG64)BaseAddress;
    STAMP_PROC_TARGET(ProcessHandle)
    LOG_EVENT_END(g_SSN_NtUnmapView, TRUE)
    InterlockedDecrement(&g_ActiveHookCalls);
    return status;
}

// NTSTATUS NtOpenProcess(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PVOID)
NTSTATUS HookedNtOpenProcess(PHANDLE ProcessHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes, PVOID ClientId) {
    InterlockedIncrement(&g_ActiveHookCalls);
    NTSTATUS status = ((NtOpenProcess_t)g_OrigAddr_NtOpenProcess)(ProcessHandle, DesiredAccess, ObjectAttributes, ClientId);
    LOG_EVENT_START_EX(NANGA_CAT_KERNEL, FALSE)
    entry->Param2 = (ULONG64)DesiredAccess;
    entry->Param3 = (ULONG64)ObjectAttributes;
    entry->Param4 = (ULONG64)ClientId;
    if (NT_SUCCESS(status) && ProcessHandle) {
        HANDLE outH = NULL;
        if (SafeCopyFromUser(&outH, ProcessHandle, sizeof(outH))) {
            entry->Param1 = (ULONG64)outH;
            entry->Returns.TargetHandle = (ULONG64)outH;
            STAMP_PROC_TARGET(outH)
        }
    }
    CopyObjectAttributesNameSafe(entry->DataPayload, ObjectAttributes);
    LOG_EVENT_END(g_SSN_NtOpenProcess, TRUE)
    InterlockedDecrement(&g_ActiveHookCalls);
    return status;
}

// NTSTATUS NtTerminateProcess(HANDLE, NTSTATUS)
NTSTATUS HookedNtTerminateProcess(HANDLE ProcessHandle, NTSTATUS ExitStatus) {
    InterlockedIncrement(&g_ActiveHookCalls);
    NTSTATUS status = ((NtTerminateProcess_t)g_OrigAddr_NtTerminateProcess)(ProcessHandle, ExitStatus);
    LOG_EVENT_START_EX(NANGA_CAT_KERNEL, FALSE)
    entry->Param1 = (ULONG64)ProcessHandle;
    entry->Param2 = (ULONG64)ExitStatus;
    entry->Returns.ExitStatus = (ULONG64)ExitStatus;
    STAMP_PROC_TARGET(ProcessHandle)
    LOG_EVENT_END(g_SSN_NtTerminateProcess, FALSE)
    InterlockedDecrement(&g_ActiveHookCalls);
    return status;
}

// NTSTATUS NtTerminateThread(HANDLE, NTSTATUS)
// Pre-log + tail-call so self-termination (PspExitThread, which never returns)
// never leaks g_ActiveHookCalls or leaves a frame in driver.sys.
static VOID PreLogNtTerminateThread(HANDLE ThreadHandle, NTSTATUS ExitStatus) {
    InterlockedIncrement(&g_ActiveHookCalls);
    NTSTATUS status = STATUS_SUCCESS;
    LOG_EVENT_START_EX(NANGA_CAT_KERNEL, FALSE)
    entry->Param1 = (ULONG64)ThreadHandle;
    entry->Param2 = (ULONG64)ExitStatus;
    entry->Returns.ExitStatus = (ULONG64)ExitStatus;
    STAMP_THREAD_TARGET(ThreadHandle)
    LOG_EVENT_END(g_SSN_NtTerminateThread, FALSE)
    InterlockedDecrement(&g_ActiveHookCalls);
}
#pragma optimize("gt", on)
NTSTATUS HookedNtTerminateThread(HANDLE ThreadHandle, NTSTATUS ExitStatus) {
    PreLogNtTerminateThread(ThreadHandle, ExitStatus);
    return ((NtTerminateThread_t)g_OrigAddr_NtTerminateThread)(ThreadHandle, ExitStatus);
}
#pragma optimize("", on)

// NTSTATUS NtOpenProcessToken(HANDLE, ULONG, PHANDLE)
NTSTATUS HookedNtOpenProcessToken(HANDLE ProcessHandle, ULONG DesiredAccess, PHANDLE TokenHandle) {
    InterlockedIncrement(&g_ActiveHookCalls);
    NTSTATUS status = ((NtOpenProcessToken_t)g_OrigAddr_NtOpenProcessToken)(ProcessHandle, DesiredAccess, TokenHandle);
    LOG_EVENT_START_EX(NANGA_CAT_KERNEL, FALSE)
    entry->Param1 = (ULONG64)ProcessHandle;
    entry->Param2 = (ULONG64)DesiredAccess;
    if (NT_SUCCESS(status) && TokenHandle) {
        HANDLE outH = NULL;
        if (SafeCopyFromUser(&outH, TokenHandle, sizeof(outH))) {
            entry->Param3 = (ULONG64)outH;
            entry->Returns.TokenHandle = (ULONG64)outH;
        }
    }
    STAMP_PROC_TARGET(ProcessHandle)
    LOG_EVENT_END(g_SSN_NtOpenProcessToken, FALSE)
    InterlockedDecrement(&g_ActiveHookCalls);
    return status;
}

// NTSTATUS NtOpenProcessTokenEx(HANDLE, ULONG, ULONG, PHANDLE)
NTSTATUS HookedNtOpenProcessTokenEx(HANDLE ProcessHandle, ULONG DesiredAccess, ULONG HandleAttributes, PHANDLE TokenHandle) {
    InterlockedIncrement(&g_ActiveHookCalls);
    NTSTATUS status = ((NtOpenProcessTokenEx_t)g_OrigAddr_NtOpenProcessTokenEx)(ProcessHandle, DesiredAccess, HandleAttributes, TokenHandle);
    LOG_EVENT_START_EX(NANGA_CAT_KERNEL, FALSE)
    entry->Param1 = (ULONG64)ProcessHandle;
    entry->Param2 = (ULONG64)DesiredAccess;
    entry->Param3 = (ULONG64)HandleAttributes;
    if (NT_SUCCESS(status) && TokenHandle) {
        HANDLE outH = NULL;
        if (SafeCopyFromUser(&outH, TokenHandle, sizeof(outH))) {
            entry->Param4 = (ULONG64)outH;
            entry->Returns.TokenHandle = (ULONG64)outH;
        }
    }
    STAMP_PROC_TARGET(ProcessHandle)
    LOG_EVENT_END(g_SSN_NtOpenProcessTokenEx, FALSE)
    InterlockedDecrement(&g_ActiveHookCalls);
    return status;
}

// NTSTATUS NtOpenThreadToken(HANDLE, ULONG, BOOLEAN, PHANDLE)
NTSTATUS HookedNtOpenThreadToken(HANDLE ThreadHandle, ULONG DesiredAccess, BOOLEAN OpenAsSelf, PHANDLE TokenHandle) {
    InterlockedIncrement(&g_ActiveHookCalls);
    NTSTATUS status = ((NtOpenThreadToken_t)g_OrigAddr_NtOpenThreadToken)(ThreadHandle, DesiredAccess, OpenAsSelf, TokenHandle);
    LOG_EVENT_START_EX(NANGA_CAT_KERNEL, FALSE)
    entry->Param1 = (ULONG64)ThreadHandle;
    entry->Param2 = (ULONG64)DesiredAccess;
    entry->Param3 = (ULONG64)OpenAsSelf;
    if (NT_SUCCESS(status) && TokenHandle) {
        HANDLE outH = NULL;
        if (SafeCopyFromUser(&outH, TokenHandle, sizeof(outH))) {
            entry->Param4 = (ULONG64)outH;
            entry->Returns.TokenHandle = (ULONG64)outH;
        }
    }
    STAMP_THREAD_TARGET(ThreadHandle)
    LOG_EVENT_END(g_SSN_NtOpenThreadToken, FALSE)
    InterlockedDecrement(&g_ActiveHookCalls);
    return status;
}

// NTSTATUS NtOpenThreadTokenEx(HANDLE, ULONG, BOOLEAN, ULONG, PHANDLE)
NTSTATUS HookedNtOpenThreadTokenEx(HANDLE ThreadHandle, ULONG DesiredAccess, BOOLEAN OpenAsSelf, ULONG HandleAttributes, PHANDLE TokenHandle) {
    InterlockedIncrement(&g_ActiveHookCalls);
    NTSTATUS status = ((NtOpenThreadTokenEx_t)g_OrigAddr_NtOpenThreadTokenEx)(ThreadHandle, DesiredAccess, OpenAsSelf, HandleAttributes, TokenHandle);
    LOG_EVENT_START_EX(NANGA_CAT_KERNEL, FALSE)
    entry->Param1 = (ULONG64)ThreadHandle;
    entry->Param2 = (ULONG64)DesiredAccess;
    entry->Param3 = (ULONG64)OpenAsSelf;
    entry->Param4 = (ULONG64)HandleAttributes;
    if (NT_SUCCESS(status) && TokenHandle) {
        HANDLE outH = NULL;
        if (SafeCopyFromUser(&outH, TokenHandle, sizeof(outH))) {
            entry->Param5 = (ULONG64)outH;
            entry->Returns.TokenHandle = (ULONG64)outH;
        }
    }
    STAMP_THREAD_TARGET(ThreadHandle)
    LOG_EVENT_END(g_SSN_NtOpenThreadTokenEx, FALSE)
    InterlockedDecrement(&g_ActiveHookCalls);
    return status;
}

// NTSTATUS NtSetInformationProcess(HANDLE, ULONG, PVOID, ULONG)
NTSTATUS HookedNtSetInfoProcess(HANDLE ProcessHandle, ULONG ProcessInformationClass, PVOID ProcessInformation, ULONG ProcessInformationLength) {
    InterlockedIncrement(&g_ActiveHookCalls);
    NTSTATUS status = ((NtSetInformationProcess_t)g_OrigAddr_NtSetInfoProcess)(ProcessHandle, ProcessInformationClass, ProcessInformation, ProcessInformationLength);
    LOG_EVENT_START_EX(NANGA_CAT_KERNEL, FALSE)
    entry->Param1 = (ULONG64)ProcessHandle;
    entry->Param2 = (ULONG64)ProcessInformationClass;
    entry->Param3 = (ULONG64)ProcessInformation;
    entry->Param4 = (ULONG64)ProcessInformationLength;
    entry->Returns.ProcessInformationClass = (ULONG64)ProcessInformationClass;
    STAMP_PROC_TARGET(ProcessHandle)
    LOG_EVENT_END(g_SSN_NtSetInfoProcess, FALSE)
    InterlockedDecrement(&g_ActiveHookCalls);
    return status;
}

// NTSTATUS NtQueryInformationProcess(HANDLE, ULONG, PVOID, ULONG, PULONG)
NTSTATUS HookedNtQueryInfoProcess(HANDLE ProcessHandle, ULONG ProcessInformationClass, PVOID ProcessInformation, ULONG ProcessInformationLength, PULONG ReturnLength) {
    InterlockedIncrement(&g_ActiveHookCalls);
    NTSTATUS status = ((NtQueryInformationProcess_t)g_OrigAddr_NtQueryInfoProcess)(ProcessHandle, ProcessInformationClass, ProcessInformation, ProcessInformationLength, ReturnLength);
    LOG_EVENT_START_EX(NANGA_CAT_KERNEL, TRUE)
    entry->Param1 = (ULONG64)ProcessHandle;
    entry->Param2 = (ULONG64)ProcessInformationClass;
    entry->Param3 = (ULONG64)ProcessInformation;
    entry->Param4 = (ULONG64)ProcessInformationLength;
    entry->Param5 = (ULONG64)ReturnLength;
    entry->Returns.ProcessInformationClass = (ULONG64)ProcessInformationClass;
    if (ReturnLength) { ULONG _v = 0; if (SafeCopyFromUser(&_v, ReturnLength, sizeof(_v))) entry->Returns.ReturnLength = (ULONG64)_v; }
    STAMP_PROC_TARGET(ProcessHandle)
    LOG_EVENT_END(g_SSN_NtQueryInfoProcess, FALSE)
    InterlockedDecrement(&g_ActiveHookCalls);
    return status;
}

// NTSTATUS NtSetInformationThread(HANDLE, ULONG, PVOID, ULONG)
NTSTATUS HookedNtSetInfoThread(HANDLE ThreadHandle, ULONG ThreadInformationClass, PVOID ThreadInformation, ULONG ThreadInformationLength) {
    InterlockedIncrement(&g_ActiveHookCalls);
    NTSTATUS status = ((NtSetInformationThread_t)g_OrigAddr_NtSetInfoThread)(ThreadHandle, ThreadInformationClass, ThreadInformation, ThreadInformationLength);
    LOG_EVENT_START_EX(NANGA_CAT_KERNEL, FALSE)
    entry->Param1 = (ULONG64)ThreadHandle;
    entry->Param2 = (ULONG64)ThreadInformationClass;
    entry->Param3 = (ULONG64)ThreadInformation;
    entry->Param4 = (ULONG64)ThreadInformationLength;
    entry->Returns.ThreadInformationClass = (ULONG64)ThreadInformationClass;
    STAMP_THREAD_TARGET(ThreadHandle)
    LOG_EVENT_END(g_SSN_NtSetInfoThread, FALSE)
    InterlockedDecrement(&g_ActiveHookCalls);
    return status;
}

// NTSTATUS NtQueryInformationThread(HANDLE, ULONG, PVOID, ULONG, PULONG)
NTSTATUS HookedNtQueryInfoThread(HANDLE ThreadHandle, ULONG ThreadInformationClass, PVOID ThreadInformation, ULONG ThreadInformationLength, PULONG ReturnLength) {
    InterlockedIncrement(&g_ActiveHookCalls);
    NTSTATUS status = ((NtQueryInformationThread_t)g_OrigAddr_NtQueryInfoThread)(ThreadHandle, ThreadInformationClass, ThreadInformation, ThreadInformationLength, ReturnLength);
    LOG_EVENT_START_EX(NANGA_CAT_KERNEL, TRUE)
    entry->Param1 = (ULONG64)ThreadHandle;
    entry->Param2 = (ULONG64)ThreadInformationClass;
    entry->Param3 = (ULONG64)ThreadInformation;
    entry->Param4 = (ULONG64)ThreadInformationLength;
    entry->Param5 = (ULONG64)ReturnLength;
    entry->Returns.ThreadInformationClass = (ULONG64)ThreadInformationClass;
    if (ReturnLength) { ULONG _v = 0; if (SafeCopyFromUser(&_v, ReturnLength, sizeof(_v))) entry->Returns.ReturnLength = (ULONG64)_v; }
    STAMP_THREAD_TARGET(ThreadHandle)
    LOG_EVENT_END(g_SSN_NtQueryInfoThread, FALSE)
    InterlockedDecrement(&g_ActiveHookCalls);
    return status;
}

// NTSTATUS NtClose(HANDLE)
// The handle is dead the moment the original call returns, so resolve its
// object name BEFORE invoking the original — gives us a string like
// "\Device\HarddiskVolume3\..." for files, "\REGISTRY\..." for keys, etc.
// Also evicts the (caller_pid, handle) entry from the cache so the same
// handle value reused for a different object never returns a stale name.
NTSTATUS HookedNtClose(HANDLE Handle) {
    InterlockedIncrement(&g_ActiveHookCalls);
    UCHAR resolvedName[MAX_PAYLOAD] = { 0 };
    ULONG callerPid = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
    BOOLEAN tracked = IsTrackedPid(callerPid);
    if (tracked) ResolveHandleNameKernel(Handle, resolvedName, MAX_PAYLOAD);

    NTSTATUS status = ((NtClose_t)g_OrigAddr_NtClose)(Handle);

    // Invalidate AFTER the original call so any concurrent use sees the same
    // (now-invalid) cache entry consistently. Cheap whether tracked or not.
    HandleCacheInvalidate(callerPid, (ULONG_PTR)Handle);

    LOG_EVENT_START_EX(NANGA_CAT_KERNEL, TRUE)
    entry->Param1 = (ULONG64)Handle;
    if (resolvedName[0]) CopyAsciiToPayload(entry->DataPayload, resolvedName);
    LOG_EVENT_END(g_SSN_NtClose, FALSE)
    InterlockedDecrement(&g_ActiveHookCalls);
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
    InterlockedIncrement(&g_ActiveHookCalls);
    NTSTATUS status = ((NtCreateThreadEx_t)g_OrigAddr_NtCreateThreadEx)(
        ThreadHandle, DesiredAccess, ObjectAttributes, ProcessHandle,
        StartRoutine, Argument, CreateFlags, ZeroBits, StackSize, MaximumStackSize, AttributeList);
    LOG_EVENT_START_EX(NANGA_CAT_KERNEL, FALSE)
    entry->Param2 = (ULONG64)DesiredAccess;
    entry->Param3 = (ULONG64)ObjectAttributes;
    entry->Param4 = (ULONG64)ProcessHandle;
    entry->Param5 = (ULONG64)StartRoutine;
    entry->Param6 = (ULONG64)Argument;
    entry->Param7 = (ULONG64)CreateFlags;
    entry->Param8 = (ULONG64)StackSize;
    if (NT_SUCCESS(status) && ThreadHandle) {
        HANDLE outH = NULL;
        if (SafeCopyFromUser(&outH, ThreadHandle, sizeof(outH))) {
            entry->Param1 = (ULONG64)outH;
            entry->Returns.TargetHandle = (ULONG64)outH;
        }
    }
    // Resolve which process the new thread is being created in. Same-process
    // case (NtCurrentProcess) resolves to caller; remote injection resolves
    // to the victim and auto-tracks it via STAMP_PROC_TARGET.
    STAMP_PROC_TARGET(ProcessHandle)
    LOG_EVENT_END(g_SSN_NtCreateThreadEx, TRUE)
    InterlockedDecrement(&g_ActiveHookCalls);
    return status;
}

// NTSTATUS NtDelayExecution(BOOLEAN, PLARGE_INTEGER)
// Pre-log + tail-call so sleeping threads never stay parked with return address inside driver.sys.
static VOID PreLogNtDelayExecution(BOOLEAN Alertable, PLARGE_INTEGER DelayInterval) {
    InterlockedIncrement(&g_ActiveHookCalls);
    NTSTATUS status = STATUS_SUCCESS;
    LOG_EVENT_START_EX(NANGA_CAT_KERNEL, FALSE)
    entry->Param1 = (ULONG64)Alertable;
    entry->Param2 = (ULONG64)DelayInterval;
    if (DelayInterval) {
        LARGE_INTEGER li = { 0 };
        if (SafeCopyFromUser(&li, DelayInterval, sizeof(li))) entry->Param3 = (ULONG64)li.QuadPart;
    }
    LOG_EVENT_END(g_SSN_NtDelayExecution, FALSE)
    InterlockedDecrement(&g_ActiveHookCalls);
}
#pragma optimize("gt", on)
NTSTATUS HookedNtDelayExecution(BOOLEAN Alertable, PLARGE_INTEGER DelayInterval) {
    PreLogNtDelayExecution(Alertable, DelayInterval);
    return ((NtDelayExecution_t)g_OrigAddr_NtDelayExecution)(Alertable, DelayInterval);
}
#pragma optimize("", on)

// NTSTATUS NtCreateSection(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PLARGE_INTEGER, ULONG, ULONG, HANDLE)
NTSTATUS HookedNtCreateSection(PHANDLE SectionHandle, ACCESS_MASK DesiredAccess,
                                POBJECT_ATTRIBUTES ObjectAttributes, PLARGE_INTEGER MaximumSize,
                                ULONG SectionPageProtection, ULONG AllocationAttributes, HANDLE FileHandle) {
    InterlockedIncrement(&g_ActiveHookCalls);
    NTSTATUS status = ((NtCreateSection_t)g_OrigAddr_NtCreateSection)(SectionHandle, DesiredAccess, ObjectAttributes, MaximumSize, SectionPageProtection, AllocationAttributes, FileHandle);
    LOG_EVENT_START_EX(NANGA_CAT_KERNEL, FALSE)
    entry->Param2 = (ULONG64)DesiredAccess;
    entry->Param3 = (ULONG64)ObjectAttributes;
    LARGE_INTEGER maxSz = { 0 };
    if (MaximumSize && SafeCopyFromUser(&maxSz, MaximumSize, sizeof(maxSz))) {
        entry->Param4 = (ULONG64)maxSz.QuadPart;
        entry->Returns.ViewSize = (ULONG64)maxSz.QuadPart;
    }
    entry->Param5 = (ULONG64)SectionPageProtection;
    entry->Param6 = (ULONG64)AllocationAttributes;
    entry->Param7 = (ULONG64)FileHandle;
    if (NT_SUCCESS(status) && SectionHandle) {
        HANDLE outH = NULL;
        if (SafeCopyFromUser(&outH, SectionHandle, sizeof(outH))) {
            entry->Param1 = (ULONG64)outH;
            entry->Returns.TargetHandle = (ULONG64)outH;
        }
    }
    entry->Returns.Win32Protect = (ULONG64)SectionPageProtection;
    entry->Returns.AllocationType = (ULONG64)AllocationAttributes;
    CopyObjectAttributesNameSafe(entry->DataPayload, ObjectAttributes);
    if (!entry->DataPayload[0]) {
        StampHandleName(FileHandle, entry->DataPayload);
    }
    LOG_EVENT_END(g_SSN_NtCreateSection, TRUE)
    InterlockedDecrement(&g_ActiveHookCalls);
    return status;
}

// NTSTATUS NtOpenSection(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES)
NTSTATUS HookedNtOpenSection(PHANDLE SectionHandle, ACCESS_MASK DesiredAccess,
                             POBJECT_ATTRIBUTES ObjectAttributes) {
    InterlockedIncrement(&g_ActiveHookCalls);
    NTSTATUS status = ((NtOpenSection_t)g_OrigAddr_NtOpenSection)(SectionHandle, DesiredAccess, ObjectAttributes);
    LOG_EVENT_START_EX(NANGA_CAT_KERNEL, FALSE)
    entry->Param2 = (ULONG64)DesiredAccess;
    entry->Param3 = (ULONG64)ObjectAttributes;
    if (NT_SUCCESS(status) && SectionHandle) {
        HANDLE outH = NULL;
        if (SafeCopyFromUser(&outH, SectionHandle, sizeof(outH))) {
            entry->Param1 = (ULONG64)outH;
            entry->Returns.TargetHandle = (ULONG64)outH;
        }
    }
    CopyObjectAttributesNameSafe(entry->DataPayload, ObjectAttributes);
    LOG_EVENT_END(g_SSN_NtOpenSection, FALSE)
    InterlockedDecrement(&g_ActiveHookCalls);
    return status;
}

// NTSTATUS NtCreateProcessEx(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, HANDLE, ULONG, HANDLE, HANDLE, HANDLE, ULONG)
NTSTATUS HookedNtCreateProcessEx(PHANDLE ProcessHandle, ACCESS_MASK DesiredAccess,
                                  POBJECT_ATTRIBUTES ObjectAttributes, HANDLE ParentProcess,
                                  ULONG Flags, HANDLE SectionHandle,
                                  HANDLE DebugPort, HANDLE ExceptionPort, ULONG InheritFlags) {
    InterlockedIncrement(&g_ActiveHookCalls);
    NTSTATUS status = ((NtCreateProcessEx_t)g_OrigAddr_NtCreateProcessEx)(ProcessHandle, DesiredAccess, ObjectAttributes, ParentProcess, Flags, SectionHandle, DebugPort, ExceptionPort, InheritFlags);
    LOG_EVENT_START_EX(NANGA_CAT_KERNEL, FALSE)
    entry->Param2 = (ULONG64)DesiredAccess;
    entry->Param3 = (ULONG64)ObjectAttributes;
    entry->Param4 = (ULONG64)ParentProcess;
    entry->Param5 = (ULONG64)Flags;
    entry->Param6 = (ULONG64)SectionHandle;
    entry->Param7 = (ULONG64)DebugPort;
    entry->Param8 = (ULONG64)ExceptionPort;
    if (NT_SUCCESS(status) && ProcessHandle) {
        HANDLE outH = NULL;
        if (SafeCopyFromUser(&outH, ProcessHandle, sizeof(outH))) {
            entry->Param1 = (ULONG64)outH;
            entry->Returns.TargetHandle = (ULONG64)outH;
        }
    }
    entry->Returns.ProcessInformationClass = (ULONG64)InheritFlags;
    STAMP_PROC_TARGET(ParentProcess)
    if (SectionHandle && SectionHandle != NtCurrentProcess()) {
        ResolveHandleNameKernel(SectionHandle, entry->DataPayload, MAX_PAYLOAD);
    } else CopyObjectAttributesNameSafe(entry->DataPayload, ObjectAttributes);
    LOG_EVENT_END(g_SSN_NtCreateProcessEx, TRUE)
    InterlockedDecrement(&g_ActiveHookCalls);
    return status;
}

// NTSTATUS NtCreateUserProcess(...)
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
    InterlockedIncrement(&g_ActiveHookCalls);
    NTSTATUS status = ((NtCreateUserProcess_t)g_OrigAddr_NtCreateUserProcess)(
        ProcessHandle, ThreadHandle, ProcessDesiredAccess, ThreadDesiredAccess,
        ProcessObjectAttributes, ThreadObjectAttributes, ProcessFlags, ThreadFlags,
        ProcessParameters, CreateInfo, AttributeList);
    LOG_EVENT_START_EX(NANGA_CAT_KERNEL, FALSE)
    entry->Param3 = (ULONG64)ProcessDesiredAccess;
    entry->Param4 = (ULONG64)ThreadDesiredAccess;
    entry->Param5 = (ULONG64)ProcessFlags;
    entry->Param6 = (ULONG64)ThreadFlags;
    entry->Param7 = (ULONG64)ProcessParameters;
    if (NT_SUCCESS(status) && ProcessHandle) {
        HANDLE outH = NULL;
        if (SafeCopyFromUser(&outH, ProcessHandle, sizeof(outH))) {
            entry->Param1 = (ULONG64)outH;
            entry->Returns.TargetHandle = (ULONG64)outH;
            STAMP_PROC_TARGET(outH)
        }
    }
    if (NT_SUCCESS(status) && ThreadHandle) {
        HANDLE outT = NULL;
        if (SafeCopyFromUser(&outT, ThreadHandle, sizeof(outT))) {
            entry->Param2 = (ULONG64)outT;
        }
    }
    if (ProcessParameters) {
        PUCHAR pParams = (PUCHAR)ProcessParameters;
        UNICODE_STRING cmdUs = { 0 };
        if (SafeCopyFromUser(&cmdUs, pParams + 0x70, sizeof(cmdUs)) &&
            cmdUs.Buffer && cmdUs.Length > 0) {
            ULONG wchars = cmdUs.Length / sizeof(WCHAR);
            ULONG cap = (ULONG)sizeof(entry->DataPayload) - 1;
            if (wchars > cap) wchars = cap;
            WCHAR wbuf[MAX_PAYLOAD];
            if (SafeCopyFromUser(wbuf, cmdUs.Buffer, wchars * sizeof(WCHAR))) {
                for (ULONG i = 0; i < wchars; i++) {
                    WCHAR w = wbuf[i];
                    entry->DataPayload[i] = (w < 0x20 || w >= 0x7F) ? ((w == 0x09) ? ' ' : '.') : (UCHAR)w;
                }
                entry->DataPayload[wchars] = 0;
            }
        }
        UNICODE_STRING imgUs = { 0 };
        if (SafeCopyFromUser(&imgUs, pParams + 0x60, sizeof(imgUs)) &&
            imgUs.Buffer && imgUs.Length > 0) {
            ULONG wchars = imgUs.Length / sizeof(WCHAR);
            ULONG cap = 511; // cap kernel stack buffer at 1024 B
            if (cap > MAX_WRITTEN_DATA - 1) cap = MAX_WRITTEN_DATA - 1;
            if (wchars > cap) wchars = cap;
            WCHAR wbuf[512];
            if (SafeCopyFromUser(wbuf, imgUs.Buffer, wchars * sizeof(WCHAR))) {
                for (ULONG i = 0; i < wchars; i++) {
                    WCHAR w = wbuf[i];
                    entry->WrittenData[i] = (w < 0x20 || w >= 0x7F) ? '.' : (UCHAR)w;
                }
                entry->WrittenData[wchars] = 0;
                entry->WrittenDataLen = (USHORT)(wchars + 1);
            }
        }
    }
    LOG_EVENT_END(g_SSN_NtCreateUserProcess, TRUE)
    InterlockedDecrement(&g_ActiveHookCalls);
    return status;
}

// NTSTATUS NtAddAtom(PWSTR, ULONG, PRTL_ATOM)
NTSTATUS HookedNtAddAtom(PWSTR AtomName, ULONG AtomNameLength, PRTL_ATOM Atom) {
    InterlockedIncrement(&g_ActiveHookCalls);
    NTSTATUS status = ((NtAddAtom_t)g_OrigAddr_NtAddAtom)(AtomName, AtomNameLength, Atom);
    LOG_EVENT_START_EX(NANGA_CAT_KERNEL, FALSE)
    entry->Param1 = (ULONG64)AtomName;
    entry->Param2 = (ULONG64)AtomNameLength;
    if (NT_SUCCESS(status) && Atom) {
        RTL_ATOM a = 0;
        if (SafeCopyFromUser(&a, Atom, sizeof(a))) entry->Param3 = (ULONG64)a;
    }
    if (AtomName && AtomNameLength > 0) {
        ULONG byteLen = AtomNameLength;
        if (byteLen > MAX_WRITTEN_DATA) byteLen = MAX_WRITTEN_DATA;
        if (SafeCopyFromUser(entry->WrittenData, AtomName, byteLen)) {
            entry->WrittenDataLen = (USHORT)byteLen;
            ULONG charCount = byteLen / sizeof(WCHAR);
            if (charCount > MAX_PAYLOAD - 1) charCount = MAX_PAYLOAD - 1;
            const WCHAR* wsrc = (const WCHAR*)entry->WrittenData;
            for (ULONG i = 0; i < charCount; i++) {
                WCHAR w = wsrc[i];
                entry->DataPayload[i] = (w < 0x20 || w >= 0x7F) ? '.' : (UCHAR)w;
            }
            entry->DataPayload[charCount] = '\0';
        }
    }
    LOG_EVENT_END(g_SSN_NtAddAtom, FALSE)
    InterlockedDecrement(&g_ActiveHookCalls);
    return status;
}

// NTSTATUS NtQueryInformationAtom(RTL_ATOM, ULONG, PVOID, ULONG, PULONG)
NTSTATUS HookedNtQueryInfoAtom(RTL_ATOM Atom, ULONG AtomInfoClass, PVOID AtomInfo, ULONG AtomInfoLength, PULONG ReturnLength) {
    InterlockedIncrement(&g_ActiveHookCalls);
    NTSTATUS status = ((NtQueryInformationAtom_t)g_OrigAddr_NtQueryInfoAtom)(Atom, AtomInfoClass, AtomInfo, AtomInfoLength, ReturnLength);
    LOG_EVENT_START_EX(NANGA_CAT_KERNEL, FALSE)
    entry->Param1 = (ULONG64)Atom;
    entry->Param2 = (ULONG64)AtomInfoClass;
    entry->Param3 = (ULONG64)AtomInfoLength;
    if (ReturnLength) { ULONG _v = 0; if (SafeCopyFromUser(&_v, ReturnLength, sizeof(_v))) entry->Returns.ReturnLength = (ULONG64)_v; }
    if (NT_SUCCESS(status) && AtomInfo && AtomInfoLength > 0) {
        ULONG copyLen = AtomInfoLength;
        if (copyLen > MAX_WRITTEN_DATA) copyLen = MAX_WRITTEN_DATA;
        if (SafeCopyFromUser(entry->WrittenData, AtomInfo, copyLen)) entry->WrittenDataLen = (USHORT)copyLen;
    }
    LOG_EVENT_END(g_SSN_NtQueryInfoAtom, FALSE)
    InterlockedDecrement(&g_ActiveHookCalls);
    return status;
}

// NTSTATUS NtOpenThread(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PCLIENT_ID)
NTSTATUS HookedNtOpenThread(PHANDLE ThreadHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes, PCLIENT_ID ClientId) {
    InterlockedIncrement(&g_ActiveHookCalls);
    NTSTATUS status = ((NtOpenThread_t)g_OrigAddr_NtOpenThread)(ThreadHandle, DesiredAccess, ObjectAttributes, ClientId);
    LOG_EVENT_START_EX(NANGA_CAT_KERNEL, FALSE)
    entry->Param2 = (ULONG64)DesiredAccess;
    entry->Param3 = (ULONG64)ObjectAttributes;
    entry->Param4 = (ULONG64)ClientId;
    if (ClientId) {
        CLIENT_ID cid = { 0 };
        if (SafeCopyFromUser(&cid, ClientId, sizeof(cid))) {
            entry->Param5 = (ULONG64)cid.UniqueProcess;
            entry->Param6 = (ULONG64)cid.UniqueThread;
        }
    }
    if (NT_SUCCESS(status) && ThreadHandle) {
        HANDLE outH = NULL;
        if (SafeCopyFromUser(&outH, ThreadHandle, sizeof(outH))) {
            entry->Param1 = (ULONG64)outH;
            entry->Returns.TargetHandle = (ULONG64)outH;
        }
    }
    CopyObjectAttributesNameSafe(entry->DataPayload, ObjectAttributes);
    LOG_EVENT_END(g_SSN_NtOpenThread, TRUE)
    InterlockedDecrement(&g_ActiveHookCalls);
    return status;
}

// -------------------------------------------------------------------
// Token / privilege manipulation
// -------------------------------------------------------------------

// NTSTATUS NtAdjustPrivilegesToken(HANDLE, BOOLEAN, PTOKEN_PRIVILEGES, ULONG, PTOKEN_PRIVILEGES, PULONG)
NTSTATUS HookedNtAdjustPrivToken(HANDLE TokenHandle, BOOLEAN DisableAllPrivileges,
                                 PVOID NewState, ULONG BufferLength,
                                 PVOID PreviousState, PULONG ReturnLength) {
    InterlockedIncrement(&g_ActiveHookCalls);
    NTSTATUS status = ((NtAdjustPrivilegesToken_t)g_OrigAddr_NtAdjustPrivToken)(
        TokenHandle, DisableAllPrivileges, NewState, BufferLength, PreviousState, ReturnLength);
    LOG_EVENT_START_EX(NANGA_CAT_KERNEL, FALSE)
    entry->Param1 = (ULONG64)TokenHandle;
    entry->Param2 = (ULONG64)DisableAllPrivileges;
    entry->Param3 = (ULONG64)NewState;
    entry->Param4 = (ULONG64)BufferLength;
    if (ReturnLength) { ULONG _v = 0; if (SafeCopyFromUser(&_v, ReturnLength, sizeof(_v))) entry->Returns.ReturnLength = (ULONG64)_v; }
    LOG_EVENT_END(g_SSN_NtAdjustPrivToken, TRUE)
    InterlockedDecrement(&g_ActiveHookCalls);
    return status;
}

// NTSTATUS NtImpersonateAnonymousToken(HANDLE ThreadHandle)
NTSTATUS HookedNtImpersonateAnonToken(HANDLE ThreadHandle) {
    InterlockedIncrement(&g_ActiveHookCalls);
    NTSTATUS status = ((NtImpersonateAnonymousToken_t)g_OrigAddr_NtImpersonateAnonToken)(ThreadHandle);
    LOG_EVENT_START_EX(NANGA_CAT_KERNEL, FALSE)
    entry->Param1 = (ULONG64)ThreadHandle;
    STAMP_THREAD_TARGET(ThreadHandle)
    LOG_EVENT_END(g_SSN_NtImpersonateAnonToken, FALSE)
    InterlockedDecrement(&g_ActiveHookCalls);
    return status;
}

// NTSTATUS NtFilterToken(HANDLE, ULONG Flags, PTOKEN_GROUPS, PTOKEN_PRIVILEGES, PTOKEN_GROUPS, PHANDLE)
NTSTATUS HookedNtFilterToken(HANDLE ExistingTokenHandle, ULONG Flags,
                             PVOID SidsToDisable, PVOID PrivilegesToDelete,
                             PVOID RestrictedSids, PHANDLE NewTokenHandle) {
    InterlockedIncrement(&g_ActiveHookCalls);
    NTSTATUS status = ((NtFilterToken_t)g_OrigAddr_NtFilterToken)(
        ExistingTokenHandle, Flags, SidsToDisable, PrivilegesToDelete, RestrictedSids, NewTokenHandle);
    LOG_EVENT_START_EX(NANGA_CAT_KERNEL, FALSE)
    entry->Param1 = (ULONG64)ExistingTokenHandle;
    entry->Param2 = (ULONG64)Flags;
    entry->Param3 = (ULONG64)SidsToDisable;
    entry->Param4 = (ULONG64)PrivilegesToDelete;
    entry->Param5 = (ULONG64)RestrictedSids;
    if (NT_SUCCESS(status) && NewTokenHandle) {
        HANDLE outH = NULL;
        if (SafeCopyFromUser(&outH, NewTokenHandle, sizeof(outH))) {
            entry->Param6 = (ULONG64)outH;
            entry->Returns.TokenHandle = (ULONG64)outH;
        }
    }
    LOG_EVENT_END(g_SSN_NtFilterToken, FALSE)
    InterlockedDecrement(&g_ActiveHookCalls);
    return status;
}

// NTSTATUS NtSetInformationToken(HANDLE, TOKEN_INFORMATION_CLASS, PVOID, ULONG)
NTSTATUS HookedNtSetInfoToken(HANDLE TokenHandle, ULONG TokenInformationClass,
                              PVOID TokenInformation, ULONG TokenInformationLength) {
    InterlockedIncrement(&g_ActiveHookCalls);
    NTSTATUS status = ((NtSetInformationToken_t)g_OrigAddr_NtSetInfoToken)(
        TokenHandle, TokenInformationClass, TokenInformation, TokenInformationLength);
    LOG_EVENT_START_EX(NANGA_CAT_KERNEL, FALSE)
    entry->Param1 = (ULONG64)TokenHandle;
    entry->Param2 = (ULONG64)TokenInformationClass;
    entry->Param3 = (ULONG64)TokenInformation;
    entry->Param4 = (ULONG64)TokenInformationLength;
    LOG_EVENT_END(g_SSN_NtSetInfoToken, FALSE)
    InterlockedDecrement(&g_ActiveHookCalls);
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
    InterlockedIncrement(&g_ActiveHookCalls);
    NTSTATUS status = ((NtAlpcConnectPort_t)g_OrigAddr_NtAlpcConnect)(
        PortHandle, PortName, ObjectAttributes, PortAttributes, Flags,
        RequiredServerSid, ConnectionMessage, BufferLength, OutMessageAttributes,
        InMessageAttributes, Timeout);
    LOG_EVENT_START_EX(NANGA_CAT_KERNEL, FALSE)
    entry->Param2 = (ULONG64)Flags;
    if (NT_SUCCESS(status) && PortHandle) {
        HANDLE outH = NULL;
        if (SafeCopyFromUser(&outH, PortHandle, sizeof(outH))) {
            entry->Param1 = (ULONG64)outH;
            entry->Returns.TargetHandle = (ULONG64)outH;
        }
    }
    if (PortName) CopyStringSafe(entry->DataPayload, PortName);
    LOG_EVENT_END(g_SSN_NtAlpcConnect, FALSE)
    InterlockedDecrement(&g_ActiveHookCalls);
    return status;
}

// NTSTATUS NtSecureConnectPort(PHANDLE, PUNICODE_STRING PortName, ...)
NTSTATUS HookedNtSecureConnect(PHANDLE PortHandle, PUNICODE_STRING PortName,
                               PVOID SecurityQos, PVOID ClientView, PVOID ServerSid,
                               PVOID ServerView, PULONG MaxMessageLength,
                               PVOID ConnectionInformation, PULONG ConnectionInformationLength) {
    InterlockedIncrement(&g_ActiveHookCalls);
    NTSTATUS status = ((NtSecureConnectPort_t)g_OrigAddr_NtSecureConnect)(
        PortHandle, PortName, SecurityQos, ClientView, ServerSid, ServerView,
        MaxMessageLength, ConnectionInformation, ConnectionInformationLength);
    LOG_EVENT_START_EX(NANGA_CAT_KERNEL, FALSE)
    if (NT_SUCCESS(status) && PortHandle) {
        HANDLE outH = NULL;
        if (SafeCopyFromUser(&outH, PortHandle, sizeof(outH))) {
            entry->Param1 = (ULONG64)outH;
            entry->Returns.TargetHandle = (ULONG64)outH;
        }
    }
    if (PortName) CopyStringSafe(entry->DataPayload, PortName);
    LOG_EVENT_END(g_SSN_NtSecureConnect, FALSE)
    InterlockedDecrement(&g_ActiveHookCalls);
    return status;
}

// NTSTATUS NtAlpcSendWaitReceivePort(HANDLE, ULONG Flags, PPORT_MESSAGE, ...)
// Pre-log + tail-call so threads parked on ALPC waits never return into unloaded driver.sys.
static VOID PreLogNtAlpcSendRecv(HANDLE PortHandle, ULONG Flags) {
    InterlockedIncrement(&g_ActiveHookCalls);
    if (IsTrackedPid((ULONG)(ULONG_PTR)PsGetCurrentProcessId())) {
        NTSTATUS status = STATUS_SUCCESS;
        LOG_EVENT_START_EX(NANGA_CAT_KERNEL, FALSE)
        entry->Param1 = (ULONG64)PortHandle;
        entry->Param2 = (ULONG64)Flags;
        LOG_EVENT_END(g_SSN_NtAlpcSendRecv, FALSE)
    }
    InterlockedDecrement(&g_ActiveHookCalls);
}
#pragma optimize("gt", on)
NTSTATUS HookedNtAlpcSendRecv(HANDLE PortHandle, ULONG Flags, PVOID SendMessage,
                              PVOID SendMessageAttributes, PVOID ReceiveMessage,
                              PSIZE_T ReceiveBufferLength, PVOID ReceiveMessageAttributes,
                              PLARGE_INTEGER Timeout) {
    PreLogNtAlpcSendRecv(PortHandle, Flags);
    return ((NtAlpcSendWaitReceivePort_t)g_OrigAddr_NtAlpcSendRecv)(
        PortHandle, Flags, SendMessage, SendMessageAttributes, ReceiveMessage,
        ReceiveBufferLength, ReceiveMessageAttributes, Timeout);
}
#pragma optimize("", on)

// NTSTATUS NtCreateNamedPipeFile(...)
NTSTATUS HookedNtCreateNamedPipe(PHANDLE FileHandle, ULONG DesiredAccess,
                                 POBJECT_ATTRIBUTES ObjectAttributes,
                                 PIO_STATUS_BLOCK IoStatusBlock,
                                 ULONG ShareAccess, ULONG CreateDisposition,
                                 ULONG CreateOptions, ULONG NamedPipeType,
                                 ULONG ReadMode, ULONG CompletionMode,
                                 ULONG MaximumInstances, ULONG InboundQuota,
                                 ULONG OutboundQuota, PLARGE_INTEGER DefaultTimeout) {
    InterlockedIncrement(&g_ActiveHookCalls);
    NTSTATUS status = ((NtCreateNamedPipeFile_t)g_OrigAddr_NtCreateNamedPipe)(
        FileHandle, DesiredAccess, ObjectAttributes, IoStatusBlock,
        ShareAccess, CreateDisposition, CreateOptions, NamedPipeType,
        ReadMode, CompletionMode, MaximumInstances, InboundQuota, OutboundQuota, DefaultTimeout);
    LOG_EVENT_START_EX(NANGA_CAT_KERNEL, FALSE)
    entry->Param2 = (ULONG64)DesiredAccess;
    entry->Param3 = (ULONG64)ShareAccess;
    entry->Param4 = (ULONG64)CreateDisposition;
    entry->Param5 = (ULONG64)CreateOptions;
    entry->Param6 = (ULONG64)NamedPipeType;
    entry->Param7 = (ULONG64)MaximumInstances;
    if (NT_SUCCESS(status) && FileHandle) {
        HANDLE outH = NULL;
        if (SafeCopyFromUser(&outH, FileHandle, sizeof(outH))) {
            entry->Param1 = (ULONG64)outH;
            entry->Returns.TargetHandle = (ULONG64)outH;
        }
    }
    CopyObjectAttributesNameSafe(entry->DataPayload, ObjectAttributes);
    LOG_EVENT_END(g_SSN_NtCreateNamedPipe, FALSE)
    InterlockedDecrement(&g_ActiveHookCalls);
    return status;
}

// NTSTATUS NtCreateWaitablePort(PHANDLE, POBJECT_ATTRIBUTES, ULONG, ULONG, ULONG)
NTSTATUS HookedNtCreateWaitPort(PHANDLE PortHandle, POBJECT_ATTRIBUTES ObjectAttributes,
                                ULONG MaxConnectionInfoLength, ULONG MaxMessageLength,
                                ULONG MaxPoolUsage) {
    InterlockedIncrement(&g_ActiveHookCalls);
    NTSTATUS status = ((NtCreateWaitablePort_t)g_OrigAddr_NtCreateWaitPort)(
        PortHandle, ObjectAttributes, MaxConnectionInfoLength, MaxMessageLength, MaxPoolUsage);
    LOG_EVENT_START_EX(NANGA_CAT_KERNEL, FALSE)
    entry->Param2 = (ULONG64)MaxConnectionInfoLength;
    entry->Param3 = (ULONG64)MaxMessageLength;
    entry->Param4 = (ULONG64)MaxPoolUsage;
    if (NT_SUCCESS(status) && PortHandle) {
        HANDLE outH = NULL;
        if (SafeCopyFromUser(&outH, PortHandle, sizeof(outH))) {
            entry->Param1 = (ULONG64)outH;
            entry->Returns.TargetHandle = (ULONG64)outH;
        }
    }
    CopyObjectAttributesNameSafe(entry->DataPayload, ObjectAttributes);
    LOG_EVENT_END(g_SSN_NtCreateWaitPort, FALSE)
    InterlockedDecrement(&g_ActiveHookCalls);
    return status;
}

// NTSTATUS NtReplyWaitReceivePort(HANDLE, PVOID*, PVOID, PVOID)
// Pre-log + tail-call so threads parked on LPC waits never return into unloaded driver.sys.
static VOID PreLogNtReplyWaitRecvPort(HANDLE PortHandle) {
    InterlockedIncrement(&g_ActiveHookCalls);
    if (IsTrackedPid((ULONG)(ULONG_PTR)PsGetCurrentProcessId())) {
        NTSTATUS status = STATUS_SUCCESS;
        LOG_EVENT_START_EX(NANGA_CAT_KERNEL, FALSE)
        entry->Param1 = (ULONG64)PortHandle;
        LOG_EVENT_END(g_SSN_NtReplyWaitRecvPort, FALSE)
    }
    InterlockedDecrement(&g_ActiveHookCalls);
}
#pragma optimize("gt", on)
NTSTATUS HookedNtReplyWaitRecvPort(HANDLE PortHandle, PVOID *PortContext,
                                   PVOID ReplyMessage, PVOID ReceiveMessage) {
    PreLogNtReplyWaitRecvPort(PortHandle);
    return ((NtReplyWaitReceivePort_t)g_OrigAddr_NtReplyWaitRecvPort)(
        PortHandle, PortContext, ReplyMessage, ReceiveMessage);
}
#pragma optimize("", on)

// -------------------------------------------------------------------
// System / debug / hard error / symlink / job / transaction
// -------------------------------------------------------------------

// NTSTATUS NtSetSystemInformation(ULONG SystemInformationClass, PVOID, ULONG)
NTSTATUS HookedNtSetSysInfo(ULONG SystemInformationClass, PVOID SystemInformation,
                            ULONG SystemInformationLength) {
    InterlockedIncrement(&g_ActiveHookCalls);
    NTSTATUS status = ((NtSetSystemInformation_t)g_OrigAddr_NtSetSysInfo)(
        SystemInformationClass, SystemInformation, SystemInformationLength);
    LOG_EVENT_START_EX(NANGA_CAT_KERNEL, FALSE)
    entry->Param1 = (ULONG64)SystemInformationClass;
    entry->Param2 = (ULONG64)SystemInformation;
    entry->Param3 = (ULONG64)SystemInformationLength;
    entry->Returns.SystemInformationClass = (ULONG64)SystemInformationClass;
    LOG_EVENT_END(g_SSN_NtSetSysInfo, TRUE)
    InterlockedDecrement(&g_ActiveHookCalls);
    return status;
}

// NTSTATUS NtSystemDebugControl(ULONG Command, PVOID, ULONG, PVOID, ULONG, PULONG)
NTSTATUS HookedNtSysDebugCtl(ULONG Command, PVOID InputBuffer, ULONG InputBufferLength,
                             PVOID OutputBuffer, ULONG OutputBufferLength, PULONG ReturnLength) {
    InterlockedIncrement(&g_ActiveHookCalls);
    NTSTATUS status = ((NtSystemDebugControl_t)g_OrigAddr_NtSysDebugCtl)(
        Command, InputBuffer, InputBufferLength, OutputBuffer, OutputBufferLength, ReturnLength);
    LOG_EVENT_START_EX(NANGA_CAT_KERNEL, FALSE)
    entry->Param1 = (ULONG64)Command;
    entry->Param2 = (ULONG64)InputBufferLength;
    entry->Param3 = (ULONG64)OutputBufferLength;
    if (ReturnLength) { ULONG _v = 0; if (SafeCopyFromUser(&_v, ReturnLength, sizeof(_v))) entry->Returns.ReturnLength = (ULONG64)_v; }
    LOG_EVENT_END(g_SSN_NtSysDebugCtl, TRUE)
    InterlockedDecrement(&g_ActiveHookCalls);
    return status;
}

// NTSTATUS NtRaiseHardError(NTSTATUS, ULONG NumberOfParameters, ULONG, PULONG_PTR, ULONG Response, PULONG)
NTSTATUS HookedNtRaiseHardErr(NTSTATUS ErrorStatus, ULONG NumberOfParameters,
                              ULONG UnicodeStringParameterMask, PULONG_PTR Parameters,
                              ULONG ValidResponseOptions, PULONG Response) {
    InterlockedIncrement(&g_ActiveHookCalls);
    NTSTATUS status = ((NtRaiseHardError_t)g_OrigAddr_NtRaiseHardErr)(
        ErrorStatus, NumberOfParameters, UnicodeStringParameterMask, Parameters,
        ValidResponseOptions, Response);
    LOG_EVENT_START_EX(NANGA_CAT_KERNEL, FALSE)
    entry->Param1 = (ULONG64)ErrorStatus;
    entry->Param2 = (ULONG64)NumberOfParameters;
    entry->Param3 = (ULONG64)UnicodeStringParameterMask;
    entry->Param4 = (ULONG64)ValidResponseOptions;
    if (Response) { ULONG _v = 0; if (SafeCopyFromUser(&_v, Response, sizeof(_v))) entry->Param5 = (ULONG64)_v; }
    LOG_EVENT_END(g_SSN_NtRaiseHardErr, FALSE)
    InterlockedDecrement(&g_ActiveHookCalls);
    return status;
}

// NTSTATUS NtCreateSymbolicLinkObject(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PUNICODE_STRING LinkTarget)
NTSTATUS HookedNtCreateSymLink(PHANDLE LinkHandle, ACCESS_MASK DesiredAccess,
                               POBJECT_ATTRIBUTES ObjectAttributes, PUNICODE_STRING LinkTarget) {
    InterlockedIncrement(&g_ActiveHookCalls);
    NTSTATUS status = ((NtCreateSymbolicLinkObject_t)g_OrigAddr_NtCreateSymLink)(
        LinkHandle, DesiredAccess, ObjectAttributes, LinkTarget);
    LOG_EVENT_START_EX(NANGA_CAT_KERNEL, FALSE)
    entry->Param2 = (ULONG64)DesiredAccess;
    if (NT_SUCCESS(status) && LinkHandle) {
        HANDLE outH = NULL;
        if (SafeCopyFromUser(&outH, LinkHandle, sizeof(outH))) {
            entry->Param1 = (ULONG64)outH;
            entry->Returns.TargetHandle = (ULONG64)outH;
        }
    }
    CopyObjectAttributesNameSafe(entry->DataPayload, ObjectAttributes);
    if (LinkTarget) {
        UNICODE_STRING ltUs = { 0 };
        if (SafeCopyFromUser(&ltUs, LinkTarget, sizeof(ltUs)) && ltUs.Buffer && ltUs.Length > 0) {
            ULONG wchars = ltUs.Length / sizeof(WCHAR);
            ULONG cap = 511; // cap kernel stack buffer at 1024 B
            if (cap > MAX_WRITTEN_DATA - 1) cap = MAX_WRITTEN_DATA - 1;
            if (wchars > cap) wchars = cap;
            WCHAR wbuf[512];
            if (SafeCopyFromUser(wbuf, ltUs.Buffer, wchars * sizeof(WCHAR))) {
                for (ULONG i = 0; i < wchars; i++) {
                    WCHAR w = wbuf[i];
                    entry->WrittenData[i] = (w < 0x20 || w >= 0x7F) ? '.' : (UCHAR)w;
                }
                entry->WrittenData[wchars] = 0;
                entry->WrittenDataLen = (USHORT)(wchars + 1);
            }
        }
    }
    LOG_EVENT_END(g_SSN_NtCreateSymLink, FALSE)
    InterlockedDecrement(&g_ActiveHookCalls);
    return status;
}

// NTSTATUS NtAssignProcessToJobObject(HANDLE JobHandle, HANDLE ProcessHandle)
NTSTATUS HookedNtAssignJob(HANDLE JobHandle, HANDLE ProcessHandle) {
    InterlockedIncrement(&g_ActiveHookCalls);
    NTSTATUS status = ((NtAssignProcessToJobObject_t)g_OrigAddr_NtAssignJob)(JobHandle, ProcessHandle);
    LOG_EVENT_START_EX(NANGA_CAT_KERNEL, FALSE)
    entry->Param1 = (ULONG64)JobHandle;
    entry->Param2 = (ULONG64)ProcessHandle;
    STAMP_PROC_TARGET(ProcessHandle)
    LOG_EVENT_END(g_SSN_NtAssignJob, FALSE)
    InterlockedDecrement(&g_ActiveHookCalls);
    return status;
}

// NTSTATUS NtCreateTransaction(...)
NTSTATUS HookedNtCreateTxn(PHANDLE TransactionHandle, ACCESS_MASK DesiredAccess,
                           POBJECT_ATTRIBUTES ObjectAttributes, PVOID Uow,
                           HANDLE TmHandle, ULONG CreateOptions, ULONG IsolationLevel,
                           ULONG IsolationFlags, PLARGE_INTEGER Timeout,
                           PUNICODE_STRING Description) {
    InterlockedIncrement(&g_ActiveHookCalls);
    NTSTATUS status = ((NtCreateTransaction_t)g_OrigAddr_NtCreateTxn)(
        TransactionHandle, DesiredAccess, ObjectAttributes, Uow, TmHandle,
        CreateOptions, IsolationLevel, IsolationFlags, Timeout, Description);
    LOG_EVENT_START_EX(NANGA_CAT_KERNEL, FALSE)
    entry->Param2 = (ULONG64)DesiredAccess;
    entry->Param3 = (ULONG64)TmHandle;
    entry->Param4 = (ULONG64)CreateOptions;
    entry->Param5 = (ULONG64)IsolationLevel;
    entry->Param6 = (ULONG64)IsolationFlags;
    if (NT_SUCCESS(status) && TransactionHandle) {
        HANDLE outH = NULL;
        if (SafeCopyFromUser(&outH, TransactionHandle, sizeof(outH))) {
            entry->Param1 = (ULONG64)outH;
            entry->Returns.TargetHandle = (ULONG64)outH;
        }
    }
    if (Description) CopyStringSafe(entry->DataPayload, Description);
    else CopyObjectAttributesNameSafe(entry->DataPayload, ObjectAttributes);
    LOG_EVENT_END(g_SSN_NtCreateTxn, FALSE)
    InterlockedDecrement(&g_ActiveHookCalls);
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

static BOOLEAN SafeCopyModuleBytes(PVOID dst, const VOID* src, SIZE_T len, BOOLEAN isUser) {
    return isUser ? SafeReadUserMemory(dst, src, len) : SafeCopyKernel(dst, src, len);
}

// Extract a Win32k/NT SSN by reading the syscall stub from a DLL.
// Pattern: 4C 8B D1 B8 <SSN> (mov r10, rcx; mov eax, SSN)
static ULONG ExtractSSNFromStub(PUCHAR funcAddr) {
    if (!funcAddr) return 0;
    BOOLEAN isUser = ((ULONG_PTR)funcAddr < (ULONG_PTR)MmUserProbeAddress);
    UCHAR code[32] = { 0 };
    if (!SafeCopyModuleBytes(code, funcAddr, sizeof(code), isUser)) return 0;
    hde64s hs;
    ULONG offset = 0;
    while (offset < sizeof(code) - 5) {
        ULONG len = hde64_disasm(code + offset, &hs);
        if ((hs.flags & F_ERROR) || len == 0) break;
        if (code[offset] == 0xB8) return (ULONG)hs.imm.imm32;
        offset += len;
    }
    return 0;
}

// Find a DLL/kernel module's export address by walking the PE export table safely
// with full bounds checking (works for both user-mode DLLs and kernel images).
static PVOID FindExportInModule(PVOID moduleBase, const CHAR* funcName) {
    if (!moduleBase || !funcName || !funcName[0]) return NULL;
    BOOLEAN isUser = ((ULONG_PTR)moduleBase < (ULONG_PTR)MmUserProbeAddress);
    PUCHAR base = (PUCHAR)moduleBase;

    IMAGE_DOS_HEADER dos = { 0 };
    if (!SafeCopyModuleBytes(&dos, base, sizeof(dos), isUser)) return NULL;
    if (dos.e_magic != IMAGE_DOS_SIGNATURE) return NULL;
    if (dos.e_lfanew < 0 || dos.e_lfanew > 0x10000) return NULL;

    IMAGE_NT_HEADERS64 nt = { 0 };
    if (!SafeCopyModuleBytes(&nt, base + dos.e_lfanew, sizeof(nt), isUser)) return NULL;
    if (nt.Signature != IMAGE_NT_SIGNATURE) return NULL;
    ULONG imageSize = nt.OptionalHeader.SizeOfImage;
    if (imageSize < sizeof(IMAGE_NT_HEADERS64) || imageSize > 0x20000000) return NULL;

    IMAGE_DATA_DIRECTORY exportDir = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (exportDir.VirtualAddress == 0 ||
        exportDir.VirtualAddress + sizeof(IMAGE_EXPORT_DIRECTORY) > imageSize) return NULL;

    IMAGE_EXPORT_DIRECTORY exports = { 0 };
    if (!SafeCopyModuleBytes(&exports, base + exportDir.VirtualAddress, sizeof(exports), isUser)) return NULL;
    if (exports.NumberOfNames == 0 || exports.NumberOfNames > 65536 || exports.NumberOfFunctions == 0) return NULL;
    if (exports.AddressOfNames == 0 || exports.AddressOfNameOrdinals == 0 || exports.AddressOfFunctions == 0) return NULL;
    if ((ULONG64)exports.AddressOfNames + (ULONG64)exports.NumberOfNames * sizeof(ULONG) > imageSize) return NULL;
    if ((ULONG64)exports.AddressOfNameOrdinals + (ULONG64)exports.NumberOfNames * sizeof(USHORT) > imageSize) return NULL;
    if ((ULONG64)exports.AddressOfFunctions + (ULONG64)exports.NumberOfFunctions * sizeof(ULONG) > imageSize) return NULL;

    ULONG nameLen = (ULONG)strlen(funcName);
    if (nameLen == 0 || nameLen >= 127) return NULL;

    for (ULONG i = 0; i < exports.NumberOfNames; i++) {
        ULONG nameRva = 0;
        if (!SafeCopyModuleBytes(&nameRva, base + exports.AddressOfNames + i * sizeof(ULONG), sizeof(nameRva), isUser))
            return NULL;
        if (nameRva == 0 || (ULONG64)nameRva + nameLen + 1 > imageSize) continue;

        CHAR candidate[128];
        if (!SafeCopyModuleBytes(candidate, base + nameRva, nameLen + 1, isUser)) continue;
        if (candidate[nameLen] == '\0' && strncmp(candidate, funcName, nameLen) == 0) {
            USHORT ord = 0;
            if (!SafeCopyModuleBytes(&ord, base + exports.AddressOfNameOrdinals + i * sizeof(USHORT), sizeof(ord), isUser))
                return NULL;
            if (ord >= exports.NumberOfFunctions) return NULL;
            ULONG funcRva = 0;
            if (!SafeCopyModuleBytes(&funcRva, base + exports.AddressOfFunctions + (ULONG)ord * sizeof(ULONG), sizeof(funcRva), isUser))
                return NULL;
            if (funcRva == 0 || funcRva >= imageSize) return NULL;
            return base + funcRva;
        }
    }
    return NULL;
}

// Resolve Win32k SSNs by attaching to a GUI process and reading win32u.dll.
typedef struct _WIN32K_SSN_RESOLVE {
    const CHAR* FuncName;   // "NtUserSetWindowLongPtr" etc.
    PULONG      OutSSN;     // output: resolved SSN (table index, without 0x1000 bit)
} WIN32K_SSN_RESOLVE;

static BOOLEAN ResolveWin32kSSNs(PSYSTEM_SERVICE_TABLE win32kSSDT) {
    if (!win32kSSDT || !g_PsGetNextProcess || !g_PsGetProcessWin32Process) return FALSE;
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) return FALSE;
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
    {
        PVOID peb = PsGetProcessPeb(guiProcess);
        PVOID ldr = NULL;
        if (peb && SafeReadUserMemory(&ldr, (PUCHAR)peb + g_OffPebLdr, sizeof(ldr)) && ldr) {
            PLIST_ENTRY head = (PLIST_ENTRY)((PUCHAR)ldr + g_OffLdrInMemOrder);
            PLIST_ENTRY curr = NULL;
            PVOID win32uBase = NULL;
            if (SafeReadUserMemory(&curr, &head->Flink, sizeof(curr))) {
                UNICODE_STRING target;
                RtlInitUnicodeString(&target, L"win32u.dll");
                ULONG safety = 0;
                while (curr && curr != head && safety++ < 512) {
                    PUCHAR mod = (PUCHAR)curr - g_OffLdrInMemField;
                    PVOID dllBase = NULL;
                    UNICODE_STRING baseName = { 0 };
                    PLIST_ENTRY next = NULL;
                    if (!SafeReadUserMemory(&next, &curr->Flink, sizeof(next))) break;
                    if (SafeReadUserMemory(&dllBase, mod + g_OffLdrDllBase, sizeof(dllBase)) &&
                        SafeReadUserMemory(&baseName, mod + g_OffLdrBaseName, sizeof(baseName)) &&
                        baseName.Buffer && baseName.Length > 0 && baseName.Length <= 512) {
                        WCHAR nameBuf[256];
                        if (SafeReadUserMemory(nameBuf, baseName.Buffer, baseName.Length)) {
                            UNICODE_STRING localName;
                            localName.Buffer        = nameBuf;
                            localName.Length        = baseName.Length;
                            localName.MaximumLength = sizeof(nameBuf);
                            if (RtlEqualUnicodeString(&localName, &target, TRUE)) {
                                if ((ULONG_PTR)dllBase < (ULONG_PTR)MmUserProbeAddress) {
                                    win32uBase = dllBase;
                                }
                                break;
                            }
                        }
                    }
                    curr = next;
                }
            }
            if (win32uBase) {
                WIN32K_SSN_RESOLVE resolves[] = {
                    { "NtUserSetWindowLongPtr", &g_SSN_NtUserSetWindowLongPtr },
                    { "NtUserSetProp",          &g_SSN_NtUserSetProp },
                    { "NtUserSendMessage",      &g_SSN_NtUserSendMessage },
                    { "NtUserPostMessage",      &g_SSN_NtUserPostMessage },
                    { "NtUserMessageCall",      &g_SSN_NtUserMessageCall },
                };
                ULONG resolved = 0;
                for (ULONG i = 0; i < sizeof(resolves)/sizeof(resolves[0]); i++) {
                    PUCHAR funcAddr = (PUCHAR)FindExportInModule(win32uBase, resolves[i].FuncName);
                    if (funcAddr) {
                        ULONG rawSsn = ExtractSSNFromStub(funcAddr);
                        // Win32k SSNs always have bit 0x1000 set; index is rawSsn & 0xFFF.
                        if ((rawSsn & 0x1000) != 0) {
                            ULONG idx = rawSsn & 0xFFF;
                            if (idx < win32kSSDT->NumberOfServices) {
                                *resolves[i].OutSSN = idx;
                                resolved++;
                            }
                        }
                    }
                }
                if (resolved > 0) result = TRUE;
            }
        }
    }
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
    SafeWriteKernelMemory(&g_Win32kSSDT->ServiceTableBase[SSN], &OriginalEntry, sizeof(LONG));
}

// Forward declarations for Win32k hook functions (defined after InstallWin32kHooks)
LONG_PTR HookedNtUserSetWindowLongPtr(HWND hWnd, int nIndex, LONG_PTR dwNewLong, BOOL bAnsi);
BOOL HookedNtUserSetProp(HWND hWnd, ATOM atomOrName, HANDLE hData);
LRESULT HookedNtUserSendMessage(HWND hWnd, UINT Msg, WPARAM wParam, LPARAM lParam);
BOOL HookedNtUserPostMessage(HWND hWnd, UINT Msg, WPARAM wParam, LPARAM lParam);
LRESULT HookedNtUserMessageCall(HWND hWnd, UINT Msg, WPARAM wParam, LPARAM lParam, ULONG_PTR ResultInfo, ULONG dwType, BOOLEAN bAnsi);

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

LONG_PTR HookedNtUserSetWindowLongPtr(HWND hWnd, int nIndex, LONG_PTR dwNewLong, BOOL bAnsi) {
    InterlockedIncrement(&g_ActiveHookCalls);
    LONG_PTR result = ((NtUserSetWindowLongPtr_t)g_OrigAddr_NtUserSetWindowLongPtr)(hWnd, nIndex, dwNewLong, bAnsi);
    ULONG _ssn = 0xA01;
    LOG_CB_START(NANGA_CAT_WIN32K)
    entry->Param1 = (ULONG64)hWnd;
    entry->Param2 = (ULONG64)(LONG64)nIndex;
    entry->Param3 = (ULONG64)dwNewLong;
    entry->Param4 = (ULONG64)bAnsi;
    if ((nIndex == (-4)) && dwNewLong) {
        if (SafeCopyFromUser(entry->WrittenData, (PVOID)dwNewLong, MAX_WRITTEN_DATA))
            entry->WrittenDataLen = MAX_WRITTEN_DATA;
    }
    if (IsDirectSyscall()) _ssn |= SSN_FLAG_DIRECT_SYSCALL;
    LOG_CB_END(_ssn)
    InterlockedDecrement(&g_ActiveHookCalls);
    return result;
}

BOOL HookedNtUserSetProp(HWND hWnd, ATOM atomOrName, HANDLE hData) {
    InterlockedIncrement(&g_ActiveHookCalls);
    BOOL result = ((NtUserSetProp_t)g_OrigAddr_NtUserSetProp)(hWnd, atomOrName, hData);
    ULONG _ssn = 0xA02;
    LOG_CB_START(NANGA_CAT_WIN32K)
    entry->Param1 = (ULONG64)hWnd;
    entry->Param2 = (ULONG64)atomOrName;
    entry->Param3 = (ULONG64)hData;
    if (hData && (ULONG64)hData > 0x10000) {
        if (SafeCopyFromUser(entry->WrittenData, (PVOID)hData, MAX_WRITTEN_DATA))
            entry->WrittenDataLen = MAX_WRITTEN_DATA;
    }
    if (IsDirectSyscall()) _ssn |= SSN_FLAG_DIRECT_SYSCALL;
    LOG_CB_END(_ssn)
    InterlockedDecrement(&g_ActiveHookCalls);
    return result;
}

LRESULT HookedNtUserSendMessage(HWND hWnd, UINT Msg, WPARAM wParam, LPARAM lParam) {
    InterlockedIncrement(&g_ActiveHookCalls);
    LRESULT result = ((NtUserSendMessage_t)g_OrigAddr_NtUserSendMessage)(hWnd, Msg, wParam, lParam);
    ULONG _ssn = 0xA03;
    LOG_CB_START(NANGA_CAT_WIN32K)
    entry->Param1 = (ULONG64)hWnd;
    entry->Param2 = (ULONG64)Msg;
    entry->Param3 = (ULONG64)wParam;
    entry->Param4 = (ULONG64)lParam;
    if (Msg == 0x0113 && lParam) {
        if (SafeCopyFromUser(entry->WrittenData, (PVOID)lParam, MAX_WRITTEN_DATA))
            entry->WrittenDataLen = MAX_WRITTEN_DATA;
    }
    if (IsDirectSyscall()) _ssn |= SSN_FLAG_DIRECT_SYSCALL;
    LOG_CB_END(_ssn)
    InterlockedDecrement(&g_ActiveHookCalls);
    return result;
}

BOOL HookedNtUserPostMessage(HWND hWnd, UINT Msg, WPARAM wParam, LPARAM lParam) {
    InterlockedIncrement(&g_ActiveHookCalls);
    BOOL result = ((NtUserPostMessage_t)g_OrigAddr_NtUserPostMessage)(hWnd, Msg, wParam, lParam);
    ULONG _ssn = 0xA04;
    LOG_CB_START(NANGA_CAT_WIN32K)
    entry->Param1 = (ULONG64)hWnd;
    entry->Param2 = (ULONG64)Msg;
    entry->Param3 = (ULONG64)wParam;
    entry->Param4 = (ULONG64)lParam;
    if (IsDirectSyscall()) _ssn |= SSN_FLAG_DIRECT_SYSCALL;
    LOG_CB_END(_ssn)
    InterlockedDecrement(&g_ActiveHookCalls);
    return result;
}

LRESULT HookedNtUserMessageCall(HWND hWnd, UINT Msg, WPARAM wParam, LPARAM lParam, ULONG_PTR ResultInfo, ULONG dwType, BOOLEAN bAnsi) {
    InterlockedIncrement(&g_ActiveHookCalls);
    LRESULT result = ((NtUserMessageCall_t)g_OrigAddr_NtUserMessageCall)(hWnd, Msg, wParam, lParam, ResultInfo, dwType, bAnsi);
    ULONG _ssn = 0xA05;
    LOG_CB_START(NANGA_CAT_WIN32K)
    entry->Param1 = (ULONG64)hWnd;
    entry->Param2 = (ULONG64)Msg;
    entry->Param3 = (ULONG64)wParam;
    entry->Param4 = (ULONG64)lParam;
    entry->Param5 = (ULONG64)ResultInfo;
    entry->Param6 = (ULONG64)dwType;
    entry->Param7 = (ULONG64)bAnsi;
    if (IsDirectSyscall()) _ssn |= SSN_FLAG_DIRECT_SYSCALL;
    LOG_CB_END(_ssn)
    InterlockedDecrement(&g_ActiveHookCalls);
    return result;
}

static VOID Win32kRetryThread(PVOID Context) {
    UNREFERENCED_PARAMETER(Context);
    for (int retry = 0; retry < WIN32K_MAX_RETRIES && !g_DriverUnloading && !g_Win32kInitialized; retry++) {
        LARGE_INTEGER delay;
        delay.QuadPart = -((LONGLONG)WIN32K_RETRY_INTERVAL_MS * 10000LL);
        NTSTATUS ws = KeWaitForSingleObject(&g_UnloadEvent, Executive, KernelMode, FALSE, &delay);
        if (ws == STATUS_SUCCESS || g_DriverUnloading) break;
        if (!g_Win32kSSDT) g_Win32kSSDT = LocateWin32kSSDT();
        if (g_Win32kSSDT && ResolveWin32kSSNs(g_Win32kSSDT)) {
            InstallWin32kHooks();
            DbgPrint("[SyscallLogger] Win32k hooks installed on retry %d.\n", retry + 1);
            break;
        }
    }
    PsTerminateSystemThread(STATUS_SUCCESS);
}

// ===================================================================
// Hardened Shared Memory (SYSTEM + Administrators DACL) + Inject Event
// ===================================================================
static NTSTATUS BuildAdminSystemSd(PSECURITY_DESCRIPTOR sd, PACL* outDacl) {
    *outDacl = NULL;
    NTSTATUS status = RtlCreateSecurityDescriptor(sd, SECURITY_DESCRIPTOR_REVISION);
    if (!NT_SUCCESS(status)) return status;

    PSID sysSid   = SeExports->SeLocalSystemSid;
    PSID adminSid = SeExports->SeAliasAdminsSid;
    ULONG aclSize = sizeof(ACL)
        + sizeof(ACCESS_ALLOWED_ACE) - sizeof(ULONG) + RtlLengthSid(sysSid)
        + sizeof(ACCESS_ALLOWED_ACE) - sizeof(ULONG) + RtlLengthSid(adminSid)
        + 64;
    PACL dacl = (PACL)ExAllocatePoolWithTag(PagedPool, aclSize, 'lAgN');
    if (!dacl) return STATUS_INSUFFICIENT_RESOURCES;

    status = RtlCreateAcl(dacl, aclSize, ACL_REVISION);
    if (NT_SUCCESS(status)) status = RtlAddAccessAllowedAce(dacl, ACL_REVISION, GENERIC_ALL, sysSid);
    if (NT_SUCCESS(status)) status = RtlAddAccessAllowedAce(dacl, ACL_REVISION, GENERIC_ALL, adminSid);
    if (NT_SUCCESS(status)) status = RtlSetDaclSecurityDescriptor(sd, TRUE, dacl, FALSE);

    if (!NT_SUCCESS(status)) {
        ExFreePoolWithTag(dacl, 'lAgN');
        return status;
    }
    *outDacl = dacl;
    return STATUS_SUCCESS;
}

static VOID NangaUnlockRingBuffer(VOID) {
    for (ULONG i = 0; i < g_RingMdlCount; i++) {
        if (g_RingMdls[i]) {
            MmUnlockPages(g_RingMdls[i]);
            IoFreeMdl(g_RingMdls[i]);
            g_RingMdls[i] = NULL;
        }
    }
    g_RingMdlCount = 0;
}

static BOOLEAN NangaLockRingBuffer(PVOID base, SIZE_T totalSize) {
    g_RingMdlCount = 0;
    SIZE_T offset = 0;
    while (offset < totalSize) {
        if (g_RingMdlCount >= NANGA_MAX_RING_MDLS) {
            NangaUnlockRingBuffer();
            return FALSE;
        }
        SIZE_T chunk = totalSize - offset;
        if (chunk > NANGA_RING_MDL_CHUNK_SIZE) chunk = NANGA_RING_MDL_CHUNK_SIZE;
        PMDL mdl = IoAllocateMdl((PUCHAR)base + offset, (ULONG)chunk, FALSE, FALSE, NULL);
        if (!mdl) {
            NangaUnlockRingBuffer();
            return FALSE;
        }
        BOOLEAN locked = FALSE;
        __try {
            MmProbeAndLockPages(mdl, KernelMode, IoWriteAccess);
            locked = TRUE;
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            locked = FALSE;
        }
        if (!locked) {
            IoFreeMdl(mdl);
            NangaUnlockRingBuffer();
            return FALSE;
        }
        g_RingMdls[g_RingMdlCount++] = mdl;
        offset += chunk;
    }
    return TRUE;
}

NTSTATUS CreateSharedMemory(void) {
    SECURITY_DESCRIPTOR sd;
    PACL dacl = NULL;
    NTSTATUS status = BuildAdminSystemSd(&sd, &dacl);
    if (!NT_SUCCESS(status)) return status;

    OBJECT_ATTRIBUTES oa;
    UNICODE_STRING name = RTL_CONSTANT_STRING(L"\\BaseNamedObjects\\SyscallLog");
    LARGE_INTEGER size;
    size.QuadPart = sizeof(SYSCALL_LOG_BUFFER);
    InitializeObjectAttributes(&oa, &name, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, &sd);
    status = ZwCreateSection(&g_hSection, SECTION_ALL_ACCESS, &oa, &size, PAGE_READWRITE, SEC_COMMIT, NULL);
    if (NT_SUCCESS(status)) {
        PVOID sectionObj = NULL;
        status = ObReferenceObjectByHandle(g_hSection, SECTION_ALL_ACCESS, NULL, KernelMode, &sectionObj, NULL);
        if (NT_SUCCESS(status)) {
            SIZE_T viewSize = sizeof(SYSCALL_LOG_BUFFER);
            status = MmMapViewInSystemSpace(sectionObj, &g_RingBuffer, &viewSize);
            ObDereferenceObject(sectionObj);
            if (NT_SUCCESS(status) && g_RingBuffer) {
                if (viewSize < sizeof(SYSCALL_LOG_BUFFER) ||
                    !NangaLockRingBuffer(g_RingBuffer, sizeof(SYSCALL_LOG_BUFFER))) {
                    MmUnmapViewInSystemSpace(g_RingBuffer);
                    g_RingBuffer = NULL;
                    status = STATUS_INSUFFICIENT_RESOURCES;
                } else {
                    RtlZeroMemory(g_RingBuffer, sizeof(SYSCALL_LOG_BUFFER));
                    PSYSCALL_LOG_BUFFER lb = (PSYSCALL_LOG_BUFFER)g_RingBuffer;
                    lb->Magic        = NANGA_SHARED_MAGIC;
                    lb->Version      = NANGA_SHARED_VERSION;
                    lb->LaneCount    = RING_CPU_LANES;
                    lb->SlotsPerLane = PER_CPU_RING_SIZE;
                    lb->QpcFrequency.QuadPart = 10000000LL;
                    lb->Policy.CategoryMask = NANGA_CAT_DEFAULT;
                    lb->Policy.FilterMode   = NANGA_FILTER_CAPTURE_ALL;
                    ExInitializeRundownProtection(&g_RingRundown);
                    g_RingRundownInit = TRUE;
                }
            }
        }
        if (!NT_SUCCESS(status)) {
            ZwClose(g_hSection);
            g_hSection = NULL;
        }
    }

    if (NT_SUCCESS(status)) {
        UNICODE_STRING evName = RTL_CONSTANT_STRING(L"\\BaseNamedObjects\\NangaInjectEvent");
        OBJECT_ATTRIBUTES evOa;
        InitializeObjectAttributes(&evOa, &evName, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, &sd);
        NTSTATUS evSt = ZwCreateEvent(&g_hInjectEvent, EVENT_ALL_ACCESS, &evOa, SynchronizationEvent, FALSE);
        if (NT_SUCCESS(evSt)) {
            if (!NT_SUCCESS(ObReferenceObjectByHandle(g_hInjectEvent, EVENT_MODIFY_STATE, *ExEventObjectType,
                                                      KernelMode, (PVOID*)&g_InjectEvent, NULL))) {
                g_InjectEvent = NULL;
            }
        }
    }

    if (dacl) ExFreePoolWithTag(dacl, 'lAgN');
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
    if (!nbl || !dest || maxBytes == 0) return 0;
    PNET_BUFFER nb = NET_BUFFER_LIST_FIRST_NB(nbl);
    if (!nb) return 0;
    ULONG dataLen = NET_BUFFER_DATA_LENGTH(nb);
    if (dataLen == 0) return 0;
    ULONG copyLen = (dataLen < maxBytes) ? dataLen : maxBytes;
    ULONG copied = 0;
    PMDL mdl = NET_BUFFER_CURRENT_MDL(nb);
    ULONG mdlOffset = NET_BUFFER_CURRENT_MDL_OFFSET(nb);
    while (mdl && copied < copyLen) {
        ULONG mdlBytes = MmGetMdlByteCount(mdl);
        if (mdlOffset >= mdlBytes) {
            mdlOffset -= mdlBytes;
            mdl = mdl->Next;
            continue;
        }
        PUCHAR buf = (PUCHAR)MmGetSystemAddressForMdlSafe(mdl, NormalPagePriority | MdlMappingNoExecute);
        if (!buf) break;
        ULONG avail = mdlBytes - mdlOffset;
        ULONG chunk = copyLen - copied;
        if (chunk > avail) chunk = avail;
        RtlCopyMemory(dest + copied, buf + mdlOffset, chunk);
        copied += chunk;
        mdl = mdl->Next;
        mdlOffset = 0;
    }
    return copied;
}

static __forceinline const FWP_VALUE0* WfpGetField(const FWPS_INCOMING_VALUES0* fv, ULONG idx) {
    if (!fv || !fv->incomingValue || idx >= fv->valueCount) return NULL;
    return &fv->incomingValue[idx].value;
}

static __forceinline UINT32 WfpReadUint32(const FWP_VALUE0* v) {
    return (v && v->type == FWP_UINT32) ? v->uint32 : 0;
}
static __forceinline UINT16 WfpReadUint16(const FWP_VALUE0* v) {
    return (v && v->type == FWP_UINT16) ? v->uint16 : 0;
}
static __forceinline UINT8 WfpReadUint8(const FWP_VALUE0* v) {
    return (v && v->type == FWP_UINT8) ? v->uint8 : 0;
}
static __forceinline VOID WfpCopyByteArray16(const FWP_VALUE0* v, PUCHAR dst16) {
    if (v && v->type == FWP_BYTE_ARRAY16_TYPE && v->byteArray16) {
        RtlCopyMemory(dst16, v->byteArray16->byteArray16, 16);
    } else {
        RtlZeroMemory(dst16, 16);
    }
}
static __forceinline VOID WfpSetInspectionAction(FWPS_CLASSIFY_OUT0* classifyOut) {
    if (classifyOut) classifyOut->actionType = FWP_ACTION_CONTINUE;
}

static VOID NangaClassifyConnect(BOOLEAN inbound,
                                 const FWPS_INCOMING_VALUES0* inFixedValues,
                                 const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
                                 VOID* layerData,
                                 FWPS_CLASSIFY_OUT0* classifyOut) {
    WfpSetInspectionAction(classifyOut);
    if (!inFixedValues || !inMetaValues) return;
    if (!FWPS_IS_METADATA_FIELD_PRESENT(inMetaValues, FWPS_METADATA_FIELD_PROCESS_ID)) return;

    PSYSCALL_LOG_BUFFER logBuf = NangaAcquireRing();
    if (!logBuf) return;
    if (!logBuf->CaptureEnabled) { NangaReleaseRing(); return; }

    ULONG callerPid = (ULONG)inMetaValues->processId;
    ULONG ppid = 0; UCHAR img[MAX_IMAGE_NAME]; BOOLEAN isWow64 = FALSE;
    if (!NangaShouldLog(logBuf, NANGA_CAT_NETWORK_ALE, callerPid, FALSE, &ppid, img, &isWow64)) {
        NangaReleaseRing();
        return;
    }

    ULONG idxProto      = inbound ? FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_IP_PROTOCOL      : FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_PROTOCOL;
    ULONG idxLocalAddr  = inbound ? FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_IP_LOCAL_ADDRESS : FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_LOCAL_ADDRESS;
    ULONG idxLocalPort  = inbound ? FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_IP_LOCAL_PORT    : FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_LOCAL_PORT;
    ULONG idxRemoteAddr = inbound ? FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_IP_REMOTE_ADDRESS: FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_REMOTE_ADDRESS;
    ULONG idxRemotePort = inbound ? FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_IP_REMOTE_PORT   : FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_REMOTE_PORT;

    const FWP_VALUE0* fProto      = WfpGetField(inFixedValues, idxProto);
    const FWP_VALUE0* fLocalAddr  = WfpGetField(inFixedValues, idxLocalAddr);
    const FWP_VALUE0* fLocalPort  = WfpGetField(inFixedValues, idxLocalPort);
    const FWP_VALUE0* fRemoteAddr = WfpGetField(inFixedValues, idxRemoteAddr);
    const FWP_VALUE0* fRemotePort = WfpGetField(inFixedValues, idxRemotePort);

    ULONG seq = 0;
    PSYSCALL_LOG_ENTRY entry = NangaClaimEntry(logBuf, callerPid, ppid, img, &seq);
    if (entry) {
        entry->Param1 = (ULONG64)WfpReadUint32(fLocalAddr);
        entry->Param2 = (ULONG64)WfpReadUint16(fLocalPort);
        entry->Param3 = (ULONG64)WfpReadUint32(fRemoteAddr);
        entry->Param4 = (ULONG64)WfpReadUint16(fRemotePort);
        entry->Param5 = (ULONG64)WfpReadUint8(fProto);
        if (layerData) entry->Param6 = (ULONG64)CopyLayerPayload((PNET_BUFFER_LIST)layerData, entry->DataPayload, MAX_PAYLOAD);
        NangaCommitEntry(entry, inbound ? 0x4E03 : 0x4E01, seq);
    }
    NangaReleaseRing();
}

static VOID NangaClassifyConnectV6(BOOLEAN inbound,
                                   const FWPS_INCOMING_VALUES0* inFixedValues,
                                   const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
                                   VOID* layerData,
                                   FWPS_CLASSIFY_OUT0* classifyOut) {
    WfpSetInspectionAction(classifyOut);
    if (!inFixedValues || !inMetaValues) return;
    if (!FWPS_IS_METADATA_FIELD_PRESENT(inMetaValues, FWPS_METADATA_FIELD_PROCESS_ID)) return;

    PSYSCALL_LOG_BUFFER logBuf = NangaAcquireRing();
    if (!logBuf) return;
    if (!logBuf->CaptureEnabled) { NangaReleaseRing(); return; }

    ULONG callerPid = (ULONG)inMetaValues->processId;
    ULONG ppid = 0; UCHAR img[MAX_IMAGE_NAME]; BOOLEAN isWow64 = FALSE;
    if (!NangaShouldLog(logBuf, NANGA_CAT_NETWORK_ALE, callerPid, FALSE, &ppid, img, &isWow64)) {
        NangaReleaseRing();
        return;
    }

    ULONG idxProto      = inbound ? FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V6_IP_PROTOCOL      : FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_PROTOCOL;
    ULONG idxLocalAddr  = inbound ? FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V6_IP_LOCAL_ADDRESS : FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_LOCAL_ADDRESS;
    ULONG idxLocalPort  = inbound ? FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V6_IP_LOCAL_PORT    : FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_LOCAL_PORT;
    ULONG idxRemoteAddr = inbound ? FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V6_IP_REMOTE_ADDRESS: FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_REMOTE_ADDRESS;
    ULONG idxRemotePort = inbound ? FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V6_IP_REMOTE_PORT   : FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_REMOTE_PORT;

    const FWP_VALUE0* fProto      = WfpGetField(inFixedValues, idxProto);
    const FWP_VALUE0* fLocalAddr  = WfpGetField(inFixedValues, idxLocalAddr);
    const FWP_VALUE0* fLocalPort  = WfpGetField(inFixedValues, idxLocalPort);
    const FWP_VALUE0* fRemoteAddr = WfpGetField(inFixedValues, idxRemoteAddr);
    const FWP_VALUE0* fRemotePort = WfpGetField(inFixedValues, idxRemotePort);

    ULONG seq = 0;
    PSYSCALL_LOG_ENTRY entry = NangaClaimEntry(logBuf, callerPid, ppid, img, &seq);
    if (entry) {
        WfpCopyByteArray16(fLocalAddr,  entry->DataPayload);
        WfpCopyByteArray16(fRemoteAddr, entry->DataPayload + 16);
        entry->Param2 = (ULONG64)WfpReadUint16(fLocalPort);
        entry->Param4 = (ULONG64)WfpReadUint16(fRemotePort);
        entry->Param5 = (ULONG64)WfpReadUint8(fProto);
        if (layerData) entry->Param6 = (ULONG64)CopyLayerPayload((PNET_BUFFER_LIST)layerData, entry->DataPayload + 32, MAX_PAYLOAD - 32);
        NangaCommitEntry(entry, inbound ? 0x4E04 : 0x4E02, seq);
    }
    NangaReleaseRing();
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
    WfpSetInspectionAction(classifyOut);
    if (!inFixedValues || !inMetaValues) return;
    if (!FWPS_IS_METADATA_FIELD_PRESENT(inMetaValues, FWPS_METADATA_FIELD_PROCESS_ID)) return;

    PSYSCALL_LOG_BUFFER logBuf = NangaAcquireRing();
    if (!logBuf) return;
    if (!logBuf->CaptureEnabled) { NangaReleaseRing(); return; }

    ULONG callerPid = (ULONG)inMetaValues->processId;
    ULONG ppid = 0; UCHAR img[MAX_IMAGE_NAME]; BOOLEAN isWow64 = FALSE;
    if (!NangaShouldLog(logBuf, NANGA_CAT_NETWORK_TRANSPORT, callerPid, FALSE, &ppid, img, &isWow64)) {
        NangaReleaseRing();
        return;
    }

    // Inbound vs Outbound Transport V4 swap IP_REMOTE_ADDRESS (idx 2 vs 3) and IP_LOCAL_ADDRESS_TYPE!
    ULONG idxProto      = inbound ? FWPS_FIELD_INBOUND_TRANSPORT_V4_IP_PROTOCOL      : FWPS_FIELD_OUTBOUND_TRANSPORT_V4_IP_PROTOCOL;
    ULONG idxLocalAddr  = inbound ? FWPS_FIELD_INBOUND_TRANSPORT_V4_IP_LOCAL_ADDRESS : FWPS_FIELD_OUTBOUND_TRANSPORT_V4_IP_LOCAL_ADDRESS;
    ULONG idxLocalPort  = inbound ? FWPS_FIELD_INBOUND_TRANSPORT_V4_IP_LOCAL_PORT    : FWPS_FIELD_OUTBOUND_TRANSPORT_V4_IP_LOCAL_PORT;
    ULONG idxRemoteAddr = inbound ? FWPS_FIELD_INBOUND_TRANSPORT_V4_IP_REMOTE_ADDRESS: FWPS_FIELD_OUTBOUND_TRANSPORT_V4_IP_REMOTE_ADDRESS;
    ULONG idxRemotePort = inbound ? FWPS_FIELD_INBOUND_TRANSPORT_V4_IP_REMOTE_PORT   : FWPS_FIELD_OUTBOUND_TRANSPORT_V4_IP_REMOTE_PORT;

    const FWP_VALUE0* fProto      = WfpGetField(inFixedValues, idxProto);
    const FWP_VALUE0* fLocalAddr  = WfpGetField(inFixedValues, idxLocalAddr);
    const FWP_VALUE0* fLocalPort  = WfpGetField(inFixedValues, idxLocalPort);
    const FWP_VALUE0* fRemoteAddr = WfpGetField(inFixedValues, idxRemoteAddr);
    const FWP_VALUE0* fRemotePort = WfpGetField(inFixedValues, idxRemotePort);

    ULONG seq = 0;
    PSYSCALL_LOG_ENTRY entry = NangaClaimEntry(logBuf, callerPid, ppid, img, &seq);
    if (entry) {
        entry->Param1 = (ULONG64)WfpReadUint32(fLocalAddr);
        entry->Param2 = (ULONG64)WfpReadUint16(fLocalPort);
        entry->Param3 = (ULONG64)WfpReadUint32(fRemoteAddr);
        entry->Param4 = (ULONG64)WfpReadUint16(fRemotePort);
        entry->Param5 = (ULONG64)WfpReadUint8(fProto);
        if (layerData) entry->Param6 = (ULONG64)CopyLayerPayload((PNET_BUFFER_LIST)layerData, entry->DataPayload, MAX_PAYLOAD);
        NangaCommitEntry(entry, inbound ? 0x4E07 : 0x4E05, seq);
    }
    NangaReleaseRing();
}

static VOID NangaClassifyTransportV6(BOOLEAN inbound,
                                      const FWPS_INCOMING_VALUES0* inFixedValues,
                                      const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
                                      VOID* layerData,
                                      FWPS_CLASSIFY_OUT0* classifyOut) {
    WfpSetInspectionAction(classifyOut);
    if (!inFixedValues || !inMetaValues) return;
    if (!FWPS_IS_METADATA_FIELD_PRESENT(inMetaValues, FWPS_METADATA_FIELD_PROCESS_ID)) return;

    PSYSCALL_LOG_BUFFER logBuf = NangaAcquireRing();
    if (!logBuf) return;
    if (!logBuf->CaptureEnabled) { NangaReleaseRing(); return; }

    ULONG callerPid = (ULONG)inMetaValues->processId;
    ULONG ppid = 0; UCHAR img[MAX_IMAGE_NAME]; BOOLEAN isWow64 = FALSE;
    if (!NangaShouldLog(logBuf, NANGA_CAT_NETWORK_TRANSPORT, callerPid, FALSE, &ppid, img, &isWow64)) {
        NangaReleaseRing();
        return;
    }

    // Inbound vs Outbound Transport V6 swap IP_REMOTE_ADDRESS (idx 2 vs 3) and IP_LOCAL_ADDRESS_TYPE!
    ULONG idxProto      = inbound ? FWPS_FIELD_INBOUND_TRANSPORT_V6_IP_PROTOCOL      : FWPS_FIELD_OUTBOUND_TRANSPORT_V6_IP_PROTOCOL;
    ULONG idxLocalAddr  = inbound ? FWPS_FIELD_INBOUND_TRANSPORT_V6_IP_LOCAL_ADDRESS : FWPS_FIELD_OUTBOUND_TRANSPORT_V6_IP_LOCAL_ADDRESS;
    ULONG idxLocalPort  = inbound ? FWPS_FIELD_INBOUND_TRANSPORT_V6_IP_LOCAL_PORT    : FWPS_FIELD_OUTBOUND_TRANSPORT_V6_IP_LOCAL_PORT;
    ULONG idxRemoteAddr = inbound ? FWPS_FIELD_INBOUND_TRANSPORT_V6_IP_REMOTE_ADDRESS: FWPS_FIELD_OUTBOUND_TRANSPORT_V6_IP_REMOTE_ADDRESS;
    ULONG idxRemotePort = inbound ? FWPS_FIELD_INBOUND_TRANSPORT_V6_IP_REMOTE_PORT   : FWPS_FIELD_OUTBOUND_TRANSPORT_V6_IP_REMOTE_PORT;

    const FWP_VALUE0* fProto      = WfpGetField(inFixedValues, idxProto);
    const FWP_VALUE0* fLocalAddr  = WfpGetField(inFixedValues, idxLocalAddr);
    const FWP_VALUE0* fLocalPort  = WfpGetField(inFixedValues, idxLocalPort);
    const FWP_VALUE0* fRemoteAddr = WfpGetField(inFixedValues, idxRemoteAddr);
    const FWP_VALUE0* fRemotePort = WfpGetField(inFixedValues, idxRemotePort);

    ULONG seq = 0;
    PSYSCALL_LOG_ENTRY entry = NangaClaimEntry(logBuf, callerPid, ppid, img, &seq);
    if (entry) {
        WfpCopyByteArray16(fLocalAddr,  entry->DataPayload);
        WfpCopyByteArray16(fRemoteAddr, entry->DataPayload + 16);
        entry->Param2 = (ULONG64)WfpReadUint16(fLocalPort);
        entry->Param4 = (ULONG64)WfpReadUint16(fRemotePort);
        entry->Param5 = (ULONG64)WfpReadUint8(fProto);
        if (layerData) entry->Param6 = (ULONG64)CopyLayerPayload((PNET_BUFFER_LIST)layerData, entry->DataPayload + 32, MAX_PAYLOAD - 32);
        NangaCommitEntry(entry, inbound ? 0x4E08 : 0x4E06, seq);
    }
    NangaReleaseRing();
}

static VOID NangaClassifyIPPktV4(BOOLEAN inbound,
                                  const FWPS_INCOMING_VALUES0* inFixedValues,
                                  VOID* layerData,
                                  FWPS_CLASSIFY_OUT0* classifyOut) {
    WfpSetInspectionAction(classifyOut);
    if (!inFixedValues) return;

    PSYSCALL_LOG_BUFFER logBuf = NangaAcquireRing();
    if (!logBuf) return;
    if (!logBuf->CaptureEnabled ||
        (logBuf->EnableLowLayers == 0 && !(logBuf->Policy.CategoryMask & NANGA_CAT_NETWORK_LOW))) {
        NangaReleaseRing();
        return;
    }

    // Inbound vs Outbound IPPacket V4 swap IP_REMOTE_ADDRESS (idx 1 vs 2) and IP_LOCAL_ADDRESS_TYPE!
    ULONG idxLocalAddr  = inbound ? FWPS_FIELD_INBOUND_IPPACKET_V4_IP_LOCAL_ADDRESS  : FWPS_FIELD_OUTBOUND_IPPACKET_V4_IP_LOCAL_ADDRESS;
    ULONG idxRemoteAddr = inbound ? FWPS_FIELD_INBOUND_IPPACKET_V4_IP_REMOTE_ADDRESS : FWPS_FIELD_OUTBOUND_IPPACKET_V4_IP_REMOTE_ADDRESS;

    const FWP_VALUE0* fLocalAddr  = WfpGetField(inFixedValues, idxLocalAddr);
    const FWP_VALUE0* fRemoteAddr = WfpGetField(inFixedValues, idxRemoteAddr);

    ULONG seq = 0;
    PSYSCALL_LOG_ENTRY entry = NangaClaimEntry(logBuf, 0, 0, NULL, &seq);
    if (entry) {
        entry->Param1 = (ULONG64)WfpReadUint32(fLocalAddr);
        entry->Param3 = (ULONG64)WfpReadUint32(fRemoteAddr);
        if (layerData) entry->Param6 = (ULONG64)CopyLayerPayload((PNET_BUFFER_LIST)layerData, entry->DataPayload, MAX_PAYLOAD);
        NangaCommitEntry(entry, inbound ? 0x4E0B : 0x4E09, seq);
    }
    NangaReleaseRing();
}

static VOID NangaClassifyIPPktV6(BOOLEAN inbound,
                                  const FWPS_INCOMING_VALUES0* inFixedValues,
                                  VOID* layerData,
                                  FWPS_CLASSIFY_OUT0* classifyOut) {
    WfpSetInspectionAction(classifyOut);
    if (!inFixedValues) return;

    PSYSCALL_LOG_BUFFER logBuf = NangaAcquireRing();
    if (!logBuf) return;
    if (!logBuf->CaptureEnabled ||
        (logBuf->EnableLowLayers == 0 && !(logBuf->Policy.CategoryMask & NANGA_CAT_NETWORK_LOW))) {
        NangaReleaseRing();
        return;
    }

    // Inbound vs Outbound IPPacket V6 swap IP_REMOTE_ADDRESS (idx 1 vs 2) and IP_LOCAL_ADDRESS_TYPE!
    ULONG idxLocalAddr  = inbound ? FWPS_FIELD_INBOUND_IPPACKET_V6_IP_LOCAL_ADDRESS  : FWPS_FIELD_OUTBOUND_IPPACKET_V6_IP_LOCAL_ADDRESS;
    ULONG idxRemoteAddr = inbound ? FWPS_FIELD_INBOUND_IPPACKET_V6_IP_REMOTE_ADDRESS : FWPS_FIELD_OUTBOUND_IPPACKET_V6_IP_REMOTE_ADDRESS;

    const FWP_VALUE0* fLocalAddr  = WfpGetField(inFixedValues, idxLocalAddr);
    const FWP_VALUE0* fRemoteAddr = WfpGetField(inFixedValues, idxRemoteAddr);

    ULONG seq = 0;
    PSYSCALL_LOG_ENTRY entry = NangaClaimEntry(logBuf, 0, 0, NULL, &seq);
    if (entry) {
        WfpCopyByteArray16(fLocalAddr,  entry->DataPayload);
        WfpCopyByteArray16(fRemoteAddr, entry->DataPayload + 16);
        if (layerData) entry->Param6 = (ULONG64)CopyLayerPayload((PNET_BUFFER_LIST)layerData, entry->DataPayload + 32, MAX_PAYLOAD - 32);
        NangaCommitEntry(entry, inbound ? 0x4E0C : 0x4E0A, seq);
    }
    NangaReleaseRing();
}

static VOID NangaClassifyMacEthernet(BOOLEAN inbound,
                                      const FWPS_INCOMING_VALUES0* inFixedValues,
                                      VOID* layerData,
                                      FWPS_CLASSIFY_OUT0* classifyOut) {
    WfpSetInspectionAction(classifyOut);
    if (!inFixedValues) return;

    PSYSCALL_LOG_BUFFER logBuf = NangaAcquireRing();
    if (!logBuf) return;
    if (!logBuf->CaptureEnabled ||
        (logBuf->EnableLowLayers == 0 && !(logBuf->Policy.CategoryMask & NANGA_CAT_NETWORK_LOW))) {
        NangaReleaseRing();
        return;
    }

    ULONG idxMacAddr   = inbound ? FWPS_FIELD_INBOUND_MAC_FRAME_ETHERNET_INTERFACE_MAC_ADDRESS : FWPS_FIELD_OUTBOUND_MAC_FRAME_ETHERNET_INTERFACE_MAC_ADDRESS;
    ULONG idxEtherType = inbound ? FWPS_FIELD_INBOUND_MAC_FRAME_ETHERNET_ETHER_TYPE            : FWPS_FIELD_OUTBOUND_MAC_FRAME_ETHERNET_ETHER_TYPE;
    ULONG idxNdisPort  = inbound ? FWPS_FIELD_INBOUND_MAC_FRAME_ETHERNET_NDIS_PORT             : FWPS_FIELD_OUTBOUND_MAC_FRAME_ETHERNET_NDIS_PORT;

    const FWP_VALUE0* fMacAddr   = WfpGetField(inFixedValues, idxMacAddr);
    const FWP_VALUE0* fEtherType = WfpGetField(inFixedValues, idxEtherType);
    const FWP_VALUE0* fNdisPort  = WfpGetField(inFixedValues, idxNdisPort);

    ULONG seq = 0;
    PSYSCALL_LOG_ENTRY entry = NangaClaimEntry(logBuf, 0, 0, NULL, &seq);
    if (entry) {
        if (fMacAddr && fMacAddr->type == FWP_BYTE_ARRAY6_TYPE && fMacAddr->byteArray6) {
            RtlCopyMemory(entry->DataPayload, fMacAddr->byteArray6->byteArray6, 6);
        } else {
            RtlZeroMemory(entry->DataPayload, 6);
        }
        entry->Param1 = (ULONG64)WfpReadUint16(fEtherType);
        entry->Param2 = (ULONG64)WfpReadUint32(fNdisPort);
        if (layerData) entry->Param6 = (ULONG64)CopyLayerPayload((PNET_BUFFER_LIST)layerData, entry->DataPayload + 6, MAX_PAYLOAD - 6);
        NangaCommitEntry(entry, inbound ? 0x4E0D : 0x4E0E, seq);
    }
    NangaReleaseRing();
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
            {
                PSYSCALL_LOG_BUFFER lb = NangaAcquireRing();
                if (lb) {
                    InterlockedOr((volatile LONG*)&lb->DriverHealthFlags, (LONG)NANGA_HEALTH_WFP_OK);
                    NangaReleaseRing();
                }
            }
            DbgPrint("[SyscallLogger] WFP registered on attempt %ld.\n", attempts);
            break;
        }
    }
    if (!g_WfpRegistered && !g_DriverUnloading)
        DbgPrint("[SyscallLogger] WFP gave up after %d attempts.\n", WFP_MAX_RETRIES);
    PsTerminateSystemThread(STATUS_SUCCESS);
}

static BOOLEAN UnregisterCalloutWithRetry(UINT32* id);

NTSTATUS RegisterWfp(PDRIVER_OBJECT driverObj) {
    UNICODE_STRING devName = RTL_CONSTANT_STRING(L"\\Device\\NangaNetMon");
    NTSTATUS s = IoCreateDevice(driverObj, 0, &devName, FILE_DEVICE_UNKNOWN, 0, FALSE, &g_NetDeviceObject);
    if (!NT_SUCCESS(s)) return s;

    FWPM_SESSION0 session = { 0 };
    session.flags = FWPM_SESSION_FLAG_DYNAMIC;
    s = FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, &session, &g_WfpEngine);
    if (!NT_SUCCESS(s)) { IoDeleteDevice(g_NetDeviceObject); g_NetDeviceObject = NULL; return s; }

    BOOLEAN inTx = FALSE;
    s = FwpmTransactionBegin0(g_WfpEngine, 0);
    if (!NT_SUCCESS(s)) goto fail;
    inTx = TRUE;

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
    if (inTx && g_WfpEngine) FwpmTransactionAbort0(g_WfpEngine);
    // Close dynamic session FIRST so all filters/callouts are removed before unregistering kernel callouts.
    if (g_WfpEngine) { FwpmEngineClose0(g_WfpEngine); g_WfpEngine = NULL; }
    {
        BOOLEAN allDone = TRUE;
        allDone &= UnregisterCalloutWithRetry(&g_CalloutId_ConnectV4);
        allDone &= UnregisterCalloutWithRetry(&g_CalloutId_ConnectV6);
        allDone &= UnregisterCalloutWithRetry(&g_CalloutId_AcceptV4);
        allDone &= UnregisterCalloutWithRetry(&g_CalloutId_AcceptV6);
        allDone &= UnregisterCalloutWithRetry(&g_CalloutId_OutTransportV4);
        allDone &= UnregisterCalloutWithRetry(&g_CalloutId_OutTransportV6);
        allDone &= UnregisterCalloutWithRetry(&g_CalloutId_InTransportV4);
        allDone &= UnregisterCalloutWithRetry(&g_CalloutId_InTransportV6);
        allDone &= UnregisterCalloutWithRetry(&g_CalloutId_OutIPPktV4);
        allDone &= UnregisterCalloutWithRetry(&g_CalloutId_OutIPPktV6);
        allDone &= UnregisterCalloutWithRetry(&g_CalloutId_InIPPktV4);
        allDone &= UnregisterCalloutWithRetry(&g_CalloutId_InIPPktV6);
        allDone &= UnregisterCalloutWithRetry(&g_CalloutId_InMacEth);
        allDone &= UnregisterCalloutWithRetry(&g_CalloutId_OutMacEth);
        if (allDone && g_NetDeviceObject) { IoDeleteDevice(g_NetDeviceObject); g_NetDeviceObject = NULL; }
    }
    return s;
}

static BOOLEAN UnregisterCalloutWithRetry(UINT32* id) {
    if (*id == 0) return TRUE;
    for (int attempt = 0; attempt < 200; attempt++) {
        NTSTATUS s = FwpsCalloutUnregisterById0(*id);
        if (NT_SUCCESS(s) || s == STATUS_FWP_CALLOUT_NOT_FOUND) {
            *id = 0;
            return TRUE;
        }
        if (s != STATUS_DEVICE_BUSY && s != STATUS_FWP_IN_USE) {
            DbgPrint("[SyscallLogger] FwpsCalloutUnregisterById0(%u) unexpected status 0x%08X\n", *id, s);
            return FALSE;
        }
        LARGE_INTEGER d; d.QuadPart = -1000000LL;   // 100 ms
        KeDelayExecutionThread(KernelMode, FALSE, &d);
    }
    DbgPrint("[SyscallLogger] FwpsCalloutUnregisterById0(%u) timed out busy!\n", *id);
    return FALSE;
}

VOID UnregisterWfp(VOID) {
    // Step 1: close the management session FIRST.
    if (g_WfpEngine) { FwpmEngineClose0(g_WfpEngine); g_WfpEngine = NULL; }

    // Step 2: unregister all kernel callouts (retrying while in-flight classifies finish).
    BOOLEAN allDone = TRUE;
    allDone &= UnregisterCalloutWithRetry(&g_CalloutId_ConnectV4);
    allDone &= UnregisterCalloutWithRetry(&g_CalloutId_ConnectV6);
    allDone &= UnregisterCalloutWithRetry(&g_CalloutId_AcceptV4);
    allDone &= UnregisterCalloutWithRetry(&g_CalloutId_AcceptV6);
    allDone &= UnregisterCalloutWithRetry(&g_CalloutId_OutTransportV4);
    allDone &= UnregisterCalloutWithRetry(&g_CalloutId_OutTransportV6);
    allDone &= UnregisterCalloutWithRetry(&g_CalloutId_InTransportV4);
    allDone &= UnregisterCalloutWithRetry(&g_CalloutId_InTransportV6);
    allDone &= UnregisterCalloutWithRetry(&g_CalloutId_OutIPPktV4);
    allDone &= UnregisterCalloutWithRetry(&g_CalloutId_OutIPPktV6);
    allDone &= UnregisterCalloutWithRetry(&g_CalloutId_InIPPktV4);
    allDone &= UnregisterCalloutWithRetry(&g_CalloutId_InIPPktV6);
    allDone &= UnregisterCalloutWithRetry(&g_CalloutId_InMacEth);
    allDone &= UnregisterCalloutWithRetry(&g_CalloutId_OutMacEth);

    // Step 3: only delete the device object if every callout unregistered cleanly.
    if (allDone && g_NetDeviceObject) { IoDeleteDevice(g_NetDeviceObject); g_NetDeviceObject = NULL; }
}

VOID DriverUnload(PDRIVER_OBJECT DriverObject) {
    UNREFERENCED_PARAMETER(DriverObject);
    g_DriverUnloading = TRUE;
    KeSetEvent(&g_UnloadEvent, IO_NO_INCREMENT, FALSE);

    if (g_WfpRetryThread) {
        KeWaitForSingleObject(g_WfpRetryThread, Executive, KernelMode, FALSE, NULL);
        ObDereferenceObject(g_WfpRetryThread);
        g_WfpRetryThread = NULL;
    }
    if (g_Win32kRetryThread) {
        KeWaitForSingleObject(g_Win32kRetryThread, Executive, KernelMode, FALSE, NULL);
        ObDereferenceObject(g_Win32kRetryThread);
        g_Win32kRetryThread = NULL;
    }
    UnregisterWfp();
    DriverAuditShutdown();
    if (g_RegCallbackRegistered) { CmUnRegisterCallback(g_RegCookie); g_RegCallbackRegistered = FALSE; }
    if (g_ProcessNotifyRegistered) { PsSetCreateProcessNotifyRoutineEx(ProcessNotify, TRUE); g_ProcessNotifyRegistered = FALSE; }
    if (g_ThreadNotifyRegistered) { PsRemoveCreateThreadNotifyRoutine(ThreadNotify); g_ThreadNotifyRegistered = FALSE; }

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
    if (g_Win32kSSDT && g_Win32kInitialized) {
        if (g_SSN_NtUserSetWindowLongPtr) RemoveWin32kSSDTHook(g_SSN_NtUserSetWindowLongPtr, g_OrigEnt_NtUserSetWindowLongPtr, g_Cave_NtUserSetWindowLongPtr);
        if (g_SSN_NtUserSetProp)          RemoveWin32kSSDTHook(g_SSN_NtUserSetProp,          g_OrigEnt_NtUserSetProp,          g_Cave_NtUserSetProp);
        if (g_SSN_NtUserSendMessage)      RemoveWin32kSSDTHook(g_SSN_NtUserSendMessage,      g_OrigEnt_NtUserSendMessage,      g_Cave_NtUserSendMessage);
        if (g_SSN_NtUserPostMessage)      RemoveWin32kSSDTHook(g_SSN_NtUserPostMessage,      g_OrigEnt_NtUserPostMessage,      g_Cave_NtUserPostMessage);
        if (g_SSN_NtUserMessageCall)      RemoveWin32kSSDTHook(g_SSN_NtUserMessageCall,      g_OrigEnt_NtUserMessageCall,      g_Cave_NtUserMessageCall);
    }
#endif
    // Stop capture and run a system-wide IPI instruction-stream barrier.
    if (g_RingBuffer) InterlockedExchange(&((PSYSCALL_LOG_BUFFER)g_RingBuffer)->CaptureEnabled, 0);
    KeIpiGenericCall(NangaUnloadIpiNoop, 0);

    // Wait for every active hook call and pending async IOCTL completion to exit.
    // Long-blocking syscalls (NtDelayExecution, NtAlpcSendWaitReceivePort,
    // NtReplyWaitReceivePort, NtTerminateThread) tail-jump to the original handler
    // after pre-logging so they never park threads inside driver.sys.
    LARGE_INTEGER step;
    step.QuadPart = -500000LL; // 50 ms
    while (InterlockedCompareExchange(&g_ActiveHookCalls, 0, 0) > 0 ||
           InterlockedCompareExchange(&g_DaPendingCompletions, 0, 0) > 0) {
        KeDelayExecutionThread(KernelMode, FALSE, &step);
    }
    DbgPrint("[SyscallLogger] Unload drain complete (active=%ld, pendingComp=%ld)\n",
             g_ActiveHookCalls, g_DaPendingCompletions);

    if (g_NtdllProc) { ObDereferenceObject(g_NtdllProc); g_NtdllProc = NULL; }

    // Wait for all rundown-protected ring/event readers before tearing down g_InjectEvent and g_RingBuffer.
    if (g_RingRundownInit) {
        ExWaitForRundownProtectionRelease(&g_RingRundown);
        g_RingRundownInit = FALSE;
    }

    PKEVENT ev = (PKEVENT)InterlockedExchangePointer((PVOID*)&g_InjectEvent, NULL);
    if (ev) ObDereferenceObject(ev);
    if (g_hInjectEvent) { ZwClose(g_hInjectEvent); g_hInjectEvent = NULL; }

    PVOID rb = InterlockedExchangePointer((PVOID*)&g_RingBuffer, NULL);
    MemoryBarrier();
    NangaUnlockRingBuffer();
    if (rb) MmUnmapViewInSystemSpace(rb);
    if (g_hSection) { ZwClose(g_hSection); g_hSection = NULL; }
    DbgPrint("[SyscallLogger] [-] Process Tree Nanga Sensor v2 Unloaded.\n");
}

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath) {
    DriverObject->DriverUnload = DriverUnload;

    if (RegistryPath && RegistryPath->Buffer && RegistryPath->Length > 0 &&
        RegistryPath->Length < sizeof(g_RegistryPathBuf)) {
        RtlCopyMemory(g_RegistryPathBuf, RegistryPath->Buffer, RegistryPath->Length);
        g_RegistryPath.Buffer        = g_RegistryPathBuf;
        g_RegistryPath.Length        = RegistryPath->Length;
        g_RegistryPath.MaximumLength = sizeof(g_RegistryPathBuf);
    }
    InitDynamicOffsets();

    KeInitializeEvent(&g_UnloadEvent, NotificationEvent, FALSE);
    RtlZeroMemory(g_PidCache, sizeof(g_PidCache));
    g_PidCacheLock = 0;
    RtlZeroMemory(g_HandleCache, sizeof(g_HandleCache));
    for (ULONG _s = 0; _s < HANDLE_CACHE_SHARDS; _s++) g_HandleCacheLocks[_s] = 0;
    g_TrackedPidLock = 0;

    if (!NT_SUCCESS(CreateSharedMemory())) return STATUS_UNSUCCESSFUL;

    {
        UNICODE_STRING n;
        RtlInitUnicodeString(&n, L"PsGetNextProcess");
        g_PsGetNextProcess = (PsGetNextProcess_t)MmGetSystemRoutineAddress(&n);
        RtlInitUnicodeString(&n, L"PsGetProcessWin32Process");
        g_PsGetProcessWin32Process = (PsGetProcessWin32Process_t)MmGetSystemRoutineAddress(&n);
        RtlInitUnicodeString(&n, L"PsGetProcessInheritedFromUniqueProcessId");
        g_PsGetProcessInheritedFromUniqueProcessId = (PsGetProcessInheritedFromUniqueProcessId_t)MmGetSystemRoutineAddress(&n);
        RtlInitUnicodeString(&n, L"PsGetProcessWow64Process");
        g_PsGetProcessWow64Process = (PsGetProcessWow64Process_t)MmGetSystemRoutineAddress(&n);
    }

    UNICODE_STRING altitude = RTL_CONSTANT_STRING(L"320000");
    if (NT_SUCCESS(CmRegisterCallbackEx(RegistryCallback, &altitude, DriverObject, NULL, &g_RegCookie, NULL)))
        g_RegCallbackRegistered = TRUE;
    {
        NTSTATUS pn = PsSetCreateProcessNotifyRoutineEx(ProcessNotify, FALSE);
        if (NT_SUCCESS(pn)) {
            g_ProcessNotifyRegistered = TRUE;
        } else {
            DbgPrint("[SyscallLogger] PsSetCreateProcessNotifyRoutineEx FAILED 0x%08X — rebuild with /INTEGRITYCHECK.\n", pn);
        }
    }
    if (NT_SUCCESS(PsSetCreateThreadNotifyRoutine(ThreadNotify)))
        g_ThreadNotifyRegistered = TRUE;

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
        if (NT_SUCCESS(ts)) {
            if (!NT_SUCCESS(ObReferenceObjectByHandle(hWin32kThread, SYNCHRONIZE, *PsThreadType, KernelMode, &g_Win32kRetryThread, NULL))) {
                g_Win32kRetryThread = NULL;
            }
            ZwClose(hWin32kThread);
        }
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
            if (!NT_SUCCESS(ObReferenceObjectByHandle(hThread, SYNCHRONIZE, *PsThreadType,
                                                      KernelMode, &g_WfpRetryThread, NULL))) {
                g_WfpRetryThread = NULL;
            }
            ZwClose(hThread);
        }
    }
    // Publish live sensor & SSDT hook health into the shared header so reader & UI
    // immediately know if SSDT hooks, callbacks, or WFP failed to attach.
    if (g_RingBuffer) {
        PSYSCALL_LOG_BUFFER lb = (PSYSCALL_LOG_BUFFER)g_RingBuffer;
        ULONG hFlags = 0;
        if (g_SSDT) hFlags |= NANGA_HEALTH_SSDT_FOUND;
        if (g_RegCallbackRegistered) hFlags |= NANGA_HEALTH_REG_OK;
        if (g_ProcessNotifyRegistered) hFlags |= NANGA_HEALTH_PROC_OK;
        if (g_ThreadNotifyRegistered) hFlags |= NANGA_HEALTH_THREAD_OK;
        if (g_WfpRegistered) hFlags |= NANGA_HEALTH_WFP_OK;
        InterlockedExchange(&lb->ActiveSsdtHooks, g_ActiveSsdtHooks);
        InterlockedExchange(&lb->ExpectedSsdtHooks, g_ExpectedSsdtHooks);
        InterlockedOr((volatile LONG*)&lb->DriverHealthFlags, (LONG)hFlags);
    }
    DbgPrint("[SyscallLogger] [+] Process Tree Nanga Sensor v3 Active (SSDT hooks: %ld/%ld).\n",
             g_ActiveSsdtHooks, g_ExpectedSsdtHooks); return STATUS_SUCCESS;
}