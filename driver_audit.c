// ============================================================================
// driver_audit.c — Behavioral monitoring of a loaded kernel driver.
//
// Unity-included from driver.c (just before HookedNtLoadDrv). Everything in
// this file is static and relies on globals/macros already defined above the
// include point in driver.c (g_RingBuffer, LOG_EVENT_*, DEFINE_HOOK_GLOBALS,
// INSTALL_HOOK, IsTrackedPid, CopyAsciiToPayload, CopyStringSafe, DisableWP,
// EnableWP, FindExportInModule, hde64).
//
// Three capture surfaces for the audited target driver:
//   1. Zw* calls the driver makes      -> existing SSDT hooks tag the event
//                                          with SSN_FLAG_DRIVER_ORIGIN (bit 30)
//                                          via DaComputeOriginFlags(), plus
//                                          ~19 new volume-gated Zw hooks.
//   2. IRPs the driver's devices receive -> DRIVER_OBJECT MajorFunction
//                                          dispatch wrappers (SSN 0xD02/0xD03)
//   3. Non-Zw kernel API calls          -> inline detours on curated ntoskrnl
//                                          exports (SSN 0xD04), PatchGuard
//                                          risk accepted-by-design and gated
//                                          by NANGA_DISABLE_DRIVER_INLINE_HOOKS.
//
// Target selection (see nanga_shared.h trailer):
//   Mode 1 (explicit): reader writes TrackedDriverName; worker polls
//                      DriverTrackSeq and resolves the module by file name.
//   Mode 2 (auto):     drivers loaded by tracked PIDs (NtLoadDriver hook /
//                      PsSetLoadImageNotifyRoutine) are enqueued and resolved.
//
// IRQL discipline: everything on the hot paths (DaClaim/DaCommit, the
// dispatch wrapper, inline wrappers, DaComputeOriginFlags) is mutex-free and
// legal at DISPATCH_LEVEL. Module-list queries, object-directory walks and
// registry reads happen only on the PASSIVE_LEVEL worker thread.
// ============================================================================

#define DA_POLL_MS              1000
#define DA_MAX_RETRIES          10     // 1s apart, for slow driver loads
#define DA_PENDING_MAX          4
#define DA_MAX_DEVICES          8
#define DA_DEVICE_NAME_MAX      64
#define DA_MAX_STACK_SCAN       160    // qwords scanned for target frames
#define DA_MODULE_LIST_CAP      (4 * 1024 * 1024)

// Majors we hook on the target's DRIVER_OBJECT. Forwarding looks the original
// up by major (never by slot), so a driver that itself swaps a dispatch entry
// mid-run still gets the right original.
static const UCHAR g_DaHookedMajors[7] = {
    IRP_MJ_CREATE, IRP_MJ_CLOSE, IRP_MJ_CLEANUP, IRP_MJ_READ,
    IRP_MJ_WRITE, IRP_MJ_DEVICE_CONTROL, IRP_MJ_INTERNAL_DEVICE_CONTROL
};
#define DA_HOOKED_MAJOR_COUNT 7

// ---------------------------------------------------------------------------
// Target registry. g_AuditSnapshot is the ONLY thing hot paths read (single
// volatile pointer deref when disabled). It points at g_AuditTarget once the
// worker has fully populated + published it, and is nulled BEFORE any
// teardown of what it references.
// ---------------------------------------------------------------------------
typedef struct _DRIVER_AUDIT_TARGET {
    ULONG_PTR       ImageBase;
    ULONG           ImageSize;
    UCHAR           ShortName[MAX_IMAGE_NAME];  // stamped into every event
    UCHAR           FullName[MAX_DRIVER_NAME]; // file name / service key
    PDRIVER_OBJECT  DriverObject;               // referenced (ObReferenceObjectByName)
    PDRIVER_DISPATCH SavedDispatch[DA_HOOKED_MAJOR_COUNT];
    UCHAR           DeviceNames[DA_MAX_DEVICES][DA_DEVICE_NAME_MAX];
    PDEVICE_OBJECT  DeviceObjects[DA_MAX_DEVICES];
    ULONG           DeviceCount;
    volatile LONG  Active;      // 1 = dispatch hooks installed
} DRIVER_AUDIT_TARGET;

static DRIVER_AUDIT_TARGET        g_AuditTarget;
static volatile DRIVER_AUDIT_TARGET* g_AuditSnapshot = NULL; // NULL = disabled

// Pending resolution requests. Kind 0 = file basename (explicit mode),
// Kind 1 = service registry key path (auto mode, from NtLoadDriver hook).
typedef struct _DA_PENDING {
    CHAR   Name[MAX_DRIVER_NAME];
    UCHAR  Kind;
    UCHAR  Attempts;
    UCHAR  Active;
} DA_PENDING;
static DA_PENDING  g_DaPending[DA_PENDING_MAX];
static FAST_MUTEX  g_DaQueueLock;

// Inline-hook (phase 2) engine sizing. One trampoline slot per curated API:
// up to 14 stolen bytes + 14 bytes of jmp-back = 28 <= DA_TRAMP_BYTES.
#define DA_INLINE_MAX       16
#define DA_TRAMP_BYTES      32
#define DA_TRAMP_POOL_SIZE  (DA_INLINE_MAX * DA_TRAMP_BYTES)

#ifndef NANGA_DISABLE_DRIVER_INLINE_HOOKS
// Trampolines must be executable; .data is NX on x64, so give them a dedicated
// RWE section (linked with /SECTION:.ntramp,RWE — see Nanga_Manager.ps1).
#pragma data_seg(".ntramp")
static UCHAR g_DaTrampPool[DA_TRAMP_POOL_SIZE] = { 0 };
#pragma data_seg()
static BOOLEAN g_DaInlineInstalled = FALSE;
#endif

// Worker thread + status.
static HANDLE g_DaWorkerThread = NULL;
static PVOID  g_DaWorkerThreadObj = NULL;
static volatile LONG g_DaWorkerStatus = 0; // mirrors DriverAuditStatus while resolving

// ---------------------------------------------------------------------------
// Mutex-free ring claim/commit. Mirrors LOG_EVENT_START minus ResolvePidInfo
// (FAST_MUTEX is illegal above APC_LEVEL; dispatch wrappers can run at
// DISPATCH_LEVEL). The context image is stamped from
// PsGetProcessImageFileName and then overwritten with the target driver's
// short name by DaStampShortName.
// ---------------------------------------------------------------------------
static PSYSCALL_LOG_ENTRY DaClaim(VOID)
{
    PSYSCALL_LOG_BUFFER logBuf = (PSYSCALL_LOG_BUFFER)g_RingBuffer;
    if (!logBuf) return NULL;
    if (!logBuf->CaptureEnabled) return NULL;
    { ULONG _inj = logBuf->InjectorPid;
      if (_inj && (ULONG)(ULONG_PTR)PsGetCurrentProcessId() == _inj) return NULL; }

    LONG index = InterlockedIncrement(&logBuf->WriteIndex) - 1;
    index &= (RING_BUFFER_SIZE - 1);
    PSYSCALL_LOG_ENTRY e = &logBuf->Entries[index];
    RtlZeroMemory(e, sizeof(SYSCALL_LOG_ENTRY));
    KeQueryTickCount(&e->Timestamp);
    e->ProcessId = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
    e->ThreadId  = (ULONG)(ULONG_PTR)PsGetCurrentThreadId();

    __try {
        PCHAR img = PsGetProcessImageFileName(PsGetCurrentProcess());
        if (img && img[0]) {
            ULONG i = 0;
            while (i < MAX_IMAGE_NAME - 1 && img[i]) { e->ImageName[i] = (UCHAR)img[i]; i++; }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {}
    return e;
}

static VOID DaStampShortName(PSYSCALL_LOG_ENTRY e)
{
    DRIVER_AUDIT_TARGET* t = (DRIVER_AUDIT_TARGET*)g_AuditSnapshot;
    if (!e || !t) return;
    RtlCopyMemory(e->ImageName, t->ShortName, MAX_IMAGE_NAME);
}

static VOID DaCommit(PSYSCALL_LOG_ENTRY e, ULONG ssn, NTSTATUS status)
{
    if (!e) return;
    e->Returns.ResultStatus = (ULONG64)status;
    MemoryBarrier();
    e->SSN = ssn;
}

// ---------------------------------------------------------------------------
// Caller attribution.
//
//  DaCallerIsTargetDirect: the IMMEDIATE return address is inside the target
//  image. Used by inline-hook wrappers — checking deeper here would attribute
//  ntoskrnl-internal calls made on the driver's behalf to the driver.
//
//  DaStackHasTargetFrame: shallow stack scan for ANY frame inside the target
//  image. Used for SSDT Zw hooks, where the driver's Zw call site is several
//  frames up (driver -> Zw stub -> syscall -> hook).
// ---------------------------------------------------------------------------
static BOOLEAN DaAddrInTarget(DRIVER_AUDIT_TARGET* t, ULONG_PTR addr)
{
    return t && addr >= (ULONG_PTR)t->ImageBase &&
           addr <  (ULONG_PTR)t->ImageBase + t->ImageSize;
}

static BOOLEAN DaCallerIsTargetDirect(VOID)
{
    DRIVER_AUDIT_TARGET* t = (DRIVER_AUDIT_TARGET*)g_AuditSnapshot;
    if (!t) return FALSE;
    return DaAddrInTarget(t, (ULONG_PTR)_AddressOfReturnAddress());
}

static BOOLEAN DaStackHasTargetFrame(VOID)
{
    DRIVER_AUDIT_TARGET* t = (DRIVER_AUDIT_TARGET*)g_AuditSnapshot;
    if (!t) return FALSE;
    // Only kernel-mode callers can originate from a driver image. The IRQL
    // guard keeps the scan itself safe (no paged memory walk at high IRQL;
    // kernel stacks are non-paged but be conservative anyway).
    if (ExGetPreviousMode() != KernelMode) return FALSE;
    if (KeGetCurrentIrql() > DISPATCH_LEVEL) return FALSE;

    ULONG_PTR* sp = (ULONG_PTR*)_AddressOfReturnAddress();
    __try {
        for (ULONG i = 0; i < DA_MAX_STACK_SCAN; i++) {
            if (DaAddrInTarget(t, sp[i])) return TRUE;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {}
    return FALSE;
}

// Called from every SSDT hook via LOG_EVENT_END_EX to tag kernel Zw callers
// that originate in the audited driver's image.
ULONG DaComputeOriginFlags(VOID)
{
    return DaStackHasTargetFrame() ? SSN_FLAG_DRIVER_ORIGIN : 0;
}

// ---------------------------------------------------------------------------
// System module list (ZwQuerySystemInformation class 11), queried through the
// SAVED original NtQuerySystemInformation so the worker never self-logs.
// PASSIVE_LEVEL only.
// ---------------------------------------------------------------------------
typedef struct _DA_SYS_MODULE_INFORMATION {
    HANDLE          Section;
    PVOID           MappedBase;
    PVOID           ImageBase;
    ULONG           ImageSize;
    ULONG           Flags;
    USHORT          LoadOrderIndex;
    USHORT          InitOrderIndex;
    USHORT          LoadCount;
    USHORT          OffsetToFileName;
    UCHAR           FullPathName[256];
} DA_SYS_MODULE_INFORMATION;

typedef struct _DA_SYS_MODULE_LIST {
    ULONG                    NumberOfModules;
    DA_SYS_MODULE_INFORMATION Modules[1];
} DA_SYS_MODULE_LIST, *PDA_SYS_MODULE_LIST;

static PDA_SYS_MODULE_LIST DaQueryModuleList(VOID)
{
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) return NULL;

    NtQuerySystemInformation_t qsys = (NtQuerySystemInformation_t)g_OrigAddr_NtQuerySys;
    if (!qsys) {
        // Fallback when our own NtQuerySystemInformation hook somehow never
        // installed — resolve the real Zw export by name (the WDK 26100
        // headers no longer declare ZwQuerySystemInformation).
        UNICODE_STRING zn;
        RtlInitUnicodeString(&zn, L"ZwQuerySystemInformation");
        qsys = (NtQuerySystemInformation_t)MmGetSystemRoutineAddress(&zn);
    }
    if (!qsys) return NULL;

    ULONG size = 64 * 1024;
    for (ULONG attempt = 0; attempt < 5; attempt++) {
        PDA_SYS_MODULE_LIST list = ExAllocatePoolWithTag(
            NonPagedPoolNx, size, 'gaND');
        if (!list) return NULL;

        ULONG needed = 0;
        // Class 11 = SystemModuleInformation. The SYSTEM_INFORMATION_CLASS
        // enum is a user-mode (winternl.h) type — kernel headers omit it, so
        // the driver-side Zw* prototypes take the class as a bare ULONG.
        NTSTATUS st = qsys(11, list, size, &needed);
        if (NT_SUCCESS(st)) return list;

        ExFreePoolWithTag(list, 'gaND');
        if (st != STATUS_INFO_LENGTH_MISMATCH || needed == 0) return NULL;
        if (needed > DA_MODULE_LIST_CAP) return NULL;
        size = needed + 4096;
    }
    return NULL;
}

static VOID DaFreeModuleList(PDA_SYS_MODULE_LIST list)
{
    if (list) ExFreePoolWithTag(list, 'gaND');
}

// Case-insensitive ASCII basename compare of a module's FullPathName (using
// OffsetToFileName) against `name`, which may be a bare basename or a full
// path (then we compare path suffixes).
static BOOLEAN DaModuleMatches(const DA_SYS_MODULE_INFORMATION* mod, const CHAR* name)
{
    if (!mod || !name || !name[0]) return FALSE;
    const CHAR* base = (const CHAR*)mod->FullPathName + mod->OffsetToFileName;
    if (mod->OffsetToFileName >= sizeof(mod->FullPathName)) return FALSE;

    // name may itself be a path — reduce it to its basename
    const CHAR* nameBase = name;
    for (const CHAR* p = name; *p; p++) {
        if (*p == '\\' || *p == '/') nameBase = p + 1;
    }

    for (ULONG i = 0; ; i++) {
        CHAR a = base[i], b = nameBase[i];
        if (a >= 'A' && a <= 'Z') a = (CHAR)(a + 32);
        if (b >= 'A' && b <= 'Z') b = (CHAR)(b + 32);
        if (a != b) return FALSE;
        if (a == 0) return TRUE;
    }
}

// ---------------------------------------------------------------------------
// DRIVER_OBJECT discovery. Enumerate \Driver and \FileSystem with
// ZwQueryDirectoryObject + ObReferenceObjectByName and match each candidate's
// DriverSection (a KLDR_DATA_TABLE_ENTRY) by image base. Kernel module entries
// carry DllBase at +0x10 and SizeOfImage at +0x20 (user-mode LDR layout puts
// them at +0x30/+0x40) — accept either to be layout-robust. PASSIVE_LEVEL.
// ---------------------------------------------------------------------------
extern POBJECT_TYPE *IoDriverObjectType;

typedef NTSTATUS (*ZwOpenDirectoryObject_t)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES);
typedef NTSTATUS (*ZwQueryDirectoryObject_t)(HANDLE, PVOID, ULONG, BOOLEAN, BOOLEAN, PULONG, PULONG);
static ZwOpenDirectoryObject_t  g_DaZwOpenDirObj  = NULL;
static ZwQueryDirectoryObject_t g_DaZwQueryDirObj = NULL;

// Kernel-safe case-insensitive ANSI compare (ntoskrnl's CRT surface is tiny).
static BOOLEAN DaStrEqualsCI(const UCHAR* a, const UCHAR* b)
{
    if (!a || !b) return FALSE;
    for (ULONG i = 0; ; i++) {
        CHAR x = (CHAR)a[i], y = (CHAR)b[i];
        if (x >= 'A' && x <= 'Z') x = (CHAR)(x + 32);
        if (y >= 'A' && y <= 'Z') y = (CHAR)(y + 32);
        if (x != y) return FALSE;
        if (x == 0) return TRUE;
    }
}

static ULONG DaWcsLen(const WCHAR* s)
{
    ULONG n = 0;
    while (s && s[n]) n++;
    return n;
}

// OBJECT_DIRECTORY_INFORMATION is not in the 26100 WDK headers (the
// ZwQueryDirectoryObject data layout is undocumented); same for
// ObReferenceObjectByName — a long-standing ntoskrnl export with no header.
typedef struct _DA_OBJECT_DIRECTORY_INFORMATION {
    UNICODE_STRING Name;
    UNICODE_STRING TypeName;
} DA_OBJECT_DIRECTORY_INFORMATION;

NTKERNELAPI NTSTATUS ObReferenceObjectByName(
    PUNICODE_STRING ObjectName, ULONG Attributes, PACCESS_TOKEN PassedGrants,
    ACCESS_MASK DesiredAccess, POBJECT_TYPE ObjectType,
    KPROCESSOR_MODE AccessMode, PVOID ParseContext, PVOID* Object);

// KLDR_DATA_TABLE_ENTRY offsets (x64).
#define DA_KLDR_DLLBASE_A   0x10
#define DA_KLDR_SIZE_A      0x20
#define DA_KLDR_DLLBASE_B   0x30
#define DA_KLDR_SIZE_B      0x40

static PVOID DaKldrDllBase(PVOID driverSection, PULONG sizeOut)
{
    PVOID base = NULL;
    __try {
        base = *(PVOID*)((PUCHAR)driverSection + DA_KLDR_DLLBASE_A);
        if (sizeOut) *sizeOut = *(ULONG*)((PUCHAR)driverSection + DA_KLDR_SIZE_A);
        if (!base || (sizeOut && *sizeOut == 0)) {
            // Alternate (user-mode LDR) layout before trusting a null/empty A.
            PVOID b2 = *(PVOID*)((PUCHAR)driverSection + DA_KLDR_DLLBASE_B);
            ULONG s2 = *(ULONG*)((PUCHAR)driverSection + DA_KLDR_SIZE_B);
            if (b2) { base = b2; if (sizeOut) *sizeOut = s2; }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) { base = NULL; }
    return base;
}

static PDRIVER_OBJECT DaFindDriverObjectByBase(ULONG_PTR imageBase)
{
    if (!imageBase) return NULL;

    static const WCHAR* kDirs[2] = { L"\\Driver", L"\\FileSystem" };
    for (ULONG d = 0; d < 2; d++) {
        UNICODE_STRING dirName;
        RtlInitUnicodeString(&dirName, kDirs[d]);
        OBJECT_ATTRIBUTES oa;
        InitializeObjectAttributes(&oa, &dirName,
            OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);

        HANDLE hDir = NULL;
        if (!NT_SUCCESS(g_DaZwOpenDirObj(&hDir, DIRECTORY_QUERY, &oa)))
            continue;

        UCHAR ctx[64];
        for (;;) {
            UCHAR buf[512];
            ULONG ctxLen = sizeof(ctx), retLen = 0;
            NTSTATUS st = g_DaZwQueryDirObj(hDir, buf, sizeof(buf), FALSE, FALSE,
                                           &ctxLen, &retLen);
            if (!NT_SUCCESS(st) || retLen == 0) break;

            for (ULONG off = 0; off + sizeof(DA_OBJECT_DIRECTORY_INFORMATION) <= retLen;
                 off += sizeof(DA_OBJECT_DIRECTORY_INFORMATION)) {
                DA_OBJECT_DIRECTORY_INFORMATION* info =
                    (DA_OBJECT_DIRECTORY_INFORMATION*)(buf + off);
                if (!info->Name.Buffer || info->Name.Length == 0) break;

                // Build "\Driver\<name>" / "\FileSystem\<name>".
                WCHAR full[64];
                UNICODE_STRING us;
                us.Buffer = full;
                us.MaximumLength = sizeof(full);
                ULONG dirChars = DaWcsLen(kDirs[d]);
                if ((info->Name.Length / sizeof(WCHAR)) + dirChars + 1 > 63) continue;
                RtlCopyMemory(full, kDirs[d], dirChars * sizeof(WCHAR));
                RtlCopyMemory(full + dirChars, info->Name.Buffer, info->Name.Length);
                us.Length = (USHORT)(dirChars * sizeof(WCHAR) + info->Name.Length);
                full[dirChars + info->Name.Length / sizeof(WCHAR)] = 0;

                PDRIVER_OBJECT drvObj = NULL;
                NTSTATUS rs = ObReferenceObjectByName(&us, OBJ_CASE_INSENSITIVE,
                    NULL, 0, *IoDriverObjectType, KernelMode, NULL, (PVOID*)&drvObj);
                if (!NT_SUCCESS(rs) || !drvObj) continue;

                __try {
                    if (drvObj->DriverSection) {
                        PVOID base = DaKldrDllBase(drvObj->DriverSection, NULL);
                        if (base == (PVOID)imageBase) {
                            ZwClose(hDir);
                            return drvObj;  // referenced
                        }
                    }
                } __except (EXCEPTION_EXECUTE_HANDLER) {}
                ObDereferenceObject(drvObj);
            }
            if (st == STATUS_NO_MORE_ENTRIES) break;
        }
        ZwClose(hDir);
    }
    return NULL;
}

// Direct lookup by service name: a driver loaded via NtLoadDriver virtually
// always has a DRIVER_OBJECT named after its service key.
static PDRIVER_OBJECT DaFindDriverObjectByServiceName(const CHAR* serviceName)
{
    static const WCHAR* kDirs[2] = { L"\\Driver", L"\\FileSystem" };
    for (ULONG d = 0; d < 2; d++) {
        WCHAR full[64];
        UNICODE_STRING us;
        RtlInitUnicodeString(&us, kDirs[d]);
        ULONG dirChars = us.Length / sizeof(WCHAR);
        ULONG nameLen = 0;
        while (serviceName[nameLen]) nameLen++;
        if (nameLen == 0 || dirChars + nameLen + 1 > 63) continue;
        for (ULONG i = 0; i < nameLen; i++)
            full[dirChars + i] = (WCHAR)serviceName[i];
        RtlCopyMemory(full, kDirs[d], dirChars * sizeof(WCHAR));
        full[dirChars + nameLen] = 0;
        us.Buffer = full;
        us.Length = (USHORT)((dirChars + nameLen) * sizeof(WCHAR));
        us.MaximumLength = sizeof(full);

        PDRIVER_OBJECT drvObj = NULL;
        NTSTATUS rs = ObReferenceObjectByName(&us, OBJ_CASE_INSENSITIVE,
            NULL, 0, *IoDriverObjectType, KernelMode, NULL, (PVOID*)&drvObj);
        if (NT_SUCCESS(rs) && drvObj) return drvObj;
    }
    return NULL;
}

// ---------------------------------------------------------------------------
// Device names. Resolved once at hook-install time (PASSIVE) and cached in
// the target — ObQueryNameString is far too heavy for the dispatch wrapper.
// ---------------------------------------------------------------------------
static VOID DaCaptureDeviceNames(DRIVER_AUDIT_TARGET* t)
{
    t->DeviceCount = 0;
    PDEVICE_OBJECT dev = NULL;
    __try { dev = t->DriverObject->DeviceObject; } __except (EXCEPTION_EXECUTE_HANDLER) {}
    ULONG guard = 0;
    while (dev && guard++ < 16 && t->DeviceCount < DA_MAX_DEVICES) {
        UCHAR buf[sizeof(OBJECT_NAME_INFORMATION) + DA_DEVICE_NAME_MAX * sizeof(WCHAR)];
        ULONG retLen = 0;
        NTSTATUS st = ObQueryNameString(dev, (POBJECT_NAME_INFORMATION)buf,
                                       sizeof(buf), &retLen);
        UCHAR* dst = t->DeviceNames[t->DeviceCount];
        if (NT_SUCCESS(st)) {
            OBJECT_NAME_INFORMATION* ni = (OBJECT_NAME_INFORMATION*)buf;
            ULONG len = ni->Name.Length / sizeof(WCHAR);
            if (len > DA_DEVICE_NAME_MAX - 1) len = DA_DEVICE_NAME_MAX - 1;
            for (ULONG i = 0; i < len; i++) dst[i] = (UCHAR)ni->Name.Buffer[i];
        }
        if (!dst[0]) {
            // Unnamed device (no \DosDevices link) — tag with the driver name.
            const UCHAR* src = t->ShortName;
            for (ULONG i = 0; i < MAX_IMAGE_NAME - 1 && src[i]; i++) dst[i] = src[i];
        }
        t->DeviceObjects[t->DeviceCount] = dev;
        t->DeviceCount++;
        PDEVICE_OBJECT next = NULL;
        __try { next = dev->NextDevice; } __except (EXCEPTION_EXECUTE_HANDLER) {}
        dev = next;
    }
}

// Find the cached device name for a DeviceObject the wrapper is handed.
static VOID DaCopyDeviceName(DRIVER_AUDIT_TARGET* t, PDEVICE_OBJECT dev, PUCHAR out)
{
    if (!t || !dev || !out) return;
    for (ULONG i = 0; i < t->DeviceCount; i++) {
        if (t->DeviceObjects[i] == dev) {
            RtlCopyMemory(out, t->DeviceNames[i], DA_DEVICE_NAME_MAX);
            return;
        }
    }
}

// ---------------------------------------------------------------------------
// Dispatch-table hooking. Installed / restored with Interlocked pointer ops
// ---------------------------------------------------------------------------
static NTSTATUS DriverAuditDispatch(PDEVICE_OBJECT DeviceObject, PIRP Irp);
static VOID DaInstallInlineHooks(VOID);  // inline engine (phase 2) below
static VOID DaRestoreInlineHooks(VOID);
// so we never race an IRP in flight through the slot. Restore only if the
// slot still holds OUR wrapper — a driver that re-points its own dispatch
// table owns the change.
// ---------------------------------------------------------------------------
static VOID DaInstallDispatchHooks(DRIVER_AUDIT_TARGET* t)
{
    if (!t || !t->DriverObject) return;
    for (ULONG i = 0; i < DA_HOOKED_MAJOR_COUNT; i++) {
        ULONG major = g_DaHookedMajors[i];
        t->SavedDispatch[i] = (PDRIVER_DISPATCH)
            InterlockedExchangePointer((PVOID volatile*)&t->DriverObject->MajorFunction[major],
                                      (PVOID)DriverAuditDispatch);
    }
    InterlockedExchange(&t->Active, 1);
}

static VOID DaRestoreDispatchHooks(DRIVER_AUDIT_TARGET* t)
{
    if (!t || !t->DriverObject) return;
    InterlockedExchange(&t->Active, 0);
    for (ULONG i = 0; i < DA_HOOKED_MAJOR_COUNT; i++) {
        ULONG major = g_DaHookedMajors[i];
        InterlockedCompareExchangePointer(
            (PVOID volatile*)&t->DriverObject->MajorFunction[major],
            (PVOID)t->SavedDispatch[i], (PVOID)DriverAuditDispatch);
    }
}

// ---------------------------------------------------------------------------
// DriverAuditDispatch — the single wrapper installed in up to 7 MajorFunction
// slots. Hot path: legal at DISPATCH_LEVEL, mutex-free, __try-guarded IRP
// access. Logs 0xD02 for IOCTL majors, 0xD03 for the rest.
//
// Limitation (documented in plan): the original's post-call IoStatus is read
// best-effort under __try after it returns; drivers that complete
// asynchronously log STATUS_PENDING / ReturnedLen 0. No completion routine is
// set, so pending IRPs' final results are not captured.
// ---------------------------------------------------------------------------
NTSTATUS DriverAuditDispatch(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    DRIVER_AUDIT_TARGET* t = (DRIVER_AUDIT_TARGET*)g_AuditSnapshot;
    if (!t || !t->Active || !Irp || !DeviceObject ||
        !t->DriverObject || DeviceObject->DriverObject != t->DriverObject) {
        // Not ours (or being torn down) — we must still forward correctly if
        // a slot leaked; find a sane fallback via the driver object.
        if (!Irp) return STATUS_INVALID_PARAMETER;
        if (t && t->DriverObject) {
            IO_STACK_LOCATION* sl = IoGetCurrentIrpStackLocation(Irp);
            UCHAR major = sl ? sl->MajorFunction : 0;
            PDRIVER_DISPATCH orig = NULL;
            for (ULONG i = 0; i < DA_HOOKED_MAJOR_COUNT; i++) {
                if (g_DaHookedMajors[i] == major) { orig = t->SavedDispatch[i]; break; }
            }
            if (orig) return orig(DeviceObject, Irp);
        }
        return STATUS_INVALID_DEVICE_REQUEST;
    }

    // ---- Pre-call snapshot (IRP fields are valid until the original runs) ----
    ULONG     major = 0, ioctl = 0, inLen = 0, outLen = 0;
    ULONG64   reqPid = 0;
    UCHAR     reqImage[MAX_IMAGE_NAME] = { 0 };
    PVOID     inBuf = NULL;

    __try {
        IO_STACK_LOCATION* sl = IoGetCurrentIrpStackLocation(Irp);
        if (sl) {
            major = sl->MajorFunction;
            ioctl = sl->Parameters.DeviceIoControl.IoControlCode;
            inLen = sl->Parameters.DeviceIoControl.InputBufferLength;
            outLen = sl->Parameters.DeviceIoControl.OutputBufferLength;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {}

    __try {
        PEPROCESS req = IoGetRequestorProcess(Irp);
        if (req) {
            reqPid = (ULONG64)(ULONG_PTR)PsGetProcessId(req);
            PCHAR img = PsGetProcessImageFileName(req);
            if (img && img[0]) {
                ULONG i = 0;
                while (i < MAX_IMAGE_NAME - 1 && img[i]) { reqImage[i] = (UCHAR)img[i]; i++; }
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {}

    BOOLEAN isIoctl = (major == IRP_MJ_DEVICE_CONTROL ||
                        major == IRP_MJ_INTERNAL_DEVICE_CONTROL);
    if (isIoctl && inLen) {
        __try {
            // METHOD_BUFFERED / METHOD_IN_DIRECT / METHOD_OUT_DIRECT use
            // SystemBuffer; METHOD_NEITHER uses Type3InputBuffer.
            if ((ioctl & 3) == METHOD_NEITHER) {
                IO_STACK_LOCATION* sl = IoGetCurrentIrpStackLocation(Irp);
                inBuf = sl ? sl->Parameters.DeviceIoControl.Type3InputBuffer : NULL;
            } else {
                inBuf = Irp->AssociatedIrp.SystemBuffer;
            }
        } __except (EXCEPTION_EXECUTE_HANDLER) { inBuf = NULL; }
    }

    // ---- Forward to the original, matched by MAJOR (never by slot) ----
    PDRIVER_DISPATCH orig = NULL;
    for (ULONG i = 0; i < DA_HOOKED_MAJOR_COUNT; i++) {
        if (g_DaHookedMajors[i] == major) { orig = t->SavedDispatch[i]; break; }
    }
    if (!orig) orig = t->DriverObject->MajorFunction[major];

    // Claim the ring slot BEFORE the original runs so the pre-call snapshot is
    // already in place (the original may complete/free parts of the IRP).
    PSYSCALL_LOG_ENTRY e = DaClaim();
    if (e) {
        DaStampShortName(e);
        e->TargetProcessId = (ULONG)reqPid;
        RtlCopyMemory(e->TargetImageName, reqImage, MAX_IMAGE_NAME);
        DaCopyDeviceName(t, DeviceObject, e->DataPayload);
        if (isIoctl) {
            e->Param1 = (ULONG64)ioctl;
            e->Param2 = (ULONG64)inLen;
            e->Param3 = (ULONG64)outLen;
            e->Param5 = reqPid;
            e->Param6 = (ULONG64)major;
            if (inBuf && inLen) {
                ULONG n = inLen;
                if (n > MAX_WRITTEN_DATA) n = MAX_WRITTEN_DATA;
                __try {
                    RtlCopyMemory(e->WrittenData, inBuf, n);
                    e->WrittenDataLen = (USHORT)n;
                } __except (EXCEPTION_EXECUTE_HANDLER) {
                    e->WrittenDataLen = 0;
                }
            }
        } else {
            e->Param1 = (ULONG64)major;
            e->Param2 = (ULONG64)(inLen | outLen);  // best-effort length for non-IOCTL majors
            e->Param5 = reqPid;
        }
    }

    NTSTATUS status = orig ? orig(DeviceObject, Irp) : STATUS_INVALID_DEVICE_REQUEST;

    // ---- Post-call: returned length (best-effort, see limitation note) ----
    if (e) {
        ULONG64 returnedLen = 0;
        __try { returnedLen = (ULONG64)Irp->IoStatus.Information; }
        __except (EXCEPTION_EXECUTE_HANDLER) {}
        e->Param4 = returnedLen;
        DaCommit(e, isIoctl ? SSN_DRIVER_IOCTL : SSN_DRIVER_IRP, status);
    }
    return status;
}

// ---------------------------------------------------------------------------
// Pending-request queue. Enqueues can come from the NtLoadDriver hook and the
// load-image callback at PASSIVE_LEVEL; the FAST_MUTEX is only ever taken
// there and on the worker — never on a dispatch/inline hot path.
// ---------------------------------------------------------------------------
static VOID DaEnqueue(const CHAR* name, UCHAR kind)
{
    if (!name || !name[0]) return;
    ExAcquireFastMutex(&g_DaQueueLock);
    // Dedupe: an identical pending or active request is skipped.
    PSYSCALL_LOG_BUFFER logBuf = (PSYSCALL_LOG_BUFFER)g_RingBuffer;
    DRIVER_AUDIT_TARGET* cur = (DRIVER_AUDIT_TARGET*)g_AuditSnapshot;
    if (cur && cur->FullName[0]) {
        if (DaStrEqualsCI(cur->FullName, (const UCHAR*)name)) { ExReleaseFastMutex(&g_DaQueueLock); return; }
    }
    if (logBuf) {
        for (LONG i = 0; i < logBuf->TrackedDriverCount && i < MAX_TRACKED_DRIVERS; i++) {
            if (logBuf->TrackedDrivers[i][0] &&
                DaStrEqualsCI(logBuf->TrackedDrivers[i], (const UCHAR*)name)) {
                ExReleaseFastMutex(&g_DaQueueLock);
                return;
            }
        }
    }
    for (ULONG i = 0; i < DA_PENDING_MAX; i++) {
        if (!g_DaPending[i].Active) {
            ULONG n = 0;
            while (n < MAX_DRIVER_NAME - 1 && name[n]) { g_DaPending[i].Name[n] = name[n]; n++; }
            g_DaPending[i].Name[n] = 0;
            g_DaPending[i].Kind = kind;
            g_DaPending[i].Attempts = 0;
            g_DaPending[i].Active = 1;
            break;
        }
    }
    ExReleaseFastMutex(&g_DaQueueLock);
}

// Called from HookedNtLoadDrv (driver.c) after a successful NtLoadDriver by a
// tracked PID in auto mode. `serviceKey` is the \REGISTRY\...\Services\<name>
// path the syscall received. PASSIVE_LEVEL.
VOID DaOnLoadDriverRequest(PCUNICODE_STRING serviceKey)
{
    PSYSCALL_LOG_BUFFER logBuf = (PSYSCALL_LOG_BUFFER)g_RingBuffer;
    if (!logBuf || !serviceKey || !serviceKey->Buffer) return;
    if (logBuf->DriverTrackMode != 2) return;                    // auto mode only
    if (!IsTrackedPid((ULONG)(ULONG_PTR)PsGetCurrentProcessId())) return;

    // Extract the trailing service-name component.
    CHAR name[MAX_DRIVER_NAME];
    ULONG len = serviceKey->Length / sizeof(WCHAR);
    ULONG start = len;
    while (start > 0 && serviceKey->Buffer[start - 1] != L'\\') start--;
    if (start >= len) return;
    ULONG n = len - start;
    if (n == 0 || n >= MAX_DRIVER_NAME) return;
    for (ULONG i = 0; i < n; i++) {
        WCHAR w = serviceKey->Buffer[start + i];
        name[i] = (w >= 256) ? '?' : (CHAR)w;
    }
    name[n] = 0;

    // 0xD05 DriverLoad is emitted by the worker once the image base is known;
    // here we only queue the resolution request.
    DaEnqueue(name, 1);
}

// Read a service key's ImagePath value and copy its file basename into out.
static BOOLEAN DaReadServiceImagePath(const CHAR* serviceName, PUCHAR out, ULONG outSize)
{
    WCHAR keyPath[160];
    UNICODE_STRING us;
    us.Buffer = keyPath;
    us.MaximumLength = sizeof(keyPath);
    ULONG n = 0;
    while (serviceName[n]) n++;
    RtlCopyMemory(keyPath, L"\\REGISTRY\\MACHINE\\SYSTEM\\CurrentControlSet\\Services\\", 46 * sizeof(WCHAR));
    ULONG pre = 46;
    if (pre + n + 1 > 159) return FALSE;
    for (ULONG i = 0; i < n; i++) keyPath[pre + i] = (WCHAR)serviceName[i];
    keyPath[pre + n] = 0;
    us.Length = (USHORT)((pre + n) * sizeof(WCHAR));

    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
                               NULL, NULL);
    HANDLE hKey = NULL;
    if (!NT_SUCCESS(ZwOpenKey(&hKey, KEY_READ, &oa))) return FALSE;

    UNICODE_STRING valName;
    RtlInitUnicodeString(&valName, L"ImagePath");
    UCHAR buf[sizeof(KEY_VALUE_PARTIAL_INFORMATION) + 512];
    ULONG resultLen = 0;
    NTSTATUS st = ZwQueryValueKey(hKey, &valName, KeyValuePartialInformation,
                                 buf, sizeof(buf), &resultLen);
    ZwClose(hKey);
    if (!NT_SUCCESS(st)) return FALSE;

    PKEY_VALUE_PARTIAL_INFORMATION pi = (PKEY_VALUE_PARTIAL_INFORMATION)buf;
    if (pi->Type != REG_SZ && pi->Type != REG_EXPAND_SZ) return FALSE;
    ULONG chars = pi->DataLength / sizeof(WCHAR);
    if (chars == 0) return FALSE;

    // Basename after the last backslash (or forward slash).
    ULONG start = 0;
    for (ULONG i = 0; i < chars && pi->Data[i]; i++) {
        WCHAR w = *(WCHAR*)((PUCHAR)pi->Data + i * sizeof(WCHAR));
        if (w == L'\\' || w == L'/') start = i + 1;
    }
    ULONG k = 0;
    while (start + k < chars && k < outSize - 1) {
        WCHAR w = *(WCHAR*)((PUCHAR)pi->Data + (start + k) * sizeof(WCHAR));
        if (!w) break;
        out[k] = (w >= 256) ? '?' : (UCHAR)w;
        k++;
    }
    out[k] = 0;
    return k > 0;
}

// ---------------------------------------------------------------------------
// Attach / detach. Attach fully populates g_AuditTarget and publishes the
// snapshot + installs dispatch hooks. Detach reverses in the safe order:
// restore dispatch entries first, THEN null the snapshot (so a wrapper that
// already passed the snapshot check still finds a valid target), then drop
// the object reference. PASSIVE_LEVEL.
// ---------------------------------------------------------------------------
static VOID DaPublishTrackedName(const UCHAR* name)
{
    PSYSCALL_LOG_BUFFER logBuf = (PSYSCALL_LOG_BUFFER)g_RingBuffer;
    if (!logBuf) return;
    LONG idx = logBuf->TrackedDriverCount;
    if (idx < MAX_TRACKED_DRIVERS) {
        RtlCopyMemory(logBuf->TrackedDrivers[idx], name, MAX_DRIVER_NAME);
        MemoryBarrier();
        InterlockedIncrement(&logBuf->TrackedDriverCount);
    }
    InterlockedExchange(&logBuf->DriverAuditStatus, 2); // active
}

static VOID DaDetach(BOOLEAN emitUnloadEvent)
{
    DRIVER_AUDIT_TARGET* t = (DRIVER_AUDIT_TARGET*)g_AuditSnapshot;
    if (!t) return;

    if (emitUnloadEvent) {
        PSYSCALL_LOG_ENTRY e = DaClaim();
        if (e) {
            DaStampShortName(e);
            e->Param1 = (ULONG64)t->ImageBase;
            RtlZeroMemory(e->DataPayload, MAX_PAYLOAD);
            RtlCopyMemory(e->DataPayload, t->FullName, MAX_DRIVER_NAME);
            DaCommit(e, SSN_DRIVER_UNLOAD, STATUS_SUCCESS);
        }
    }

    DaRestoreDispatchHooks(t);
    InterlockedExchangePointer((PVOID volatile*)&g_AuditSnapshot, NULL);
    MemoryBarrier();

    if (t->DriverObject) {
        ObDereferenceObject(t->DriverObject);
        t->DriverObject = NULL;
    }
    RtlZeroMemory(t, sizeof(*t));
    PSYSCALL_LOG_BUFFER logBuf = (PSYSCALL_LOG_BUFFER)g_RingBuffer;
    if (logBuf) InterlockedExchange(&logBuf->DriverAuditStatus, 0);
}

// Resolve + attach to one pending request. Returns TRUE if the request is
// finished (successfully attached, or exhausted its retries).
static BOOLEAN DaProcessPending(DA_PENDING* p)
{
    PDRIVER_OBJECT drvObj = NULL;
    ULONG_PTR imageBase = 0;
    ULONG imageSize = 0;

    if (p->Kind == 1) {
        // Service key: try DRIVER_OBJECT by service name first (cheap, exact);
        // fall back to ImagePath basename + module-list match.
        drvObj = DaFindDriverObjectByServiceName(p->Name);
        if (drvObj && drvObj->DriverSection) {
            imageBase = (ULONG_PTR)DaKldrDllBase(drvObj->DriverSection, &imageSize);
        }
        if (drvObj && !imageBase) {
            ObDereferenceObject(drvObj);
            drvObj = NULL;
        }
    }

    if (!drvObj) {
        UCHAR fileBase[MAX_DRIVER_NAME] = { 0 };
        const UCHAR* matchName = (const UCHAR*)p->Name;
        if (p->Kind == 1 &&
            DaReadServiceImagePath(p->Name, fileBase, sizeof(fileBase))) {
            matchName = fileBase;
        }
        PDA_SYS_MODULE_LIST mods = DaQueryModuleList();
        if (mods) {
            for (ULONG i = 0; i < mods->NumberOfModules; i++) {
                if (DaModuleMatches(&mods->Modules[i], (const CHAR*)matchName)) {
                    imageBase = (ULONG_PTR)mods->Modules[i].ImageBase;
                    imageSize = mods->Modules[i].ImageSize;
                    break;
                }
            }
            DaFreeModuleList(mods);
        }
        if (imageBase) drvObj = DaFindDriverObjectByBase(imageBase);
    }

    if (!drvObj || !imageBase) {
        p->Attempts++;
        PSYSCALL_LOG_BUFFER logBuf = (PSYSCALL_LOG_BUFFER)g_RingBuffer;
        if (p->Attempts >= DA_MAX_RETRIES) {
            if (logBuf) InterlockedExchange(&logBuf->DriverAuditStatus, 3); // not found
            return TRUE;  // give up
        }
        return FALSE;     // retry next tick
    }

    // If a target is already active, detach it first (single active target).
    DaDetach(FALSE);

    RtlZeroMemory(&g_AuditTarget, sizeof(g_AuditTarget));
    g_AuditTarget.ImageBase = imageBase;
    g_AuditTarget.ImageSize = imageSize;
    g_AuditTarget.DriverObject = drvObj;  // takes the reference

    // Short name: file basename of the request (strip any path).
    const CHAR* base = p->Name;
    for (const CHAR* q = p->Name; *q; q++) {
        if (*q == '\\' || *q == '/') base = q + 1;
    }
    ULONG i = 0;
    while (i < MAX_IMAGE_NAME - 1 && base[i]) { g_AuditTarget.ShortName[i] = (UCHAR)base[i]; i++; }
    ULONG f = 0;
    while (f < MAX_DRIVER_NAME - 1 && p->Name[f]) { g_AuditTarget.FullName[f] = (UCHAR)p->Name[f]; f++; }

    DaCaptureDeviceNames(&g_AuditTarget);

    // Publish snapshot, then install dispatch hooks (the wrapper tolerates
    // Active==0 by forwarding through SavedDispatch).
    InterlockedExchangePointer((PVOID volatile*)&g_AuditSnapshot, &g_AuditTarget);
    MemoryBarrier();
    DaInstallDispatchHooks(&g_AuditTarget);

    // Record the name for the reader + set status active.
    DaPublishTrackedName(g_AuditTarget.FullName);

    // Emit 0xD05 DriverLoad (the driver was loaded during this run).
    PSYSCALL_LOG_ENTRY e = DaClaim();
    if (e) {
        DaStampShortName(e);
        e->Param1 = (ULONG64)imageBase;
        e->Param2 = (ULONG64)imageSize;
        RtlCopyMemory(e->DataPayload, g_AuditTarget.FullName, MAX_DRIVER_NAME);
        DaCommit(e, SSN_DRIVER_LOAD, STATUS_SUCCESS);
    }

    // Emit 0xD01 DriverInfo (target acquired).
    e = DaClaim();
    if (e) {
        DaStampShortName(e);
        e->Param1 = (ULONG64)imageBase;
        e->Param2 = (ULONG64)imageSize;
        e->Param3 = (ULONG64)(ULONG_PTR)drvObj;
        e->Param4 = (ULONG64)g_AuditTarget.DeviceCount;
        RtlCopyMemory(e->DataPayload, g_AuditTarget.FullName, MAX_DRIVER_NAME);
        DaCommit(e, SSN_DRIVER_INFO, STATUS_SUCCESS);
    }

    DbgPrint("[SyscallLogger] driver-audit target: %s base=%p size=%x devices=%lu\n",
             g_AuditTarget.FullName, (PVOID)imageBase, imageSize,
             g_AuditTarget.DeviceCount);
    return TRUE;
}

// ---------------------------------------------------------------------------
// Load-image callback (auto mode). Fires for EVERY image system-wide, so the
// gate is as cheap as possible: one volatile read for the ring, one for the
// mode, one IsTrackedPid, and a SystemModeImage check before any work.
// PASSIVE_LEVEL.
// ---------------------------------------------------------------------------
static VOID DaLoadImageNotify(PUNICODE_STRING FullImageName, HANDLE ProcessId,
                               PIMAGE_INFO ImageInfo)
{
    UNREFERENCED_PARAMETER(ProcessId);
    if (!ImageInfo || !ImageInfo->SystemModeImage) return;   // user images only
    PSYSCALL_LOG_BUFFER logBuf = (PSYSCALL_LOG_BUFFER)g_RingBuffer;
    if (!logBuf) return;
    if (logBuf->DriverTrackMode != 2) return;                // auto mode only
    if (!IsTrackedPid((ULONG)(ULONG_PTR)ProcessId)) return;
    if (!FullImageName || !FullImageName->Buffer) return;

    // Basename of the image path.
    ULONG len = FullImageName->Length / sizeof(WCHAR);
    ULONG start = len;
    while (start > 0 && FullImageName->Buffer[start - 1] != L'\\') start--;
    if (start >= len) return;
    ULONG n = len - start;
    if (n == 0 || n >= MAX_DRIVER_NAME) return;

    CHAR name[MAX_DRIVER_NAME];
    for (ULONG i = 0; i < n; i++) {
        WCHAR w = FullImageName->Buffer[start + i];
        name[i] = (w >= 256) ? '?' : (CHAR)w;
    }
    name[n] = 0;
    DaEnqueue(name, 0);
}

// ---------------------------------------------------------------------------
// Worker. PASSIVE system thread, 1 s tick. Responsibilities per tick:
//   1. Explicit-name requests (mode 1): poll DriverTrackSeq, enqueue on change.
//   2. Drain the pending queue (resolve / retry / give up).
//   3. While a target is active: verify the module is still loaded (unload
//      detection — the load-image callback has no unload twin), refresh
//      device names, and re-wrap dispatch slots the target swapped out.
//   4. Install inline ntoskrnl hooks once (phase 2), when first target attaches.
// ---------------------------------------------------------------------------
static volatile LONG g_DaSeenTrackSeq = -1;

static VOID DaCheckExplicitRequest(PSYSCALL_LOG_BUFFER logBuf)
{
    LONG seq = logBuf->DriverTrackSeq;
    if (seq == g_DaSeenTrackSeq) return;
    g_DaSeenTrackSeq = seq;
    if (logBuf->DriverTrackMode != 1) return;

    CHAR name[MAX_DRIVER_NAME];
    RtlZeroMemory(name, sizeof(name));
    // Copy under a seq re-read: the reader writes the name BEFORE bumping the
    // seq, so a stable seq means the name bytes are settled.
    LONG seq2 = logBuf->DriverTrackSeq;
    for (ULONG i = 0; i < MAX_DRIVER_NAME - 1; i++) {
        name[i] = (CHAR)logBuf->TrackedDriverName[i];
        if (!name[i]) break;
    }
    if (seq2 != seq || !name[0]) return;

    InterlockedExchange(&logBuf->DriverAuditStatus, 1);  // resolving
    DaEnqueue(name, 0);
}

static VOID DaVerifyTarget(PSYSCALL_LOG_BUFFER logBuf)
{
    DRIVER_AUDIT_TARGET* t = (DRIVER_AUDIT_TARGET*)g_AuditSnapshot;
    if (!t) return;

    // Unload detection: module gone from the system list?
    BOOLEAN stillLoaded = FALSE;
    PDA_SYS_MODULE_LIST mods = DaQueryModuleList();
    if (mods) {
        for (ULONG i = 0; i < mods->NumberOfModules; i++) {
            if ((ULONG_PTR)mods->Modules[i].ImageBase == t->ImageBase) {
                stillLoaded = TRUE;
                break;
            }
        }
        DaFreeModuleList(mods);
    }
    if (!stillLoaded) {
        DbgPrint("[SyscallLogger] driver-audit target unloaded: %s\n", t->FullName);
        DaDetach(TRUE);   // emits 0xD06
        return;
    }

    // Refresh device names (devices may be created after attach).
    DaCaptureDeviceNames(t);

    // Re-wrap dispatch slots the target swapped out from under us. A slot the
    // driver re-pointed is treated as the new original so its handler still
    // runs (we chain through SavedDispatch).
    if (t->Active) {
        for (ULONG i = 0; i < DA_HOOKED_MAJOR_COUNT; i++) {
            ULONG major = g_DaHookedMajors[i];
            PDRIVER_DISPATCH cur = NULL;
            __try {
                cur = t->DriverObject->MajorFunction[major];
            } __except (EXCEPTION_EXECUTE_HANDLER) { cur = NULL; }
            if (cur && cur != DriverAuditDispatch) {
                t->SavedDispatch[i] = cur;
                InterlockedExchangePointer(
                    (PVOID volatile*)&t->DriverObject->MajorFunction[major],
                    (PVOID)DriverAuditDispatch);
            }
        }
    }
    UNREFERENCED_PARAMETER(logBuf);
}

static VOID DriverAuditWorker(PVOID Context)
{
    UNREFERENCED_PARAMETER(Context);
    DbgPrint("[SyscallLogger] driver-audit worker started\n");

    LARGE_INTEGER timeout;
    timeout.QuadPart = (LONGLONG)DA_POLL_MS * -10000;  // relative, 1 s

    while (!g_DriverUnloading) {
        PSYSCALL_LOG_BUFFER logBuf = (PSYSCALL_LOG_BUFFER)g_RingBuffer;
        if (logBuf) {
            __try {
                DaCheckExplicitRequest(logBuf);

                // Drain the pending queue (oldest first).
                for (ULONG i = 0; i < DA_PENDING_MAX; i++) {
                    if (!g_DaPending[i].Active) continue;
                    if (DaProcessPending(&g_DaPending[i]))
                        g_DaPending[i].Active = 0;
                }

                if (g_AuditSnapshot) {
                    DaVerifyTarget(logBuf);
#ifndef NANGA_DISABLE_DRIVER_INLINE_HOOKS
                    if (g_AuditSnapshot && !g_DaInlineInstalled)
                        DaInstallInlineHooks();
#endif
                }
            } __except (EXCEPTION_EXECUTE_HANDLER) {
                DbgPrint("[SyscallLogger] driver-audit worker tick exception\n");
            }
        }

        NTSTATUS wait = KeWaitForSingleObject(&g_UnloadEvent, Executive,
            KernelMode, FALSE, &timeout);
        if (wait == STATUS_SUCCESS) break;   // woken for shutdown
    }

    DbgPrint("[SyscallLogger] driver-audit worker exiting\n");
    PsTerminateSystemThread(STATUS_SUCCESS);
}

// ---------------------------------------------------------------------------
// Init / shutdown. DriverAuditInit runs in DriverEntry AFTER the INSTALL_HOOK
// block (so g_OrigAddr_NtQuerySys is populated); DriverAuditShutdown runs at
// the very top of DriverUnload, before any SSDT hook is removed.
// ---------------------------------------------------------------------------

NTSTATUS DriverAuditInit(VOID)
{
    ExInitializeFastMutex(&g_DaQueueLock);
    RtlZeroMemory(g_DaPending, sizeof(g_DaPending));

    UNICODE_STRING n1, n2;
    RtlInitUnicodeString(&n1, L"ZwOpenDirectoryObject");
    RtlInitUnicodeString(&n2, L"ZwQueryDirectoryObject");
    g_DaZwOpenDirObj  = (ZwOpenDirectoryObject_t)MmGetSystemRoutineAddress(&n1);
    g_DaZwQueryDirObj = (ZwQueryDirectoryObject_t)MmGetSystemRoutineAddress(&n2);
    if (!g_DaZwOpenDirObj || !g_DaZwQueryDirObj) {
        DbgPrint("[SyscallLogger] driver-audit: directory routines missing\n");
        // Not fatal — service-name + module-list paths still work.
    }

    NTSTATUS st = PsSetLoadImageNotifyRoutine(DaLoadImageNotify);
    if (!NT_SUCCESS(st)) {
        DbgPrint("[SyscallLogger] driver-audit: LoadImage notify failed 0x%08X\n", st);
        // Not fatal — the NtLoadDriver hook still covers auto mode.
    }

    HANDLE hThread = NULL;
    st = PsCreateSystemThread(&hThread, THREAD_ALL_ACCESS, NULL, NULL, NULL,
                              DriverAuditWorker, NULL);
    if (!NT_SUCCESS(st)) return st;
    st = ObReferenceObjectByHandle(hThread, SYNCHRONIZE, *PsThreadType,
                                   KernelMode, &g_DaWorkerThreadObj, NULL);
    ZwClose(hThread);
    if (!NT_SUCCESS(st)) return st;
    return STATUS_SUCCESS;
}

VOID DriverAuditShutdown(VOID)
{
    // Wake the worker; DriverUnload has already set g_DriverUnloading.
    KeSetEvent(&g_UnloadEvent, 0, FALSE);
    if (g_DaWorkerThreadObj) {
        KeWaitForSingleObject(g_DaWorkerThreadObj, Executive, KernelMode,
                              FALSE, NULL);
        ObDereferenceObject(g_DaWorkerThreadObj);
        g_DaWorkerThreadObj = NULL;
    }

    DaDetach(FALSE);
    PsRemoveLoadImageNotifyRoutine(DaLoadImageNotify);
#ifndef NANGA_DISABLE_DRIVER_INLINE_HOOKS
    DaRestoreInlineHooks();
#endif
}

// ---------------------------------------------------------------------------
// New Zw hooks (driver-audit round).
//
// Unlike the existing hooks (capture-all), these file/registry/event
// functions fire system-wide millions of times per second, so every body
// carries a hard volume gate BEFORE touching the ring:
//   - driver-origin callers  -> mutex-free DaClaim path with
//                               SSN_FLAG_DRIVER_ORIGIN (caller may be at
//                               DISPATCH_LEVEL, so ResolvePidInfo/FAST_MUTEX
//                               is illegal here)
//   - tracked user PIDs      -> the normal LOG_EVENT_* path (full parent /
//                               direct-syscall fidelity)
//   - everything else        -> one volatile deref + a TrackedPids scan, no log
// ---------------------------------------------------------------------------
DEFINE_HOOK_GLOBALS(NtOpenFile) DEFINE_HOOK_GLOBALS(NtCreateFile)
DEFINE_HOOK_GLOBALS(NtReadFile) DEFINE_HOOK_GLOBALS(NtWriteFile)
DEFINE_HOOK_GLOBALS(NtDevIoCtlFile) DEFINE_HOOK_GLOBALS(NtFsCtlFile)
DEFINE_HOOK_GLOBALS(NtQueryInfoFile) DEFINE_HOOK_GLOBALS(NtSetInfoFile)
DEFINE_HOOK_GLOBALS(NtOpenKey) DEFINE_HOOK_GLOBALS(NtCreateKey)
DEFINE_HOOK_GLOBALS(NtQueryValueKey) DEFINE_HOOK_GLOBALS(NtSetValueKey)
DEFINE_HOOK_GLOBALS(NtDeleteValueKey) DEFINE_HOOK_GLOBALS(NtDeleteKey)
DEFINE_HOOK_GLOBALS(NtUnloadDrv) DEFINE_HOOK_GLOBALS(NtCreateEvent)
DEFINE_HOOK_GLOBALS(NtOpenEvent) DEFINE_HOOK_GLOBALS(NtSetEvent)
DEFINE_HOOK_GLOBALS(NtOpenDirObj)

typedef NTSTATUS (*NtOpenFile_t)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK, ULONG, ULONG);
typedef NTSTATUS (*NtCreateFile_t)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK,
                                    PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
typedef NTSTATUS (*NtReadWriteFile_t)(HANDLE, HANDLE, PVOID, PVOID, PIO_STATUS_BLOCK, PVOID, ULONG, PLARGE_INTEGER);
typedef NTSTATUS (*NtDevIoCtlFile_t)(HANDLE, HANDLE, PVOID, PVOID, PIO_STATUS_BLOCK, ULONG, PVOID, ULONG, PVOID, ULONG);
typedef NTSTATUS (*NtQuerySetInfoFile_t)(HANDLE, PIO_STATUS_BLOCK, PVOID, ULONG, ULONG);
typedef NTSTATUS (*NtOpenKey_t2)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES);
typedef NTSTATUS (*NtCreateKey_t2)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, ULONG, PUNICODE_STRING, ULONG, PULONG);
typedef NTSTATUS (*NtQueryValueKey_t2)(HANDLE, PUNICODE_STRING, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (*NtSetValueKey_t2)(HANDLE, PUNICODE_STRING, ULONG, ULONG, PVOID, ULONG);
typedef NTSTATUS (*NtDeleteValueKey_t2)(HANDLE, PUNICODE_STRING);
typedef NTSTATUS (*NtDeleteKey_t2)(HANDLE);
typedef NTSTATUS (*NtUnloadDriver_t2)(PUNICODE_STRING);
typedef NTSTATUS (*NtCreateEvent_t2)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, EVENT_TYPE, BOOLEAN);
typedef NTSTATUS (*NtSetEvent_t2)(HANDLE, PULONG);

// Generic driver-origin event fill: up to 8 positional params, an optional
// UNICODE object name into DataPayload, and an optional buffer preview into
// WrittenData. Params land in the contiguous Param1..8 block.
static VOID DaLogDriverSyscall(ULONG ssn, NTSTATUS status,
                               PCUNICODE_STRING objName,
                               const ULONG64* p, ULONG np,
                               const VOID* preview, ULONG previewLen)
{
    PSYSCALL_LOG_ENTRY e = DaClaim();
    if (!e) return;
    DaStampShortName(e);
    if (p) {
        for (ULONG i = 0; i < np && i < 8; i++) (&e->Param1)[i] = p[i];
    }
    if (objName && objName->Buffer) CopyStringSafe(e->DataPayload, objName);
    if (preview && previewLen) {
        ULONG n = previewLen;
        if (n > MAX_WRITTEN_DATA) n = MAX_WRITTEN_DATA;
        __try {
            RtlCopyMemory(e->WrittenData, preview, n);
            e->WrittenDataLen = (USHORT)n;
        } __except (EXCEPTION_EXECUTE_HANDLER) { e->WrittenDataLen = 0; }
    }
    DaCommit(e, ssn | SSN_FLAG_DRIVER_ORIGIN, status);
}

// Gate for the user-mode (tracked-PID) class: capture must be enabled and the
// caller tracked before the heavier LOG_EVENT path runs.
static BOOLEAN DaUserCallerLogged(VOID)
{
    PSYSCALL_LOG_BUFFER lb = (PSYSCALL_LOG_BUFFER)g_RingBuffer;
    if (!lb || !lb->CaptureEnabled) return FALSE;
    return IsTrackedPid((ULONG)(ULONG_PTR)PsGetCurrentProcessId());
}

// ---- Files ----
static NTSTATUS HookedNtOpenFile(PHANDLE FileHandle, ACCESS_MASK DesiredAccess,
    POBJECT_ATTRIBUTES ObjectAttributes, PIO_STATUS_BLOCK IoStatusBlock,
    ULONG ShareAccess, ULONG OpenOptions)
{
    NTSTATUS status = ((NtOpenFile_t)g_OrigAddr_NtOpenFile)(FileHandle, DesiredAccess,
        ObjectAttributes, IoStatusBlock, ShareAccess, OpenOptions);
    if (DaStackHasTargetFrame()) {
        ULONG64 p[3] = { (ULONG64)DesiredAccess, (ULONG64)ShareAccess, (ULONG64)OpenOptions };
        DaLogDriverSyscall(g_SSN_NtOpenFile, status,
            ObjectAttributes ? ObjectAttributes->ObjectName : NULL, p, 3, NULL, 0);
        return status;
    }
    if (!DaUserCallerLogged()) return status;
    LOG_EVENT_START
    logBuf->Entries[index].Param1 = (ULONG64)DesiredAccess;
    logBuf->Entries[index].Param2 = (ULONG64)ShareAccess;
    logBuf->Entries[index].Param3 = (ULONG64)OpenOptions;
    if (NT_SUCCESS(status) && FileHandle) {
        __try { logBuf->Entries[index].Returns.TargetHandle = (ULONG64)*FileHandle; }
        __except (EXCEPTION_EXECUTE_HANDLER) {}
    }
    if (ObjectAttributes && ObjectAttributes->ObjectName)
        CopyStringSafe(logBuf->Entries[index].DataPayload, ObjectAttributes->ObjectName);
    LOG_EVENT_END(g_SSN_NtOpenFile)
    return status;
}

static NTSTATUS HookedNtCreateFile(PHANDLE FileHandle, ACCESS_MASK DesiredAccess,
    POBJECT_ATTRIBUTES ObjectAttributes, PIO_STATUS_BLOCK IoStatusBlock,
    PLARGE_INTEGER AllocationSize, ULONG FileAttributes, ULONG ShareAccess,
    ULONG CreateDisposition, ULONG CreateOptions, PVOID EaBuffer, ULONG EaLength)
{
    NTSTATUS status = ((NtCreateFile_t)g_OrigAddr_NtCreateFile)(FileHandle, DesiredAccess,
        ObjectAttributes, IoStatusBlock, AllocationSize, FileAttributes, ShareAccess,
        CreateDisposition, CreateOptions, EaBuffer, EaLength);
    if (DaStackHasTargetFrame()) {
        ULONG64 p[7] = { (ULONG64)DesiredAccess, (ULONG64)CreateOptions,
                         (ULONG64)CreateDisposition, (ULONG64)FileAttributes,
                         (ULONG64)ShareAccess, 0, (ULONG64)EaLength };
        DaLogDriverSyscall(g_SSN_NtCreateFile, status,
            ObjectAttributes ? ObjectAttributes->ObjectName : NULL, p, 7, NULL, 0);
        return status;
    }
    if (!DaUserCallerLogged()) return status;
    LOG_EVENT_START
    logBuf->Entries[index].Param1 = (ULONG64)DesiredAccess;
    logBuf->Entries[index].Param2 = (ULONG64)CreateOptions;
    logBuf->Entries[index].Param3 = (ULONG64)CreateDisposition;
    logBuf->Entries[index].Param4 = (ULONG64)FileAttributes;
    logBuf->Entries[index].Param5 = (ULONG64)ShareAccess;
    logBuf->Entries[index].Param7 = (ULONG64)EaLength;
    if (NT_SUCCESS(status) && FileHandle) {
        __try { logBuf->Entries[index].Returns.TargetHandle = (ULONG64)*FileHandle; }
        __except (EXCEPTION_EXECUTE_HANDLER) {}
    }
    if (ObjectAttributes && ObjectAttributes->ObjectName)
        CopyStringSafe(logBuf->Entries[index].DataPayload, ObjectAttributes->ObjectName);
    LOG_EVENT_END(g_SSN_NtCreateFile)
    return status;
}

static NTSTATUS HookedNtReadFile(HANDLE FileHandle, HANDLE Event, PVOID ApcRoutine,
    PVOID ApcContext, PIO_STATUS_BLOCK IoStatusBlock, PVOID Buffer, ULONG Length,
    PLARGE_INTEGER ByteOffset)
{
    NTSTATUS status = ((NtReadWriteFile_t)g_OrigAddr_NtReadFile)(FileHandle, Event,
        ApcRoutine, ApcContext, IoStatusBlock, Buffer, Length, ByteOffset);
    if (DaStackHasTargetFrame()) {
        ULONG64 bo = 0;
        if (ByteOffset) { __try { bo = (ULONG64)ByteOffset->QuadPart; } __except (EXCEPTION_EXECUTE_HANDLER) {} }
        ULONG64 p[2] = { (ULONG64)Length, bo };
        // Preview the destination buffer AFTER the read: on success it holds
        // the data the driver just read.
        const VOID* pv = NT_SUCCESS(status) ? Buffer : NULL;
        DaLogDriverSyscall(g_SSN_NtReadFile, status, NULL, p, 2, pv, Length);
        return status;
    }
    if (!DaUserCallerLogged()) return status;
    LOG_EVENT_START
    logBuf->Entries[index].Param1 = (ULONG64)Length;
    {
        ULONG64 bo = 0;
        if (ByteOffset) { __try { bo = (ULONG64)ByteOffset->QuadPart; } __except (EXCEPTION_EXECUTE_HANDLER) {} }
        logBuf->Entries[index].Param2 = bo;
    }
    StampHandleName(FileHandle, logBuf->Entries[index].DataPayload);
    if (NT_SUCCESS(status) && IoStatusBlock) {
        __try { logBuf->Entries[index].Returns.ReturnLength = (ULONG64)IoStatusBlock->Information; }
        __except (EXCEPTION_EXECUTE_HANDLER) {}
    }
    LOG_EVENT_END(g_SSN_NtReadFile)
    return status;
}

static NTSTATUS HookedNtWriteFile(HANDLE FileHandle, HANDLE Event, PVOID ApcRoutine,
    PVOID ApcContext, PIO_STATUS_BLOCK IoStatusBlock, PVOID Buffer, ULONG Length,
    PLARGE_INTEGER ByteOffset)
{
    NTSTATUS status = ((NtReadWriteFile_t)g_OrigAddr_NtWriteFile)(FileHandle, Event,
        ApcRoutine, ApcContext, IoStatusBlock, Buffer, Length, ByteOffset);
    if (DaStackHasTargetFrame()) {
        ULONG64 bo = 0;
        if (ByteOffset) { __try { bo = (ULONG64)ByteOffset->QuadPart; } __except (EXCEPTION_EXECUTE_HANDLER) {} }
        ULONG64 p[2] = { (ULONG64)Length, bo };
        DaLogDriverSyscall(g_SSN_NtWriteFile, status, NULL, p, 2, Buffer, Length);
        return status;
    }
    if (!DaUserCallerLogged()) return status;
    LOG_EVENT_START
    logBuf->Entries[index].Param1 = (ULONG64)Length;
    {
        ULONG64 bo = 0;
        if (ByteOffset) { __try { bo = (ULONG64)ByteOffset->QuadPart; } __except (EXCEPTION_EXECUTE_HANDLER) {} }
        logBuf->Entries[index].Param2 = bo;
    }
    StampHandleName(FileHandle, logBuf->Entries[index].DataPayload);
    if (NT_SUCCESS(status) && IoStatusBlock) {
        __try { logBuf->Entries[index].Returns.ReturnLength = (ULONG64)IoStatusBlock->Information; }
        __except (EXCEPTION_EXECUTE_HANDLER) {}
    }
    LOG_EVENT_END(g_SSN_NtWriteFile)
    return status;
}

// ---- Device / FS control (the driver-as-CLIENT direction — complements the
// dispatch-table capture of the driver-as-SERVER direction) ----
static NTSTATUS HookedNtDevIoCtlFile(HANDLE FileHandle, HANDLE Event,
    PVOID ApcRoutine, PVOID ApcContext, PIO_STATUS_BLOCK IoStatusBlock,
    ULONG IoControlCode, PVOID InputBuffer, ULONG InputBufferLength,
    PVOID OutputBuffer, ULONG OutputBufferLength)
{
    NTSTATUS status = ((NtDevIoCtlFile_t)g_OrigAddr_NtDevIoCtlFile)(FileHandle, Event,
        ApcRoutine, ApcContext, IoStatusBlock, IoControlCode, InputBuffer,
        InputBufferLength, OutputBuffer, OutputBufferLength);
    if (DaStackHasTargetFrame()) {
        ULONG64 p[3] = { (ULONG64)IoControlCode, (ULONG64)InputBufferLength,
                         (ULONG64)OutputBufferLength };
        DaLogDriverSyscall(g_SSN_NtDevIoCtlFile, status, NULL, p, 3,
                           InputBuffer, InputBufferLength);
        return status;
    }
    if (!DaUserCallerLogged()) return status;
    LOG_EVENT_START
    logBuf->Entries[index].Param1 = (ULONG64)IoControlCode;
    logBuf->Entries[index].Param2 = (ULONG64)InputBufferLength;
    logBuf->Entries[index].Param3 = (ULONG64)OutputBufferLength;
    StampHandleName(FileHandle, logBuf->Entries[index].DataPayload);
    if (InputBuffer && InputBufferLength) {
        ULONG n = InputBufferLength;
        if (n > MAX_WRITTEN_DATA) n = MAX_WRITTEN_DATA;
        __try {
            RtlCopyMemory(logBuf->Entries[index].WrittenData, InputBuffer, n);
            logBuf->Entries[index].WrittenDataLen = (USHORT)n;
        } __except (EXCEPTION_EXECUTE_HANDLER) {}
    }
    LOG_EVENT_END(g_SSN_NtDevIoCtlFile)
    return status;
}

static NTSTATUS HookedNtFsCtlFile(HANDLE FileHandle, HANDLE Event,
    PVOID ApcRoutine, PVOID ApcContext, PIO_STATUS_BLOCK IoStatusBlock,
    ULONG IoControlCode, PVOID InputBuffer, ULONG InputBufferLength,
    PVOID OutputBuffer, ULONG OutputBufferLength)
{
    NTSTATUS status = ((NtDevIoCtlFile_t)g_OrigAddr_NtFsCtlFile)(FileHandle, Event,
        ApcRoutine, ApcContext, IoStatusBlock, IoControlCode, InputBuffer,
        InputBufferLength, OutputBuffer, OutputBufferLength);
    if (DaStackHasTargetFrame()) {
        ULONG64 p[3] = { (ULONG64)IoControlCode, (ULONG64)InputBufferLength,
                         (ULONG64)OutputBufferLength };
        DaLogDriverSyscall(g_SSN_NtFsCtlFile, status, NULL, p, 3,
                           InputBuffer, InputBufferLength);
        return status;
    }
    if (!DaUserCallerLogged()) return status;
    LOG_EVENT_START
    logBuf->Entries[index].Param1 = (ULONG64)IoControlCode;
    logBuf->Entries[index].Param2 = (ULONG64)InputBufferLength;
    logBuf->Entries[index].Param3 = (ULONG64)OutputBufferLength;
    StampHandleName(FileHandle, logBuf->Entries[index].DataPayload);
    LOG_EVENT_END(g_SSN_NtFsCtlFile)
    return status;
}

// ---- File information ----
static NTSTATUS HookedNtQueryInfoFile(HANDLE FileHandle, PIO_STATUS_BLOCK IoStatusBlock,
    PVOID FileInformation, ULONG Length, ULONG FileInformationClass)
{
    NTSTATUS status = ((NtQuerySetInfoFile_t)g_OrigAddr_NtQueryInfoFile)(FileHandle,
        IoStatusBlock, FileInformation, Length, FileInformationClass);
    if (DaStackHasTargetFrame()) {
        ULONG64 p[2] = { (ULONG64)FileInformationClass, (ULONG64)Length };
        DaLogDriverSyscall(g_SSN_NtQueryInfoFile, status, NULL, p, 2, NULL, 0);
        return status;
    }
    if (!DaUserCallerLogged()) return status;
    LOG_EVENT_START
    logBuf->Entries[index].Param1 = (ULONG64)FileInformationClass;
    logBuf->Entries[index].Param2 = (ULONG64)Length;
    StampHandleName(FileHandle, logBuf->Entries[index].DataPayload);
    LOG_EVENT_END(g_SSN_NtQueryInfoFile)
    return status;
}

static NTSTATUS HookedNtSetInfoFile(HANDLE FileHandle, PIO_STATUS_BLOCK IoStatusBlock,
    PVOID FileInformation, ULONG Length, ULONG FileInformationClass)
{
    NTSTATUS status = ((NtQuerySetInfoFile_t)g_OrigAddr_NtSetInfoFile)(FileHandle,
        IoStatusBlock, FileInformation, Length, FileInformationClass);
    if (DaStackHasTargetFrame()) {
        ULONG64 p[2] = { (ULONG64)FileInformationClass, (ULONG64)Length };
        DaLogDriverSyscall(g_SSN_NtSetInfoFile, status, NULL, p, 2,
                           FileInformation, Length);
        return status;
    }
    if (!DaUserCallerLogged()) return status;
    LOG_EVENT_START
    logBuf->Entries[index].Param1 = (ULONG64)FileInformationClass;
    logBuf->Entries[index].Param2 = (ULONG64)Length;
    StampHandleName(FileHandle, logBuf->Entries[index].DataPayload);
    LOG_EVENT_END(g_SSN_NtSetInfoFile)
    return status;
}

// ---- Registry ----
static NTSTATUS HookedNtOpenKey(PHANDLE KeyHandle, ACCESS_MASK DesiredAccess,
    POBJECT_ATTRIBUTES ObjectAttributes)
{
    NTSTATUS status = ((NtOpenKey_t2)g_OrigAddr_NtOpenKey)(KeyHandle, DesiredAccess,
                                                          ObjectAttributes);
    if (DaStackHasTargetFrame()) {
        ULONG64 p[1] = { (ULONG64)DesiredAccess };
        DaLogDriverSyscall(g_SSN_NtOpenKey, status,
            ObjectAttributes ? ObjectAttributes->ObjectName : NULL, p, 1, NULL, 0);
        return status;
    }
    if (!DaUserCallerLogged()) return status;
    LOG_EVENT_START
    logBuf->Entries[index].Param1 = (ULONG64)DesiredAccess;
    if (NT_SUCCESS(status) && KeyHandle) {
        __try { logBuf->Entries[index].Returns.TargetHandle = (ULONG64)*KeyHandle; }
        __except (EXCEPTION_EXECUTE_HANDLER) {}
    }
    if (ObjectAttributes && ObjectAttributes->ObjectName)
        CopyStringSafe(logBuf->Entries[index].DataPayload, ObjectAttributes->ObjectName);
    LOG_EVENT_END(g_SSN_NtOpenKey)
    return status;
}

static NTSTATUS HookedNtCreateKey(PHANDLE KeyHandle, ACCESS_MASK DesiredAccess,
    POBJECT_ATTRIBUTES ObjectAttributes, ULONG TitleIndex, PUNICODE_STRING Class,
    ULONG CreateOptions, PULONG Disposition)
{
    NTSTATUS status = ((NtCreateKey_t2)g_OrigAddr_NtCreateKey)(KeyHandle, DesiredAccess,
        ObjectAttributes, TitleIndex, Class, CreateOptions, Disposition);
    if (DaStackHasTargetFrame()) {
        ULONG64 p[2] = { (ULONG64)DesiredAccess, (ULONG64)CreateOptions };
        ULONG disp = 0;
        if (Disposition) { __try { disp = *Disposition; } __except (EXCEPTION_EXECUTE_HANDLER) {} }
        ULONG64 p2[3] = { p[0], p[1], (ULONG64)disp };
        DaLogDriverSyscall(g_SSN_NtCreateKey, status,
            ObjectAttributes ? ObjectAttributes->ObjectName : NULL, p2, 3, NULL, 0);
        return status;
    }
    if (!DaUserCallerLogged()) return status;
    LOG_EVENT_START
    logBuf->Entries[index].Param1 = (ULONG64)DesiredAccess;
    logBuf->Entries[index].Param2 = (ULONG64)CreateOptions;
    if (NT_SUCCESS(status) && Disposition) {
        __try { logBuf->Entries[index].Param3 = (ULONG64)*Disposition; }
        __except (EXCEPTION_EXECUTE_HANDLER) {}
    }
    if (NT_SUCCESS(status) && KeyHandle) {
        __try { logBuf->Entries[index].Returns.TargetHandle = (ULONG64)*KeyHandle; }
        __except (EXCEPTION_EXECUTE_HANDLER) {}
    }
    if (ObjectAttributes && ObjectAttributes->ObjectName)
        CopyStringSafe(logBuf->Entries[index].DataPayload, ObjectAttributes->ObjectName);
    LOG_EVENT_END(g_SSN_NtCreateKey)
    return status;
}

static NTSTATUS HookedNtQueryValueKey(HANDLE KeyHandle, PUNICODE_STRING ValueName,
    ULONG KeyValueInformationClass, PVOID KeyValueInformation, ULONG Length,
    PULONG ResultLength)
{
    NTSTATUS status = ((NtQueryValueKey_t2)g_OrigAddr_NtQueryValueKey)(KeyHandle,
        ValueName, KeyValueInformationClass, KeyValueInformation, Length, ResultLength);
    if (DaStackHasTargetFrame()) {
        ULONG64 p[2] = { (ULONG64)KeyValueInformationClass, (ULONG64)Length };
        DaLogDriverSyscall(g_SSN_NtQueryValueKey, status, ValueName, p, 2, NULL, 0);
        return status;
    }
    if (!DaUserCallerLogged()) return status;
    LOG_EVENT_START
    logBuf->Entries[index].Param1 = (ULONG64)KeyValueInformationClass;
    logBuf->Entries[index].Param2 = (ULONG64)Length;
    StampHandleName(KeyHandle, logBuf->Entries[index].DataPayload);
    if (NT_SUCCESS(status) && ResultLength) {
        __try { logBuf->Entries[index].Returns.ReturnLength = (ULONG64)*ResultLength; }
        __except (EXCEPTION_EXECUTE_HANDLER) {}
    }
    LOG_EVENT_END(g_SSN_NtQueryValueKey)
    return status;
}

static NTSTATUS HookedNtSetValueKey(HANDLE KeyHandle, PUNICODE_STRING ValueName,
    ULONG TitleIndex, ULONG Type, PVOID Data, ULONG DataSize)
{
    NTSTATUS status = ((NtSetValueKey_t2)g_OrigAddr_NtSetValueKey)(KeyHandle,
        ValueName, TitleIndex, Type, Data, DataSize);
    if (DaStackHasTargetFrame()) {
        ULONG64 p[2] = { (ULONG64)Type, (ULONG64)DataSize };
        DaLogDriverSyscall(g_SSN_NtSetValueKey, status, ValueName, p, 2, Data, DataSize);
        return status;
    }
    if (!DaUserCallerLogged()) return status;
    LOG_EVENT_START
    logBuf->Entries[index].Param1 = (ULONG64)Type;
    logBuf->Entries[index].Param2 = (ULONG64)DataSize;
    StampHandleName(KeyHandle, logBuf->Entries[index].DataPayload);
    LOG_EVENT_END(g_SSN_NtSetValueKey)
    return status;
}

static NTSTATUS HookedNtDeleteValueKey(HANDLE KeyHandle, PUNICODE_STRING ValueName)
{
    NTSTATUS status = ((NtDeleteValueKey_t2)g_OrigAddr_NtDeleteValueKey)(KeyHandle, ValueName);
    if (DaStackHasTargetFrame()) {
        DaLogDriverSyscall(g_SSN_NtDeleteValueKey, status, ValueName, NULL, 0, NULL, 0);
        return status;
    }
    if (!DaUserCallerLogged()) return status;
    LOG_EVENT_START
    logBuf->Entries[index].Param1 = (ULONG64)(ULONG_PTR)KeyHandle;
    StampHandleName(KeyHandle, logBuf->Entries[index].DataPayload);
    LOG_EVENT_END(g_SSN_NtDeleteValueKey)
    return status;
}

static NTSTATUS HookedNtDeleteKey(HANDLE KeyHandle)
{
    NTSTATUS status = ((NtDeleteKey_t2)g_OrigAddr_NtDeleteKey)(KeyHandle);
    if (DaStackHasTargetFrame()) {
        DaLogDriverSyscall(g_SSN_NtDeleteKey, status, NULL, NULL, 0, NULL, 0);
        return status;
    }
    if (!DaUserCallerLogged()) return status;
    LOG_EVENT_START
    logBuf->Entries[index].Param1 = (ULONG64)(ULONG_PTR)KeyHandle;
    StampHandleName(KeyHandle, logBuf->Entries[index].DataPayload);
    LOG_EVENT_END(g_SSN_NtDeleteKey)
    return status;
}

// ---- Driver unload (special: proactively detach BEFORE the image can go
// away, so no IRP in flight through our dispatch wrapper references a driver
// whose code is about to be unmapped) ----
static NTSTATUS HookedNtUnloadDrv(PUNICODE_STRING DriverServiceName)
{
    DRIVER_AUDIT_TARGET* t = (DRIVER_AUDIT_TARGET*)g_AuditSnapshot;
    if (t && DriverServiceName && DriverServiceName->Buffer) {
        // Trailing service-name component vs. target FullName / ShortName.
        ULONG len = DriverServiceName->Length / sizeof(WCHAR);
        ULONG start = len;
        while (start > 0 && DriverServiceName->Buffer[start - 1] != L'\\') start--;
        CHAR svc[MAX_DRIVER_NAME];
        ULONG n = len - start;
        if (n > 0 && n < MAX_DRIVER_NAME) {
            for (ULONG i = 0; i < n; i++) {
                WCHAR w = DriverServiceName->Buffer[start + i];
                svc[i] = (w >= 256) ? '?' : (CHAR)w;
            }
            svc[n] = 0;
            if (DaStrEqualsCI((const UCHAR*)svc, t->FullName) || DaStrEqualsCI((const UCHAR*)svc, t->ShortName)) {
                DaDetach(TRUE);   // emits 0xD06, restores dispatch, drops snapshot
            }
        }
    }

    NTSTATUS status = ((NtUnloadDriver_t2)g_OrigAddr_NtUnloadDrv)(DriverServiceName);
    if (DaStackHasTargetFrame()) {
        DaLogDriverSyscall(g_SSN_NtUnloadDrv, status, DriverServiceName, NULL, 0, NULL, 0);
        return status;
    }
    if (!DaUserCallerLogged()) return status;
    LOG_EVENT_START
    CopyStringSafe(logBuf->Entries[index].DataPayload, DriverServiceName);
    LOG_EVENT_END(g_SSN_NtUnloadDrv)
    return status;
}

// ---- Events (driver C2/synchronization primitives) ----
static NTSTATUS HookedNtCreateEvent(PHANDLE EventHandle, ACCESS_MASK DesiredAccess,
    POBJECT_ATTRIBUTES ObjectAttributes, EVENT_TYPE EventType, BOOLEAN InitialState)
{
    NTSTATUS status = ((NtCreateEvent_t2)g_OrigAddr_NtCreateEvent)(EventHandle,
        DesiredAccess, ObjectAttributes, EventType, InitialState);
    if (DaStackHasTargetFrame()) {
        ULONG64 p[2] = { (ULONG64)EventType, (ULONG64)(InitialState ? 1 : 0) };
        DaLogDriverSyscall(g_SSN_NtCreateEvent, status,
            ObjectAttributes ? ObjectAttributes->ObjectName : NULL, p, 2, NULL, 0);
        return status;
    }
    if (!DaUserCallerLogged()) return status;
    LOG_EVENT_START
    logBuf->Entries[index].Param1 = (ULONG64)EventType;
    logBuf->Entries[index].Param2 = (ULONG64)(InitialState ? 1 : 0);
    if (ObjectAttributes && ObjectAttributes->ObjectName)
        CopyStringSafe(logBuf->Entries[index].DataPayload, ObjectAttributes->ObjectName);
    LOG_EVENT_END(g_SSN_NtCreateEvent)
    return status;
}

static NTSTATUS HookedNtOpenEvent(PHANDLE EventHandle, ACCESS_MASK DesiredAccess,
    POBJECT_ATTRIBUTES ObjectAttributes)
{
    NTSTATUS status = ((NtOpenKey_t2)g_OrigAddr_NtOpenEvent)(EventHandle, DesiredAccess,
                                                             ObjectAttributes);
    if (DaStackHasTargetFrame()) {
        ULONG64 p[1] = { (ULONG64)DesiredAccess };
        DaLogDriverSyscall(g_SSN_NtOpenEvent, status,
            ObjectAttributes ? ObjectAttributes->ObjectName : NULL, p, 1, NULL, 0);
        return status;
    }
    if (!DaUserCallerLogged()) return status;
    LOG_EVENT_START
    logBuf->Entries[index].Param1 = (ULONG64)DesiredAccess;
    if (ObjectAttributes && ObjectAttributes->ObjectName)
        CopyStringSafe(logBuf->Entries[index].DataPayload, ObjectAttributes->ObjectName);
    LOG_EVENT_END(g_SSN_NtOpenEvent)
    return status;
}

static NTSTATUS HookedNtSetEvent(HANDLE EventHandle, PULONG PreviousState)
{
    NTSTATUS status = ((NtSetEvent_t2)g_OrigAddr_NtSetEvent)(EventHandle, PreviousState);
    if (DaStackHasTargetFrame()) {
        DaLogDriverSyscall(g_SSN_NtSetEvent, status, NULL, NULL, 0, NULL, 0);
        return status;
    }
    if (!DaUserCallerLogged()) return status;
    LOG_EVENT_START
    logBuf->Entries[index].Param1 = (ULONG64)(ULONG_PTR)EventHandle;
    StampHandleName(EventHandle, logBuf->Entries[index].DataPayload);
    LOG_EVENT_END(g_SSN_NtSetEvent)
    return status;
}

// ---- Object directories ----
static NTSTATUS HookedNtOpenDirObj(PHANDLE DirectoryHandle, ACCESS_MASK DesiredAccess,
    POBJECT_ATTRIBUTES ObjectAttributes)
{
    NTSTATUS status = ((ZwOpenDirectoryObject_t)g_OrigAddr_NtOpenDirObj)(
        DirectoryHandle, DesiredAccess, ObjectAttributes);
    if (DaStackHasTargetFrame()) {
        ULONG64 p[1] = { (ULONG64)DesiredAccess };
        DaLogDriverSyscall(g_SSN_NtOpenDirObj, status,
            ObjectAttributes ? ObjectAttributes->ObjectName : NULL, p, 1, NULL, 0);
        return status;
    }
    if (!DaUserCallerLogged()) return status;
    LOG_EVENT_START
    logBuf->Entries[index].Param1 = (ULONG64)DesiredAccess;
    if (ObjectAttributes && ObjectAttributes->ObjectName)
        CopyStringSafe(logBuf->Entries[index].DataPayload, ObjectAttributes->ObjectName);
    LOG_EVENT_END(g_SSN_NtOpenDirObj)
    return status;
}

// ---------------------------------------------------------------------------
// Phase 2: inline detours on curated ntoskrnl exports (SSN 0xD04).
//
// Reuses the same machinery as the SSDT engine: hde64 to steal >= 12 bytes
// (patch size), DisableWP/EnableWP for the text patch, and an absolute
// `mov rax, imm64; jmp rax` detour. Trampolines live in the RWE .ntramp
// section because .data is NX on x64.
//
// PatchGuard: accepted-by-design (the project already SSDT-patches); the list
// is deliberately small and can be compiled out entirely with
// -DNANGA_DISABLE_DRIVER_INLINE_HOOKS.
//
// Attribution here is return-address-only (DaCallerIsTargetDirect) — a deep
// scan would wrongly attribute ntoskrnl-internal calls made on the driver's
// behalf (e.g. ZwOpenKey internals calling ObReferenceObjectByHandle).
//
// Uninstall copies the first 12 bytes back before DriverUnload's existing
// KeIpiGenericCall barrier, so stragglers on other cores are drained by the
// same mechanism that covers the SSDT hooks.
// ---------------------------------------------------------------------------
#ifndef NANGA_DISABLE_DRIVER_INLINE_HOOKS

// Forward originals — each wrapper calls these (trampoline addresses,
// populated at install time).
static NTSTATUS (*Da_O_PsLookupProcessByProcessId)(HANDLE, PEPROCESS*);
static NTSTATUS (*Da_O_PsLookupThreadByThreadId)(HANDLE, PETHREAD*);
static VOID     (*Da_O_KeStackAttachProcess)(PEPROCESS, PKAPC_STATE);
static VOID     (*Da_O_KeUnstackDetachProcess)(PKAPC_STATE);
static NTSTATUS (*Da_O_MmCopyVirtualMemory)(PEPROCESS, PVOID, PEPROCESS, PVOID,
                                            SIZE_T, KPROCESSOR_MODE, PSIZE_T);
static PVOID    (*Da_O_MmAllocateContiguousMemory)(SIZE_T);
static PVOID    (*Da_O_MmMapIoSpace)(PHYSICAL_ADDRESS, SIZE_T, MEMORY_CACHING_TYPE);
static NTSTATUS (*Da_O_ObReferenceObjectByHandle)(HANDLE, ACCESS_MASK,
    POBJECT_TYPE, KPROCESSOR_MODE, PVOID*, POBJECT_HANDLE_INFORMATION*);
static NTSTATUS (*Da_O_ObReferenceObjectByName)(PUNICODE_STRING, ULONG,
    POBJECT_TYPE, ULONG, POBJECT_TYPE, KPROCESSOR_MODE, PVOID, PVOID*);
static PMDL     (*Da_O_IoAllocateMdl)(PVOID, ULONG, BOOLEAN, BOOLEAN, PIRP);

// API-call event: payload = "ApiName" (+"|object name"), P1..P8 = args,
// result (pointer return / out value) in Returns.BaseAddress.
static VOID DaLogApiEvent(const CHAR* apiName, NTSTATUS status, ULONG64 result,
                          const ULONG64* p, ULONG np, PCUNICODE_STRING nameArg)
{
    PSYSCALL_LOG_ENTRY e = DaClaim();
    if (!e) return;
    DaStampShortName(e);
    if (p) {
        for (ULONG i = 0; i < np && i < 8; i++) (&e->Param1)[i] = p[i];
    }
    if (apiName) CopyAsciiToPayload(e->DataPayload, (const UCHAR*)apiName);
    if (nameArg && nameArg->Buffer && nameArg->Length) {
        // Append "|name" after the API name.
        ULONG pos = 0;
        while (pos < MAX_PAYLOAD - 1 && e->DataPayload[pos]) pos++;
        if (pos < MAX_PAYLOAD - 2) {
            e->DataPayload[pos++] = '|';
            ULONG n = nameArg->Length / sizeof(WCHAR);
            if (n > MAX_PAYLOAD - 1 - pos) n = MAX_PAYLOAD - 1 - pos;
            for (ULONG i = 0; i < n; i++)
                e->DataPayload[pos + i] = (UCHAR)nameArg->Buffer[i];
        }
    }
    e->Returns.BaseAddress = result;
    DaCommit(e, SSN_DRIVER_API, status);
}

// ---- Wrappers. Signatures must match the originals exactly — the driver
// calls them with the native register contract and we forward verbatim. ----
static NTSTATUS Da_W_PsLookupProcessByProcessId(HANDLE ProcessId, PEPROCESS* Process)
{
    if (!DaCallerIsTargetDirect())
        return Da_O_PsLookupProcessByProcessId(ProcessId, Process);
    NTSTATUS st = Da_O_PsLookupProcessByProcessId(ProcessId, Process);
    ULONG64 p[2] = { (ULONG64)(ULONG_PTR)ProcessId,
                      (Process ? (ULONG64)(ULONG_PTR)*Process : 0) };
    DaLogApiEvent("PsLookupProcessByProcessId", st, 0, p, 2, NULL);
    return st;
}

static NTSTATUS Da_W_PsLookupThreadByThreadId(HANDLE ThreadId, PETHREAD* Thread)
{
    if (!DaCallerIsTargetDirect())
        return Da_O_PsLookupThreadByThreadId(ThreadId, Thread);
    NTSTATUS st = Da_O_PsLookupThreadByThreadId(ThreadId, Thread);
    ULONG64 p[2] = { (ULONG64)(ULONG_PTR)ThreadId,
                      (Thread ? (ULONG64)(ULONG_PTR)*Thread : 0) };
    DaLogApiEvent("PsLookupThreadByThreadId", st, 0, p, 2, NULL);
    return st;
}

static VOID Da_W_KeStackAttachProcess(PEPROCESS Process, PKAPC_STATE ApcState)
{
    if (!DaCallerIsTargetDirect()) {
        Da_O_KeStackAttachProcess(Process, ApcState);
        return;
    }
    Da_O_KeStackAttachProcess(Process, ApcState);
    ULONG64 p[1] = { (ULONG64)(ULONG_PTR)Process };
    DaLogApiEvent("KeStackAttachProcess", STATUS_SUCCESS, 0, p, 1, NULL);
}

static VOID Da_W_KeUnstackDetachProcess(PKAPC_STATE ApcState)
{
    if (!DaCallerIsTargetDirect()) {
        Da_O_KeUnstackDetachProcess(ApcState);
        return;
    }
    Da_O_KeUnstackDetachProcess(ApcState);
    DaLogApiEvent("KeUnstackDetachProcess", STATUS_SUCCESS, 0, NULL, 0, NULL);
}

static NTSTATUS Da_W_MmCopyVirtualMemory(PEPROCESS FromProcess, PVOID FromAddress,
    PEPROCESS ToProcess, PVOID ToAddress, SIZE_T BufferSize,
    KPROCESSOR_MODE PreviousMode, PSIZE_T BytesCopied)
{
    if (!DaCallerIsTargetDirect())
        return Da_O_MmCopyVirtualMemory(FromProcess, FromAddress, ToProcess,
                                        ToAddress, BufferSize, PreviousMode, BytesCopied);
    NTSTATUS st = Da_O_MmCopyVirtualMemory(FromProcess, FromAddress, ToProcess,
                                           ToAddress, BufferSize, PreviousMode, BytesCopied);
    ULONG64 p[7] = { (ULONG64)(ULONG_PTR)FromProcess, (ULONG64)(ULONG_PTR)FromAddress,
                     (ULONG64)(ULONG_PTR)ToProcess,   (ULONG64)(ULONG_PTR)ToAddress,
                     (ULONG64)BufferSize, (ULONG64)PreviousMode,
                     (BytesCopied ? (ULONG64)*BytesCopied : 0) };
    DaLogApiEvent("MmCopyVirtualMemory", st, 0, p, 7, NULL);
    return st;
}

static PVOID Da_W_MmAllocateContiguousMemory(SIZE_T NumberOfBytes)
{
    if (!DaCallerIsTargetDirect())
        return Da_O_MmAllocateContiguousMemory(NumberOfBytes);
    PVOID r = Da_O_MmAllocateContiguousMemory(NumberOfBytes);
    ULONG64 p[1] = { (ULONG64)NumberOfBytes };
    DaLogApiEvent("MmAllocateContiguousMemory", STATUS_SUCCESS,
                   (ULONG64)(ULONG_PTR)r, p, 1, NULL);
    return r;
}

static PVOID Da_W_MmMapIoSpace(PHYSICAL_ADDRESS PhysicalAddress, SIZE_T NumberOfBytes,
                               MEMORY_CACHING_TYPE CacheType)
{
    if (!DaCallerIsTargetDirect())
        return Da_O_MmMapIoSpace(PhysicalAddress, NumberOfBytes, CacheType);
    PVOID r = Da_O_MmMapIoSpace(PhysicalAddress, NumberOfBytes, CacheType);
    ULONG64 p[3] = { (ULONG64)PhysicalAddress.QuadPart, (ULONG64)NumberOfBytes,
                     (ULONG64)CacheType };
    DaLogApiEvent("MmMapIoSpace", STATUS_SUCCESS, (ULONG64)(ULONG_PTR)r, p, 3, NULL);
    return r;
}

static NTSTATUS Da_W_ObReferenceObjectByHandle(HANDLE Handle, ACCESS_MASK DesiredAccess,
    POBJECT_TYPE ObjectType, KPROCESSOR_MODE AccessMode, PVOID* Object,
    POBJECT_HANDLE_INFORMATION* HandleInformation)
{
    if (!DaCallerIsTargetDirect())
        return Da_O_ObReferenceObjectByHandle(Handle, DesiredAccess, ObjectType,
            AccessMode, Object, HandleInformation);
    NTSTATUS st = Da_O_ObReferenceObjectByHandle(Handle, DesiredAccess, ObjectType,
        AccessMode, Object, HandleInformation);
    ULONG64 p[4] = { (ULONG64)(ULONG_PTR)Handle, (ULONG64)DesiredAccess,
                     (ULONG64)AccessMode,
                     (Object ? (ULONG64)(ULONG_PTR)*Object : 0) };
    DaLogApiEvent("ObReferenceObjectByHandle", st, 0, p, 4, NULL);
    return st;
}

static NTSTATUS Da_W_ObReferenceObjectByName(PUNICODE_STRING ObjectName, ULONG Attributes,
    POBJECT_TYPE ObjectType, ULONG AccessMode, POBJECT_TYPE ParseContext,
    KPROCESSOR_MODE AccessMode2, PVOID ParseContext2, PVOID* Object)
{
    if (!DaCallerIsTargetDirect())
        return Da_O_ObReferenceObjectByName(ObjectName, Attributes, ObjectType,
            AccessMode, ParseContext, AccessMode2, ParseContext2, Object);
    NTSTATUS st = Da_O_ObReferenceObjectByName(ObjectName, Attributes, ObjectType,
        AccessMode, ParseContext, AccessMode2, ParseContext2, Object);
    DaLogApiEvent("ObReferenceObjectByName", st, 0, NULL, 0, ObjectName);
    return st;
}

static PMDL Da_W_IoAllocateMdl(PVOID VirtualAddress, ULONG Length,
    BOOLEAN SecondaryBuffer, BOOLEAN ChargeQuota, PIRP Irp)
{
    if (!DaCallerIsTargetDirect())
        return Da_O_IoAllocateMdl(VirtualAddress, Length, SecondaryBuffer,
                                  ChargeQuota, Irp);
    PMDL r = Da_O_IoAllocateMdl(VirtualAddress, Length, SecondaryBuffer,
                                ChargeQuota, Irp);
    ULONG64 p[5] = { (ULONG64)(ULONG_PTR)VirtualAddress, (ULONG64)Length,
                     (ULONG64)(SecondaryBuffer ? 1 : 0), (ULONG64)(ChargeQuota ? 1 : 0),
                     (ULONG64)(ULONG_PTR)Irp };
    DaLogApiEvent("IoAllocateMdl", STATUS_SUCCESS, (ULONG64)(ULONG_PTR)r, p, 5, NULL);
    return r;
}

// ---- Engine ----
typedef struct _DA_INLINE_SPEC {
    const CHAR* Name;
    PVOID       Wrapper;
    PVOID*      OriginalOut;   // receives the trampoline address
    PVOID       Target;        // resolved export address (engine-private)
    PVOID       Trampoline;
    UCHAR       OrigBytes[14];
    BOOLEAN     Active;
} DA_INLINE_SPEC;

static DA_INLINE_SPEC g_DaInlineSpecs[] = {
    { "PsLookupProcessByProcessId", Da_W_PsLookupProcessByProcessId, (PVOID*)&Da_O_PsLookupProcessByProcessId },
    { "PsLookupThreadByThreadId",   Da_W_PsLookupThreadByThreadId,   (PVOID*)&Da_O_PsLookupThreadByThreadId },
    { "KeStackAttachProcess",       Da_W_KeStackAttachProcess,       (PVOID*)&Da_O_KeStackAttachProcess },
    { "KeUnstackDetachProcess",     Da_W_KeUnstackDetachProcess,     (PVOID*)&Da_O_KeUnstackDetachProcess },
    { "MmCopyVirtualMemory",        Da_W_MmCopyVirtualMemory,        (PVOID*)&Da_O_MmCopyVirtualMemory },
    { "MmAllocateContiguousMemory", Da_W_MmAllocateContiguousMemory, (PVOID*)&Da_O_MmAllocateContiguousMemory },
    { "MmMapIoSpace",               Da_W_MmMapIoSpace,               (PVOID*)&Da_O_MmMapIoSpace },
    { "ObReferenceObjectByHandle", Da_W_ObReferenceObjectByHandle,  (PVOID*)&Da_O_ObReferenceObjectByHandle },
    { "ObReferenceObjectByName",    Da_W_ObReferenceObjectByName,    (PVOID*)&Da_O_ObReferenceObjectByName },
    { "IoAllocateMdl",              Da_W_IoAllocateMdl,              (PVOID*)&Da_O_IoAllocateMdl },
};
#define DA_INLINE_SPEC_COUNT (sizeof(g_DaInlineSpecs) / sizeof(g_DaInlineSpecs[0]))

// Patch: 48 B8 <imm64 wrapper>  FF E0   (mov rax, wrapper; jmp rax) = 12 bytes.
#define DA_PATCH_LEN 12

static BOOLEAN DaInstallOneInlineHook(DA_INLINE_SPEC* spec, PUCHAR tramp)
{
    PUCHAR tgt = (PUCHAR)spec->Target;
    if (!tgt) return FALSE;

    // Steal >= 12 bytes of instructions, aborting on anything we cannot
    // relocate verbatim: relative branches (E8/E9/rel32), RIP-relative
    // operands, or a decode error. Same discipline as the SSDT cave builder.
    hde64s hs;
    ULONG stolen = 0;
    __try {
        while (stolen < DA_PATCH_LEN) {
            ULONG len = hde64_disasm(tgt + stolen, &hs);
            if (hs.flags & F_ERROR) return FALSE;
            if (hs.flags & F_RELATIVE) return FALSE;
            if (tgt[stolen] == 0xE8 || tgt[stolen] == 0xE9 || tgt[stolen] == 0xEB) return FALSE;
            if ((hs.flags & F_MODRM) && hs.modrm_mod == 0 && hs.modrm_rm == 5) return FALSE;
            if (len == 0 || stolen + len > 14) return FALSE;
            stolen += len;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) { return FALSE; }

    // Trampoline: stolen bytes + FF 25 00000000 <abs64 back to tgt+stolen>.
    RtlCopyMemory(tramp, tgt, stolen);
    tramp[stolen]     = 0xFF; tramp[stolen + 1] = 0x25;
    *(ULONG*)(tramp + stolen + 2) = 0;
    *(PVOID*)(tramp + stolen + 6) = (PVOID)(tgt + stolen);

    RtlCopyMemory(spec->OrigBytes, tgt, 14);
    spec->Trampoline = tramp;

    UCHAR patch[14];
    RtlZeroMemory(patch, sizeof(patch));
    patch[0] = 0x48; patch[1] = 0xB8;                 // mov rax, imm64
    *(PVOID*)(patch + 2) = spec->Wrapper;
    patch[10] = 0xFF; patch[11] = 0xE0;               // jmp rax

    // Write order minimizes the torn-execution window: imm64 first (pure
    // data mid-instruction), then the mov opcode pair, then the jmp pair.
    KIRQL irql = DisableWP();
    __try {
        RtlCopyMemory(tgt + 2, patch + 2, 8);
        RtlCopyMemory(tgt + 0, patch, 2);
        RtlCopyMemory(tgt + 10, patch + 10, 2);
    } __except (EXCEPTION_EXECUTE_HANDLER) {}
    EnableWP(irql);

    *spec->OriginalOut = tramp;
    spec->Active = TRUE;
    DbgPrint("[SyscallLogger] inline hook installed: %s (stolen %lu)\n",
             spec->Name, stolen);
    return TRUE;
}

static VOID DaInstallInlineHooks(VOID)
{
    if (g_DaInlineInstalled) return;
    g_DaInlineInstalled = TRUE;

    // ntoskrnl is always module index 0 in the system module list.
    PVOID ntBase = NULL;
    PDA_SYS_MODULE_LIST mods = DaQueryModuleList();
    if (mods && mods->NumberOfModules > 0)
        ntBase = mods->Modules[0].ImageBase;
    DaFreeModuleList(mods);
    if (!ntBase) {
        DbgPrint("[SyscallLogger] inline hooks: ntoskrnl base not found\n");
        return;
    }

    PUCHAR tramp = g_DaTrampPool;
    ULONG installed = 0;
    for (ULONG i = 0; i < DA_INLINE_SPEC_COUNT; i++) {
        DA_INLINE_SPEC* spec = &g_DaInlineSpecs[i];
        spec->Target = FindExportInModule(ntBase, (const CHAR*)spec->Name);
        if (!spec->Target) continue;
        if (DaInstallOneInlineHook(spec, tramp)) {
            tramp += DA_TRAMP_BYTES;
            installed++;
        }
    }
    DbgPrint("[SyscallLogger] inline hooks: %lu/%lu installed\n",
             installed, (ULONG)DA_INLINE_SPEC_COUNT);
}

static VOID DaRestoreInlineHooks(VOID)
{
    for (ULONG i = 0; i < DA_INLINE_SPEC_COUNT; i++) {
        DA_INLINE_SPEC* spec = &g_DaInlineSpecs[i];
        if (!spec->Active || !spec->Target) continue;
        KIRQL irql = DisableWP();
        __try { RtlCopyMemory(spec->Target, spec->OrigBytes, DA_PATCH_LEN); }
        __except (EXCEPTION_EXECUTE_HANDLER) {}
        EnableWP(irql);
        spec->Active = FALSE;
    }
}

#else  // NANGA_DISABLE_DRIVER_INLINE_HOOKS
static VOID DaInstallInlineHooks(VOID) {}
static VOID DaRestoreInlineHooks(VOID) {}
#endif