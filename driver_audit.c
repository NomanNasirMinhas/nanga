// ============================================================================
// driver_audit.c — Behavioral monitoring of up to MAX_TRACKED_DRIVERS (8)
// loaded kernel drivers simultaneously.
//
// Unity-included from driver.c (just before HookedNtLoadDrv). Relies on
// helpers/macros defined above the include point in driver.c:
//   g_RingBuffer, g_DriverUnloading, g_UnloadEvent, g_OffKldrDllBase,
//   g_OffKldrSize, SafeWriteKernelMemory, SafeCopyFromUser, NangaClaimEntry,
//   NangaCommitEntry, NangaShouldLog, LOG_EVENT_*, DEFINE_HOOK_GLOBALS,
//   INSTALL_HOOK, IsTrackedPid, CopyAsciiToPayload, CopyStringSafe,
//   FindExportInModule, hde64, g_ActiveHookCalls.
// ============================================================================

#define DA_POLL_MS              1000
#define DA_MAX_RETRIES          10
#define DA_PENDING_MAX          8
#define DA_MAX_DEVICES          8
#define DA_DEVICE_NAME_MAX      64
#define DA_MAX_STACK_SCAN       160
#define DA_MODULE_LIST_CAP      (4 * 1024 * 1024)
#define DA_POOL_TAG             'aDgN'

static const UCHAR g_DaHookedMajors[7] = {
    IRP_MJ_CREATE, IRP_MJ_CLOSE, IRP_MJ_CLEANUP, IRP_MJ_READ,
    IRP_MJ_WRITE, IRP_MJ_DEVICE_CONTROL, IRP_MJ_INTERNAL_DEVICE_CONTROL
};
#define DA_HOOKED_MAJOR_COUNT 7

// ---------------------------------------------------------------------------
// Multi-target registry (up to MAX_TRACKED_DRIVERS concurrent audited drivers).
// Hot paths read g_AuditActiveMask (single volatile LONG) and scan only active
// slots with no locks needed (slots are nulled/zeroed only after dispatch
// restore + IPI/drain).
// ---------------------------------------------------------------------------
typedef struct _DRIVER_AUDIT_TARGET {
    volatile LONG   Active;      // 1 = populated & dispatch hooks installed
    EX_RUNDOWN_REF  Rundown;     // protects hot-path DriverAuditDispatch against teardown/eviction
    ULONG_PTR       ImageBase;
    ULONG           ImageSize;
    UCHAR           ShortName[MAX_IMAGE_NAME];
    UCHAR           FullName[MAX_DRIVER_NAME];
    PDRIVER_OBJECT  DriverObject;
    PDRIVER_DISPATCH SavedDispatch[DA_HOOKED_MAJOR_COUNT];
    UCHAR           DeviceNames[DA_MAX_DEVICES][DA_DEVICE_NAME_MAX];
    PDEVICE_OBJECT  DeviceObjects[DA_MAX_DEVICES];
    ULONG           DeviceCount;
} DRIVER_AUDIT_TARGET;

static DRIVER_AUDIT_TARGET g_AuditTargets[MAX_TRACKED_DRIVERS];
static volatile LONG       g_AuditActiveCount = 0;
static FAST_MUTEX          g_DaTargetsLock;

typedef struct _DA_PENDING {
    CHAR   Name[MAX_DRIVER_NAME];
    UCHAR  Kind;      // 0 = file basename, 1 = service registry key name
    UCHAR  Attempts;
    UCHAR  Active;
} DA_PENDING;
static DA_PENDING g_DaPending[DA_PENDING_MAX];
static FAST_MUTEX g_DaQueueLock;

// Async IRP completion tracking context (allocated from NonPagedPoolNx only
// when Irp->CurrentLocation > 1 and target driver is audited).
typedef struct _DA_IRP_CTX {
    ULONG     IoctlCode;
    ULONG     InLen;
    ULONG     OutLen;
    ULONG     ReqPid;
    UCHAR     ShortName[MAX_IMAGE_NAME];
    UCHAR     ReqImage[MAX_IMAGE_NAME];
    UCHAR     DeviceName[DA_DEVICE_NAME_MAX];
    PIO_COMPLETION_ROUTINE OrigCompletion;
    PVOID     OrigContext;
    UCHAR     OrigControl;
} DA_IRP_CTX, *PDA_IRP_CTX;

// Inline-hook (phase 2) trampoline pool.
#define DA_INLINE_MAX       16
#define DA_TRAMP_BYTES      32
#define DA_TRAMP_POOL_SIZE  (DA_INLINE_MAX * DA_TRAMP_BYTES)

#ifndef NANGA_DISABLE_DRIVER_INLINE_HOOKS
#pragma data_seg(".ntramp")
static UCHAR g_DaTrampPool[DA_TRAMP_POOL_SIZE] = { 0 };
#pragma data_seg()
static BOOLEAN g_DaInlineInstalled = FALSE;
#endif

static PVOID  g_DaWorkerThreadObj = NULL;
static BOOLEAN g_DaLoadImageRegistered = FALSE;

// ---------------------------------------------------------------------------
// Per-CPU mutex-free ring claim/commit (DISPATCH_LEVEL safe, rundown guarded).
// Every non-NULL return from DaClaim MUST be paired with DaCommit.
// ---------------------------------------------------------------------------
static PSYSCALL_LOG_ENTRY DaClaim(PULONG outSeq)
{
    PSYSCALL_LOG_BUFFER logBuf = NangaAcquireRing();
    if (!logBuf) return NULL;
    if (!logBuf->CaptureEnabled || !(logBuf->Policy.CategoryMask & NANGA_CAT_DRIVER)) {
        NangaReleaseRing();
        return NULL;
    }
    ULONG callerPid = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
    ULONG inj = logBuf->InjectorPid;
    if (inj && callerPid == inj) {
        NangaReleaseRing();
        return NULL;
    }

    UCHAR img[MAX_IMAGE_NAME] = { 0 };
    PCHAR pImg = PsGetProcessImageFileName(PsGetCurrentProcess());
    if (pImg && pImg[0]) {
        ULONG i = 0;
        while (i < MAX_IMAGE_NAME - 1 && pImg[i]) { img[i] = (UCHAR)pImg[i]; i++; }
    }

    PSYSCALL_LOG_ENTRY e = NangaClaimEntry(logBuf, callerPid, 0, img, outSeq);
    if (!e) NangaReleaseRing();
    return e;
}

static VOID DaStampTargetName(PSYSCALL_LOG_ENTRY e, const DRIVER_AUDIT_TARGET* t)
{
    if (!e || !t) return;
    RtlCopyMemory(e->ImageName, t->ShortName, MAX_IMAGE_NAME);
}

static VOID DaCommit(PSYSCALL_LOG_ENTRY e, ULONG ssn, NTSTATUS status, ULONG seq)
{
    if (!e) return;
    e->Returns.ResultStatus = (ULONG64)status;
    NangaCommitEntry(e, ssn, seq);
    NangaReleaseRing();
}

// ---------------------------------------------------------------------------
// Caller attribution across all active targets.
// ---------------------------------------------------------------------------
static __forceinline DRIVER_AUDIT_TARGET* DaFindTargetByAddr(ULONG_PTR addr)
{
    if (g_AuditActiveCount == 0 || addr < 0xFFFF800000000000ULL) return NULL;
    for (ULONG i = 0; i < MAX_TRACKED_DRIVERS; i++) {
        DRIVER_AUDIT_TARGET* t = &g_AuditTargets[i];
        if (t->Active && addr >= t->ImageBase && addr < t->ImageBase + t->ImageSize) {
            return t;
        }
    }
    return NULL;
}

// FIXED: uses _ReturnAddress() (actual caller RIP) rather than _AddressOfReturnAddress() (stack ptr).
static __forceinline DRIVER_AUDIT_TARGET* DaCallerIsTargetDirectAddr(PVOID retAddr)
{
    return DaFindTargetByAddr((ULONG_PTR)retAddr);
}

// FIXED: bounded by IoGetStackLimits() so stack scan never walks off the top of the kernel stack.
static DRIVER_AUDIT_TARGET* DaStackFindTargetFrame(VOID)
{
    if (g_AuditActiveCount == 0) return NULL;
    if (ExGetPreviousMode() != KernelMode) return NULL;
    if (KeGetCurrentIrql() > DISPATCH_LEVEL) return NULL;

    ULONG_PTR lowLimit = 0, highLimit = 0;
    IoGetStackLimits(&lowLimit, &highLimit);
    ULONG_PTR* sp = (ULONG_PTR*)_AddressOfReturnAddress();
    if ((ULONG_PTR)sp < lowLimit || (ULONG_PTR)sp >= highLimit) return NULL;

    ULONG_PTR maxSlots = (highLimit - (ULONG_PTR)sp) / sizeof(ULONG_PTR);
    if (maxSlots > DA_MAX_STACK_SCAN) maxSlots = DA_MAX_STACK_SCAN;

    for (ULONG_PTR i = 0; i < maxSlots; i++) {
        DRIVER_AUDIT_TARGET* t = DaFindTargetByAddr(sp[i]);
        if (t) return t;
    }
    return NULL;
}

static BOOLEAN DaStackHasTargetFrame(VOID)
{
    return DaStackFindTargetFrame() != NULL;
}

ULONG DaComputeOriginFlags(VOID)
{
    return DaStackHasTargetFrame() ? SSN_FLAG_DRIVER_ORIGIN : 0;
}

// ---------------------------------------------------------------------------
// System module list (ZwQuerySystemInformation class 11) via saved original.
// ---------------------------------------------------------------------------
typedef struct _DA_SYS_MODULE_INFORMATION {
    HANDLE Section;
    PVOID  MappedBase;
    PVOID  ImageBase;
    ULONG  ImageSize;
    ULONG  Flags;
    USHORT LoadOrderIndex;
    USHORT InitOrderIndex;
    USHORT LoadCount;
    USHORT OffsetToFileName;
    UCHAR  FullPathName[256];
} DA_SYS_MODULE_INFORMATION;

typedef struct _DA_SYS_MODULE_LIST {
    ULONG                     NumberOfModules;
    DA_SYS_MODULE_INFORMATION Modules[1];
} DA_SYS_MODULE_LIST, *PDA_SYS_MODULE_LIST;

static PDA_SYS_MODULE_LIST DaQueryModuleList(VOID)
{
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) return NULL;

    NtQuerySystemInformation_t qsys = (NtQuerySystemInformation_t)g_OrigAddr_NtQuerySys;
    if (!qsys) {
        UNICODE_STRING zn;
        RtlInitUnicodeString(&zn, L"ZwQuerySystemInformation");
        qsys = (NtQuerySystemInformation_t)MmGetSystemRoutineAddress(&zn);
    }
    if (!qsys) return NULL;

    ULONG size = 64 * 1024;
    for (ULONG attempt = 0; attempt < 5; attempt++) {
        PDA_SYS_MODULE_LIST list = (PDA_SYS_MODULE_LIST)ExAllocatePoolWithTag(
            NonPagedPoolNx, size, DA_POOL_TAG);
        if (!list) return NULL;

        ULONG needed = 0;
        NTSTATUS st = qsys(11, list, size, &needed);
        if (NT_SUCCESS(st)) return list;

        ExFreePoolWithTag(list, DA_POOL_TAG);
        if (st != STATUS_INFO_LENGTH_MISMATCH || needed == 0) return NULL;
        if (needed > DA_MODULE_LIST_CAP) return NULL;
        size = needed + 4096;
    }
    return NULL;
}

static VOID DaFreeModuleList(PDA_SYS_MODULE_LIST list)
{
    if (list) ExFreePoolWithTag(list, DA_POOL_TAG);
}

static BOOLEAN DaModuleMatches(const DA_SYS_MODULE_INFORMATION* mod, const CHAR* name)
{
    if (!mod || !name || !name[0]) return FALSE;
    if (mod->OffsetToFileName >= sizeof(mod->FullPathName)) return FALSE;
    const CHAR* base = (const CHAR*)mod->FullPathName + mod->OffsetToFileName;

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
// DRIVER_OBJECT discovery.
// ---------------------------------------------------------------------------
extern POBJECT_TYPE *IoDriverObjectType;

typedef NTSTATUS (*ZwOpenDirectoryObject_t)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES);
typedef NTSTATUS (*ZwQueryDirectoryObject_t)(HANDLE, PVOID, ULONG, BOOLEAN, BOOLEAN, PULONG, PULONG);
static ZwOpenDirectoryObject_t  g_DaZwOpenDirObj  = NULL;
static ZwQueryDirectoryObject_t g_DaZwQueryDirObj = NULL;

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

typedef struct _DA_OBJECT_DIRECTORY_INFORMATION {
    UNICODE_STRING Name;
    UNICODE_STRING TypeName;
} DA_OBJECT_DIRECTORY_INFORMATION;

NTKERNELAPI NTSTATUS ObReferenceObjectByName(
    PUNICODE_STRING ObjectName, ULONG Attributes, PACCESS_TOKEN PassedGrants,
    ACCESS_MASK DesiredAccess, POBJECT_TYPE ObjectType,
    KPROCESSOR_MODE AccessMode, PVOID ParseContext, PVOID* Object);

// FIXED: KLDR_DATA_TABLE_ENTRY on x64 has DllBase at +0x30 and SizeOfImage at +0x40
// (dynamic g_OffKldrDllBase / g_OffKldrSize populated by DriverEntry).
static PVOID DaKldrDllBase(PVOID driverSection, PULONG sizeOut)
{
    PVOID base = NULL;
    if (!driverSection) return NULL;
    PUCHAR p = (PUCHAR)driverSection;
    if (!SafeCopyKernel(&base, p + g_OffKldrDllBase, sizeof(base))) return NULL;
    if (sizeOut) {
        ULONG sz = 0;
        if (SafeCopyKernel(&sz, p + g_OffKldrSize, sizeof(sz))) *sizeOut = sz;
        else *sizeOut = 0;
    }
    return base;
}

// FIXED:
//  - Persistent `ULONG dirCtx = 0` across ZwQueryDirectoryObject iterations.
//  - Inserts L'\\' separator between "\Driver" / "\FileSystem" and entry Name.
//  - Allocates 4 KB buffer on pool instead of tiny 512 B stack buffer.
static PDRIVER_OBJECT DaFindDriverObjectByBase(ULONG_PTR imageBase)
{
    if (!imageBase || !g_DaZwOpenDirObj || !g_DaZwQueryDirObj) return NULL;

    UCHAR* buf = (UCHAR*)ExAllocatePoolWithTag(NonPagedPoolNx, 4096, DA_POOL_TAG);
    if (!buf) return NULL;

    static const WCHAR* kDirs[2] = { L"\\Driver", L"\\FileSystem" };
    PDRIVER_OBJECT found = NULL;

    for (ULONG d = 0; d < 2 && !found; d++) {
        UNICODE_STRING dirName;
        RtlInitUnicodeString(&dirName, kDirs[d]);
        OBJECT_ATTRIBUTES oa;
        InitializeObjectAttributes(&oa, &dirName,
            OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);

        HANDLE hDir = NULL;
        if (!NT_SUCCESS(g_DaZwOpenDirObj(&hDir, DIRECTORY_QUERY, &oa)))
            continue;

        ULONG dirCtx = 0;
        BOOLEAN firstCall = TRUE;
        for (;;) {
            ULONG retLen = 0;
            NTSTATUS st = g_DaZwQueryDirObj(hDir, buf, 4096, FALSE, firstCall,
                                            &dirCtx, &retLen);
            firstCall = FALSE;
            if ((!NT_SUCCESS(st) && st != STATUS_MORE_ENTRIES) || retLen == 0) break;

            DA_OBJECT_DIRECTORY_INFORMATION* info = (DA_OBJECT_DIRECTORY_INFORMATION*)buf;
            while (info->Name.Buffer && info->Name.Length > 0) {
                WCHAR full[128];
                ULONG dirChars = DaWcsLen(kDirs[d]);
                ULONG nameChars = info->Name.Length / sizeof(WCHAR);
                if (dirChars + 1 + nameChars < 127) {
                    RtlCopyMemory(full, kDirs[d], dirChars * sizeof(WCHAR));
                    full[dirChars] = L'\\';
                    RtlCopyMemory(full + dirChars + 1, info->Name.Buffer, info->Name.Length);
                    full[dirChars + 1 + nameChars] = 0;

                    UNICODE_STRING us;
                    us.Buffer        = full;
                    us.Length        = (USHORT)((dirChars + 1 + nameChars) * sizeof(WCHAR));
                    us.MaximumLength = sizeof(full);

                    PDRIVER_OBJECT drvObj = NULL;
                    NTSTATUS rs = ObReferenceObjectByName(&us, OBJ_CASE_INSENSITIVE,
                        NULL, 0, *IoDriverObjectType, KernelMode, NULL, (PVOID*)&drvObj);
                    if (NT_SUCCESS(rs) && drvObj) {
                        PVOID base = drvObj->DriverSection
                            ? DaKldrDllBase(drvObj->DriverSection, NULL) : NULL;
                        if (base == (PVOID)imageBase) {
                            found = drvObj; // keep reference
                            break;
                        }
                        ObDereferenceObject(drvObj);
                    }
                }
                info++;
            }
            if (found || st != STATUS_MORE_ENTRIES) break;
        }
        ZwClose(hDir);
    }

    ExFreePoolWithTag(buf, DA_POOL_TAG);
    return found;
}

// FIXED: Inserts L'\\' separator between "\Driver" / "\FileSystem" and serviceName.
static PDRIVER_OBJECT DaFindDriverObjectByServiceName(const CHAR* serviceName)
{
    if (!serviceName || !serviceName[0]) return NULL;
    static const WCHAR* kDirs[2] = { L"\\Driver", L"\\FileSystem" };
    for (ULONG d = 0; d < 2; d++) {
        WCHAR full[128];
        ULONG dirChars = DaWcsLen(kDirs[d]);
        ULONG nameLen = 0;
        while (serviceName[nameLen]) nameLen++;
        if (nameLen == 0 || dirChars + 1 + nameLen >= 127) continue;

        RtlCopyMemory(full, kDirs[d], dirChars * sizeof(WCHAR));
        full[dirChars] = L'\\';
        for (ULONG i = 0; i < nameLen; i++)
            full[dirChars + 1 + i] = (WCHAR)(UCHAR)serviceName[i];
        full[dirChars + 1 + nameLen] = 0;

        UNICODE_STRING us;
        us.Buffer        = full;
        us.Length        = (USHORT)((dirChars + 1 + nameLen) * sizeof(WCHAR));
        us.MaximumLength = sizeof(full);

        PDRIVER_OBJECT drvObj = NULL;
        NTSTATUS rs = ObReferenceObjectByName(&us, OBJ_CASE_INSENSITIVE,
            NULL, 0, *IoDriverObjectType, KernelMode, NULL, (PVOID*)&drvObj);
        if (NT_SUCCESS(rs) && drvObj) return drvObj;
    }
    return NULL;
}

// ---------------------------------------------------------------------------
// Device names (cached at PASSIVE_LEVEL via IoEnumerateDeviceObjectList).
// ---------------------------------------------------------------------------
static VOID DaCaptureDeviceNames(DRIVER_AUDIT_TARGET* t)
{
    t->DeviceCount = 0;
    if (!t->DriverObject || KeGetCurrentIrql() != PASSIVE_LEVEL) return;

    PDEVICE_OBJECT devList[DA_MAX_DEVICES];
    RtlZeroMemory(devList, sizeof(devList));
    ULONG actualCount = 0;
    NTSTATUS enumSt = IoEnumerateDeviceObjectList(t->DriverObject, devList, sizeof(devList), &actualCount);
    if (!NT_SUCCESS(enumSt) && enumSt != STATUS_BUFFER_TOO_SMALL) return;

    ULONG count = actualCount;
    if (count > DA_MAX_DEVICES) count = DA_MAX_DEVICES;

    PUCHAR buf = (PUCHAR)ExAllocatePoolWithTag(
        NonPagedPoolNx, sizeof(OBJECT_NAME_INFORMATION) + DA_DEVICE_NAME_MAX * sizeof(WCHAR), DA_POOL_TAG);

    for (ULONG idx = 0; idx < count; idx++) {
        PDEVICE_OBJECT dev = devList[idx];
        if (!dev) continue;
        UCHAR* dst = t->DeviceNames[t->DeviceCount];
        RtlZeroMemory(dst, DA_DEVICE_NAME_MAX);
        if (buf) {
            ULONG retLen = 0;
            NTSTATUS st = ObQueryNameString(dev, (POBJECT_NAME_INFORMATION)buf,
                sizeof(OBJECT_NAME_INFORMATION) + DA_DEVICE_NAME_MAX * sizeof(WCHAR), &retLen);
            if (NT_SUCCESS(st)) {
                OBJECT_NAME_INFORMATION* ni = (OBJECT_NAME_INFORMATION*)buf;
                if (ni->Name.Buffer && ni->Name.Length > 0) {
                    ULONG len = ni->Name.Length / sizeof(WCHAR);
                    if (len > DA_DEVICE_NAME_MAX - 1) len = DA_DEVICE_NAME_MAX - 1;
                    for (ULONG i = 0; i < len; i++) dst[i] = (UCHAR)ni->Name.Buffer[i];
                }
            }
        }
        if (!dst[0]) {
            const UCHAR* src = t->ShortName;
            for (ULONG i = 0; i < MAX_IMAGE_NAME - 1 && src[i]; i++) dst[i] = src[i];
        }
        t->DeviceObjects[t->DeviceCount] = dev;
        t->DeviceCount++;
        ObDereferenceObject(dev);
    }

    if (buf) ExFreePoolWithTag(buf, DA_POOL_TAG);
}

static VOID DaCopyDeviceName(const DRIVER_AUDIT_TARGET* t, PDEVICE_OBJECT dev, PUCHAR out)
{
    if (!t || !dev || !out) return;
    ULONG cnt = t->DeviceCount;
    if (cnt > DA_MAX_DEVICES) cnt = DA_MAX_DEVICES;
    for (ULONG i = 0; i < cnt; i++) {
        if (t->DeviceObjects[i] == dev) {
            RtlCopyMemory(out, t->DeviceNames[i], DA_DEVICE_NAME_MAX);
            return;
        }
    }
}

// ---------------------------------------------------------------------------
// Dispatch-table hooking & Async IOCTL completion routine.
// ---------------------------------------------------------------------------
static NTSTATUS DriverAuditDispatch(PDEVICE_OBJECT DeviceObject, PIRP Irp);
static VOID DaInstallInlineHooks(VOID);
static VOID DaRestoreInlineHooks(VOID);

static DRIVER_AUDIT_TARGET* DaAcquireTargetByDriverObject(PDRIVER_OBJECT drvObj)
{
    if (!drvObj || g_AuditActiveCount == 0) return NULL;
    for (ULONG i = 0; i < MAX_TRACKED_DRIVERS; i++) {
        DRIVER_AUDIT_TARGET* t = &g_AuditTargets[i];
        if (t->Active && t->DriverObject == drvObj) {
            if (ExAcquireRundownProtection(&t->Rundown)) {
                if (t->Active && t->DriverObject == drvObj) {
                    return t;
                }
                ExReleaseRundownProtection(&t->Rundown);
            }
        }
    }
    return NULL;
}

static VOID DaInstallDispatchHooks(DRIVER_AUDIT_TARGET* t)
{
    if (!t || !t->DriverObject) return;
    // Publish SavedDispatch, Active, and Rundown BEFORE writing DriverAuditDispatch
    // into MajorFunction[] so any concurrent IRP immediately sees a valid target slot.
    for (ULONG i = 0; i < DA_HOOKED_MAJOR_COUNT; i++) {
        ULONG major = g_DaHookedMajors[i];
        t->SavedDispatch[i] = t->DriverObject->MajorFunction[major];
    }
    ExInitializeRundownProtection(&t->Rundown);
    InterlockedExchange(&t->Active, 1);
    InterlockedIncrement(&g_AuditActiveCount);
    MemoryBarrier();

    for (ULONG i = 0; i < DA_HOOKED_MAJOR_COUNT; i++) {
        ULONG major = g_DaHookedMajors[i];
        PDRIVER_DISPATCH prev = (PDRIVER_DISPATCH)
            InterlockedExchangePointer((PVOID volatile*)&t->DriverObject->MajorFunction[major],
                                       (PVOID)DriverAuditDispatch);
        if (prev && prev != DriverAuditDispatch) {
            t->SavedDispatch[i] = prev;
        }
    }
}

static VOID DaRestoreDispatchHooks(DRIVER_AUDIT_TARGET* t)
{
    if (!t || !t->DriverObject) return;
    // Restore original MajorFunction[] entries FIRST so no new IRPs enter DriverAuditDispatch.
    for (ULONG i = 0; i < DA_HOOKED_MAJOR_COUNT; i++) {
        ULONG major = g_DaHookedMajors[i];
        InterlockedCompareExchangePointer(
            (PVOID volatile*)&t->DriverObject->MajorFunction[major],
            (PVOID)t->SavedDispatch[i], (PVOID)DriverAuditDispatch);
    }
    MemoryBarrier();
    // Wait for every in-flight DriverAuditDispatch holding this slot to finish before clearing/zeroing.
    if (t->Active) {
        ExWaitForRundownProtectionRelease(&t->Rundown);
        InterlockedExchange(&t->Active, 0);
    }
}

// Async IOCTL completion routine: captures final IoStatus.Status + Information
// for drivers that return STATUS_PENDING from their dispatch routine.
static NTSTATUS DaAsyncIoctlCompletion(PDEVICE_OBJECT DeviceObject, PIRP Irp, PVOID Context)
{
    PDA_IRP_CTX ctx = (PDA_IRP_CTX)Context;
    NTSTATUS ret = STATUS_CONTINUE_COMPLETION;
    if (ctx) {
        ULONG seq = 0;
        PSYSCALL_LOG_ENTRY e = DaClaim(&seq);
        if (e) {
            RtlCopyMemory(e->ImageName, ctx->ShortName, MAX_IMAGE_NAME);
            e->TargetProcessId = ctx->ReqPid;
            RtlCopyMemory(e->TargetImageName, ctx->ReqImage, MAX_IMAGE_NAME);
            RtlCopyMemory(e->DataPayload, ctx->DeviceName, DA_DEVICE_NAME_MAX);
            e->Param1 = (ULONG64)ctx->IoctlCode;
            e->Param2 = (ULONG64)ctx->InLen;
            e->Param3 = (ULONG64)ctx->OutLen;
            e->Param4 = (ULONG64)Irp->IoStatus.Information;
            e->Param5 = (ULONG64)ctx->ReqPid;
            e->EntryFlags |= ENTRY_FLAG_ASYNC_COMPLETION;
            DaCommit(e, SSN_DRIVER_IOCTL_DONE, Irp->IoStatus.Status, seq);
        }

        PIO_COMPLETION_ROUTINE origComp = ctx->OrigCompletion;
        PVOID origCtx = ctx->OrigContext;
        UCHAR origCtrl = ctx->OrigControl;
        ExFreePoolWithTag(ctx, DA_POOL_TAG);

        BOOLEAN invokeOrig = FALSE;
        if (origComp) {
            if (NT_SUCCESS(Irp->IoStatus.Status) && (origCtrl & SL_INVOKE_ON_SUCCESS)) invokeOrig = TRUE;
            else if (!NT_SUCCESS(Irp->IoStatus.Status) && (origCtrl & SL_INVOKE_ON_ERROR)) invokeOrig = TRUE;
            else if (Irp->Cancel && (origCtrl & SL_INVOKE_ON_CANCEL)) invokeOrig = TRUE;
        }
        if (invokeOrig) {
            // Let the original completion routine propagate PendingReturned (or return
            // STATUS_MORE_PROCESSING_REQUIRED without corrupting pending state).
            ret = origComp(DeviceObject, Irp, origCtx);
        } else if (Irp->PendingReturned && Irp->CurrentLocation <= Irp->StackCount) {
            // Only mark pending when a valid stack location exists (CurrentLocation == StackCount + 1
            // means this was the top-level IRP stack slot — IoMarkIrpPending would write OOB past the IRP!).
            IoMarkIrpPending(Irp);
        }
        InterlockedDecrement(&g_DaPendingCompletions);
        return ret;
    }
    if (Irp->PendingReturned && Irp->CurrentLocation <= Irp->StackCount) {
        IoMarkIrpPending(Irp);
    }
    return STATUS_CONTINUE_COMPLETION;
}

static NTSTATUS DriverAuditDispatch(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    InterlockedIncrement(&g_ActiveHookCalls);
    if (!Irp || !DeviceObject) {
        InterlockedDecrement(&g_ActiveHookCalls);
        return STATUS_INVALID_PARAMETER;
    }

    DRIVER_AUDIT_TARGET* t = DaAcquireTargetByDriverObject(DeviceObject->DriverObject);
    if (!t) {
        Irp->IoStatus.Status = STATUS_INVALID_DEVICE_REQUEST;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        InterlockedDecrement(&g_ActiveHookCalls);
        return STATUS_INVALID_DEVICE_REQUEST;
    }

    IO_STACK_LOCATION* sl = IoGetCurrentIrpStackLocation(Irp);
    ULONG major  = sl ? sl->MajorFunction : 0;
    ULONG ioctl  = sl ? sl->Parameters.DeviceIoControl.IoControlCode : 0;
    ULONG inLen  = sl ? sl->Parameters.DeviceIoControl.InputBufferLength : 0;
    ULONG outLen = sl ? sl->Parameters.DeviceIoControl.OutputBufferLength : 0;

    ULONG reqPid = 0;
    UCHAR reqImage[MAX_IMAGE_NAME] = { 0 };
    PEPROCESS req = IoGetRequestorProcess(Irp);
    if (req) {
        reqPid = (ULONG)(ULONG_PTR)PsGetProcessId(req);
        PCHAR img = PsGetProcessImageFileName(req);
        if (img && img[0]) {
            ULONG i = 0;
            while (i < MAX_IMAGE_NAME - 1 && img[i]) { reqImage[i] = (UCHAR)img[i]; i++; }
        }
    }

    BOOLEAN isIoctl = (major == IRP_MJ_DEVICE_CONTROL ||
                       major == IRP_MJ_INTERNAL_DEVICE_CONTROL);
    BOOLEAN isUserIoctl = (major == IRP_MJ_DEVICE_CONTROL);

    PDRIVER_DISPATCH orig = NULL;
    for (ULONG i = 0; i < DA_HOOKED_MAJOR_COUNT; i++) {
        if (g_DaHookedMajors[i] == major) { orig = t->SavedDispatch[i]; break; }
    }
    if (!orig || orig == DriverAuditDispatch) {
        ExReleaseRundownProtection(&t->Rundown);
        Irp->IoStatus.Status = STATUS_INVALID_DEVICE_REQUEST;
        Irp->IoStatus.Information = 0;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        InterlockedDecrement(&g_ActiveHookCalls);
        return STATUS_INVALID_DEVICE_REQUEST;
    }

    // Snapshot pre-call IOCTL/IRP fields BEFORE invoking original (IRP may be freed by orig!).
    UCHAR devName[DA_DEVICE_NAME_MAX] = { 0 };
    DaCopyDeviceName(t, DeviceObject, devName);
    UCHAR shortName[MAX_IMAGE_NAME] = { 0 };
    RtlCopyMemory(shortName, t->ShortName, MAX_IMAGE_NAME);

    // Only preview input buffer for IRP_MJ_DEVICE_CONTROL (INTERNAL_DEVICE_CONTROL
    // repurposes Parameters.Others for URBs/SRBs where InputBufferLength is not a buffer size).
    UCHAR inPreview[MAX_WRITTEN_DATA];
    USHORT inPreviewLen = 0;
    if (isUserIoctl && inLen > 0) {
        ULONG n = inLen > MAX_WRITTEN_DATA ? MAX_WRITTEN_DATA : inLen;
        ULONG method = ioctl & 3;
        if (method == METHOD_NEITHER) {
            PVOID inBuf = sl ? sl->Parameters.DeviceIoControl.Type3InputBuffer : NULL;
            if (inBuf && Irp->RequestorMode == UserMode &&
                KeGetCurrentIrql() <= APC_LEVEL &&
                req && req == PsGetCurrentProcess()) {
                if (SafeReadUserMemory(inPreview, inBuf, n)) inPreviewLen = (USHORT)n;
            }
        } else {
            PVOID inBuf = Irp->AssociatedIrp.SystemBuffer;
            if (inBuf && SafeCopyKernel(inPreview, inBuf, n)) inPreviewLen = (USHORT)n;
        }
    }

    // Hook completion routine for async IOCTLs only when not unloading.
    if (isIoctl && sl && !g_DriverUnloading && Irp->CurrentLocation <= Irp->StackCount) {
        PDA_IRP_CTX ctx = (PDA_IRP_CTX)ExAllocatePoolWithTag(NonPagedPoolNx, sizeof(DA_IRP_CTX), DA_POOL_TAG);
        if (ctx) {
            ctx->IoctlCode      = ioctl;
            ctx->InLen          = inLen;
            ctx->OutLen         = outLen;
            ctx->ReqPid         = reqPid;
            RtlCopyMemory(ctx->ShortName, shortName, MAX_IMAGE_NAME);
            RtlCopyMemory(ctx->ReqImage, reqImage, MAX_IMAGE_NAME);
            RtlCopyMemory(ctx->DeviceName, devName, DA_DEVICE_NAME_MAX);
            ctx->OrigCompletion = sl->CompletionRoutine;
            ctx->OrigContext    = sl->Context;
            ctx->OrigControl    = sl->Control;
            InterlockedIncrement(&g_DaPendingCompletions);
            sl->CompletionRoutine = DaAsyncIoctlCompletion;
            sl->Context           = ctx;
            sl->Control           = SL_INVOKE_ON_SUCCESS | SL_INVOKE_ON_ERROR | SL_INVOKE_ON_CANCEL;
        }
    }

    // Release target rundown BEFORE calling orig (we already copied shortName/devName/orig)
    // so DriverAuditShutdown/DaDetachSlot never deadlocks if orig blocks inside the target driver.
    ExReleaseRundownProtection(&t->Rundown);

    NTSTATUS status = orig(DeviceObject, Irp);

    // Emit pre-snapshot + synchronous return status (never touch Irp after orig returns,
    // because orig may have called IoCompleteRequest and freed the IRP!).
    ULONG seq = 0;
    PSYSCALL_LOG_ENTRY e = DaClaim(&seq);
    if (e) {
        RtlCopyMemory(e->ImageName, shortName, MAX_IMAGE_NAME);
        e->TargetProcessId = reqPid;
        RtlCopyMemory(e->TargetImageName, reqImage, MAX_IMAGE_NAME);
        RtlCopyMemory(e->DataPayload, devName, DA_DEVICE_NAME_MAX);
        if (isIoctl) {
            e->Param1 = (ULONG64)ioctl;
            e->Param2 = (ULONG64)inLen;
            e->Param3 = (ULONG64)outLen;
            e->Param4 = 0; // async completion routine emits exact returned length in 0xD07
            e->Param5 = (ULONG64)reqPid;
            e->Param6 = (ULONG64)major;
            if (inPreviewLen > 0) {
                RtlCopyMemory(e->WrittenData, inPreview, inPreviewLen);
                e->WrittenDataLen = inPreviewLen;
            }
        } else {
            e->Param1 = (ULONG64)major;
            e->Param2 = (ULONG64)(inLen | outLen);
            e->Param5 = (ULONG64)reqPid;
        }
        DaCommit(e, isIoctl ? SSN_DRIVER_IOCTL : SSN_DRIVER_IRP, status, seq);
    }

    InterlockedDecrement(&g_ActiveHookCalls);
    return status;
}

// ---------------------------------------------------------------------------
// Pending-request queue.
// ---------------------------------------------------------------------------
static VOID DaEnqueue(const CHAR* name, UCHAR kind)
{
    if (!name || !name[0]) return;
    ExAcquireFastMutex(&g_DaQueueLock);

    // Dedupe against currently active targets.
    for (ULONG i = 0; i < MAX_TRACKED_DRIVERS; i++) {
        if (g_AuditTargets[i].Active &&
            DaStrEqualsCI(g_AuditTargets[i].FullName, (const UCHAR*)name)) {
            ExReleaseFastMutex(&g_DaQueueLock);
            return;
        }
    }
    // Dedupe against pending queue.
    for (ULONG i = 0; i < DA_PENDING_MAX; i++) {
        if (g_DaPending[i].Active &&
            DaStrEqualsCI((const UCHAR*)g_DaPending[i].Name, (const UCHAR*)name)) {
            ExReleaseFastMutex(&g_DaQueueLock);
            return;
        }
    }

    for (ULONG i = 0; i < DA_PENDING_MAX; i++) {
        if (!g_DaPending[i].Active) {
            ULONG n = 0;
            while (n < MAX_DRIVER_NAME - 1 && name[n]) { g_DaPending[i].Name[n] = name[n]; n++; }
            g_DaPending[i].Name[n] = 0;
            g_DaPending[i].Kind     = kind;
            g_DaPending[i].Attempts = 0;
            g_DaPending[i].Active   = 1;
            break;
        }
    }
    ExReleaseFastMutex(&g_DaQueueLock);
}

VOID DaOnLoadDriverRequest(PCUNICODE_STRING serviceKey)
{
    if (!serviceKey) return;
    PSYSCALL_LOG_BUFFER logBuf = NangaAcquireRing();
    if (!logBuf) return;
    LONG trackMode = logBuf->DriverTrackMode;
    NangaReleaseRing();
    if (trackMode != 2) return;
    if (!IsTrackedPid((ULONG)(ULONG_PTR)PsGetCurrentProcessId())) return;

    UNICODE_STRING localUs = { 0 };
    if (!SafeCopyFromUser(&localUs, serviceKey, sizeof(localUs))) return;
    if (!localUs.Buffer || localUs.Length == 0) return;

    ULONG len = localUs.Length / sizeof(WCHAR);
    if (len == 0 || len > 512) return;
    WCHAR wbuf[512];
    if (!SafeCopyFromUser(wbuf, localUs.Buffer, len * sizeof(WCHAR))) return;

    ULONG start = len;
    while (start > 0 && wbuf[start - 1] != L'\\') start--;
    if (start >= len) return;
    ULONG n = len - start;
    if (n == 0 || n >= MAX_DRIVER_NAME) return;

    CHAR name[MAX_DRIVER_NAME];
    for (ULONG i = 0; i < n; i++) {
        WCHAR w = wbuf[start + i];
        name[i] = (w >= 256) ? '?' : (CHAR)w;
    }
    name[n] = 0;
    DaEnqueue(name, 1);
}

// FIXED: exact prefix length (52 WCHARs, computed via sizeof) and proper WCHAR indexing.
static BOOLEAN DaReadServiceImagePath(const CHAR* serviceName, PUCHAR out, ULONG outSize)
{
    static const WCHAR kPrefix[] = L"\\REGISTRY\\MACHINE\\SYSTEM\\CurrentControlSet\\Services\\";
    const ULONG pre = (ULONG)(sizeof(kPrefix) / sizeof(WCHAR) - 1);

    WCHAR keyPath[192];
    ULONG n = 0;
    while (serviceName[n]) n++;
    if (n == 0 || pre + n + 1 >= RTL_NUMBER_OF(keyPath)) return FALSE;

    RtlCopyMemory(keyPath, kPrefix, pre * sizeof(WCHAR));
    for (ULONG i = 0; i < n; i++) keyPath[pre + i] = (WCHAR)(UCHAR)serviceName[i];
    keyPath[pre + n] = 0;

    UNICODE_STRING us;
    us.Buffer        = keyPath;
    us.Length        = (USHORT)((pre + n) * sizeof(WCHAR));
    us.MaximumLength = sizeof(keyPath);

    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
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

    const WCHAR* wp = (const WCHAR*)pi->Data;
    ULONG start = 0;
    for (ULONG i = 0; i < chars && wp[i] != 0; i++) {
        if (wp[i] == L'\\' || wp[i] == L'/') start = i + 1;
    }
    ULONG k = 0;
    while (start + k < chars && k < outSize - 1) {
        WCHAR w = wp[start + k];
        if (!w) break;
        out[k++] = (w >= 256) ? '?' : (UCHAR)w;
    }
    out[k] = 0;
    return k > 0;
}

// ---------------------------------------------------------------------------
// Attach / detach (multi-driver slots).
// ---------------------------------------------------------------------------
static VOID DaPublishTrackedList(VOID)
{
    PSYSCALL_LOG_BUFFER logBuf = NangaAcquireRing();
    if (!logBuf) return;
    LONG count = 0;
    for (ULONG i = 0; i < MAX_TRACKED_DRIVERS; i++) {
        if (g_AuditTargets[i].Active) {
            RtlCopyMemory(logBuf->TrackedDrivers[count], g_AuditTargets[i].FullName, MAX_DRIVER_NAME);
            count++;
        }
    }
    for (LONG i = count; i < MAX_TRACKED_DRIVERS; i++) {
        logBuf->TrackedDrivers[i][0] = 0;
    }
    MemoryBarrier();
    InterlockedExchange(&logBuf->TrackedDriverCount, count);
    InterlockedExchange(&g_AuditActiveCount, count);
    InterlockedExchange(&logBuf->DriverAuditStatus, count > 0 ? 2 : 0);
    NangaReleaseRing();
}

static VOID DaDetachSlotLocked(ULONG slot, BOOLEAN emitUnloadEvent)
{
    if (slot >= MAX_TRACKED_DRIVERS) return;
    DRIVER_AUDIT_TARGET* t = &g_AuditTargets[slot];
    if (!t->Active && !t->DriverObject) return;

    if (emitUnloadEvent) {
        ULONG seq = 0;
        PSYSCALL_LOG_ENTRY e = DaClaim(&seq);
        if (e) {
            DaStampTargetName(e, t);
            e->Param1 = (ULONG64)t->ImageBase;
            RtlCopyMemory(e->DataPayload, t->FullName, MAX_DRIVER_NAME);
            DaCommit(e, SSN_DRIVER_UNLOAD, STATUS_SUCCESS, seq);
        }
    }

    DaRestoreDispatchHooks(t);
    MemoryBarrier();

    if (t->DriverObject) {
        ObDereferenceObject(t->DriverObject);
        t->DriverObject = NULL;
    }
    RtlZeroMemory(t, sizeof(*t));
    DaPublishTrackedList();
}

static VOID DaDetachSlot(ULONG slot, BOOLEAN emitUnloadEvent)
{
    ExAcquireFastMutex(&g_DaTargetsLock);
    DaDetachSlotLocked(slot, emitUnloadEvent);
    ExReleaseFastMutex(&g_DaTargetsLock);
}

static VOID DaDetachAll(BOOLEAN emitUnloadEvent)
{
    ExAcquireFastMutex(&g_DaTargetsLock);
    for (ULONG i = 0; i < MAX_TRACKED_DRIVERS; i++) {
        if (g_AuditTargets[i].Active || g_AuditTargets[i].DriverObject) {
            DaDetachSlotLocked(i, emitUnloadEvent);
        }
    }
    ExReleaseFastMutex(&g_DaTargetsLock);
}

static BOOLEAN DaProcessPending(DA_PENDING* p)
{
    PDRIVER_OBJECT drvObj = NULL;
    ULONG_PTR imageBase = 0;
    ULONG imageSize = 0;

    if (p->Kind == 1) {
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
        if (p->Kind == 1 && DaReadServiceImagePath(p->Name, fileBase, sizeof(fileBase))) {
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
            if (logBuf && g_AuditActiveCount == 0)
                InterlockedExchange(&logBuf->DriverAuditStatus, 3);
            return TRUE;
        }
        return FALSE;
    }

    ExAcquireFastMutex(&g_DaTargetsLock);

    // Check if already auditing this ImageBase; if so, drop duplicate.
    for (ULONG s = 0; s < MAX_TRACKED_DRIVERS; s++) {
        if (g_AuditTargets[s].Active && g_AuditTargets[s].ImageBase == imageBase) {
            ExReleaseFastMutex(&g_DaTargetsLock);
            ObDereferenceObject(drvObj);
            return TRUE;
        }
    }

    // Find a free slot (evict slot 0 if all 8 slots are full).
    ULONG slot = MAX_TRACKED_DRIVERS;
    for (ULONG s = 0; s < MAX_TRACKED_DRIVERS; s++) {
        if (!g_AuditTargets[s].Active && !g_AuditTargets[s].DriverObject) {
            slot = s;
            break;
        }
    }
    if (slot == MAX_TRACKED_DRIVERS) {
        DaDetachSlotLocked(0, FALSE);
        slot = 0;
    }

    DRIVER_AUDIT_TARGET* t = &g_AuditTargets[slot];
    RtlZeroMemory(t, sizeof(*t));
    t->ImageBase    = imageBase;
    t->ImageSize    = imageSize;
    t->DriverObject = drvObj;

    const CHAR* base = p->Name;
    for (const CHAR* q = p->Name; *q; q++) {
        if (*q == '\\' || *q == '/') base = q + 1;
    }
    ULONG i = 0;
    while (i < MAX_IMAGE_NAME - 1 && base[i]) { t->ShortName[i] = (UCHAR)base[i]; i++; }
    ULONG f = 0;
    while (f < MAX_DRIVER_NAME - 1 && p->Name[f]) { t->FullName[f] = (UCHAR)p->Name[f]; f++; }

    DaCaptureDeviceNames(t);
    DaInstallDispatchHooks(t);
    DaPublishTrackedList();

    UCHAR fullNameCopy[MAX_DRIVER_NAME] = { 0 };
    UCHAR shortNameCopy[MAX_IMAGE_NAME] = { 0 };
    ULONG devCountCopy = t->DeviceCount;
    RtlCopyMemory(fullNameCopy, t->FullName, MAX_DRIVER_NAME);
    RtlCopyMemory(shortNameCopy, t->ShortName, MAX_IMAGE_NAME);

    ExReleaseFastMutex(&g_DaTargetsLock);

    ULONG seq = 0;
    PSYSCALL_LOG_ENTRY e = DaClaim(&seq);
    if (e) {
        RtlCopyMemory(e->ImageName, shortNameCopy, MAX_IMAGE_NAME);
        e->Param1 = (ULONG64)imageBase;
        e->Param2 = (ULONG64)imageSize;
        RtlCopyMemory(e->DataPayload, fullNameCopy, MAX_DRIVER_NAME);
        DaCommit(e, SSN_DRIVER_LOAD, STATUS_SUCCESS, seq);
    }

    e = DaClaim(&seq);
    if (e) {
        RtlCopyMemory(e->ImageName, shortNameCopy, MAX_IMAGE_NAME);
        e->Param1 = (ULONG64)imageBase;
        e->Param2 = (ULONG64)imageSize;
        e->Param3 = (ULONG64)(ULONG_PTR)drvObj;
        e->Param4 = (ULONG64)devCountCopy;
        RtlCopyMemory(e->DataPayload, fullNameCopy, MAX_DRIVER_NAME);
        DaCommit(e, SSN_DRIVER_INFO, STATUS_SUCCESS, seq);
    }

    DbgPrint("[SyscallLogger] driver-audit[%lu]: %s base=%p size=%x devices=%lu\n",
             slot, fullNameCopy, (PVOID)imageBase, imageSize, devCountCopy);
    return TRUE;
}

static VOID DaLoadImageNotify(PUNICODE_STRING FullImageName, HANDLE ProcessId,
                              PIMAGE_INFO ImageInfo)
{
    if (!ImageInfo || !ImageInfo->SystemModeImage) return;
    PSYSCALL_LOG_BUFFER logBuf = NangaAcquireRing();
    if (!logBuf) return;
    LONG trackMode = logBuf->DriverTrackMode;
    NangaReleaseRing();
    if (trackMode != 2) return;
    if (!IsTrackedPid((ULONG)(ULONG_PTR)ProcessId) &&
        !IsTrackedPid((ULONG)(ULONG_PTR)PsGetCurrentProcessId())) return;
    if (!FullImageName || !FullImageName->Buffer) return;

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

static volatile LONG g_DaSeenTrackSeq = -1;

static VOID DaCheckExplicitRequest(PSYSCALL_LOG_BUFFER logBuf)
{
    LONG seq = logBuf->DriverTrackSeq;
    if (seq == g_DaSeenTrackSeq) return;
    g_DaSeenTrackSeq = seq;
    if (logBuf->DriverTrackMode == 0) {
        DaDetachAll(FALSE);
        return;
    }
    if (logBuf->DriverTrackMode != 1) return;

    CHAR name[MAX_DRIVER_NAME];
    RtlZeroMemory(name, sizeof(name));
    LONG seq2 = logBuf->DriverTrackSeq;
    for (ULONG i = 0; i < MAX_DRIVER_NAME - 1; i++) {
        name[i] = (CHAR)logBuf->TrackedDriverName[i];
        if (!name[i]) break;
    }
    if (seq2 != seq || !name[0]) return;

    InterlockedExchange(&logBuf->DriverAuditStatus, 1);
    DaEnqueue(name, 0);
}

static VOID DaVerifyTargets(VOID)
{
    if (g_AuditActiveCount == 0) return;
    PDA_SYS_MODULE_LIST mods = DaQueryModuleList();
    if (!mods) return;

    ExAcquireFastMutex(&g_DaTargetsLock);
    for (ULONG s = 0; s < MAX_TRACKED_DRIVERS; s++) {
        DRIVER_AUDIT_TARGET* t = &g_AuditTargets[s];
        if (!t->Active) continue;

        BOOLEAN stillLoaded = FALSE;
        for (ULONG i = 0; i < mods->NumberOfModules; i++) {
            if ((ULONG_PTR)mods->Modules[i].ImageBase == t->ImageBase) {
                stillLoaded = TRUE;
                break;
            }
        }
        if (!stillLoaded) {
            DbgPrint("[SyscallLogger] driver-audit[%lu] unloaded: %s\n", s, t->FullName);
            DaDetachSlotLocked(s, TRUE);
            continue;
        }

        DaCaptureDeviceNames(t);

        for (ULONG i = 0; i < DA_HOOKED_MAJOR_COUNT; i++) {
            ULONG major = g_DaHookedMajors[i];
            PDRIVER_DISPATCH cur = t->DriverObject->MajorFunction[major];
            if (cur && cur != DriverAuditDispatch) {
                t->SavedDispatch[i] = cur;
                InterlockedExchangePointer(
                    (PVOID volatile*)&t->DriverObject->MajorFunction[major],
                    (PVOID)DriverAuditDispatch);
            }
        }
    }
    ExReleaseFastMutex(&g_DaTargetsLock);
    DaFreeModuleList(mods);
}

static VOID DriverAuditWorker(PVOID Context)
{
    UNREFERENCED_PARAMETER(Context);
    LARGE_INTEGER timeout;
    timeout.QuadPart = (LONGLONG)DA_POLL_MS * -10000;

    while (!g_DriverUnloading) {
        PSYSCALL_LOG_BUFFER logBuf = NangaAcquireRing();
        if (logBuf) {
            __try {
                DaCheckExplicitRequest(logBuf);
                for (ULONG i = 0; i < DA_PENDING_MAX; i++) {
                    DA_PENDING item;
                    ExAcquireFastMutex(&g_DaQueueLock);
                    BOOLEAN active = (g_DaPending[i].Active != 0);
                    if (active) item = g_DaPending[i];
                    ExReleaseFastMutex(&g_DaQueueLock);
                    if (!active) continue;

                    BOOLEAN done = DaProcessPending(&item);
                    ExAcquireFastMutex(&g_DaQueueLock);
                    if (g_DaPending[i].Active) {
                        if (done) g_DaPending[i].Active = 0;
                        else g_DaPending[i].Attempts = item.Attempts;
                    }
                    ExReleaseFastMutex(&g_DaQueueLock);
                }
                if (g_AuditActiveCount > 0) {
                    DaVerifyTargets();
#ifndef NANGA_DISABLE_DRIVER_INLINE_HOOKS
                    if (g_AuditActiveCount > 0 && !g_DaInlineInstalled)
                        DaInstallInlineHooks();
#endif
                }
            } __except (EXCEPTION_EXECUTE_HANDLER) {
                DbgPrint("[SyscallLogger] driver-audit worker tick exception\n");
            }
            NangaReleaseRing();
        }

        NTSTATUS wait = KeWaitForSingleObject(&g_UnloadEvent, Executive,
            KernelMode, FALSE, &timeout);
        if (wait == STATUS_SUCCESS) break;
    }
    PsTerminateSystemThread(STATUS_SUCCESS);
}

NTSTATUS DriverAuditInit(VOID)
{
    ExInitializeFastMutex(&g_DaQueueLock);
    ExInitializeFastMutex(&g_DaTargetsLock);
    RtlZeroMemory(g_DaPending, sizeof(g_DaPending));
    RtlZeroMemory(g_AuditTargets, sizeof(g_AuditTargets));
    g_AuditActiveCount = 0;

    UNICODE_STRING n1, n2;
    RtlInitUnicodeString(&n1, L"ZwOpenDirectoryObject");
    RtlInitUnicodeString(&n2, L"ZwQueryDirectoryObject");
    g_DaZwOpenDirObj  = (ZwOpenDirectoryObject_t)MmGetSystemRoutineAddress(&n1);
    g_DaZwQueryDirObj = (ZwQueryDirectoryObject_t)MmGetSystemRoutineAddress(&n2);

    NTSTATUS st = PsSetLoadImageNotifyRoutine(DaLoadImageNotify);
    if (NT_SUCCESS(st)) g_DaLoadImageRegistered = TRUE;

    HANDLE hThread = NULL;
    st = PsCreateSystemThread(&hThread, THREAD_ALL_ACCESS, NULL, NULL, NULL,
                              DriverAuditWorker, NULL);
    if (!NT_SUCCESS(st)) return st;
    st = ObReferenceObjectByHandle(hThread, SYNCHRONIZE, *PsThreadType,
                                   KernelMode, &g_DaWorkerThreadObj, NULL);
    ZwClose(hThread);
    return st;
}

VOID DriverAuditShutdown(VOID)
{
    KeSetEvent(&g_UnloadEvent, 0, FALSE);
    if (g_DaWorkerThreadObj) {
        KeWaitForSingleObject(g_DaWorkerThreadObj, Executive, KernelMode, FALSE, NULL);
        ObDereferenceObject(g_DaWorkerThreadObj);
        g_DaWorkerThreadObj = NULL;
    }
    DaDetachAll(FALSE);
    if (g_DaLoadImageRegistered) {
        PsRemoveLoadImageNotifyRoutine(DaLoadImageNotify);
        g_DaLoadImageRegistered = FALSE;
    }
#ifndef NANGA_DISABLE_DRIVER_INLINE_HOOKS
    DaRestoreInlineHooks();
#endif
}

// ---------------------------------------------------------------------------
// Volume-gated Zw hooks (driver-origin or tracked user PID).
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
typedef NTSTATUS (*NtReadWriteFile_t)(HANDLE, HANDLE, PVOID, PVOID, PIO_STATUS_BLOCK, PVOID, ULONG, PLARGE_INTEGER, PULONG);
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

static PCUNICODE_STRING DaReadObjAttrName(POBJECT_ATTRIBUTES oa)
{
    if (!oa) return NULL;
    OBJECT_ATTRIBUTES localOa;
    if (!SafeCopyKernel(&localOa, oa, sizeof(localOa))) return NULL;
    return localOa.ObjectName;
}

static VOID DaLogDriverSyscall(const DRIVER_AUDIT_TARGET* t, ULONG ssn, NTSTATUS status,
                               PCUNICODE_STRING objName, const ULONG64* p, ULONG np,
                               const VOID* preview, ULONG previewLen)
{
    ULONG seq = 0;
    PSYSCALL_LOG_ENTRY e = DaClaim(&seq);
    if (!e) return;
    DaStampTargetName(e, t);
    if (p) {
        for (ULONG i = 0; i < np && i < 8; i++) (&e->Param1)[i] = p[i];
    }
    if (objName) CopyStringSafe(e->DataPayload, objName);
    if (preview && previewLen && NT_SUCCESS(status) && status != STATUS_PENDING) {
        ULONG n = previewLen > MAX_WRITTEN_DATA ? MAX_WRITTEN_DATA : previewLen;
        if (SafeCopyKernel(e->WrittenData, preview, n)) {
            e->WrittenDataLen = (USHORT)n;
        }
    }
    DaCommit(e, ssn | SSN_FLAG_DRIVER_ORIGIN, status, seq);
}

static BOOLEAN DaUserCallerLogged(VOID)
{
    PSYSCALL_LOG_BUFFER lb = NangaAcquireRing();
    if (!lb) return FALSE;
    BOOLEAN enabled = (lb->CaptureEnabled != 0);
    NangaReleaseRing();
    if (!enabled) return FALSE;
    return IsTrackedPid((ULONG)(ULONG_PTR)PsGetCurrentProcessId());
}

static NTSTATUS HookedNtOpenFile(PHANDLE FileHandle, ACCESS_MASK DesiredAccess,
    POBJECT_ATTRIBUTES ObjectAttributes, PIO_STATUS_BLOCK IoStatusBlock,
    ULONG ShareAccess, ULONG OpenOptions)
{
    InterlockedIncrement(&g_ActiveHookCalls);
    NTSTATUS status = ((NtOpenFile_t)g_OrigAddr_NtOpenFile)(FileHandle, DesiredAccess,
        ObjectAttributes, IoStatusBlock, ShareAccess, OpenOptions);
    DRIVER_AUDIT_TARGET* dt = DaStackFindTargetFrame();
    if (dt) {
        ULONG64 p[3] = { (ULONG64)DesiredAccess, (ULONG64)ShareAccess, (ULONG64)OpenOptions };
        PCUNICODE_STRING on = DaReadObjAttrName(ObjectAttributes);
        DaLogDriverSyscall(dt, g_SSN_NtOpenFile, status, on, p, 3, NULL, 0);
        InterlockedDecrement(&g_ActiveHookCalls);
        return status;
    }
    if (DaUserCallerLogged()) {
        LOG_EVENT_START_EX(NANGA_CAT_KERNEL, FALSE)
        entry->Param1 = (ULONG64)DesiredAccess;
        entry->Param2 = (ULONG64)ShareAccess;
        entry->Param3 = (ULONG64)OpenOptions;
        if (NT_SUCCESS(status) && FileHandle) {
            HANDLE outH = NULL;
            if (SafeCopyFromUser(&outH, FileHandle, sizeof(HANDLE)))
                entry->Returns.TargetHandle = (ULONG64)outH;
        }
        CopyObjectAttributesNameSafe(entry->DataPayload, ObjectAttributes);
        LOG_EVENT_END(g_SSN_NtOpenFile, FALSE)
    }
    InterlockedDecrement(&g_ActiveHookCalls);
    return status;
}

static NTSTATUS HookedNtCreateFile(PHANDLE FileHandle, ACCESS_MASK DesiredAccess,
    POBJECT_ATTRIBUTES ObjectAttributes, PIO_STATUS_BLOCK IoStatusBlock,
    PLARGE_INTEGER AllocationSize, ULONG FileAttributes, ULONG ShareAccess,
    ULONG CreateDisposition, ULONG CreateOptions, PVOID EaBuffer, ULONG EaLength)
{
    InterlockedIncrement(&g_ActiveHookCalls);
    NTSTATUS status = ((NtCreateFile_t)g_OrigAddr_NtCreateFile)(FileHandle, DesiredAccess,
        ObjectAttributes, IoStatusBlock, AllocationSize, FileAttributes, ShareAccess,
        CreateDisposition, CreateOptions, EaBuffer, EaLength);
    DRIVER_AUDIT_TARGET* dt = DaStackFindTargetFrame();
    if (dt) {
        ULONG64 p[7] = { (ULONG64)DesiredAccess, (ULONG64)CreateOptions,
                         (ULONG64)CreateDisposition, (ULONG64)FileAttributes,
                         (ULONG64)ShareAccess, 0, (ULONG64)EaLength };
        PCUNICODE_STRING on = DaReadObjAttrName(ObjectAttributes);
        DaLogDriverSyscall(dt, g_SSN_NtCreateFile, status, on, p, 7, NULL, 0);
        InterlockedDecrement(&g_ActiveHookCalls);
        return status;
    }
    if (DaUserCallerLogged()) {
        LOG_EVENT_START_EX(NANGA_CAT_KERNEL, FALSE)
        entry->Param1 = (ULONG64)DesiredAccess;
        entry->Param2 = (ULONG64)CreateOptions;
        entry->Param3 = (ULONG64)CreateDisposition;
        entry->Param4 = (ULONG64)FileAttributes;
        entry->Param5 = (ULONG64)ShareAccess;
        entry->Param7 = (ULONG64)EaLength;
        if (NT_SUCCESS(status) && FileHandle) {
            HANDLE outH = NULL;
            if (SafeCopyFromUser(&outH, FileHandle, sizeof(HANDLE)))
                entry->Returns.TargetHandle = (ULONG64)outH;
        }
        CopyObjectAttributesNameSafe(entry->DataPayload, ObjectAttributes);
        LOG_EVENT_END(g_SSN_NtCreateFile, FALSE)
    }
    InterlockedDecrement(&g_ActiveHookCalls);
    return status;
}

static NTSTATUS HookedNtReadFile(HANDLE FileHandle, HANDLE Event, PVOID ApcRoutine,
    PVOID ApcContext, PIO_STATUS_BLOCK IoStatusBlock, PVOID Buffer, ULONG Length,
    PLARGE_INTEGER ByteOffset, PULONG Key)
{
    InterlockedIncrement(&g_ActiveHookCalls);
    NTSTATUS status = ((NtReadWriteFile_t)g_OrigAddr_NtReadFile)(FileHandle, Event,
        ApcRoutine, ApcContext, IoStatusBlock, Buffer, Length, ByteOffset, Key);
    DRIVER_AUDIT_TARGET* dt = DaStackFindTargetFrame();
    if (dt) {
        LARGE_INTEGER bo = { 0 };
        if (ByteOffset) SafeCopyKernel(&bo, ByteOffset, sizeof(bo));
        ULONG64 p[2] = { (ULONG64)Length, (ULONG64)bo.QuadPart };
        ULONG actualLen = 0;
        if (NT_SUCCESS(status) && status != STATUS_PENDING && IoStatusBlock) {
            IO_STATUS_BLOCK iosb = { 0 };
            if (SafeCopyKernel(&iosb, IoStatusBlock, sizeof(iosb))) {
                actualLen = (iosb.Information < Length) ? (ULONG)iosb.Information : Length;
            }
        }
        DaLogDriverSyscall(dt, g_SSN_NtReadFile, status, NULL, p, 2,
                           actualLen ? Buffer : NULL, actualLen);
        InterlockedDecrement(&g_ActiveHookCalls);
        return status;
    }
    if (DaUserCallerLogged()) {
        LOG_EVENT_START_EX(NANGA_CAT_KERNEL, FALSE)
        entry->Param1 = (ULONG64)Length;
        LARGE_INTEGER bo = { 0 };
        if (ByteOffset && SafeCopyFromUser(&bo, ByteOffset, sizeof(bo)))
            entry->Param2 = (ULONG64)bo.QuadPart;
        StampHandleName(FileHandle, entry->DataPayload);
        if (NT_SUCCESS(status) && IoStatusBlock) {
            IO_STATUS_BLOCK iosb = { 0 };
            if (SafeCopyFromUser(&iosb, IoStatusBlock, sizeof(iosb)))
                entry->Returns.ReturnLength = (ULONG64)iosb.Information;
        }
        LOG_EVENT_END(g_SSN_NtReadFile, FALSE)
    }
    InterlockedDecrement(&g_ActiveHookCalls);
    return status;
}

static NTSTATUS HookedNtWriteFile(HANDLE FileHandle, HANDLE Event, PVOID ApcRoutine,
    PVOID ApcContext, PIO_STATUS_BLOCK IoStatusBlock, PVOID Buffer, ULONG Length,
    PLARGE_INTEGER ByteOffset, PULONG Key)
{
    InterlockedIncrement(&g_ActiveHookCalls);
    NTSTATUS status = ((NtReadWriteFile_t)g_OrigAddr_NtWriteFile)(FileHandle, Event,
        ApcRoutine, ApcContext, IoStatusBlock, Buffer, Length, ByteOffset, Key);
    DRIVER_AUDIT_TARGET* dt = DaStackFindTargetFrame();
    if (dt) {
        LARGE_INTEGER bo = { 0 };
        if (ByteOffset) SafeCopyKernel(&bo, ByteOffset, sizeof(bo));
        ULONG64 p[2] = { (ULONG64)Length, (ULONG64)bo.QuadPart };
        DaLogDriverSyscall(dt, g_SSN_NtWriteFile, status, NULL, p, 2, Buffer, Length);
        InterlockedDecrement(&g_ActiveHookCalls);
        return status;
    }
    if (DaUserCallerLogged()) {
        LOG_EVENT_START_EX(NANGA_CAT_KERNEL, FALSE)
        entry->Param1 = (ULONG64)Length;
        LARGE_INTEGER bo = { 0 };
        if (ByteOffset && SafeCopyFromUser(&bo, ByteOffset, sizeof(bo)))
            entry->Param2 = (ULONG64)bo.QuadPart;
        StampHandleName(FileHandle, entry->DataPayload);
        if (NT_SUCCESS(status) && IoStatusBlock) {
            IO_STATUS_BLOCK iosb = { 0 };
            if (SafeCopyFromUser(&iosb, IoStatusBlock, sizeof(iosb)))
                entry->Returns.ReturnLength = (ULONG64)iosb.Information;
        }
        LOG_EVENT_END(g_SSN_NtWriteFile, FALSE)
    }
    InterlockedDecrement(&g_ActiveHookCalls);
    return status;
}

static NTSTATUS HookedNtDevIoCtlFile(HANDLE FileHandle, HANDLE Event,
    PVOID ApcRoutine, PVOID ApcContext, PIO_STATUS_BLOCK IoStatusBlock,
    ULONG IoControlCode, PVOID InputBuffer, ULONG InputBufferLength,
    PVOID OutputBuffer, ULONG OutputBufferLength)
{
    InterlockedIncrement(&g_ActiveHookCalls);
    NTSTATUS status = ((NtDevIoCtlFile_t)g_OrigAddr_NtDevIoCtlFile)(FileHandle, Event,
        ApcRoutine, ApcContext, IoStatusBlock, IoControlCode, InputBuffer,
        InputBufferLength, OutputBuffer, OutputBufferLength);
    DRIVER_AUDIT_TARGET* dt = DaStackFindTargetFrame();
    if (dt) {
        ULONG64 p[3] = { (ULONG64)IoControlCode, (ULONG64)InputBufferLength, (ULONG64)OutputBufferLength };
        DaLogDriverSyscall(dt, g_SSN_NtDevIoCtlFile, status, NULL, p, 3, InputBuffer, InputBufferLength);
        InterlockedDecrement(&g_ActiveHookCalls);
        return status;
    }
    if (DaUserCallerLogged()) {
        LOG_EVENT_START_EX(NANGA_CAT_KERNEL, FALSE)
        entry->Param1 = (ULONG64)IoControlCode;
        entry->Param2 = (ULONG64)InputBufferLength;
        entry->Param3 = (ULONG64)OutputBufferLength;
        StampHandleName(FileHandle, entry->DataPayload);
        if (InputBuffer && InputBufferLength) {
            ULONG n = InputBufferLength > MAX_WRITTEN_DATA ? MAX_WRITTEN_DATA : InputBufferLength;
            if (SafeCopyFromUser(entry->WrittenData, InputBuffer, n))
                entry->WrittenDataLen = (USHORT)n;
        }
        LOG_EVENT_END(g_SSN_NtDevIoCtlFile, FALSE)
    }
    InterlockedDecrement(&g_ActiveHookCalls);
    return status;
}

static NTSTATUS HookedNtFsCtlFile(HANDLE FileHandle, HANDLE Event,
    PVOID ApcRoutine, PVOID ApcContext, PIO_STATUS_BLOCK IoStatusBlock,
    ULONG IoControlCode, PVOID InputBuffer, ULONG InputBufferLength,
    PVOID OutputBuffer, ULONG OutputBufferLength)
{
    InterlockedIncrement(&g_ActiveHookCalls);
    NTSTATUS status = ((NtDevIoCtlFile_t)g_OrigAddr_NtFsCtlFile)(FileHandle, Event,
        ApcRoutine, ApcContext, IoStatusBlock, IoControlCode, InputBuffer,
        InputBufferLength, OutputBuffer, OutputBufferLength);
    DRIVER_AUDIT_TARGET* dt = DaStackFindTargetFrame();
    if (dt) {
        ULONG64 p[3] = { (ULONG64)IoControlCode, (ULONG64)InputBufferLength, (ULONG64)OutputBufferLength };
        DaLogDriverSyscall(dt, g_SSN_NtFsCtlFile, status, NULL, p, 3, InputBuffer, InputBufferLength);
        InterlockedDecrement(&g_ActiveHookCalls);
        return status;
    }
    if (DaUserCallerLogged()) {
        LOG_EVENT_START_EX(NANGA_CAT_KERNEL, FALSE)
        entry->Param1 = (ULONG64)IoControlCode;
        entry->Param2 = (ULONG64)InputBufferLength;
        entry->Param3 = (ULONG64)OutputBufferLength;
        StampHandleName(FileHandle, entry->DataPayload);
        LOG_EVENT_END(g_SSN_NtFsCtlFile, FALSE)
    }
    InterlockedDecrement(&g_ActiveHookCalls);
    return status;
}

static NTSTATUS HookedNtQueryInfoFile(HANDLE FileHandle, PIO_STATUS_BLOCK IoStatusBlock,
    PVOID FileInformation, ULONG Length, ULONG FileInformationClass)
{
    InterlockedIncrement(&g_ActiveHookCalls);
    NTSTATUS status = ((NtQuerySetInfoFile_t)g_OrigAddr_NtQueryInfoFile)(FileHandle,
        IoStatusBlock, FileInformation, Length, FileInformationClass);
    DRIVER_AUDIT_TARGET* dt = DaStackFindTargetFrame();
    if (dt) {
        ULONG64 p[2] = { (ULONG64)FileInformationClass, (ULONG64)Length };
        DaLogDriverSyscall(dt, g_SSN_NtQueryInfoFile, status, NULL, p, 2, NULL, 0);
        InterlockedDecrement(&g_ActiveHookCalls);
        return status;
    }
    if (DaUserCallerLogged()) {
        LOG_EVENT_START_EX(NANGA_CAT_KERNEL, TRUE)
        entry->Param1 = (ULONG64)FileInformationClass;
        entry->Param2 = (ULONG64)Length;
        StampHandleName(FileHandle, entry->DataPayload);
        LOG_EVENT_END(g_SSN_NtQueryInfoFile, FALSE)
    }
    InterlockedDecrement(&g_ActiveHookCalls);
    return status;
}

static NTSTATUS HookedNtSetInfoFile(HANDLE FileHandle, PIO_STATUS_BLOCK IoStatusBlock,
    PVOID FileInformation, ULONG Length, ULONG FileInformationClass)
{
    InterlockedIncrement(&g_ActiveHookCalls);
    NTSTATUS status = ((NtQuerySetInfoFile_t)g_OrigAddr_NtSetInfoFile)(FileHandle,
        IoStatusBlock, FileInformation, Length, FileInformationClass);
    DRIVER_AUDIT_TARGET* dt = DaStackFindTargetFrame();
    if (dt) {
        ULONG64 p[2] = { (ULONG64)FileInformationClass, (ULONG64)Length };
        DaLogDriverSyscall(dt, g_SSN_NtSetInfoFile, status, NULL, p, 2, FileInformation, Length);
        InterlockedDecrement(&g_ActiveHookCalls);
        return status;
    }
    if (DaUserCallerLogged()) {
        LOG_EVENT_START_EX(NANGA_CAT_KERNEL, FALSE)
        entry->Param1 = (ULONG64)FileInformationClass;
        entry->Param2 = (ULONG64)Length;
        StampHandleName(FileHandle, entry->DataPayload);
        LOG_EVENT_END(g_SSN_NtSetInfoFile, FALSE)
    }
    InterlockedDecrement(&g_ActiveHookCalls);
    return status;
}

static NTSTATUS HookedNtOpenKey(PHANDLE KeyHandle, ACCESS_MASK DesiredAccess,
    POBJECT_ATTRIBUTES ObjectAttributes)
{
    InterlockedIncrement(&g_ActiveHookCalls);
    NTSTATUS status = ((NtOpenKey_t2)g_OrigAddr_NtOpenKey)(KeyHandle, DesiredAccess, ObjectAttributes);
    DRIVER_AUDIT_TARGET* dt = DaStackFindTargetFrame();
    if (dt) {
        ULONG64 p[1] = { (ULONG64)DesiredAccess };
        PCUNICODE_STRING on = DaReadObjAttrName(ObjectAttributes);
        DaLogDriverSyscall(dt, g_SSN_NtOpenKey, status, on, p, 1, NULL, 0);
        InterlockedDecrement(&g_ActiveHookCalls);
        return status;
    }
    if (DaUserCallerLogged()) {
        LOG_EVENT_START_EX(NANGA_CAT_KERNEL, FALSE)
        entry->Param1 = (ULONG64)DesiredAccess;
        if (NT_SUCCESS(status) && KeyHandle) {
            HANDLE outH = NULL;
            if (SafeCopyFromUser(&outH, KeyHandle, sizeof(HANDLE)))
                entry->Returns.TargetHandle = (ULONG64)outH;
        }
        CopyObjectAttributesNameSafe(entry->DataPayload, ObjectAttributes);
        LOG_EVENT_END(g_SSN_NtOpenKey, FALSE)
    }
    InterlockedDecrement(&g_ActiveHookCalls);
    return status;
}

static NTSTATUS HookedNtCreateKey(PHANDLE KeyHandle, ACCESS_MASK DesiredAccess,
    POBJECT_ATTRIBUTES ObjectAttributes, ULONG TitleIndex, PUNICODE_STRING Class,
    ULONG CreateOptions, PULONG Disposition)
{
    InterlockedIncrement(&g_ActiveHookCalls);
    NTSTATUS status = ((NtCreateKey_t2)g_OrigAddr_NtCreateKey)(KeyHandle, DesiredAccess,
        ObjectAttributes, TitleIndex, Class, CreateOptions, Disposition);
    DRIVER_AUDIT_TARGET* dt = DaStackFindTargetFrame();
    if (dt) {
        ULONG disp = 0;
        if (NT_SUCCESS(status) && Disposition) SafeCopyKernel(&disp, Disposition, sizeof(disp));
        ULONG64 p[3] = { (ULONG64)DesiredAccess, (ULONG64)CreateOptions, (ULONG64)disp };
        PCUNICODE_STRING on = DaReadObjAttrName(ObjectAttributes);
        DaLogDriverSyscall(dt, g_SSN_NtCreateKey, status, on, p, 3, NULL, 0);
        InterlockedDecrement(&g_ActiveHookCalls);
        return status;
    }
    if (DaUserCallerLogged()) {
        LOG_EVENT_START_EX(NANGA_CAT_KERNEL, FALSE)
        entry->Param1 = (ULONG64)DesiredAccess;
        entry->Param2 = (ULONG64)CreateOptions;
        if (NT_SUCCESS(status) && Disposition) {
            ULONG disp = 0;
            if (SafeCopyFromUser(&disp, Disposition, sizeof(ULONG))) entry->Param3 = (ULONG64)disp;
        }
        if (NT_SUCCESS(status) && KeyHandle) {
            HANDLE outH = NULL;
            if (SafeCopyFromUser(&outH, KeyHandle, sizeof(HANDLE)))
                entry->Returns.TargetHandle = (ULONG64)outH;
        }
        CopyObjectAttributesNameSafe(entry->DataPayload, ObjectAttributes);
        LOG_EVENT_END(g_SSN_NtCreateKey, FALSE)
    }
    InterlockedDecrement(&g_ActiveHookCalls);
    return status;
}

static NTSTATUS HookedNtQueryValueKey(HANDLE KeyHandle, PUNICODE_STRING ValueName,
    ULONG KeyValueInformationClass, PVOID KeyValueInformation, ULONG Length,
    PULONG ResultLength)
{
    InterlockedIncrement(&g_ActiveHookCalls);
    NTSTATUS status = ((NtQueryValueKey_t2)g_OrigAddr_NtQueryValueKey)(KeyHandle,
        ValueName, KeyValueInformationClass, KeyValueInformation, Length, ResultLength);
    DRIVER_AUDIT_TARGET* dt = DaStackFindTargetFrame();
    if (dt) {
        ULONG64 p[2] = { (ULONG64)KeyValueInformationClass, (ULONG64)Length };
        DaLogDriverSyscall(dt, g_SSN_NtQueryValueKey, status, ValueName, p, 2, NULL, 0);
        InterlockedDecrement(&g_ActiveHookCalls);
        return status;
    }
    if (DaUserCallerLogged()) {
        LOG_EVENT_START_EX(NANGA_CAT_KERNEL, TRUE)
        entry->Param1 = (ULONG64)KeyValueInformationClass;
        entry->Param2 = (ULONG64)Length;
        StampHandleName(KeyHandle, entry->DataPayload);
        if (NT_SUCCESS(status) && ResultLength) {
            ULONG rl = 0;
            if (SafeCopyFromUser(&rl, ResultLength, sizeof(ULONG))) entry->Returns.ReturnLength = (ULONG64)rl;
        }
        LOG_EVENT_END(g_SSN_NtQueryValueKey, FALSE)
    }
    InterlockedDecrement(&g_ActiveHookCalls);
    return status;
}

static NTSTATUS HookedNtSetValueKey(HANDLE KeyHandle, PUNICODE_STRING ValueName,
    ULONG TitleIndex, ULONG Type, PVOID Data, ULONG DataSize)
{
    InterlockedIncrement(&g_ActiveHookCalls);
    NTSTATUS status = ((NtSetValueKey_t2)g_OrigAddr_NtSetValueKey)(KeyHandle,
        ValueName, TitleIndex, Type, Data, DataSize);
    DRIVER_AUDIT_TARGET* dt = DaStackFindTargetFrame();
    if (dt) {
        ULONG64 p[2] = { (ULONG64)Type, (ULONG64)DataSize };
        DaLogDriverSyscall(dt, g_SSN_NtSetValueKey, status, ValueName, p, 2, Data, DataSize);
        InterlockedDecrement(&g_ActiveHookCalls);
        return status;
    }
    if (DaUserCallerLogged()) {
        LOG_EVENT_START_EX(NANGA_CAT_KERNEL, FALSE)
        entry->Param1 = (ULONG64)Type;
        entry->Param2 = (ULONG64)DataSize;
        StampHandleName(KeyHandle, entry->DataPayload);
        LOG_EVENT_END(g_SSN_NtSetValueKey, FALSE)
    }
    InterlockedDecrement(&g_ActiveHookCalls);
    return status;
}

static NTSTATUS HookedNtDeleteValueKey(HANDLE KeyHandle, PUNICODE_STRING ValueName)
{
    InterlockedIncrement(&g_ActiveHookCalls);
    NTSTATUS status = ((NtDeleteValueKey_t2)g_OrigAddr_NtDeleteValueKey)(KeyHandle, ValueName);
    DRIVER_AUDIT_TARGET* dt = DaStackFindTargetFrame();
    if (dt) {
        DaLogDriverSyscall(dt, g_SSN_NtDeleteValueKey, status, ValueName, NULL, 0, NULL, 0);
        InterlockedDecrement(&g_ActiveHookCalls);
        return status;
    }
    if (DaUserCallerLogged()) {
        LOG_EVENT_START_EX(NANGA_CAT_KERNEL, FALSE)
        entry->Param1 = (ULONG64)(ULONG_PTR)KeyHandle;
        StampHandleName(KeyHandle, entry->DataPayload);
        LOG_EVENT_END(g_SSN_NtDeleteValueKey, FALSE)
    }
    InterlockedDecrement(&g_ActiveHookCalls);
    return status;
}

static NTSTATUS HookedNtDeleteKey(HANDLE KeyHandle)
{
    InterlockedIncrement(&g_ActiveHookCalls);
    NTSTATUS status = ((NtDeleteKey_t2)g_OrigAddr_NtDeleteKey)(KeyHandle);
    DRIVER_AUDIT_TARGET* dt = DaStackFindTargetFrame();
    if (dt) {
        DaLogDriverSyscall(dt, g_SSN_NtDeleteKey, status, NULL, NULL, 0, NULL, 0);
        InterlockedDecrement(&g_ActiveHookCalls);
        return status;
    }
    if (DaUserCallerLogged()) {
        LOG_EVENT_START_EX(NANGA_CAT_KERNEL, FALSE)
        entry->Param1 = (ULONG64)(ULONG_PTR)KeyHandle;
        StampHandleName(KeyHandle, entry->DataPayload);
        LOG_EVENT_END(g_SSN_NtDeleteKey, FALSE)
    }
    InterlockedDecrement(&g_ActiveHookCalls);
    return status;
}

static NTSTATUS HookedNtUnloadDrv(PUNICODE_STRING DriverServiceName)
{
    InterlockedIncrement(&g_ActiveHookCalls);
    if (g_AuditActiveCount > 0 && DriverServiceName) {
        UCHAR svcBuf[MAX_PAYLOAD] = { 0 };
        CopyStringSafe(svcBuf, DriverServiceName);
        // Extract trailing service component
        const UCHAR* last = svcBuf;
        for (const UCHAR* p = svcBuf; *p; p++) {
            if (*p == '\\') last = p + 1;
        }
        if (last[0]) {
            ExAcquireFastMutex(&g_DaTargetsLock);
            for (ULONG s = 0; s < MAX_TRACKED_DRIVERS; s++) {
                if (g_AuditTargets[s].Active &&
                    (DaStrEqualsCI(last, g_AuditTargets[s].FullName) ||
                     DaStrEqualsCI(last, g_AuditTargets[s].ShortName))) {
                    DaDetachSlotLocked(s, TRUE);
                }
            }
            ExReleaseFastMutex(&g_DaTargetsLock);
        }
    }

    NTSTATUS status = ((NtUnloadDriver_t2)g_OrigAddr_NtUnloadDrv)(DriverServiceName);
    DRIVER_AUDIT_TARGET* dt = DaStackFindTargetFrame();
    if (dt) {
        DaLogDriverSyscall(dt, g_SSN_NtUnloadDrv, status, DriverServiceName, NULL, 0, NULL, 0);
        InterlockedDecrement(&g_ActiveHookCalls);
        return status;
    }
    if (DaUserCallerLogged()) {
        LOG_EVENT_START_EX(NANGA_CAT_KERNEL, FALSE)
        CopyStringSafe(entry->DataPayload, DriverServiceName);
        LOG_EVENT_END(g_SSN_NtUnloadDrv, FALSE)
    }
    InterlockedDecrement(&g_ActiveHookCalls);
    return status;
}

static NTSTATUS HookedNtCreateEvent(PHANDLE EventHandle, ACCESS_MASK DesiredAccess,
    POBJECT_ATTRIBUTES ObjectAttributes, EVENT_TYPE EventType, BOOLEAN InitialState)
{
    InterlockedIncrement(&g_ActiveHookCalls);
    NTSTATUS status = ((NtCreateEvent_t2)g_OrigAddr_NtCreateEvent)(EventHandle,
        DesiredAccess, ObjectAttributes, EventType, InitialState);
    DRIVER_AUDIT_TARGET* dt = DaStackFindTargetFrame();
    if (dt) {
        ULONG64 p[2] = { (ULONG64)EventType, (ULONG64)(InitialState ? 1 : 0) };
        PCUNICODE_STRING on = DaReadObjAttrName(ObjectAttributes);
        DaLogDriverSyscall(dt, g_SSN_NtCreateEvent, status, on, p, 2, NULL, 0);
        InterlockedDecrement(&g_ActiveHookCalls);
        return status;
    }
    if (DaUserCallerLogged()) {
        LOG_EVENT_START_EX(NANGA_CAT_KERNEL, FALSE)
        entry->Param1 = (ULONG64)EventType;
        entry->Param2 = (ULONG64)(InitialState ? 1 : 0);
        CopyObjectAttributesNameSafe(entry->DataPayload, ObjectAttributes);
        LOG_EVENT_END(g_SSN_NtCreateEvent, FALSE)
    }
    InterlockedDecrement(&g_ActiveHookCalls);
    return status;
}

static NTSTATUS HookedNtOpenEvent(PHANDLE EventHandle, ACCESS_MASK DesiredAccess,
    POBJECT_ATTRIBUTES ObjectAttributes)
{
    InterlockedIncrement(&g_ActiveHookCalls);
    NTSTATUS status = ((NtOpenKey_t2)g_OrigAddr_NtOpenEvent)(EventHandle, DesiredAccess, ObjectAttributes);
    DRIVER_AUDIT_TARGET* dt = DaStackFindTargetFrame();
    if (dt) {
        ULONG64 p[1] = { (ULONG64)DesiredAccess };
        PCUNICODE_STRING on = DaReadObjAttrName(ObjectAttributes);
        DaLogDriverSyscall(dt, g_SSN_NtOpenEvent, status, on, p, 1, NULL, 0);
        InterlockedDecrement(&g_ActiveHookCalls);
        return status;
    }
    if (DaUserCallerLogged()) {
        LOG_EVENT_START_EX(NANGA_CAT_KERNEL, FALSE)
        entry->Param1 = (ULONG64)DesiredAccess;
        CopyObjectAttributesNameSafe(entry->DataPayload, ObjectAttributes);
        LOG_EVENT_END(g_SSN_NtOpenEvent, FALSE)
    }
    InterlockedDecrement(&g_ActiveHookCalls);
    return status;
}

static NTSTATUS HookedNtSetEvent(HANDLE EventHandle, PULONG PreviousState)
{
    InterlockedIncrement(&g_ActiveHookCalls);
    NTSTATUS status = ((NtSetEvent_t2)g_OrigAddr_NtSetEvent)(EventHandle, PreviousState);
    DRIVER_AUDIT_TARGET* dt = DaStackFindTargetFrame();
    if (dt) {
        DaLogDriverSyscall(dt, g_SSN_NtSetEvent, status, NULL, NULL, 0, NULL, 0);
        InterlockedDecrement(&g_ActiveHookCalls);
        return status;
    }
    if (DaUserCallerLogged()) {
        LOG_EVENT_START_EX(NANGA_CAT_KERNEL, FALSE)
        entry->Param1 = (ULONG64)(ULONG_PTR)EventHandle;
        StampHandleName(EventHandle, entry->DataPayload);
        LOG_EVENT_END(g_SSN_NtSetEvent, FALSE)
    }
    InterlockedDecrement(&g_ActiveHookCalls);
    return status;
}

static NTSTATUS HookedNtOpenDirObj(PHANDLE DirectoryHandle, ACCESS_MASK DesiredAccess,
    POBJECT_ATTRIBUTES ObjectAttributes)
{
    InterlockedIncrement(&g_ActiveHookCalls);
    NTSTATUS status = ((ZwOpenDirectoryObject_t)g_OrigAddr_NtOpenDirObj)(
        DirectoryHandle, DesiredAccess, ObjectAttributes);
    DRIVER_AUDIT_TARGET* dt = DaStackFindTargetFrame();
    if (dt) {
        ULONG64 p[1] = { (ULONG64)DesiredAccess };
        PCUNICODE_STRING on = DaReadObjAttrName(ObjectAttributes);
        DaLogDriverSyscall(dt, g_SSN_NtOpenDirObj, status, on, p, 1, NULL, 0);
        InterlockedDecrement(&g_ActiveHookCalls);
        return status;
    }
    if (DaUserCallerLogged()) {
        LOG_EVENT_START_EX(NANGA_CAT_KERNEL, FALSE)
        entry->Param1 = (ULONG64)DesiredAccess;
        CopyObjectAttributesNameSafe(entry->DataPayload, ObjectAttributes);
        LOG_EVENT_END(g_SSN_NtOpenDirObj, FALSE)
    }
    InterlockedDecrement(&g_ActiveHookCalls);
    return status;
}

// ---------------------------------------------------------------------------
// Phase 2: inline detours on curated ntoskrnl exports (SSN 0xD04).
// FIXED:
//   - Correct prototypes for MmAllocateContiguousMemory (2 args) & ObReferenceObjectByName.
//   - Uses _ReturnAddress() for direct caller attribution.
//   - Publishes *spec->OriginalOut = tramp BEFORE patching target code.
//   - Uses SafeWriteKernelMemory() (MDL + IPI stop-the-world barrier).
// ---------------------------------------------------------------------------
#ifndef NANGA_DISABLE_DRIVER_INLINE_HOOKS

static NTSTATUS (*Da_O_PsLookupProcessByProcessId)(HANDLE, PEPROCESS*);
static NTSTATUS (*Da_O_PsLookupThreadByThreadId)(HANDLE, PETHREAD*);
static VOID     (*Da_O_KeStackAttachProcess)(PEPROCESS, PKAPC_STATE);
static VOID     (*Da_O_KeUnstackDetachProcess)(PKAPC_STATE);
static NTSTATUS (*Da_O_MmCopyVirtualMemory)(PEPROCESS, PVOID, PEPROCESS, PVOID,
                                            SIZE_T, KPROCESSOR_MODE, PSIZE_T);
static PVOID    (*Da_O_MmAllocateContiguousMemory)(SIZE_T, PHYSICAL_ADDRESS);
static PVOID    (*Da_O_MmMapIoSpace)(PHYSICAL_ADDRESS, SIZE_T, MEMORY_CACHING_TYPE);
static NTSTATUS (*Da_O_ObReferenceObjectByHandle)(HANDLE, ACCESS_MASK,
    POBJECT_TYPE, KPROCESSOR_MODE, PVOID*, POBJECT_HANDLE_INFORMATION);
static NTSTATUS (*Da_O_ObReferenceObjectByName)(PUNICODE_STRING, ULONG,
    PACCESS_TOKEN, ACCESS_MASK, POBJECT_TYPE, KPROCESSOR_MODE, PVOID, PVOID*);
static PMDL     (*Da_O_IoAllocateMdl)(PVOID, ULONG, BOOLEAN, BOOLEAN, PIRP);

static VOID DaLogApiEvent(const DRIVER_AUDIT_TARGET* t, const CHAR* apiName,
                          NTSTATUS status, ULONG64 result,
                          const ULONG64* p, ULONG np, PCUNICODE_STRING nameArg)
{
    ULONG seq = 0;
    PSYSCALL_LOG_ENTRY e = DaClaim(&seq);
    if (!e) return;
    DaStampTargetName(e, t);
    if (p) {
        for (ULONG i = 0; i < np && i < 8; i++) (&e->Param1)[i] = p[i];
    }
    if (apiName) CopyAsciiToPayload(e->DataPayload, (const UCHAR*)apiName);
    if (nameArg) {
        UNICODE_STRING localUs = { 0 };
        if (SafeCopyKernel(&localUs, nameArg, sizeof(localUs)) && localUs.Buffer && localUs.Length) {
            ULONG pos = 0;
            while (pos < MAX_PAYLOAD - 1 && e->DataPayload[pos]) pos++;
            if (pos < MAX_PAYLOAD - 2) {
                ULONG n = localUs.Length / sizeof(WCHAR);
                if (n > MAX_PAYLOAD - 2 - pos) n = MAX_PAYLOAD - 2 - pos;
                WCHAR wbuf[MAX_PAYLOAD];
                if (n > 0 && SafeCopyKernel(wbuf, localUs.Buffer, n * sizeof(WCHAR))) {
                    e->DataPayload[pos++] = '|';
                    for (ULONG i = 0; i < n; i++) e->DataPayload[pos + i] = (UCHAR)wbuf[i];
                    e->DataPayload[pos + n] = 0;
                }
            }
        }
    }
    e->Returns.BaseAddress = result;
    DaCommit(e, SSN_DRIVER_API, status, seq);
}

static NTSTATUS Da_W_PsLookupProcessByProcessId(HANDLE ProcessId, PEPROCESS* Process)
{
    InterlockedIncrement(&g_ActiveHookCalls);
    DRIVER_AUDIT_TARGET* dt = DaCallerIsTargetDirectAddr(_ReturnAddress());
    NTSTATUS st = Da_O_PsLookupProcessByProcessId(ProcessId, Process);
    if (dt) {
        PEPROCESS outEp = NULL;
        if (NT_SUCCESS(st) && Process) SafeCopyKernel(&outEp, Process, sizeof(outEp));
        ULONG64 p[2] = { (ULONG64)(ULONG_PTR)ProcessId, (ULONG64)(ULONG_PTR)outEp };
        DaLogApiEvent(dt, "PsLookupProcessByProcessId", st, 0, p, 2, NULL);
    }
    InterlockedDecrement(&g_ActiveHookCalls);
    return st;
}

static NTSTATUS Da_W_PsLookupThreadByThreadId(HANDLE ThreadId, PETHREAD* Thread)
{
    InterlockedIncrement(&g_ActiveHookCalls);
    DRIVER_AUDIT_TARGET* dt = DaCallerIsTargetDirectAddr(_ReturnAddress());
    NTSTATUS st = Da_O_PsLookupThreadByThreadId(ThreadId, Thread);
    if (dt) {
        PETHREAD outEt = NULL;
        if (NT_SUCCESS(st) && Thread) SafeCopyKernel(&outEt, Thread, sizeof(outEt));
        ULONG64 p[2] = { (ULONG64)(ULONG_PTR)ThreadId, (ULONG64)(ULONG_PTR)outEt };
        DaLogApiEvent(dt, "PsLookupThreadByThreadId", st, 0, p, 2, NULL);
    }
    InterlockedDecrement(&g_ActiveHookCalls);
    return st;
}

static VOID Da_W_KeStackAttachProcess(PEPROCESS Process, PKAPC_STATE ApcState)
{
    InterlockedIncrement(&g_ActiveHookCalls);
    DRIVER_AUDIT_TARGET* dt = DaCallerIsTargetDirectAddr(_ReturnAddress());
    Da_O_KeStackAttachProcess(Process, ApcState);
    if (dt) {
        ULONG64 p[1] = { (ULONG64)(ULONG_PTR)Process };
        DaLogApiEvent(dt, "KeStackAttachProcess", STATUS_SUCCESS, 0, p, 1, NULL);
    }
    InterlockedDecrement(&g_ActiveHookCalls);
}

static VOID Da_W_KeUnstackDetachProcess(PKAPC_STATE ApcState)
{
    InterlockedIncrement(&g_ActiveHookCalls);
    DRIVER_AUDIT_TARGET* dt = DaCallerIsTargetDirectAddr(_ReturnAddress());
    Da_O_KeUnstackDetachProcess(ApcState);
    if (dt) {
        DaLogApiEvent(dt, "KeUnstackDetachProcess", STATUS_SUCCESS, 0, NULL, 0, NULL);
    }
    InterlockedDecrement(&g_ActiveHookCalls);
}

static NTSTATUS Da_W_MmCopyVirtualMemory(PEPROCESS FromProcess, PVOID FromAddress,
    PEPROCESS ToProcess, PVOID ToAddress, SIZE_T BufferSize,
    KPROCESSOR_MODE PreviousMode, PSIZE_T BytesCopied)
{
    InterlockedIncrement(&g_ActiveHookCalls);
    DRIVER_AUDIT_TARGET* dt = DaCallerIsTargetDirectAddr(_ReturnAddress());
    NTSTATUS st = Da_O_MmCopyVirtualMemory(FromProcess, FromAddress, ToProcess,
                                           ToAddress, BufferSize, PreviousMode, BytesCopied);
    if (dt) {
        SIZE_T copied = 0;
        if (NT_SUCCESS(st) && BytesCopied) SafeCopyKernel(&copied, BytesCopied, sizeof(copied));
        ULONG64 p[7] = { (ULONG64)(ULONG_PTR)FromProcess, (ULONG64)(ULONG_PTR)FromAddress,
                         (ULONG64)(ULONG_PTR)ToProcess,   (ULONG64)(ULONG_PTR)ToAddress,
                         (ULONG64)BufferSize, (ULONG64)PreviousMode,
                         (ULONG64)copied };
        DaLogApiEvent(dt, "MmCopyVirtualMemory", st, 0, p, 7, NULL);
    }
    InterlockedDecrement(&g_ActiveHookCalls);
    return st;
}

static PVOID Da_W_MmAllocateContiguousMemory(SIZE_T NumberOfBytes, PHYSICAL_ADDRESS HighestAcceptableAddress)
{
    InterlockedIncrement(&g_ActiveHookCalls);
    DRIVER_AUDIT_TARGET* dt = DaCallerIsTargetDirectAddr(_ReturnAddress());
    PVOID r = Da_O_MmAllocateContiguousMemory(NumberOfBytes, HighestAcceptableAddress);
    if (dt) {
        ULONG64 p[2] = { (ULONG64)NumberOfBytes, (ULONG64)HighestAcceptableAddress.QuadPart };
        DaLogApiEvent(dt, "MmAllocateContiguousMemory", STATUS_SUCCESS, (ULONG64)(ULONG_PTR)r, p, 2, NULL);
    }
    InterlockedDecrement(&g_ActiveHookCalls);
    return r;
}

static PVOID Da_W_MmMapIoSpace(PHYSICAL_ADDRESS PhysicalAddress, SIZE_T NumberOfBytes,
                               MEMORY_CACHING_TYPE CacheType)
{
    InterlockedIncrement(&g_ActiveHookCalls);
    DRIVER_AUDIT_TARGET* dt = DaCallerIsTargetDirectAddr(_ReturnAddress());
    PVOID r = Da_O_MmMapIoSpace(PhysicalAddress, NumberOfBytes, CacheType);
    if (dt) {
        ULONG64 p[3] = { (ULONG64)PhysicalAddress.QuadPart, (ULONG64)NumberOfBytes, (ULONG64)CacheType };
        DaLogApiEvent(dt, "MmMapIoSpace", STATUS_SUCCESS, (ULONG64)(ULONG_PTR)r, p, 3, NULL);
    }
    InterlockedDecrement(&g_ActiveHookCalls);
    return r;
}

static NTSTATUS Da_W_ObReferenceObjectByHandle(HANDLE Handle, ACCESS_MASK DesiredAccess,
    POBJECT_TYPE ObjectType, KPROCESSOR_MODE AccessMode, PVOID* Object,
    POBJECT_HANDLE_INFORMATION HandleInformation)
{
    InterlockedIncrement(&g_ActiveHookCalls);
    DRIVER_AUDIT_TARGET* dt = DaCallerIsTargetDirectAddr(_ReturnAddress());
    NTSTATUS st = Da_O_ObReferenceObjectByHandle(Handle, DesiredAccess, ObjectType,
                                                 AccessMode, Object, HandleInformation);
    if (dt) {
        PVOID outObj = NULL;
        if (NT_SUCCESS(st) && Object) SafeCopyKernel(&outObj, Object, sizeof(outObj));
        ULONG64 p[4] = { (ULONG64)(ULONG_PTR)Handle, (ULONG64)DesiredAccess,
                         (ULONG64)AccessMode, (ULONG64)(ULONG_PTR)outObj };
        DaLogApiEvent(dt, "ObReferenceObjectByHandle", st, 0, p, 4, NULL);
    }
    InterlockedDecrement(&g_ActiveHookCalls);
    return st;
}

static NTSTATUS Da_W_ObReferenceObjectByName(PUNICODE_STRING ObjectName, ULONG Attributes,
    PACCESS_TOKEN PassedGrants, ACCESS_MASK DesiredAccess, POBJECT_TYPE ObjectType,
    KPROCESSOR_MODE AccessMode, PVOID ParseContext, PVOID* Object)
{
    InterlockedIncrement(&g_ActiveHookCalls);
    DRIVER_AUDIT_TARGET* dt = DaCallerIsTargetDirectAddr(_ReturnAddress());
    NTSTATUS st = Da_O_ObReferenceObjectByName(ObjectName, Attributes, PassedGrants,
        DesiredAccess, ObjectType, AccessMode, ParseContext, Object);
    if (dt) {
        ULONG64 p[2] = { (ULONG64)Attributes, (ULONG64)DesiredAccess };
        DaLogApiEvent(dt, "ObReferenceObjectByName", st, 0, p, 2, NT_SUCCESS(st) ? ObjectName : NULL);
    }
    InterlockedDecrement(&g_ActiveHookCalls);
    return st;
}

static PMDL Da_W_IoAllocateMdl(PVOID VirtualAddress, ULONG Length,
    BOOLEAN SecondaryBuffer, BOOLEAN ChargeQuota, PIRP Irp)
{
    InterlockedIncrement(&g_ActiveHookCalls);
    DRIVER_AUDIT_TARGET* dt = DaCallerIsTargetDirectAddr(_ReturnAddress());
    PMDL r = Da_O_IoAllocateMdl(VirtualAddress, Length, SecondaryBuffer, ChargeQuota, Irp);
    if (dt) {
        ULONG64 p[5] = { (ULONG64)(ULONG_PTR)VirtualAddress, (ULONG64)Length,
                         (ULONG64)(SecondaryBuffer ? 1 : 0), (ULONG64)(ChargeQuota ? 1 : 0),
                         (ULONG64)(ULONG_PTR)Irp };
        DaLogApiEvent(dt, "IoAllocateMdl", STATUS_SUCCESS, (ULONG64)(ULONG_PTR)r, p, 5, NULL);
    }
    InterlockedDecrement(&g_ActiveHookCalls);
    return r;
}

typedef struct _DA_INLINE_SPEC {
    const CHAR* Name;
    PVOID       Wrapper;
    PVOID*      OriginalOut;
    PVOID       Target;
    PVOID       Trampoline;
    UCHAR       OrigBytes[14];
    ULONG       PatchLen;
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
    { "ObReferenceObjectByHandle",  Da_W_ObReferenceObjectByHandle,  (PVOID*)&Da_O_ObReferenceObjectByHandle },
    { "ObReferenceObjectByName",    Da_W_ObReferenceObjectByName,    (PVOID*)&Da_O_ObReferenceObjectByName },
    { "IoAllocateMdl",              Da_W_IoAllocateMdl,              (PVOID*)&Da_O_IoAllocateMdl },
};
#define DA_INLINE_SPEC_COUNT (sizeof(g_DaInlineSpecs) / sizeof(g_DaInlineSpecs[0]))

#define DA_PATCH_LEN 12

static BOOLEAN DaInstallOneInlineHook(DA_INLINE_SPEC* spec, PUCHAR tramp)
{
    PUCHAR tgt = (PUCHAR)spec->Target;
    if (!tgt || !MmIsAddressValid(tgt)) return FALSE;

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

    // Build trampoline FIRST.
    RtlCopyMemory(tramp, tgt, stolen);
    tramp[stolen]     = 0xFF;
    tramp[stolen + 1] = 0x25;
    *(ULONG*)(tramp + stolen + 2) = 0;
    *(PVOID*)(tramp + stolen + 6) = (PVOID)(tgt + stolen);

    RtlCopyMemory(spec->OrigBytes, tgt, stolen);
    spec->Trampoline = tramp;
    spec->PatchLen   = stolen;

    // CRITICAL FIX: publish trampoline pointer BEFORE patching target code!
    *spec->OriginalOut = tramp;
    MemoryBarrier();

    UCHAR patch[14];
    RtlFillMemory(patch, sizeof(patch), 0x90);
    patch[0] = 0x48; patch[1] = 0xB8;
    *(PVOID*)(patch + 2) = spec->Wrapper;
    patch[10] = 0xFF; patch[11] = 0xE0;

    // Atomic IPI stop-the-world MDL patch — zero torn-instruction window!
    if (!SafeWriteKernelMemory(tgt, patch, stolen)) {
        *spec->OriginalOut = NULL;
        return FALSE;
    }

    spec->Active = TRUE;
    DbgPrint("[SyscallLogger] inline hook installed: %s (stolen %lu)\n", spec->Name, stolen);
    return TRUE;
}

static VOID DaInstallInlineHooks(VOID)
{
    if (g_DaInlineInstalled) return;
    g_DaInlineInstalled = TRUE;

    PVOID ntBase = NULL;
    PDA_SYS_MODULE_LIST mods = DaQueryModuleList();
    if (mods && mods->NumberOfModules > 0) ntBase = mods->Modules[0].ImageBase;
    DaFreeModuleList(mods);
    if (!ntBase) return;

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
    DbgPrint("[SyscallLogger] inline hooks: %lu/%lu installed\n", installed, (ULONG)DA_INLINE_SPEC_COUNT);
}

static VOID DaRestoreInlineHooks(VOID)
{
    for (ULONG i = 0; i < DA_INLINE_SPEC_COUNT; i++) {
        DA_INLINE_SPEC* spec = &g_DaInlineSpecs[i];
        if (!spec->Active || !spec->Target) continue;
        SafeWriteKernelMemory(spec->Target, spec->OrigBytes, spec->PatchLen ? spec->PatchLen : DA_PATCH_LEN);
        spec->Active = FALSE;
    }
}

#else
static VOID DaInstallInlineHooks(VOID) {}
static VOID DaRestoreInlineHooks(VOID) {}
#endif
