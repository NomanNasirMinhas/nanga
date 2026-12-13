#include <fltKernel.h>
#include <dontuse.h>
#include "nanga_shared.h"

#pragma prefast(disable:__WARNING_ENCODE_MEMBER_FUNCTION_POINTER, "Not valid for kernel mode drivers")

#define NANGA_MF_TAG 'fMgN'

PFLT_FILTER g_FilterHandle = NULL;
PVOID       g_RingBuffer   = NULL;
HANDLE      g_hSection     = NULL;

#define MF_RING_MDL_CHUNK_SIZE (4U * 1024U * 1024U)
#define MF_MAX_RING_MDLS       32
static PMDL  g_RingMdls[MF_MAX_RING_MDLS];
static ULONG g_RingMdlCount = 0;

static BOOLEAN MfSafeCopyKernel(PVOID dst, const VOID* src, SIZE_T len) {
    if (!dst || !src || len == 0) return FALSE;
    MM_COPY_ADDRESS addr;
    addr.VirtualAddress = (PVOID)src;
    SIZE_T copied = 0;
    return NT_SUCCESS(MmCopyMemory(dst, addr, len, MM_COPY_MEMORY_VIRTUAL, &copied)) && copied == len;
}

static VOID MfUnlockRingBuffer(VOID) {
    for (ULONG i = 0; i < g_RingMdlCount; i++) {
        if (g_RingMdls[i]) {
            MmUnlockPages(g_RingMdls[i]);
            IoFreeMdl(g_RingMdls[i]);
            g_RingMdls[i] = NULL;
        }
    }
    g_RingMdlCount = 0;
}

static BOOLEAN MfLockRingBuffer(PVOID base, SIZE_T totalSize) {
    g_RingMdlCount = 0;
    SIZE_T offset = 0;
    while (offset < totalSize) {
        if (g_RingMdlCount >= MF_MAX_RING_MDLS) {
            MfUnlockRingBuffer();
            return FALSE;
        }
        SIZE_T chunk = totalSize - offset;
        if (chunk > MF_RING_MDL_CHUNK_SIZE) chunk = MF_RING_MDL_CHUNK_SIZE;
        PMDL mdl = IoAllocateMdl((PUCHAR)base + offset, (ULONG)chunk, FALSE, FALSE, NULL);
        if (!mdl) {
            MfUnlockRingBuffer();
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
            MfUnlockRingBuffer();
            return FALSE;
        }
        g_RingMdls[g_RingMdlCount++] = mdl;
        offset += chunk;
    }
    return TRUE;
}

extern PCHAR  PsGetProcessImageFileName(PEPROCESS Process);
extern HANDLE PsGetProcessInheritedFromUniqueProcessId(PEPROCESS Process);

// ===================================================================
// Stream Context: caches normalized file name once per file stream
// (populated in PostCreate) so PreRead/PreWrite/PreSetInfo/etc. avoid
// repeated expensive FltGetFileNameInformation calls in NTFS.
// ===================================================================
typedef struct _NANGA_STREAM_CONTEXT {
    USHORT NameLen;
    UCHAR  Name[MAX_PAYLOAD];
} NANGA_STREAM_CONTEXT, *PNANGA_STREAM_CONTEXT;

// ===================================================================
// IRQL-Safe Sharded PID Cache (EX_SPIN_LOCK)
// ===================================================================
#define MF_PID_CACHE_BUCKETS 1024
typedef struct _MF_PID_ENTRY {
    ULONG   Pid;
    ULONG   Ppid;
    UCHAR   Image[MAX_IMAGE_NAME];
    BOOLEAN Valid;
} MF_PID_ENTRY;

static MF_PID_ENTRY g_MfPidCache[MF_PID_CACHE_BUCKETS];
static EX_SPIN_LOCK g_MfPidLock = 0;

static __forceinline ULONG MfPidHash(ULONG pid) {
    return ((pid >> 2) * 2654435761u) & (MF_PID_CACHE_BUCKETS - 1);
}

static VOID MfResolvePidInfo(ULONG pid, PULONG outPpid, PUCHAR outImage16) {
    if (outPpid)    *outPpid = 0;
    if (outImage16) RtlZeroMemory(outImage16, MAX_IMAGE_NAME);
    if (pid == 0) return;

    ULONG slot = MfPidHash(pid);
    KIRQL irql = ExAcquireSpinLockShared(&g_MfPidLock);
    if (g_MfPidCache[slot].Valid && g_MfPidCache[slot].Pid == pid) {
        if (outPpid) *outPpid = g_MfPidCache[slot].Ppid;
        if (outImage16) RtlCopyMemory(outImage16, g_MfPidCache[slot].Image, MAX_IMAGE_NAME);
        ExReleaseSpinLockShared(&g_MfPidLock, irql);
        return;
    }
    ExReleaseSpinLockShared(&g_MfPidLock, irql);

    // PsLookupProcessByProcessId requires IRQL <= APC_LEVEL.
    if (KeGetCurrentIrql() > APC_LEVEL) return;

    PEPROCESS ep = NULL;
    if (NT_SUCCESS(PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)pid, &ep))) {
        UCHAR localImg[MAX_IMAGE_NAME] = { 0 };
        PCHAR img = PsGetProcessImageFileName(ep);
        if (img) RtlCopyMemory(localImg, img, MAX_IMAGE_NAME - 1);
        ULONG localPpid = (ULONG)(ULONG_PTR)PsGetProcessInheritedFromUniqueProcessId(ep);
        ObDereferenceObject(ep);

        if (outPpid) *outPpid = localPpid;
        if (outImage16) RtlCopyMemory(outImage16, localImg, MAX_IMAGE_NAME);

        irql = ExAcquireSpinLockExclusive(&g_MfPidLock);
        g_MfPidCache[slot].Pid   = pid;
        g_MfPidCache[slot].Ppid  = localPpid;
        RtlCopyMemory(g_MfPidCache[slot].Image, localImg, MAX_IMAGE_NAME);
        g_MfPidCache[slot].Valid = TRUE;
        ExReleaseSpinLockExclusive(&g_MfPidLock, irql);
    }
}

// ===================================================================
// Policy & PID Filtering Helpers
// ===================================================================
static BOOLEAN MfStrEqualsCI(const UCHAR* a, const UCHAR* b) {
    for (ULONG i = 0; i < MAX_IMAGE_NAME; i++) {
        CHAR ca = (CHAR)a[i], cb = (CHAR)b[i];
        if (ca >= 'A' && ca <= 'Z') ca = (CHAR)(ca + 32);
        if (cb >= 'A' && cb <= 'Z') cb = (CHAR)(cb + 32);
        if (ca != cb) return FALSE;
        if (ca == 0) return TRUE;
    }
    return TRUE;
}

static BOOLEAN MfIsTrackedPid(PSYSCALL_LOG_BUFFER logBuf, ULONG pid) {
    if (!logBuf || pid <= 4) return FALSE;
    LONG cnt = logBuf->PidCount;
    if (cnt < 0) cnt = 0;
    if (cnt > MAX_TRACKED_PIDS) cnt = MAX_TRACKED_PIDS;
    for (LONG i = 0; i < cnt; i++) {
        if (logBuf->TrackedPids[i] == pid) return TRUE;
    }
    return FALSE;
}

static BOOLEAN MfIsExcludedImage(PSYSCALL_LOG_BUFFER logBuf, const UCHAR* image16) {
    if (!logBuf || !image16 || !image16[0]) return FALSE;
    LONG cnt = logBuf->Policy.ExcludedImageCount;
    if (cnt <= 0) return FALSE;
    if (cnt > MAX_EXCLUDED_IMAGES) cnt = MAX_EXCLUDED_IMAGES;
    for (LONG i = 0; i < cnt; i++) {
        if (logBuf->Policy.ExcludedImages[i][0] &&
            MfStrEqualsCI(image16, logBuf->Policy.ExcludedImages[i])) {
            return TRUE;
        }
    }
    return FALSE;
}

static BOOLEAN MfShouldLog(PSYSCALL_LOG_BUFFER logBuf, ULONG callerPid,
                           PULONG outPpid, PUCHAR outImage16) {
    if (!logBuf || !logBuf->CaptureEnabled) return FALSE;
    if (!(logBuf->Policy.CategoryMask & NANGA_CAT_FILE)) return FALSE;
    ULONG inj = logBuf->InjectorPid;
    if (inj && callerPid == inj) return FALSE;
    if (logBuf->Policy.FilterMode == NANGA_FILTER_TARGETED_ONLY) {
        if (!MfIsTrackedPid(logBuf, callerPid)) return FALSE;
    }
    MfResolvePidInfo(callerPid, outPpid, outImage16);
    if (MfIsExcludedImage(logBuf, outImage16)) return FALSE;
    return TRUE;
}

// ===================================================================
// Per-CPU Lock-Free Ring Claim & Atomic Sequence Commit
// ===================================================================
static PSYSCALL_LOG_ENTRY MfClaimEntry(PSYSCALL_LOG_BUFFER logBuf, ULONG callerPid,
                                       ULONG ppid, const UCHAR* image16,
                                       PULONG outSeq) {
    ULONG cpu = KeGetCurrentProcessorNumberEx(NULL) & (RING_CPU_LANES - 1);
    PCPU_RING_BUFFER lane = &logBuf->Lanes[cpu];
    LONG rawIdx = InterlockedIncrement(&lane->WriteIndex) - 1;
    ULONG slot = (ULONG)rawIdx & (PER_CPU_RING_SIZE - 1);
    PSYSCALL_LOG_ENTRY e = &lane->Entries[slot];

    // Invalidate sequence first so reader knows slot is mid-write.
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
    RtlCopyMemory(e->ImageName, image16, MAX_IMAGE_NAME);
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

static __forceinline VOID MfCommitEntry(PSYSCALL_LOG_ENTRY e, ULONG ssn, ULONG seq) {
    e->SSN = ssn;
    MemoryBarrier();
    e->Sequence = seq;
}

// ===================================================================
// File Name Resolution (Stream Context fast-path + fallback)
// ===================================================================
static VOID QueryFileNameFallback(PFLT_CALLBACK_DATA Data, PUCHAR Dest) {
    Dest[0] = 0;
    KIRQL irql = KeGetCurrentIrql();
    if (irql >= DISPATCH_LEVEL) {
        RtlCopyMemory(Dest, "<HighIRQL>", 11);
        return;
    }
    // FltGetFileNameInformation with QUERY_DEFAULT / NORMALIZED issues re-entrant
    // filesystem IRPs and is ONLY legal at PASSIVE_LEVEL with IoGetTopLevelIrp() == NULL.
    // At APC_LEVEL, under a top-level IRP, or during paging-file creates, restrict to
    // cache-only opened name lookups to avoid FSD deadlocks, stack overflow, and 0xF5.
    BOOLEAN allowQuery = (irql == PASSIVE_LEVEL) &&
                         (IoGetTopLevelIrp() == NULL) &&
                         !(Data->Iopb->MajorFunction == IRP_MJ_CREATE &&
                           (Data->Iopb->OperationFlags & SL_OPEN_PAGING_FILE));
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    NTSTATUS status = STATUS_UNSUCCESSFUL;
    if (allowQuery) {
        status = FltGetFileNameInformation(
            Data, FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_ALWAYS_ALLOW_CACHE_LOOKUP, &nameInfo);
        if (!NT_SUCCESS(status)) {
            status = FltGetFileNameInformation(
                Data, FLT_FILE_NAME_OPENED | FLT_FILE_NAME_QUERY_CACHE_ONLY, &nameInfo);
        }
    } else {
        status = FltGetFileNameInformation(
            Data, FLT_FILE_NAME_OPENED | FLT_FILE_NAME_QUERY_CACHE_ONLY, &nameInfo);
    }
    if (NT_SUCCESS(status) && nameInfo) {
        FltParseFileNameInformation(nameInfo);
        if (nameInfo->Name.Buffer && nameInfo->Name.Length > 0) {
            ULONG len = nameInfo->Name.Length / sizeof(WCHAR);
            if (len > MAX_PAYLOAD - 1) len = MAX_PAYLOAD - 1;
            for (ULONG i = 0; i < len; i++) {
                WCHAR w = nameInfo->Name.Buffer[i];
                Dest[i] = (w < 0x80) ? (UCHAR)w : '?';
            }
            Dest[len] = '\0';
        } else {
            RtlCopyMemory(Dest, "<Unknown File>", 15);
        }
        FltReleaseFileNameInformation(nameInfo);
    } else {
        RtlCopyMemory(Dest, "<Unknown File>", 15);
    }
}

static VOID GetFileNameCached(PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS FltObjects, PUCHAR Dest) {
    if (FltObjects && FltObjects->FileObject && KeGetCurrentIrql() <= APC_LEVEL) {
        PNANGA_STREAM_CONTEXT ctx = NULL;
        if (NT_SUCCESS(FltGetStreamContext(FltObjects->Instance, FltObjects->FileObject, (PFLT_CONTEXT*)&ctx)) && ctx) {
            if (ctx->NameLen > 0) {
                USHORT copyLen = ctx->NameLen;
                if (copyLen > MAX_PAYLOAD - 1) copyLen = MAX_PAYLOAD - 1;
                RtlCopyMemory(Dest, ctx->Name, copyLen);
                Dest[copyLen] = '\0';
                FltReleaseContext(ctx);
                return;
            }
            FltReleaseContext(ctx);
        }
    }
    QueryFileNameFallback(Data, Dest);
}

static VOID CacheStreamFileName(PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS FltObjects, const UCHAR* name) {
    if (!FltObjects || !FltObjects->FileObject || !name || !name[0]) return;
    if (KeGetCurrentIrql() > APC_LEVEL) return;
    if (FltObjects->FileObject->Flags & FO_STREAM_FILE) return;

    PNANGA_STREAM_CONTEXT ctx = NULL;
    NTSTATUS st = FltAllocateContext(
        g_FilterHandle, FLT_STREAM_CONTEXT, sizeof(NANGA_STREAM_CONTEXT),
        NonPagedPoolNx, (PFLT_CONTEXT*)&ctx);
    if (!NT_SUCCESS(st) || !ctx) return;

    ULONG len = 0;
    while (len < MAX_PAYLOAD - 1 && name[len]) { ctx->Name[len] = name[len]; len++; }
    ctx->Name[len] = '\0';
    ctx->NameLen = (USHORT)len;

    PNANGA_STREAM_CONTEXT oldCtx = NULL;
    FltSetStreamContext(FltObjects->Instance, FltObjects->FileObject,
                        FLT_SET_CONTEXT_REPLACE_IF_EXISTS, ctx, (PFLT_CONTEXT*)&oldCtx);
    if (oldCtx) FltReleaseContext(oldCtx);
    FltReleaseContext(ctx);
    UNREFERENCED_PARAMETER(Data);
}

// ===================================================================
// File System Callbacks
// ===================================================================

// PreCreate: detect delete-on-close / supersede / overwrite to trigger
// forensic pre-overwrite snapshot, and request PostCreate to capture the
// final IoStatus and populate the stream name context.
FLT_PREOP_CALLBACK_STATUS PreCreate(PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS FltObjects, PVOID *CompletionContext) {
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);
    if (Data->Iopb->OperationFlags & SL_OPEN_PAGING_FILE) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    PSYSCALL_LOG_BUFFER logBuf = (PSYSCALL_LOG_BUFFER)g_RingBuffer;
    if (!logBuf || !logBuf->CaptureEnabled) return FLT_PREOP_SUCCESS_NO_CALLBACK;

    ULONG callerPid = FltGetRequestorProcessId(Data);
    ULONG ppid = 0; UCHAR img[MAX_IMAGE_NAME];
    if (!MfShouldLog(logBuf, callerPid, &ppid, img)) return FLT_PREOP_SUCCESS_NO_CALLBACK;

    ULONG opts = Data->Iopb->Parameters.Create.Options;
    ULONG createOpts = opts & 0x00FFFFFF;
    ULONG disp = (opts >> 24) & 0xFF;

    // Emit pre-overwrite / delete-on-close snapshot trigger before the FS truncates the file.
    if ((createOpts & FILE_DELETE_ON_CLOSE) || disp == FILE_SUPERSEDE ||
        disp == FILE_OVERWRITE || disp == FILE_OVERWRITE_IF) {
        ULONG seq = 0;
        PSYSCALL_LOG_ENTRY e = MfClaimEntry(logBuf, callerPid, ppid, img, &seq);
        e->Param1 = (ULONG64)disp;
        e->Param2 = (ULONG64)createOpts;
        e->EntryFlags |= ENTRY_FLAG_DELETE_SNAPSHOT;
        QueryFileNameFallback(Data, e->DataPayload);
        MfCommitEntry(e, SSN_FS_DELETE_SNAPSHOT, seq);
    }

    return FLT_PREOP_SUCCESS_WITH_CALLBACK;
}

// PostCreate: runs at PASSIVE_LEVEL; caches normalized stream name and emits
// the complete NtCreateFile record with final IoStatus.Status & Information.
FLT_POSTOP_CALLBACK_STATUS PostCreate(PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS FltObjects, PVOID CompletionContext, FLT_POST_OPERATION_FLAGS Flags) {
    UNREFERENCED_PARAMETER(CompletionContext);
    if (Flags & FLTFL_POST_OPERATION_DRAINING) return FLT_POSTOP_FINISHED_PROCESSING;

    PSYSCALL_LOG_BUFFER logBuf = (PSYSCALL_LOG_BUFFER)g_RingBuffer;
    if (!logBuf || !logBuf->CaptureEnabled) return FLT_POSTOP_FINISHED_PROCESSING;

    ULONG callerPid = FltGetRequestorProcessId(Data);
    ULONG ppid = 0; UCHAR img[MAX_IMAGE_NAME];
    if (!MfShouldLog(logBuf, callerPid, &ppid, img)) return FLT_POSTOP_FINISHED_PROCESSING;

    UCHAR pathBuf[MAX_PAYLOAD];
    QueryFileNameFallback(Data, pathBuf);
    if (NT_SUCCESS(Data->IoStatus.Status) && Data->IoStatus.Status != STATUS_REPARSE) {
        CacheStreamFileName(Data, FltObjects, pathBuf);
    }

    ULONG seq = 0;
    PSYSCALL_LOG_ENTRY e = MfClaimEntry(logBuf, callerPid, ppid, img, &seq);
    ACCESS_MASK desired = Data->Iopb->Parameters.Create.SecurityContext
        ? Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess : 0;
    ULONG opts = Data->Iopb->Parameters.Create.Options;
    e->Param1 = (ULONG64)desired;
    e->Param2 = (ULONG64)(opts & 0x00FFFFFF);
    e->Param3 = (ULONG64)((opts >> 24) & 0xFF);
    e->Param4 = (ULONG64)Data->Iopb->Parameters.Create.FileAttributes;
    e->Param5 = (ULONG64)Data->Iopb->Parameters.Create.ShareAccess;
    e->Param6 = (ULONG64)Data->Iopb->Parameters.Create.AllocationSize.QuadPart;
    e->Param7 = (ULONG64)Data->Iopb->Parameters.Create.EaLength;
    e->Param8 = (ULONG64)Data->Iopb->Parameters.Create.EaBuffer;
    e->Returns.ResultStatus = (ULONG64)Data->IoStatus.Status;
    e->Returns.ReturnLength = (ULONG64)Data->IoStatus.Information;
    RtlCopyMemory(e->DataPayload, pathBuf, MAX_PAYLOAD);
    MfCommitEntry(e, 0xF01, seq);

    return FLT_POSTOP_FINISHED_PROCESSING;
}

FLT_PREOP_CALLBACK_STATUS PreWrite(PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS FltObjects, PVOID *CompletionContext) {
    UNREFERENCED_PARAMETER(CompletionContext);
    PSYSCALL_LOG_BUFFER logBuf = (PSYSCALL_LOG_BUFFER)g_RingBuffer;
    ULONG callerPid = FltGetRequestorProcessId(Data);
    ULONG ppid = 0; UCHAR img[MAX_IMAGE_NAME];
    if (!MfShouldLog(logBuf, callerPid, &ppid, img)) return FLT_PREOP_SUCCESS_NO_CALLBACK;

    ULONG seq = 0;
    PSYSCALL_LOG_ENTRY e = MfClaimEntry(logBuf, callerPid, ppid, img, &seq);
    ULONG writeLen = Data->Iopb->Parameters.Write.Length;
    e->Param1 = (ULONG64)writeLen;
    e->Param2 = (ULONG64)Data->Iopb->Parameters.Write.ByteOffset.QuadPart;
    e->Param3 = (ULONG64)Data->Iopb->Parameters.Write.Key;
    e->Param4 = (ULONG64)Data->Iopb->Parameters.Write.WriteBuffer;
    e->Param5 = (ULONG64)Data->Iopb->Parameters.Write.MdlAddress;
    GetFileNameCached(Data, FltObjects, e->DataPayload);

    ULONG copyLen = writeLen > MAX_WRITTEN_DATA ? MAX_WRITTEN_DATA : writeLen;
    if (copyLen > 0 && !(Data->Iopb->MinorFunction & (IRP_MN_MDL | IRP_MN_COMPLETE))) {
        PVOID writeBuf = Data->Iopb->Parameters.Write.WriteBuffer;
        PMDL  mdl      = Data->Iopb->Parameters.Write.MdlAddress;
        if (mdl) {
            if ((mdl->MdlFlags & (MDL_PAGES_LOCKED | MDL_SOURCE_IS_NONPAGED_POOL | MDL_MAPPED_TO_SYSTEM_VA)) != 0) {
                ULONG mdlBytes = MmGetMdlByteCount(mdl);
                if (copyLen > mdlBytes) copyLen = mdlBytes;
                if (copyLen > 0) {
                    PUCHAR mdlBuf = (PUCHAR)MmGetSystemAddressForMdlSafe(mdl, NormalPagePriority | MdlMappingNoExecute);
                    if (mdlBuf) {
                        RtlCopyMemory(e->WrittenData, mdlBuf, copyLen);
                        e->WrittenDataLen = (USHORT)copyLen;
                    }
                }
            }
        } else if (writeBuf && KeGetCurrentIrql() <= APC_LEVEL) {
            if (Data->RequestorMode == UserMode && !(Data->Flags & FLTFL_CALLBACK_DATA_SYSTEM_BUFFER)) {
                __try {
                    ProbeForRead(writeBuf, copyLen, 1);
                    RtlCopyMemory(e->WrittenData, writeBuf, copyLen);
                    e->WrittenDataLen = (USHORT)copyLen;
                } __except (EXCEPTION_EXECUTE_HANDLER) {
                    e->WrittenDataLen = 0;
                }
            } else {
                if (MfSafeCopyKernel(e->WrittenData, writeBuf, copyLen)) {
                    e->WrittenDataLen = (USHORT)copyLen;
                }
            }
        }
    }
    MfCommitEntry(e, 0xF02, seq);
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

FLT_PREOP_CALLBACK_STATUS PreSetInfo(PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS FltObjects, PVOID *CompletionContext) {
    UNREFERENCED_PARAMETER(CompletionContext);
    PSYSCALL_LOG_BUFFER logBuf = (PSYSCALL_LOG_BUFFER)g_RingBuffer;
    ULONG callerPid = FltGetRequestorProcessId(Data);
    ULONG ppid = 0; UCHAR img[MAX_IMAGE_NAME];
    if (!MfShouldLog(logBuf, callerPid, &ppid, img)) return FLT_PREOP_SUCCESS_NO_CALLBACK;

    ULONG infoClass = (ULONG)Data->Iopb->Parameters.SetFileInformation.FileInformationClass;
    ULONG seq = 0;
    PSYSCALL_LOG_ENTRY e = MfClaimEntry(logBuf, callerPid, ppid, img, &seq);
    e->Param1 = (ULONG64)infoClass;
    e->Param2 = (ULONG64)Data->Iopb->Parameters.SetFileInformation.Length;
    e->Param3 = (ULONG64)Data->Iopb->Parameters.SetFileInformation.InfoBuffer;
    e->Param4 = (ULONG64)Data->Iopb->Parameters.SetFileInformation.ParentOfTarget;
    GetFileNameCached(Data, FltObjects, e->DataPayload);

    // Flag FileDispositionInformation (13) or FileDispositionInformationEx (64) delete attempts
    // so the reader can snapshot the file before deletion completes.
    if (infoClass == FileDispositionInformation || infoClass == 64 /* FileDispositionInformationEx */) {
        BOOLEAN isDelete = FALSE;
        PVOID ibuf = Data->Iopb->Parameters.SetFileInformation.InfoBuffer;
        ULONG ilen = Data->Iopb->Parameters.SetFileInformation.Length;
        if (ibuf && ilen >= 1 && KeGetCurrentIrql() <= APC_LEVEL) {
            if (infoClass == FileDispositionInformation) {
                FILE_DISPOSITION_INFORMATION fdi = { 0 };
                if (MfSafeCopyKernel(&fdi, ibuf, sizeof(fdi))) {
                    isDelete = (fdi.DeleteFile != FALSE);
                }
            } else if (ilen >= sizeof(ULONG)) {
                ULONG dispFlags = 0;
                if (MfSafeCopyKernel(&dispFlags, ibuf, sizeof(dispFlags))) {
                    isDelete = ((dispFlags & 0x1 /* FILE_DISPOSITION_DELETE */) != 0);
                }
            }
        }
        if (isDelete) {
            e->EntryFlags |= ENTRY_FLAG_DELETE_SNAPSHOT;
        }
    }
    MfCommitEntry(e, 0xF03, seq);
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

FLT_PREOP_CALLBACK_STATUS PreDeviceControl(PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS FltObjects, PVOID *CompletionContext) {
    UNREFERENCED_PARAMETER(CompletionContext);
    PSYSCALL_LOG_BUFFER logBuf = (PSYSCALL_LOG_BUFFER)g_RingBuffer;
    ULONG callerPid = FltGetRequestorProcessId(Data);
    ULONG ppid = 0; UCHAR img[MAX_IMAGE_NAME];
    if (!MfShouldLog(logBuf, callerPid, &ppid, img)) return FLT_PREOP_SUCCESS_NO_CALLBACK;

    ULONG seq = 0;
    PSYSCALL_LOG_ENTRY e = MfClaimEntry(logBuf, callerPid, ppid, img, &seq);
    e->Param1 = (ULONG64)Data->Iopb->Parameters.DeviceIoControl.Common.IoControlCode;
    e->Param2 = (ULONG64)Data->Iopb->Parameters.DeviceIoControl.Common.InputBufferLength;
    e->Param3 = (ULONG64)Data->Iopb->Parameters.DeviceIoControl.Common.OutputBufferLength;
    GetFileNameCached(Data, FltObjects, e->DataPayload);
    MfCommitEntry(e, 0xF04, seq);
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

FLT_PREOP_CALLBACK_STATUS PreQueryInfo(PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS FltObjects, PVOID *CompletionContext) {
    UNREFERENCED_PARAMETER(CompletionContext);
    PSYSCALL_LOG_BUFFER logBuf = (PSYSCALL_LOG_BUFFER)g_RingBuffer;
    ULONG callerPid = FltGetRequestorProcessId(Data);
    if (logBuf && logBuf->Policy.DropNoisyQueries && !MfIsTrackedPid(logBuf, callerPid)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    ULONG ppid = 0; UCHAR img[MAX_IMAGE_NAME];
    if (!MfShouldLog(logBuf, callerPid, &ppid, img)) return FLT_PREOP_SUCCESS_NO_CALLBACK;

    ULONG seq = 0;
    PSYSCALL_LOG_ENTRY e = MfClaimEntry(logBuf, callerPid, ppid, img, &seq);
    e->Param1 = (ULONG64)Data->Iopb->Parameters.QueryFileInformation.FileInformationClass;
    e->Param2 = (ULONG64)Data->Iopb->Parameters.QueryFileInformation.Length;
    e->Param3 = (ULONG64)Data->Iopb->Parameters.QueryFileInformation.InfoBuffer;
    GetFileNameCached(Data, FltObjects, e->DataPayload);
    MfCommitEntry(e, 0xF05, seq);
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

FLT_PREOP_CALLBACK_STATUS PreRead(PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS FltObjects, PVOID *CompletionContext) {
    UNREFERENCED_PARAMETER(CompletionContext);
    PSYSCALL_LOG_BUFFER logBuf = (PSYSCALL_LOG_BUFFER)g_RingBuffer;
    ULONG callerPid = FltGetRequestorProcessId(Data);
    ULONG ppid = 0; UCHAR img[MAX_IMAGE_NAME];
    if (!MfShouldLog(logBuf, callerPid, &ppid, img)) return FLT_PREOP_SUCCESS_NO_CALLBACK;

    ULONG seq = 0;
    PSYSCALL_LOG_ENTRY e = MfClaimEntry(logBuf, callerPid, ppid, img, &seq);
    e->Param1 = (ULONG64)Data->Iopb->Parameters.Read.Length;
    e->Param2 = (ULONG64)Data->Iopb->Parameters.Read.ByteOffset.QuadPart;
    e->Param3 = (ULONG64)Data->Iopb->Parameters.Read.Key;
    e->Param4 = (ULONG64)Data->Iopb->Parameters.Read.ReadBuffer;
    e->Param5 = (ULONG64)Data->Iopb->Parameters.Read.MdlAddress;
    GetFileNameCached(Data, FltObjects, e->DataPayload);
    MfCommitEntry(e, 0xF06, seq);
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

FLT_PREOP_CALLBACK_STATUS PreCleanup(PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS FltObjects, PVOID *CompletionContext) {
    UNREFERENCED_PARAMETER(CompletionContext);
    PSYSCALL_LOG_BUFFER logBuf = (PSYSCALL_LOG_BUFFER)g_RingBuffer;
    ULONG callerPid = FltGetRequestorProcessId(Data);
    if (logBuf && logBuf->Policy.DropNoisyQueries && !MfIsTrackedPid(logBuf, callerPid)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    ULONG ppid = 0; UCHAR img[MAX_IMAGE_NAME];
    if (!MfShouldLog(logBuf, callerPid, &ppid, img)) return FLT_PREOP_SUCCESS_NO_CALLBACK;

    ULONG seq = 0;
    PSYSCALL_LOG_ENTRY e = MfClaimEntry(logBuf, callerPid, ppid, img, &seq);
    GetFileNameCached(Data, FltObjects, e->DataPayload);
    MfCommitEntry(e, 0xF07, seq);
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

FLT_PREOP_CALLBACK_STATUS PreFsControl(PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS FltObjects, PVOID *CompletionContext) {
    UNREFERENCED_PARAMETER(CompletionContext);
    PSYSCALL_LOG_BUFFER logBuf = (PSYSCALL_LOG_BUFFER)g_RingBuffer;
    ULONG callerPid = FltGetRequestorProcessId(Data);
    ULONG ppid = 0; UCHAR img[MAX_IMAGE_NAME];
    if (!MfShouldLog(logBuf, callerPid, &ppid, img)) return FLT_PREOP_SUCCESS_NO_CALLBACK;

    ULONG seq = 0;
    PSYSCALL_LOG_ENTRY e = MfClaimEntry(logBuf, callerPid, ppid, img, &seq);
    e->Param1 = (ULONG64)Data->Iopb->Parameters.FileSystemControl.Common.FsControlCode;
    e->Param2 = (ULONG64)Data->Iopb->Parameters.FileSystemControl.Common.InputBufferLength;
    e->Param3 = (ULONG64)Data->Iopb->Parameters.FileSystemControl.Common.OutputBufferLength;
    GetFileNameCached(Data, FltObjects, e->DataPayload);
    MfCommitEntry(e, 0xF08, seq);
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

FLT_PREOP_CALLBACK_STATUS PreDirectoryControl(PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS FltObjects, PVOID *CompletionContext) {
    UNREFERENCED_PARAMETER(CompletionContext);
    PSYSCALL_LOG_BUFFER logBuf = (PSYSCALL_LOG_BUFFER)g_RingBuffer;
    ULONG callerPid = FltGetRequestorProcessId(Data);
    ULONG ppid = 0; UCHAR img[MAX_IMAGE_NAME];
    if (!MfShouldLog(logBuf, callerPid, &ppid, img)) return FLT_PREOP_SUCCESS_NO_CALLBACK;

    ULONG seq = 0;
    PSYSCALL_LOG_ENTRY e = MfClaimEntry(logBuf, callerPid, ppid, img, &seq);
    e->Param1 = (ULONG64)Data->Iopb->MinorFunction;
    e->Param2 = (ULONG64)Data->Iopb->Parameters.DirectoryControl.QueryDirectory.Length;
    e->Param3 = (ULONG64)Data->Iopb->Parameters.DirectoryControl.QueryDirectory.FileInformationClass;
    GetFileNameCached(Data, FltObjects, e->DataPayload);
    MfCommitEntry(e, 0xF09, seq);
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

// ===================================================================
// Minifilter Registration
// ===================================================================
NTSTATUS FilterUnload(FLT_FILTER_UNLOAD_FLAGS Flags);

CONST FLT_CONTEXT_REGISTRATION ContextRegistration[] = {
    {
        FLT_STREAM_CONTEXT,
        0,
        NULL,
        sizeof(NANGA_STREAM_CONTEXT),
        NANGA_MF_TAG,
        NULL,
        NULL,
        NULL
    },
    { FLT_CONTEXT_END }
};

CONST FLT_OPERATION_REGISTRATION Callbacks[] = {
    { IRP_MJ_CREATE,              0, PreCreate,           PostCreate },
    { IRP_MJ_READ,                FLTFL_OPERATION_REGISTRATION_SKIP_PAGING_IO, PreRead,             NULL },
    { IRP_MJ_WRITE,               FLTFL_OPERATION_REGISTRATION_SKIP_PAGING_IO, PreWrite,            NULL },
    { IRP_MJ_CLEANUP,             FLTFL_OPERATION_REGISTRATION_SKIP_PAGING_IO, PreCleanup,          NULL },
    { IRP_MJ_SET_INFORMATION,     FLTFL_OPERATION_REGISTRATION_SKIP_PAGING_IO, PreSetInfo,          NULL },
    { IRP_MJ_QUERY_INFORMATION,   FLTFL_OPERATION_REGISTRATION_SKIP_PAGING_IO, PreQueryInfo,        NULL },
    { IRP_MJ_DIRECTORY_CONTROL,   FLTFL_OPERATION_REGISTRATION_SKIP_PAGING_IO, PreDirectoryControl, NULL },
    { IRP_MJ_FILE_SYSTEM_CONTROL, FLTFL_OPERATION_REGISTRATION_SKIP_PAGING_IO, PreFsControl,        NULL },
    { IRP_MJ_DEVICE_CONTROL,      FLTFL_OPERATION_REGISTRATION_SKIP_PAGING_IO, PreDeviceControl,    NULL },
    { IRP_MJ_OPERATION_END }
};

CONST FLT_REGISTRATION FilterRegistration = {
    sizeof(FLT_REGISTRATION),
    FLT_REGISTRATION_VERSION,
    0,
    ContextRegistration,
    Callbacks,
    FilterUnload,
    NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL
};

// ===================================================================
// Initialization & Unload
// ===================================================================
static NTSTATUS OpenSharedMemory(VOID) {
    OBJECT_ATTRIBUTES oa;
    UNICODE_STRING name = RTL_CONSTANT_STRING(L"\\BaseNamedObjects\\SyscallLog");
    InitializeObjectAttributes(&oa, &name, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    NTSTATUS status = ZwOpenSection(&g_hSection, SECTION_ALL_ACCESS, &oa);
    if (!NT_SUCCESS(status)) return status;

    PVOID sectionObj = NULL;
    status = ObReferenceObjectByHandle(g_hSection, SECTION_ALL_ACCESS, NULL, KernelMode, &sectionObj, NULL);
    if (NT_SUCCESS(status)) {
        SIZE_T viewSize = sizeof(SYSCALL_LOG_BUFFER);
        status = MmMapViewInSystemSpace(sectionObj, &g_RingBuffer, &viewSize);
        ObDereferenceObject(sectionObj);
        if (NT_SUCCESS(status) && g_RingBuffer) {
            if (viewSize < sizeof(SYSCALL_LOG_BUFFER)) {
                MmUnmapViewInSystemSpace(g_RingBuffer);
                g_RingBuffer = NULL;
                ZwClose(g_hSection);
                g_hSection = NULL;
                return STATUS_BUFFER_TOO_SMALL;
            }
            // Pin all pages of the mapped section in RAM so DISPATCH_LEVEL callbacks
            // never take a hard page fault (0x0A / 0xD1) on trimmed system views.
            if (!MfLockRingBuffer(g_RingBuffer, sizeof(SYSCALL_LOG_BUFFER))) {
                MmUnmapViewInSystemSpace(g_RingBuffer);
                g_RingBuffer = NULL;
                ZwClose(g_hSection);
                g_hSection = NULL;
                return STATUS_INSUFFICIENT_RESOURCES;
            }
            PSYSCALL_LOG_BUFFER lb = (PSYSCALL_LOG_BUFFER)g_RingBuffer;
            if (lb->Magic != NANGA_SHARED_MAGIC || lb->Version != NANGA_SHARED_VERSION) {
                DbgPrint("[Minifilter] ABI mismatch (magic=0x%08X ver=%lu, expected %lu)!\n",
                         lb->Magic, lb->Version, NANGA_SHARED_VERSION);
                MfUnlockRingBuffer();
                MmUnmapViewInSystemSpace(g_RingBuffer);
                g_RingBuffer = NULL;
                ZwClose(g_hSection);
                g_hSection = NULL;
                return STATUS_REVISION_MISMATCH;
            }
        }
    }
    if (!NT_SUCCESS(status) && g_hSection) {
        ZwClose(g_hSection);
        g_hSection = NULL;
    }
    return status;
}

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath) {
    UNREFERENCED_PARAMETER(RegistryPath);
    RtlZeroMemory(g_MfPidCache, sizeof(g_MfPidCache));
    g_MfPidLock = 0;

    NTSTATUS status = OpenSharedMemory();
    if (!NT_SUCCESS(status)) {
        DbgPrint("[Minifilter] Failed to open SyscallLog (0x%08X). Load Core Driver first!\n", status);
        return status;
    }

    status = FltRegisterFilter(DriverObject, &FilterRegistration, &g_FilterHandle);
    if (NT_SUCCESS(status)) {
        status = FltStartFiltering(g_FilterHandle);
        if (!NT_SUCCESS(status)) {
            FltUnregisterFilter(g_FilterHandle);
            g_FilterHandle = NULL;
        }
    }
    if (!NT_SUCCESS(status)) {
        MfUnlockRingBuffer();
        if (g_RingBuffer) { MmUnmapViewInSystemSpace(g_RingBuffer); g_RingBuffer = NULL; }
        if (g_hSection)   { ZwClose(g_hSection); g_hSection = NULL; }
        return status;
    }

    if (g_RingBuffer) {
        PSYSCALL_LOG_BUFFER lb = (PSYSCALL_LOG_BUFFER)g_RingBuffer;
        InterlockedOr((volatile LONG*)&lb->DriverHealthFlags, (LONG)NANGA_HEALTH_MINIFILTER_OK);
    }
    DbgPrint("[Minifilter] Nanga File System Sensor v3 Active (stream-ctx, skip-paging-io, per-CPU).\n");
    return STATUS_SUCCESS;
}

NTSTATUS FilterUnload(FLT_FILTER_UNLOAD_FLAGS Flags) {
    UNREFERENCED_PARAMETER(Flags);
    if (g_FilterHandle) {
        FltUnregisterFilter(g_FilterHandle);
        g_FilterHandle = NULL;
    }
    PVOID rb = InterlockedExchangePointer(&g_RingBuffer, NULL);
    MemoryBarrier();
    if (rb) {
        PSYSCALL_LOG_BUFFER lb = (PSYSCALL_LOG_BUFFER)rb;
        InterlockedAnd((volatile LONG*)&lb->DriverHealthFlags, ~(LONG)NANGA_HEALTH_MINIFILTER_OK);
    }
    MfUnlockRingBuffer();
    if (rb) MmUnmapViewInSystemSpace(rb);
    if (g_hSection) { ZwClose(g_hSection); g_hSection = NULL; }
    DbgPrint("[Minifilter] Nanga File System Sensor Unloaded.\n");
    return STATUS_SUCCESS;
}
