#include <fltKernel.h>
#include <dontuse.h>
#include "nanga_shared.h"

#pragma prefast(disable:__WARNING_ENCODE_MEMBER_FUNCTION_POINTER, "Not valid for kernel mode drivers")

PFLT_FILTER g_FilterHandle = NULL;
PVOID g_RingBuffer = NULL;
HANDLE g_hSection = NULL;

// Undocumented but exported since Vista. 15-byte short image name.
extern PCHAR  PsGetProcessImageFileName(PEPROCESS Process);
// Exported since Vista. Returns the parent (creator) PID as a HANDLE.
extern HANDLE PsGetProcessInheritedFromUniqueProcessId(PEPROCESS Process);

// Resolve {image, ppid} for a PID via EPROCESS lookup. The core driver
// owns its own PID cache populated from ProcessNotify; the minifilter
// is a separate kernel module so it just does a one-shot lookup per
// event — cheap enough at file-IO frequency. Without this, FILE_SYSTEM
// records would carry ppid=0 and parent_image="" because the minifilter
// has no shared access to the core driver's cache.
static VOID MfResolvePidInfo(ULONG pid, PULONG outPpid, PUCHAR outImage16) {
    if (outPpid)    *outPpid = 0;
    if (outImage16) RtlZeroMemory(outImage16, MAX_IMAGE_NAME);
    if (pid == 0) return;
    PEPROCESS ep = NULL;
    if (NT_SUCCESS(PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)pid, &ep))) {
        PCHAR img = PsGetProcessImageFileName(ep);
        if (img && outImage16) RtlCopyMemory(outImage16, img, MAX_IMAGE_NAME - 1);
        if (outPpid)
            *outPpid = (ULONG)(ULONG_PTR)PsGetProcessInheritedFromUniqueProcessId(ep);
        ObDereferenceObject(ep);
    }
}

// Forward declaration for the unload routine to prevent zombie drivers
NTSTATUS FilterUnload(FLT_FILTER_UNLOAD_FLAGS Flags);

// ===================================================================
// Helpers
// ===================================================================
BOOLEAN IsTrackedPid(ULONG Pid) {
    if (!g_RingBuffer) {
        DbgPrint("[Minifilter] IsTrackedPid: g_RingBuffer is NULL!\n");
        return FALSE;
    }
    if (Pid == 0) {
        DbgPrint("[Minifilter] IsTrackedPid: PID 0 ignored\n");
        return FALSE;
    }
    if (Pid == 4) {
        DbgPrint("[Minifilter] IsTrackedPid: System PID 4 ignored\n");
        return FALSE; // Ignore System (PID 4)
    }
    PSYSCALL_LOG_BUFFER logBuf = (PSYSCALL_LOG_BUFFER)g_RingBuffer;
    DbgPrint("[Minifilter] IsTrackedPid: checking PID %lu, PidCount=%lu\n", Pid, logBuf->PidCount);
    for (LONG i = 0; i < logBuf->PidCount && i < MAX_TRACKED_PIDS; i++) {
        if (logBuf->TrackedPids[i] == Pid) {
            DbgPrint("[Minifilter] IsTrackedPid: PID %lu FOUND at index %lu\n", Pid, i);
            return TRUE;
        }
    }
    DbgPrint("[Minifilter] IsTrackedPid: PID %lu NOT found in tracked PIDs\n", Pid);
    return FALSE;
}

VOID GetFileNameSafe(PFLT_CALLBACK_DATA Data, PUCHAR Dest) {
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    NTSTATUS status = FltGetFileNameInformation(Data, FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &nameInfo);
    if (NT_SUCCESS(status)) {
        FltParseFileNameInformation(nameInfo);
        ULONG len = nameInfo->Name.Length / sizeof(WCHAR);
        if (len > MAX_PAYLOAD - 1) len = MAX_PAYLOAD - 1;
        for (ULONG i = 0; i < len; i++) Dest[i] = (UCHAR)nameInfo->Name.Buffer[i];
        Dest[len] = '\0';
        FltReleaseFileNameInformation(nameInfo);
    } else {
        RtlCopyMemory(Dest, "<Unknown File>", 15);
    }
}

// ===================================================================
// File System Callbacks
// ===================================================================
// Pre-op stamps PID/TID/Image. Index is exposed to the post-op via the
// completion context so that IoStatus.Status can be back-filled into
// ReturnValue once the IRP completes.
#define LOG_FILE_START(EventId) \
    ULONG callerPid = FltGetRequestorProcessId(Data); \
    if (!g_RingBuffer || !((PSYSCALL_LOG_BUFFER)g_RingBuffer)->CaptureEnabled) return FLT_PREOP_SUCCESS_NO_CALLBACK; \
    PSYSCALL_LOG_BUFFER logBuf = (PSYSCALL_LOG_BUFFER)g_RingBuffer; \
    LONG index = InterlockedIncrement(&logBuf->WriteIndex) - 1; \
    index &= (RING_BUFFER_SIZE - 1); \
    RtlZeroMemory(&logBuf->Entries[index], sizeof(SYSCALL_LOG_ENTRY)); \
    KeQueryTickCount(&logBuf->Entries[index].Timestamp); \
    logBuf->Entries[index].ProcessId = callerPid; \
    logBuf->Entries[index].ThreadId = (ULONG)(ULONG_PTR)PsGetCurrentThreadId(); \
    MfResolvePidInfo(callerPid, \
        &logBuf->Entries[index].ParentProcessId, \
        logBuf->Entries[index].ImageName);

#define LOG_FILE_END(EventId) \
    MemoryBarrier(); \
    logBuf->Entries[index].SSN = EventId;

// Encode the slot index in the completion context so the post-op can
// locate the entry without an allocation. Cast through ULONG_PTR.
#define REQUEST_POSTOP() \
    *CompletionContext = (PVOID)(ULONG_PTR)index; \
    return FLT_PREOP_SUCCESS_WITH_CALLBACK;

// Shared post-op: write IoStatus.Status back into the ring entry.
FLT_POSTOP_CALLBACK_STATUS PostFile(PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS FltObjects, PVOID CompletionContext, FLT_POST_OPERATION_FLAGS Flags) {
    UNREFERENCED_PARAMETER(FltObjects); UNREFERENCED_PARAMETER(Flags);
    if (g_RingBuffer && CompletionContext) {
        LONG index = (LONG)(LONG_PTR)CompletionContext;
        if (index >= 0 && index < RING_BUFFER_SIZE) {
            PSYSCALL_LOG_BUFFER logBuf = (PSYSCALL_LOG_BUFFER)g_RingBuffer;
            // Best-effort: if the slot was reused since pre-op, this writes
            // to a different record. Acceptable trade-off vs. allocation.
            logBuf->Entries[index].Returns.ResultStatus = (ULONG64)Data->IoStatus.Status;
            logBuf->Entries[index].Returns.ReturnLength = (ULONG64)Data->IoStatus.Information;
        }
    }
    return FLT_POSTOP_FINISHED_PROCESSING;
}

// IRP_MJ_CREATE — surface SecurityContext + Create flags + AllocationSize.
// Maps roughly onto NtCreateFile(
//     PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK,
//     PLARGE_INTEGER AllocationSize, ULONG FileAttributes, ULONG ShareAccess,
//     ULONG CreateDisposition, ULONG CreateOptions, PVOID EaBuffer, ULONG EaLength).
FLT_PREOP_CALLBACK_STATUS PreCreate(PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS FltObjects, PVOID *CompletionContext) {
    UNREFERENCED_PARAMETER(FltObjects);
    LOG_FILE_START(0xF01)
    ACCESS_MASK desired = Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess;
    ULONG opts          = Data->Iopb->Parameters.Create.Options;
    logBuf->Entries[index].Param1 = (ULONG64)desired;
    logBuf->Entries[index].Param2 = (ULONG64)(opts & 0x00FFFFFF);  // CreateOptions
    logBuf->Entries[index].Param3 = (ULONG64)((opts >> 24) & 0xFF); // CreateDisposition
    logBuf->Entries[index].Param4 = (ULONG64)Data->Iopb->Parameters.Create.FileAttributes;
    logBuf->Entries[index].Param5 = (ULONG64)Data->Iopb->Parameters.Create.ShareAccess;
    logBuf->Entries[index].Param6 = (ULONG64)Data->Iopb->Parameters.Create.AllocationSize.QuadPart;
    logBuf->Entries[index].Param7 = (ULONG64)Data->Iopb->Parameters.Create.EaLength;
    logBuf->Entries[index].Param8 = (ULONG64)Data->Iopb->Parameters.Create.EaBuffer;
    GetFileNameSafe(Data, logBuf->Entries[index].DataPayload);
    LOG_FILE_END(0xF01)
    REQUEST_POSTOP()
}

// IRP_MJ_WRITE — NtWriteFile(HANDLE, HANDLE Event, PIO_APC_ROUTINE, PVOID,
//                            PIO_STATUS_BLOCK, PVOID Buffer, ULONG Length,
//                            PLARGE_INTEGER ByteOffset, PULONG Key)
FLT_PREOP_CALLBACK_STATUS PreWrite(PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS FltObjects, PVOID *CompletionContext) {
    UNREFERENCED_PARAMETER(FltObjects);
    LOG_FILE_START(0xF02)
    logBuf->Entries[index].Param1 = (ULONG64)Data->Iopb->Parameters.Write.Length;
    logBuf->Entries[index].Param2 = (ULONG64)Data->Iopb->Parameters.Write.ByteOffset.QuadPart;
    logBuf->Entries[index].Param3 = (ULONG64)Data->Iopb->Parameters.Write.Key;
    logBuf->Entries[index].Param4 = (ULONG64)Data->Iopb->Parameters.Write.WriteBuffer;
    logBuf->Entries[index].Param5 = (ULONG64)Data->Iopb->Parameters.Write.MdlAddress;
    GetFileNameSafe(Data, logBuf->Entries[index].DataPayload);
    // Capture preview of file write data.
    {
        ULONG writeLen = Data->Iopb->Parameters.Write.Length;
        ULONG copyLen = writeLen;
        if (copyLen > MAX_WRITTEN_DATA) copyLen = MAX_WRITTEN_DATA;
        logBuf->Entries[index].WrittenDataLen = 0;
        __try {
            PVOID writeBuf = Data->Iopb->Parameters.Write.WriteBuffer;
            if (writeBuf && copyLen > 0) {
                RtlCopyMemory(logBuf->Entries[index].WrittenData, writeBuf, copyLen);
                logBuf->Entries[index].WrittenDataLen = (USHORT)copyLen;
            } else if (!writeBuf && Data->Iopb->Parameters.Write.MdlAddress) {
                PMDL mdl = Data->Iopb->Parameters.Write.MdlAddress;
                PUCHAR mdlBuf = (PUCHAR)MmGetSystemAddressForMdlSafe(mdl, NormalPagePriority);
                if (mdlBuf && copyLen > 0) {
                    RtlCopyMemory(logBuf->Entries[index].WrittenData, mdlBuf, copyLen);
                    logBuf->Entries[index].WrittenDataLen = (USHORT)copyLen;
                }
            }
        } __except(EXCEPTION_EXECUTE_HANDLER) {}
    }
    LOG_FILE_END(0xF02)
    REQUEST_POSTOP()
}

// IRP_MJ_SET_INFORMATION — NtSetInformationFile(HANDLE, PIO_STATUS_BLOCK,
//                                               PVOID FileInfo, ULONG Length,
//                                               FILE_INFORMATION_CLASS Class)
FLT_PREOP_CALLBACK_STATUS PreSetInfo(PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS FltObjects, PVOID *CompletionContext) {
    UNREFERENCED_PARAMETER(FltObjects);
    LOG_FILE_START(0xF03)
    logBuf->Entries[index].Param1 = (ULONG64)Data->Iopb->Parameters.SetFileInformation.FileInformationClass;
    logBuf->Entries[index].Param2 = (ULONG64)Data->Iopb->Parameters.SetFileInformation.Length;
    logBuf->Entries[index].Param3 = (ULONG64)Data->Iopb->Parameters.SetFileInformation.InfoBuffer;
    logBuf->Entries[index].Param4 = (ULONG64)Data->Iopb->Parameters.SetFileInformation.ParentOfTarget;
    GetFileNameSafe(Data, logBuf->Entries[index].DataPayload);
    LOG_FILE_END(0xF03)
    REQUEST_POSTOP()
}

// IRP_MJ_DEVICE_CONTROL — NtDeviceIoControlFile(HANDLE, HANDLE Event,
//                            PIO_APC_ROUTINE, PVOID, PIO_STATUS_BLOCK,
//                            ULONG IoControlCode, PVOID InputBuffer,
//                            ULONG InputLen, PVOID OutputBuffer, ULONG OutputLen)
FLT_PREOP_CALLBACK_STATUS PreDeviceControl(PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS FltObjects, PVOID *CompletionContext) {
    UNREFERENCED_PARAMETER(FltObjects);
    LOG_FILE_START(0xF04)
    // FLT_PARAMETERS.DeviceIoControl is a union; only the .Common
    // sub-struct (OutputBufferLength / InputBufferLength / IoControlCode)
    // is portable across all four IOCTL methods. Type3InputBuffer lives
    // under .Neither and is only valid for METHOD_NEITHER — the method is
    // already encoded in IoControlCode's low two bits, so the reader
    // decodes it from there.
    logBuf->Entries[index].Param1 = (ULONG64)Data->Iopb->Parameters.DeviceIoControl.Common.IoControlCode;
    logBuf->Entries[index].Param2 = (ULONG64)Data->Iopb->Parameters.DeviceIoControl.Common.InputBufferLength;
    logBuf->Entries[index].Param3 = (ULONG64)Data->Iopb->Parameters.DeviceIoControl.Common.OutputBufferLength;
    GetFileNameSafe(Data, logBuf->Entries[index].DataPayload);
    LOG_FILE_END(0xF04)
    REQUEST_POSTOP()
}

// IRP_MJ_READ — NtReadFile(HANDLE, HANDLE Event, PIO_APC_ROUTINE, PVOID,
//                          PIO_STATUS_BLOCK, PVOID Buffer, ULONG Length,
//                          PLARGE_INTEGER ByteOffset, PULONG Key)
FLT_PREOP_CALLBACK_STATUS PreRead(PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS FltObjects, PVOID *CompletionContext) {
    UNREFERENCED_PARAMETER(FltObjects);
    LOG_FILE_START(0xF06)
    logBuf->Entries[index].Param1 = (ULONG64)Data->Iopb->Parameters.Read.Length;
    logBuf->Entries[index].Param2 = (ULONG64)Data->Iopb->Parameters.Read.ByteOffset.QuadPart;
    logBuf->Entries[index].Param3 = (ULONG64)Data->Iopb->Parameters.Read.Key;
    logBuf->Entries[index].Param4 = (ULONG64)Data->Iopb->Parameters.Read.ReadBuffer;
    logBuf->Entries[index].Param5 = (ULONG64)Data->Iopb->Parameters.Read.MdlAddress;
    GetFileNameSafe(Data, logBuf->Entries[index].DataPayload);
    LOG_FILE_END(0xF06)
    REQUEST_POSTOP()
}

// IRP_MJ_CLEANUP — last close of a file handle (no Parameters specific to this).
FLT_PREOP_CALLBACK_STATUS PreCleanup(PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS FltObjects, PVOID *CompletionContext) {
    UNREFERENCED_PARAMETER(FltObjects);
    LOG_FILE_START(0xF07)
    GetFileNameSafe(Data, logBuf->Entries[index].DataPayload);
    LOG_FILE_END(0xF07)
    REQUEST_POSTOP()
}

// IRP_MJ_FILE_SYSTEM_CONTROL — FSCTLs against the volume / file (rename, set
// link, query allocation ranges, set sparse, defrag, etc.). Especially
// useful: rename / hardlink / set-disposition style operations that bypass
// IRP_MJ_SET_INFORMATION.
FLT_PREOP_CALLBACK_STATUS PreFsControl(PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS FltObjects, PVOID *CompletionContext) {
    UNREFERENCED_PARAMETER(FltObjects);
    LOG_FILE_START(0xF08)
    logBuf->Entries[index].Param1 = (ULONG64)Data->Iopb->Parameters.FileSystemControl.Common.FsControlCode;
    logBuf->Entries[index].Param2 = (ULONG64)Data->Iopb->Parameters.FileSystemControl.Common.InputBufferLength;
    logBuf->Entries[index].Param3 = (ULONG64)Data->Iopb->Parameters.FileSystemControl.Common.OutputBufferLength;
    GetFileNameSafe(Data, logBuf->Entries[index].DataPayload);
    LOG_FILE_END(0xF08)
    REQUEST_POSTOP()
}

// IRP_MJ_DIRECTORY_CONTROL — directory enumerations (FindFirst/NextFile),
// notify-change-directory. Useful for spotting recon / file-listing.
FLT_PREOP_CALLBACK_STATUS PreDirectoryControl(PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS FltObjects, PVOID *CompletionContext) {
    UNREFERENCED_PARAMETER(FltObjects);
    LOG_FILE_START(0xF09)
    logBuf->Entries[index].Param1 = (ULONG64)Data->Iopb->MinorFunction;
    logBuf->Entries[index].Param2 = (ULONG64)Data->Iopb->Parameters.DirectoryControl.QueryDirectory.Length;
    logBuf->Entries[index].Param3 = (ULONG64)Data->Iopb->Parameters.DirectoryControl.QueryDirectory.FileInformationClass;
    GetFileNameSafe(Data, logBuf->Entries[index].DataPayload);
    LOG_FILE_END(0xF09)
    REQUEST_POSTOP()
}

// IRP_MJ_QUERY_INFORMATION — NtQueryInformationFile(HANDLE, PIO_STATUS_BLOCK,
//                              PVOID FileInfo, ULONG Length,
//                              FILE_INFORMATION_CLASS Class)
FLT_PREOP_CALLBACK_STATUS PreQueryInfo(PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS FltObjects, PVOID *CompletionContext) {
    UNREFERENCED_PARAMETER(FltObjects);
    LOG_FILE_START(0xF05)
    logBuf->Entries[index].Param1 = (ULONG64)Data->Iopb->Parameters.QueryFileInformation.FileInformationClass;
    logBuf->Entries[index].Param2 = (ULONG64)Data->Iopb->Parameters.QueryFileInformation.Length;
    logBuf->Entries[index].Param3 = (ULONG64)Data->Iopb->Parameters.QueryFileInformation.InfoBuffer;
    GetFileNameSafe(Data, logBuf->Entries[index].DataPayload);
    LOG_FILE_END(0xF05)
    REQUEST_POSTOP()
}

// ===================================================================
// Minifilter Registration
// ===================================================================
CONST FLT_OPERATION_REGISTRATION Callbacks[] = {
    { IRP_MJ_CREATE,             0, PreCreate,         PostFile },
    { IRP_MJ_READ,               0, PreRead,           PostFile },
    { IRP_MJ_WRITE,              0, PreWrite,          PostFile },
    { IRP_MJ_CLEANUP,            0, PreCleanup,        PostFile },
    { IRP_MJ_SET_INFORMATION,    0, PreSetInfo,        PostFile },
    { IRP_MJ_QUERY_INFORMATION,  0, PreQueryInfo,      PostFile },
    { IRP_MJ_DIRECTORY_CONTROL,  0, PreDirectoryControl, PostFile },
    { IRP_MJ_FILE_SYSTEM_CONTROL,0, PreFsControl,      PostFile },
    { IRP_MJ_DEVICE_CONTROL,     0, PreDeviceControl,  PostFile },
    { IRP_MJ_OPERATION_END }
};

CONST FLT_REGISTRATION FilterRegistration = {
    sizeof( FLT_REGISTRATION ), 
    FLT_REGISTRATION_VERSION,
    0, 
    NULL, 
    Callbacks, 
    FilterUnload, // <-- THE FIX: Filter Manager now knows how to unload the driver
    NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL
};

// ===================================================================
// Initialization & Unload
// ===================================================================
NTSTATUS OpenSharedMemory() {
    OBJECT_ATTRIBUTES oa; UNICODE_STRING name = RTL_CONSTANT_STRING(L"\\BaseNamedObjects\\SyscallLog");
    InitializeObjectAttributes(&oa, &name, OBJ_CASE_INSENSITIVE, NULL, NULL);
    NTSTATUS status = ZwOpenSection(&g_hSection, SECTION_ALL_ACCESS, &oa);
    if (!NT_SUCCESS(status)) return status;
    PVOID sectionObj = NULL;
    status = ObReferenceObjectByHandle(g_hSection, SECTION_ALL_ACCESS, NULL, KernelMode, &sectionObj, NULL);
    if (NT_SUCCESS(status)) {
        SIZE_T viewSize = sizeof(SYSCALL_LOG_BUFFER);
        status = MmMapViewInSystemSpace(sectionObj, &g_RingBuffer, &viewSize);
        ObDereferenceObject(sectionObj);
    }
    return status;
}

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath) {
    UNREFERENCED_PARAMETER(RegistryPath);
    if (!NT_SUCCESS(OpenSharedMemory())) {
        DbgPrint("[Minifilter] Failed to open SyscallLog. Load Core Driver first!\n");
        return STATUS_UNSUCCESSFUL;
    }
    // Debug: show tracked PIDs on load
    if (g_RingBuffer) {
        PSYSCALL_LOG_BUFFER logBuf = (PSYSCALL_LOG_BUFFER)g_RingBuffer;
        DbgPrint("[Minifilter] Shared memory opened. PidCount=%lu\n", logBuf->PidCount);
        for (LONG i = 0; i < logBuf->PidCount && i < 10; i++) {
            DbgPrint("[Minifilter]   TrackedPids[%lu]=%lu\n", i, logBuf->TrackedPids[i]);
        }
    }
    NTSTATUS status = FltRegisterFilter(DriverObject, &FilterRegistration, &g_FilterHandle);
    if (NT_SUCCESS(status)) {
        status = FltStartFiltering(g_FilterHandle);
        if (!NT_SUCCESS(status)) FltUnregisterFilter(g_FilterHandle);
    }
    if (NT_SUCCESS(status)) DbgPrint("[Minifilter] Nanga File System Sensor Active.\n");
    return status;
}

NTSTATUS FilterUnload(FLT_FILTER_UNLOAD_FLAGS Flags) {
    UNREFERENCED_PARAMETER(Flags);
    FltUnregisterFilter(g_FilterHandle);
    if (g_RingBuffer) MmUnmapViewInSystemSpace(g_RingBuffer);
    if (g_hSection) ZwClose(g_hSection);
    DbgPrint("[Minifilter] Nanga File System Sensor Unloaded.\n");
    return STATUS_SUCCESS;
}