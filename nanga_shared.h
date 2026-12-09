#ifndef NANGA_SHARED_H
#define NANGA_SHARED_H

// Shared wire format between driver.c, minifilter.c and reader.cpp.
// Types (LARGE_INTEGER, ULONG, ULONG64, UCHAR) are provided by the
// including translation unit (ntifs.h / fltKernel.h / windows.h).

// Must be a power of two — index is masked with (RING_BUFFER_SIZE - 1). Sized
// for capture-all mode: at ~70k events/sec on a moderately busy box the prior
// 4096 wrapped every ~57 ms and the reader's overflow-skip silently lost real
// events (NtAllocateVM target=remote, the file-rename phase of a sample, etc).
// 65536 gives ~0.9 s of headroom; ring = 65536 * 854 ≈ 56 MB — trivial for a
// non-paged kernel section on 64-bit.
#define RING_BUFFER_SIZE    65536
#define MAX_PAYLOAD         256
#define MAX_WRITTEN_DATA    256
#define MAX_TRACKED_PIDS    1024
#define MAX_IMAGE_NAME      16   // EPROCESS->ImageFileName is 15 + NUL

// Bit 31 of the SSN field flags a direct/indirect syscall (user-mode RIP
// outside ntdll.dll).  Real SSNs are 0..0xFFF so bits 12-30 are also free
// for future flags.  The reader masks this off before name lookup and
// reports it as a separate "direct_syscall" JSON field.
#define SSN_FLAG_DIRECT_SYSCALL  0x80000000UL

// Bit 30 flags a syscall event whose kernel-mode caller was resolved to the
// audited driver's image (kernel Zw caller flowing through the SSDT). The
// SSN itself remains the real syscall number; the reader masks this off and
// reports it as a separate "driver_origin" JSON field.
#define SSN_FLAG_DRIVER_ORIGIN   0x40000000UL

// ---------------------------------------------------------------------------
// Driver-audit synthetic SSN family (bits 12+ are free, see above).
// Behavioral monitoring of a target loaded driver: IOCTLs it receives and
// kernel functions it calls, streamed as JSONL like user-mode captures.
// ---------------------------------------------------------------------------
#define SSN_DRIVER_INFO    0xD01  // target acquired: P1=ImageBase P2=ImageSize P3=DriverObject P4=DeviceCount; payload=driver file name
#define SSN_DRIVER_IOCTL   0xD02  // IRP_MJ_DEVICE_CONTROL/_INTERNAL_DEVICE_CONTROL: P1=IoControlCode P2=InLen P3=OutLen P4=ReturnedLen P5=RequestorPid P6=Major; payload=device name; written_data=input buffer
#define SSN_DRIVER_IRP     0xD03  // IRP_MJ_CREATE/CLOSE/CLEANUP/READ/WRITE: P1=Major P2=Length P5=RequestorPid; payload=device name
#define SSN_DRIVER_API     0xD04  // inline-hooked kernel API called by target: P1..P8=args; payload=API name (+"|string" args); written_data=pointer-arg preview
#define SSN_DRIVER_LOAD    0xD05  // target driver loaded: P1=ImageBase P2=ImageSize P5=caller PID; payload=image path/service key
#define SSN_DRIVER_UNLOAD  0xD06  // target driver unloading: P1=ImageBase; payload=image path
#define SSN_DRIVER_MIN     0xD01
#define SSN_DRIVER_MAX     0xD0F  // 0xD00 and 0xD07-0xD0F reserved

#define MAX_DRIVER_NAME      32   // driver file basename, NUL-terminated
#define MAX_TRACKED_DRIVERS  8

#pragma pack(push, 1)

// ---------------------------------------------------------------------------
// Named return / output fields. Only the fields a particular syscall actually
// produces are populated — the rest stay zero. The userland reader walks
// every member and emits non-zero ones into the JSONL "returns" object.
// ResultStatus carries the raw NTSTATUS for every event.
// ---------------------------------------------------------------------------
typedef struct _SYSCALL_RETURNS {
    ULONG64 BaseAddress;             // NtAllocateVM, NtProtectVM, NtFreeVM, NtMapView, NtUnmapView
    ULONG64 RegionSize;              // NtAllocateVM, NtProtectVM, NtFreeVM
    ULONG64 NumberOfBytesWritten;    // NtWriteVM
    ULONG64 NumberOfBytesRead;       // NtReadVM
    ULONG64 ReturnLength;            // NtQueryVM, NtQueryInfo*, NtQuerySys, minifilter IoStatus.Information
    ULONG64 TargetHandle;            // NtDuplicateObject (out), NtOpenProcess (out)
    ULONG64 TokenHandle;             // NtOpenProcessToken/Ex, NtOpenThreadToken/Ex
    ULONG64 ViewSize;                // NtMapViewOfSection
    ULONG64 PreviousSuspendCount;    // NtSuspend/Resume/AlertResumeThread
    ULONG64 ExitStatus;              // NtTerminateProcess/Thread
    ULONG64 OldProtect;              // NtProtectVirtualMemory
    ULONG64 NewProtect;              // NtProtectVirtualMemory
    ULONG64 NumberOfBytesToWrite;    // NtWriteVirtualMemory (echo of input size)
    ULONG64 NumberOfBytesToRead;     // NtReadVirtualMemory (echo of input size)
    ULONG64 AllocationType;          // NtAllocateVirtualMemory
    ULONG64 Protect;                 // NtAllocateVirtualMemory
    ULONG64 FreeType;                // NtFreeVirtualMemory
    ULONG64 ZeroBits;                // NtAllocateVirtualMemory, NtMapViewOfSection
    ULONG64 CommitSize;              // NtMapViewOfSection
    ULONG64 InheritDisposition;      // NtMapViewOfSection
    ULONG64 AllocationType2;         // NtMapViewOfSection (separate from Alloc)
    ULONG64 Win32Protect;            // NtMapViewOfSection
    ULONG64 MemoryInformationClass;  // NtQueryVirtualMemory
    ULONG64 ThreadInformationClass;  // NtSet/QueryInformationThread
    ULONG64 ProcessInformationClass; // NtSet/QueryInformationProcess
    ULONG64 SystemInformationClass;  // NtQuerySystemInformation
    ULONG64 ResultStatus;            // NTSTATUS — present on every event
} SYSCALL_RETURNS, *PSYSCALL_RETURNS;

typedef struct _SYSCALL_LOG_ENTRY {
    LARGE_INTEGER Timestamp;                       //   0
    ULONG         ProcessId;                       //   8  caller PID
    ULONG         ParentProcessId;                 //  12  caller's parent
    ULONG         ThreadId;                        //  16
    ULONG         TargetProcessId;                 //  20  resolved from HANDLE arg (0 if N/A)
    ULONG         SSN;                             //  24
    UCHAR         ImageName[MAX_IMAGE_NAME];       //  28
    UCHAR         TargetImageName[MAX_IMAGE_NAME]; //  44
    ULONG64       Param1;                          //  60
    ULONG64       Param2;                          //  68
    ULONG64       Param3;                          //  76
    ULONG64       Param4;                          //  84
    ULONG64       Param5;                          //  92
    ULONG64       Param6;                          // 100
    ULONG64       Param7;                          // 108
    ULONG64       Param8;                          // 116
    UCHAR         DataPayload[MAX_PAYLOAD];        // 124
    UCHAR         WrittenData[MAX_WRITTEN_DATA];    // 380
    USHORT        WrittenDataLen;                  // 636
    SYSCALL_RETURNS Returns;                       // 638 (216 bytes)
} SYSCALL_LOG_ENTRY, *PSYSCALL_LOG_ENTRY;          // 854 bytes total

// Cross-platform compile-time size guard.
#if defined(__cplusplus)
  #define NANGA_STATIC_ASSERT(expr, msg) static_assert(expr, msg)
#elif defined(_MSC_VER)
  #define NANGA_STATIC_ASSERT(expr, msg) typedef char __nanga_static_assert_t[(expr) ? 1 : -1]
#else
  #define NANGA_STATIC_ASSERT(expr, msg) _Static_assert(expr, msg)
#endif

NANGA_STATIC_ASSERT(sizeof(SYSCALL_LOG_ENTRY) == 854, "SYSCALL_LOG_ENTRY layout drift");

typedef struct _SYSCALL_LOG_BUFFER {
    volatile LONG  WriteIndex;
    volatile LONG  PidCount;
    volatile ULONG TrackedPids[MAX_TRACKED_PIDS];
    SYSCALL_LOG_ENTRY Entries[RING_BUFFER_SIZE];
    volatile LONG  EnableLowLayers;  // 0 = IP Packet/MAC disabled, 1 = enabled
    volatile ULONG InjectorPid;     // reader's own PID when -i is on; 0 = no suppression
    volatile LONG  CaptureEnabled;  // 0 = quiet (no ring writes), 1 = log everything
    volatile LONG  DroppedEvents;   // reader-incremented count of ring entries overwritten before drain
    // ---- Driver audit (appended; reader/driver/minifilter must all rebuild) ----
    volatile LONG  DriverTrackMode;  // 0=off, 1=explicit name, 2=auto (drivers loaded by tracked PIDs); reader-written
    UCHAR          TrackedDriverName[MAX_DRIVER_NAME];   // ANSI basename, NUL-terminated; reader-written (mode 1)
    volatile LONG  DriverTrackSeq;   // reader increments after each name write; kernel polls
    volatile LONG  DriverAuditStatus; // kernel: 0=idle 1=resolving 2=active 3=name-not-found 4=hook-failed
    volatile LONG  TrackedDriverCount; // kernel-written count of audited driver names
    UCHAR          TrackedDrivers[MAX_TRACKED_DRIVERS][MAX_DRIVER_NAME]; // kernel-written, reader prints them
} SYSCALL_LOG_BUFFER, *PSYSCALL_LOG_BUFFER;
#pragma pack(pop)

#endif // NANGA_SHARED_H
