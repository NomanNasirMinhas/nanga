#ifndef NANGA_SHARED_H
#define NANGA_SHARED_H

// Shared wire format v3 between driver.c, driver_audit.c, minifilter.c, and reader.cpp.
// Types (LARGE_INTEGER, ULONG, ULONG64, UCHAR) are provided by the
// including translation unit (ntifs.h / fltKernel.h / windows.h).

#define NANGA_SHARED_MAGIC    0x4E414E47UL  // 'NANG'
#define NANGA_SHARED_VERSION  3UL

// Per-CPU lock-free ring buffer lanes: 16 cache-line-isolated lanes x 2048 slots
// = 32,768 total slots (~63.7 MB). Eliminates cross-core WriteIndex cache-line
// contention while keeping O(1) wait-free claiming legal at DISPATCH_LEVEL.
#define RING_CPU_LANES        16
#define PER_CPU_RING_SIZE     2048          // must be power of two
#define RING_BUFFER_SIZE      (RING_CPU_LANES * PER_CPU_RING_SIZE)

#define MAX_PAYLOAD           512           // full Windows/NT file & registry paths
#define MAX_WRITTEN_DATA      1024          // 1 KB inline written payload capture
#define MAX_TRACKED_PIDS      2048
#define MAX_IMAGE_NAME        16            // EPROCESS->ImageFileName is 15 + NUL
#define MAX_STACK_FRAMES      6             // top user-mode return addresses
#define MAX_EXCLUDED_IMAGES   32            // kernel-side image denylist

// Live driver health bitmask exposed in SYSCALL_LOG_BUFFER.DriverHealthFlags
#define NANGA_HEALTH_SSDT_FOUND    (1UL << 0)
#define NANGA_HEALTH_REG_OK        (1UL << 1)
#define NANGA_HEALTH_PROC_OK       (1UL << 2)
#define NANGA_HEALTH_THREAD_OK     (1UL << 3)
#define NANGA_HEALTH_WFP_OK        (1UL << 4)
#define NANGA_HEALTH_MINIFILTER_OK (1UL << 5)

// SSN high-bit telemetry flags (real NT SSNs are 0..0xFFF; synthetic <= 0xFFFF).
#define SSN_FLAG_DIRECT_SYSCALL   0x80000000UL  // user RIP outside ntdll.dll
#define SSN_FLAG_DRIVER_ORIGIN    0x40000000UL  // kernel Zw caller inside audited driver
#define SSN_FLAG_INDIRECT_SYSCALL 0x20000000UL  // RIP inside ntdll, but caller frame outside ntdll/system or unbacked
#define SSN_FLAG_WOW64            0x10000000UL  // caller is a 32-bit WoW64 process
#define SSN_ALL_FLAGS_MASK        0xF0000000UL

// Per-entry EntryFlags bitmask
#define ENTRY_FLAG_WOW64             0x01
#define ENTRY_FLAG_UNBACKED_CALLER   0x02
#define ENTRY_FLAG_INDIRECT_SYSCALL  0x04
#define ENTRY_FLAG_DELETE_SNAPSHOT   0x08
#define ENTRY_FLAG_ASYNC_COMPLETION  0x10
#define ENTRY_FLAG_PPID_SPOOFED      0x20

// ---------------------------------------------------------------------------
// Synthetic SSN assignments
// ---------------------------------------------------------------------------
// Minifilter: 0xF01-0xF09 existing IRP_MJ ops; 0xF0A = delete/overwrite snapshot trigger
#define SSN_FS_DELETE_SNAPSHOT  0xF0A

// Driver-audit synthetic SSN family
#define SSN_DRIVER_INFO         0xD01  // target acquired: P1=ImageBase P2=ImageSize P3=DriverObject P4=DeviceCount; payload=driver file name
#define SSN_DRIVER_IOCTL        0xD02  // IRP_MJ_DEVICE_CONTROL/_INTERNAL_DEVICE_CONTROL
#define SSN_DRIVER_IRP          0xD03  // IRP_MJ_CREATE/CLOSE/CLEANUP/READ/WRITE
#define SSN_DRIVER_API          0xD04  // inline-hooked kernel API called by target
#define SSN_DRIVER_LOAD         0xD05  // target driver loaded
#define SSN_DRIVER_UNLOAD       0xD06  // target driver unloading
#define SSN_DRIVER_IOCTL_DONE   0xD07  // async IOCTL completion routine result
#define SSN_DRIVER_MIN          0xD01
#define SSN_DRIVER_MAX          0xD0F

#define MAX_DRIVER_NAME         32     // driver file basename, NUL-terminated
#define MAX_TRACKED_DRIVERS     8

// Kernel-side category filter bitmask (NANGA_FILTER_POLICY.CategoryMask)
#define NANGA_CAT_KERNEL            (1UL << 0)
#define NANGA_CAT_FILE              (1UL << 1)
#define NANGA_CAT_REGISTRY          (1UL << 2)
#define NANGA_CAT_NETWORK_ALE       (1UL << 3)
#define NANGA_CAT_NETWORK_TRANSPORT (1UL << 4)
#define NANGA_CAT_NETWORK_LOW       (1UL << 5)
#define NANGA_CAT_PROCESS           (1UL << 6)
#define NANGA_CAT_THREAD            (1UL << 7)
#define NANGA_CAT_WIN32K            (1UL << 8)
#define NANGA_CAT_DRIVER            (1UL << 9)
#define NANGA_CAT_ALL               0xFFFFFFFFUL
#define NANGA_CAT_DEFAULT           (NANGA_CAT_ALL & ~NANGA_CAT_NETWORK_LOW)

// Kernel filter modes (NANGA_FILTER_POLICY.FilterMode)
#define NANGA_FILTER_CAPTURE_ALL    0  // record all processes (filter at stop in reader)
#define NANGA_FILTER_TARGETED_ONLY  1  // drop untracked PIDs in kernel before claiming a slot

#pragma pack(push, 1)

// ---------------------------------------------------------------------------
// Named return / output fields. Only populated fields are non-zero.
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

// ---------------------------------------------------------------------------
// Single telemetry record (916 bytes).
// Commit protocol (seqlock-style):
//   1. Writer claims monotonic `rawIdx = InterlockedIncrement(&lane->WriteIndex) - 1`.
//   2. Writer populates all fields (SSN, Params, Payload, WrittenData, Returns, StackFrames).
//   3. Writer issues MemoryBarrier(), then writes `Sequence = (ULONG)(rawIdx + 1)`
//      (if wrap hits 0, uses 1; wait — reader matches `(ULONG)(readIdx + 1)`).
//   4. Reader checks `Sequence == expected`, copies locally, barriers, and re-checks
//      `Sequence == expected` to guarantee zero torn reads.
// ---------------------------------------------------------------------------
typedef struct _SYSCALL_LOG_ENTRY {
    LARGE_INTEGER  Timestamp;                      //   0  KeQuerySystemTimePrecise (100ns UTC)
    volatile ULONG Sequence;                       //   8  commit sentinel (rawIdx + 1)
    ULONG          ProcessId;                      //  12  caller PID
    ULONG          ParentProcessId;                //  16  caller's parent
    ULONG          ThreadId;                       //  20
    ULONG          TargetProcessId;                //  24  resolved from HANDLE arg (0 if N/A)
    ULONG          SSN;                            //  28  syscall number + SSN_FLAG_* high bits
    UCHAR          ImageName[MAX_IMAGE_NAME];      //  32
    UCHAR          TargetImageName[MAX_IMAGE_NAME];//  48
    ULONG64        Param1;                         //  64
    ULONG64        Param2;                         //  72
    ULONG64        Param3;                         //  80
    ULONG64        Param4;                         //  88
    ULONG64        Param5;                         //  96
    ULONG64        Param6;                         // 104
    ULONG64        Param7;                         // 112
    ULONG64        Param8;                         // 120
    ULONG64        UserRip;                        // 128  user-mode trap frame RIP
    ULONG64        StackFrames[MAX_STACK_FRAMES];  // 136  top user-mode return addresses
    UCHAR          StackDepth;                     // 184  0..MAX_STACK_FRAMES
    UCHAR          EntryFlags;                     // 185  ENTRY_FLAG_*
    USHORT         WrittenDataLen;                 // 186  0..MAX_WRITTEN_DATA
    ULONG          Reserved0;                      // 188  8-byte alignment padding
    UCHAR          DataPayload[MAX_PAYLOAD];       // 192 (512 bytes)
    UCHAR          WrittenData[MAX_WRITTEN_DATA];  // 704 (1024 bytes)
    SYSCALL_RETURNS Returns;                       // 1728 (216 bytes)
} SYSCALL_LOG_ENTRY, *PSYSCALL_LOG_ENTRY;          // 1944 bytes total

// Cross-platform compile-time size guard.
#if defined(__cplusplus)
  #define NANGA_STATIC_ASSERT(expr, msg) static_assert(expr, msg)
#elif defined(_MSC_VER)
  #define NANGA_STATIC_ASSERT(expr, msg) typedef char __nanga_static_assert_t[(expr) ? 1 : -1]
#else
  #define NANGA_STATIC_ASSERT(expr, msg) _Static_assert(expr, msg)
#endif

NANGA_STATIC_ASSERT(sizeof(SYSCALL_LOG_ENTRY) == 1944, "SYSCALL_LOG_ENTRY layout drift");

// Cache-line-isolated per-CPU ring lane.
typedef struct _CPU_RING_BUFFER {
    volatile LONG WriteIndex;
    UCHAR         _CachePad[60];                   // isolate WriteIndex on its own 64B cache line
    SYSCALL_LOG_ENTRY Entries[PER_CPU_RING_SIZE];
} CPU_RING_BUFFER, *PCPU_RING_BUFFER;

// Kernel-side dynamic noise/event filter policy (written by reader, read lock-free by kernel).
typedef struct _NANGA_FILTER_POLICY {
    volatile ULONG CategoryMask;                   // NANGA_CAT_* bitmask
    volatile LONG  FilterMode;                     // NANGA_FILTER_CAPTURE_ALL (0) or TARGETED_ONLY (1)
    volatile LONG  DropNoisyQueries;               // 1 = suppress NtQuery*/NtClose for untracked PIDs
    volatile LONG  CaptureStackTraces;             // 1 = capture user-mode stack frames on high-signal syscalls
    volatile LONG  ExcludedImageCount;
    UCHAR          ExcludedImages[MAX_EXCLUDED_IMAGES][MAX_IMAGE_NAME];
} NANGA_FILTER_POLICY, *PNANGA_FILTER_POLICY;

typedef struct _SYSCALL_LOG_BUFFER {
    ULONG          Magic;                          //  0  NANGA_SHARED_MAGIC
    ULONG          Version;                        //  4  NANGA_SHARED_VERSION (3)
    ULONG          LaneCount;                      //  8  RING_CPU_LANES
    ULONG          SlotsPerLane;                   // 12  PER_CPU_RING_SIZE
    volatile LONG  ActiveSsdtHooks;                // 16  successfully installed SSDT hooks
    volatile LONG  ExpectedSsdtHooks;              // 20  attempted SSDT hooks
    volatile ULONG DriverHealthFlags;              // 24  NANGA_HEALTH_* bitmask
    ULONG          HeaderReserved0;                // 28  8-byte alignment padding
    LARGE_INTEGER  QpcFrequency;                   // 32  kernel KeQueryPerformanceCounter frequency
    volatile LONG  PidCount;
    volatile ULONG TrackedPids[MAX_TRACKED_PIDS];
    volatile LONG  EnableLowLayers;                // legacy mirror of NANGA_CAT_NETWORK_LOW
    volatile ULONG InjectorPid;                    // reader's own PID; 0 = no suppression
    volatile LONG  CaptureEnabled;                 // 0 = quiet (no ring writes), 1 = active
    volatile LONG  DroppedEvents;                  // reader-incremented overflow + torn-read count
    volatile LONG  EarlyInjectEnabled;             // 1 = signal \BaseNamedObjects\NangaInjectEvent on new tracked PID
    // ---- Kernel-side filtering policy ----
    NANGA_FILTER_POLICY Policy;
    // ---- Driver audit control plane ----
    volatile LONG  DriverTrackMode;                // 0=off, 1=explicit name, 2=auto (drivers loaded by tracked PIDs)
    UCHAR          TrackedDriverName[MAX_DRIVER_NAME];
    volatile LONG  DriverTrackSeq;                 // reader increments after each name write
    volatile LONG  DriverAuditStatus;              // 0=idle 1=resolving 2=active 3=name-not-found 4=hook-failed
    volatile LONG  TrackedDriverCount;
    UCHAR          TrackedDrivers[MAX_TRACKED_DRIVERS][MAX_DRIVER_NAME];
    // ---- Per-CPU lock-free ring lanes (placed last for clean layout) ----
    CPU_RING_BUFFER Lanes[RING_CPU_LANES];
} SYSCALL_LOG_BUFFER, *PSYSCALL_LOG_BUFFER;

#pragma pack(pop)

#endif // NANGA_SHARED_H
