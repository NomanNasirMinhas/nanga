![Nanga Banner](banner.png)

> **Windows kernel-mode system call monitor for security research and EDR-style behavioral analysis.**

Nanga captures every meaningful kernel interaction — syscalls, file operations, registry changes, network connections, and DLL loads — and streams them as structured JSONL you can query, diff, and visualize.

---

## Table of Contents

1. [Disclaimer](#disclaimer)
2. [Features](#features)
3. [Architecture](#architecture)
4. [Prerequisites](#prerequisites)
5. [Build](#build)
6. [Deployment](#deployment)
7. [Usage](#usage)
8. [Output Format](#output-format)
9. [Known Bugs & Limitations](#known-bugs--limitations)
10. [Project Structure](#project-structure)

---

## Disclaimer

> **This tool is intended exclusively for security research, malware analysis, and educational use in isolated lab environments.**

- **Run inside a virtual machine.** Nanga patches the SSDT (System Service Descriptor Table) directly. A bug in driver code can produce an immediate Blue Screen of Death (BSOD) with no warning. Never run on a production or primary machine.
- **Requires Windows test-signing mode.** The kernel driver is self-signed. Enabling test signing weakens platform security; revert it when the VM is not in use.
- **Requires Administrator / SYSTEM privileges.** The driver must be installed via `sc.exe` and loaded by the Service Control Manager. All reader operations require an elevated prompt.
- **Not for unauthorized use.** Do not deploy Nanga on systems you do not own or have explicit written authorization to test.
- **No warranty.** This software is provided as-is for research purposes. The authors accept no liability for system damage, data loss, or misuse.

---

## Features

| Category | Details |
|---|---|
| **SSDT Hooking** | 34 hooked Nt* syscalls covering memory, process, thread, token, section, and sync operations |
| **Direct Syscall Detection** | Flags calls where the user-mode RIP is outside `ntdll.dll` (SSN bit 31 set) — detects userland EDR bypass attempts |
| **File System Monitoring** | Minifilter driver at altitude 420000 intercepts 9 IRP_MJ operations (create, read, write, ioctl, set-info, query-info, cleanup, fsctl, directory) |
| **Registry Monitoring** | `CmRegisterCallbackEx` at altitude 320000 captures all `RegNt*` operations |
| **Network Monitoring** | 14 WFP ALE callouts: TCP/UDP connect & accept (IPv4/IPv6), transport-layer per-packet events, IP-packet and MAC-layer frames |
| **DLL Load Tracking** | Rust agent DLL (`sheldon_agent.dll`) hooks `LdrLoadDll` via MinHook and writes events to the shared ring buffer |
| **Process & Thread Tracking** | `PsSetCreateProcessNotifyRoutineEx` + `PsSetCreateThreadNotifyRoutine` for every spawn/exit with full command-line capture |
| **Transitive PID Tracking** | When a tracked process opens a handle to another process, that target is automatically added to the tracked set |
| **Memory Dump on Inject** | `NtWriteVirtualMemory` triggers an automatic `ReadProcessMemory` dump of the written region to a `.bin` file |
| **Handle Resolution** | 256-slot handle cache resolves (caller_pid, handle) → target PID + image name + object path at hook time |
| **Semantic Decoding** | Reader emits human-readable flag names (`PAGE_EXECUTE_READWRITE`, `PROCESS_ALL_ACCESS`, etc.) rather than raw integers |
| **JSONL Output** | One event per line; pipe-friendly and directly loadable by any log analysis tool |
| **SSN Override Registry** | `ConfigureSsns` command discovers live SSNs from `ntdll.dll` and writes them to the registry, so the driver survives OS updates without a recompile |

---

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                        Windows Kernel                        │
│                                                             │
│  driver.sys (Nanga_Core)          minifilter.sys            │
│  ├── SSDT hook engine             (Nanga_Minifilter)        │
│  ├── WFP network callouts         └── 9 IRP_MJ callbacks    │
│  ├── Registry callback                                       │
│  └── Process/Thread notify                                   │
│                    │                         │              │
│                    └─────────┬───────────────┘              │
│                              ▼                              │
│          \BaseNamedObjects\SyscallLog                       │
│          (4096-entry ring buffer, NULL DACL)                │
└──────────────────────────────┬──────────────────────────────┘
                               │  MapViewOfFile
                               ▼
              ┌────────────────────────────────┐
              │   reader.exe (user-mode)        │
              │   ├── Drain ring buffer         │
              │   ├── Semantic flag decoding    │
              │   ├── Handle resolution         │
              │   └── JSONL emitter             │
              └───────────────┬────────────────┘
                              │
              ┌───────────────┴───────────────┐
              │     <pid>.jsonl               │
              │  (one structured event/line)  │
              └───────────────────────────────┘
```

### Shared Memory Wire Format

The ring buffer is a `SYSCALL_LOG_BUFFER` containing 4096 entries. Each `SYSCALL_LOG_ENTRY` is **596 bytes**:

| Field | Size | Description |
|---|---|---|
| Timestamp | 8 B | `KeQuerySystemTime` tick count |
| ProcessId / ParentProcessId | 4+4 B | Caller and parent PIDs |
| ThreadId / TargetProcessId | 4+4 B | Caller thread, resolved target PID |
| SSN | 4 B | Syscall number (bit 31 = direct syscall flag) |
| ImageName / TargetImageName | 16+16 B | Short image names |
| Param1–Param8 | 8×8 B | Raw syscall arguments |
| DataPayload | 256 B | Kernel-resolved name (file path, registry key, etc.) |
| Returns | variable | Named output fields (BaseAddress, RegionSize, etc.) |

### Synthetic SSN Assignments

| Range | Subsystem |
|---|---|
| `0x777` | Thread creation |
| `0x888 / 0x889` | Process create / exit |
| `0x999` | Registry callbacks |
| `0xF01–0xF09` | File system (minifilter IRP_MJ) |
| `0x4E01–0x4E0E` | WFP network callouts |
| `0xBC1–0xBC2` | Agent DLL (init / DLL load) |

---

## Prerequisites

### Environment

| Requirement | Notes |
|---|---|
| **Windows 10/11 x64** | Inside a VM strongly recommended (Hyper-V, VMware, VirtualBox) |
| **Test Signing Mode** | `bcdedit /set testsigning on` then reboot |
| **Secure Boot disabled** | Required for test-signed drivers |
| **Administrator shell** | All build and deployment commands need elevation |

### Toolchains

| Tool | Purpose | Install |
|---|---|---|
| **Windows Driver Kit (WDK) 10.0.26100.0** | Kernel headers & libraries | [Microsoft WDK](https://learn.microsoft.com/en-us/windows-hardware/drivers/download-the-wdk) |
| **MSVC (Visual Studio 2022)** | `cl.exe` compiler — run from **x64 Native Tools Command Prompt** | Visual Studio Installer |
| **Windows SDK 10.0.26100.0** | `signtool.exe`, shared headers | Bundled with WDK installer |
| **Rust (stable, MSVC target)** | Builds `agent-dll` | `rustup-init.exe` from [rustup.rs](https://rustup.rs) — select `x86_64-pc-windows-msvc` |
| **Node.js ≥ 18 + npm** | Viewer frontend | [nodejs.org](https://nodejs.org) |

Verify your environment before building:

```powershell
cl.exe /?          # must show MSVC version
cargo --version    # must show stable toolchain
node --version
python --version
bcdedit | Select-String testsigning   # must show "Yes"
```

---

## Build

All commands assume you are in the repository root inside an **x64 Native Tools Command Prompt for VS 2022** (or equivalent elevated PowerShell with MSVC on PATH).

### Option A — Automated (recommended)

The `Nanga_Manager.ps1` script handles stopping, building, signing, installing, and starting in the correct order:

```powershell
# Run as Administrator
.\Nanga_Manager.ps1 All
```

Individual stages:

```powershell
.\Nanga_Manager.ps1 Build      # Compile driver.sys, minifilter.sys, sheldon_agent.dll
.\Nanga_Manager.ps1 Sign       # Self-sign both .sys files
.\Nanga_Manager.ps1 Install    # Register services + minifilter registry keys
.\Nanga_Manager.ps1 Start      # Start Nanga_Core then Nanga_Minifilter
.\Nanga_Manager.ps1 Stop       # Stop both drivers safely
.\Nanga_Manager.ps1 Uninstall  # sc.exe delete both services
.\Nanga_Manager.ps1 ConfigureSsns  # Write live SSNs from ntdll.dll to registry
```

### Option B — Manual

#### 1. Core kernel driver (`driver.sys`)

```cmd
cl.exe /W4 /kernel /D"_AMD64_" ^
  /I"C:\Program Files (x86)\Windows Kits\10\Include\10.0.26100.0\km" ^
  /I"C:\Program Files (x86)\Windows Kits\10\Include\10.0.26100.0\shared" ^
  driver.c hde64.c ^
  /link /DLL /SUBSYSTEM:NATIVE /DRIVER /INTEGRITYCHECK /ENTRY:"DriverEntry" ^
  /OUT:"driver.sys" ^
  /LIBPATH:"C:\Program Files (x86)\Windows Kits\10\Lib\10.0.26100.0\km\x64" ^
  ntoskrnl.lib fwpkclnt.lib netio.lib ndis.lib
```

> **`/INTEGRITYCHECK` is mandatory.** `PsSetCreateProcessNotifyRoutineEx` returns `STATUS_ACCESS_DENIED` without it. Omitting this flag silently drops all process-create/exit events (SSN `0x888`/`0x889`) and breaks transitive child-PID tracking.

#### 2. Minifilter driver (`minifilter.sys`)

```cmd
cl.exe /W4 /kernel /D"_AMD64_" ^
  /I"C:\Program Files (x86)\Windows Kits\10\Include\10.0.26100.0\km" ^
  /I"C:\Program Files (x86)\Windows Kits\10\Include\10.0.26100.0\shared" ^
  minifilter.c ^
  /link /DLL /SUBSYSTEM:NATIVE /DRIVER /ENTRY:"DriverEntry" ^
  /OUT:"minifilter.sys" ^
  /LIBPATH:"C:\Program Files (x86)\Windows Kits\10\Lib\10.0.26100.0\km\x64" ^
  ntoskrnl.lib FltMgr.lib
```

#### 3. Agent DLL (Rust)

```powershell
cd agent-dll
cargo build --release
# Output: agent-dll\target\release\sheldon_agent.dll
```

#### 4. Reader

Open `reader\reader.vcxproj` in Visual Studio and build **Release | x64**, or from the command line:

```cmd
cl.exe /W4 reader\reader.cpp /link psapi.lib /OUT:reader.exe
```

#### 5. Sign the drivers

```powershell
# Generate a test certificate (once)
$cert = New-SelfSignedCertificate -Type CodeSigningCert `
  -Subject "CN=NangaTest" -CertStoreLocation Cert:\CurrentUser\My

# Sign
signtool.exe sign /fd SHA256 /a driver.sys
signtool.exe sign /fd SHA256 /a minifilter.sys
```

---

## Deployment

The core driver **must** start before the minifilter because the minifilter opens the shared memory section created by the core.

```powershell
# Install core driver (depends on BFE for WFP)
sc.exe create Nanga_Core type= kernel binPath= "$PWD\driver.sys" depend= bfe

# Install minifilter (must be filesys type; needs altitude registry keys)
sc.exe create Nanga_Minifilter type= filesys binPath= "$PWD\minifilter.sys"
reg add "HKLM\SYSTEM\CurrentControlSet\Services\Nanga_Minifilter\Instances" `
  /v DefaultInstance /d "Nanga_Minifilter_Instance" /f
reg add "HKLM\SYSTEM\CurrentControlSet\Services\Nanga_Minifilter\Instances\Nanga_Minifilter_Instance" `
  /v Altitude /d "420000" /f
reg add "HKLM\SYSTEM\CurrentControlSet\Services\Nanga_Minifilter\Instances\Nanga_Minifilter_Instance" `
  /v Flags /t REG_DWORD /d 0 /f

# Start (core first)
sc.exe start Nanga_Core
sc.exe start Nanga_Minifilter
```

To tear down:

```powershell
sc.exe stop  Nanga_Minifilter
sc.exe stop  Nanga_Core
sc.exe delete Nanga_Minifilter
sc.exe delete Nanga_Core
```

### SSN Override (after OS updates)

If syscall numbers shift after a Windows update, run:

```powershell
.\Nanga_Manager.ps1 ConfigureSsns
.\Nanga_Manager.ps1 Stop
.\Nanga_Manager.ps1 Start
```

This reads live SSNs from `ntdll.dll` and writes them to the driver's registry parameters, avoiding a full recompile.

---

## Usage

### Attach to a running process

```cmd
reader.exe <PID>
```

### Spawn and track a new process

```cmd
reader.exe -s cmd.exe /c ipconfig /all
```

The reader spawns the target suspended, registers its PID with the kernel, then resumes it. All child processes are tracked transitively.

### Stop capture

Press `Ctrl+C`. The reader prints a process tree summary and flushes the JSONL file (`<pid>.jsonl` in the current directory).

---

## Output Format

Each line of the JSONL file is one event:

```jsonc
{
  "timestamp": 133912345678901234,
  "pid": 4096,
  "image": "malware.exe",
  "ppid": 1200,
  "parent_image": "cmd.exe",
  "tid": 4100,
  "target_pid": 512,
  "target_image": "lsass.exe",
  "category": "KERNEL",
  "event": "NtOpenProcess",
  "ssn": 38,
  "params": {
    "DesiredAccess": "PROCESS_VM_READ|PROCESS_VM_WRITE|PROCESS_QUERY_INFORMATION",
    "ProcessHandle": "0x2c0 -> lsass.exe(pid=512)"
  },
  "returns": {
    "status": 0,
    "status_name": "STATUS_SUCCESS"
  },
  "payload": "\\Device\\HarddiskVolume3\\Windows\\System32\\lsass.exe"
}
```

Event categories: `KERNEL`, `REGISTRY`, `PROCESS`, `THREAD`, `FILE_SYSTEM`, `NETWORK`

Direct syscall events have bit 31 set on `ssn` (e.g. `ssn: 2147483686`) and can be detected with `ssn & 0x80000000 != 0`.

---

## Known Bugs & Limitations

### Critical — VM Stability

| Bug | Description | Workaround |
|---|---|---|
| **BSOD on driver stop** | Stopping `Nanga_Core` while it is actively processing high-frequency syscalls can trigger a bugcheck (`ATTEMPTED_WRITE_TO_READONLY_MEMORY` or `SYSTEM_SERVICE_EXCEPTION`). The CR0 WP-bit restore path and SSDT entry patching are not fully synchronized with in-flight hook calls. | Save all work before issuing `sc.exe stop`. Snapshot the VM first. Prefer rebooting the VM over stopping the driver live. |
| **BSOD after extended runtime** | Running the driver for more than a few hours under heavy syscall load can exhaust non-paged pool or trigger race conditions in the handle resolution cache, resulting in a system crash. | Limit continuous capture sessions. Reboot the VM between extended analysis runs. |
| **Minifilter unload BSOD** | Stopping `Nanga_Minifilter` while file I/O is in progress occasionally deadlocks in `FltMgr`, which the watchdog resolves with a bugcheck. | Stop the minifilter before stopping the core driver; stop both before any heavy I/O workloads complete. |
| **VM crash on snapshot/suspend** | Suspending or snapshotting the VM while drivers are loaded can corrupt the ring buffer state and SSDT, leading to a crash on resume. | Stop both drivers (`.\Nanga_Manager.ps1 Stop`) before taking snapshots or suspending. |

### Functional Limitations

| Limitation | Details |
|---|---|
| **x64 only** | The SSDT hook engine, HDE64 disassembler, and direct-syscall detection are all 64-bit only. 32-bit (WoW64) syscalls via `Wow64SystemServiceEx` are not captured. |
| **Single consumer** | The ring buffer supports one reader at a time. Running two `reader.exe` instances against the same buffer produces interleaved/corrupted output. |
| **Ring buffer overflow** | At 4096 entries with no back-pressure, very high syscall rates (e.g. busy compile jobs) will silently drop events once the writer laps the reader. |
| **No kernel ASLR bypass** | The SSDT is located via `KeServiceDescriptorTable` export. On builds where this export is absent or the driver is loaded before ASLR resolves, `LocateSSDT()` will fail and no hooks are installed. |
| **WFP IP-layer events lack PID** | Callouts `0x4E09–0x4E0D` (IP packet and MAC layer) fire outside process context; `ProcessId` is always 0 for these events. |
| **Short image names** | `ImageName` and `TargetImageName` are truncated to 15 characters. Processes with long names are silently clipped. |
| **No Secure Boot support** | Test-signed drivers cannot load with Secure Boot enabled. |
| **Windows version sensitivity** | SSDT structure and Zw* stub offsets change between Windows builds. After a feature update, run `ConfigureSsns` or rebuild before starting the driver. |

### Minor / Known Issues

- The agent DLL (`sheldon_agent.dll`) must be injected manually into the target process; there is no auto-injection path in the current release.
- Registry callback events (`SSN 0x999`) do not include the new registry value data for write operations — only the key path is captured in `DataPayload`.

---

## Project Structure

```
nanga/
├── driver.c               # Core kernel driver (~2200 lines): SSDT hooks, WFP, registry, process/thread callbacks
├── minifilter.c           # File system minifilter driver
├── nanga_shared.h         # Shared wire format (SYSCALL_LOG_ENTRY, SYSCALL_LOG_BUFFER)
├── hde64.c / hde64.h      # Hacker Disassembler Engine 64 (SSN extraction from Zw* stubs)
├── table64.h              # HDE64 opcode table
├── hook.h / hook-bck.h    # Legacy hook shellcode arrays (unused)
│
├── reader/
│   └── reader.cpp         # User-mode ring buffer reader + JSONL emitter (~1358 lines)
│
├── agent-dll/
│   └── src/lib.rs         # Rust DLL: MinHook LdrLoadDll hook → ring buffer events
│
├── Nanga_Manager.ps1      # PowerShell lifecycle script (Build/Sign/Install/Start/Stop/ConfigureSsns)
├── cmd.md                 # Raw build command reference
└── plan.md                # Capture-all-filter-at-stop design document
```

---

## License

This project is released for security research and educational purposes. Use responsibly and only on systems you are authorized to test.
