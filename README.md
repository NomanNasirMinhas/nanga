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
| **SSDT Hooking** | 72+ hooked Nt* syscalls covering memory, process, thread, token, section, ALPC, file, registry, and sync operations; MDL+IPI stop-the-world patching + active-call rundown drain |
| **Direct & Indirect Syscall Detection** | Flags direct syscalls (RIP outside `ntdll.dll`, bit 31), indirect syscalls (ntdll stub SSN mismatch, bit 29), WoW64 callers (bit 28), and `MEM_PRIVATE` unbacked stack-frame callers |
| **Multi-Driver Kernel Auditing** | `-D`/`--driver` or auto-on-load audits up to 8 loaded drivers concurrently: `MajorFunction` IOCTL/IRP hooks + async completion routines (`0xD07`), Zw stack attribution, and curated `ntoskrnl` inline detours |
| **File System Monitoring** | Minifilter driver at altitude 420000 with `FLT_STREAM_CONTEXT` name caching, `SKIP_PAGING_IO`, write previews, and pre-delete/overwrite forensic snapshots (`0xF0A`) |
| **Registry Monitoring** | `CmRegisterCallbackEx` at altitude 320000 captures high-signal value/key ops with TCP/IP noise suppression and `ProbeForRead`-hardened data capture |
| **Network Monitoring & PCAPNG** | 14 IRQL-safe WFP callouts (ALE, Transport, IP, MAC) with automatic Wireshark-ready `capture.pcapng` export annotated with PID/image comments |
| **User-Mode Agent DLL** | Thread-safe Rust DLL (`sheldon_agent.dll`) hooks `LdrLoadDll`, `CreateProcessInternalW`, SChannel TLS + SNI, lazy OpenSSL/BoringSSL, WinHTTP, WinINet, DNS (`DnsQuery_W`/`GetAddrInfoExW`), and sync/overlapped Winsock |
| **Early-Bird Injection** | Kernel `\BaseNamedObjects\NangaInjectEvent` wakes `reader.exe` in <0.1 ms when a tracked child spawns (`-i`) |
| **Live Behavioral Detection** | Real-time 11-rule streaming detector (`alerts.jsonl`) for PPID spoofing, injection chains, process hollowing, LSASS access, BYOVD primitives, RWX unpackers, persistence, and PE/high-entropy dump scanning |
| **Process Identity & PPID Spoofing** | Kernel compares `CreatingThreadId.UniqueProcess` vs `ParentProcessId` (`ENTRY_FLAG_PPID_SPOOFED`) and auto-tracks children even under spoofed PPID; reader enriches every tracked PID with SHA-256 (`BCrypt`), embedded + `.cat` catalog Authenticode signer (`WinVerifyTrust`), token Integrity Level, privileges, and WoW64 (`processes.json`) |
| **Post-Run Analysis & Reporting** | Pure-stdlib `nanga_analyze.py` runs automatically on capture stop (disable with `--no-analyze`) to produce System Artifact Diff (`summary.json`), IOCs + STIX 2.1 (`iocs.json`, `iocs.csv`, `iocs_stix.json`), reassembled HTTP/TLS streams (`http_streams.json`), indexed SQLite DB with 8 analyst views (`session.db`), and a standalone offline dark-mode `report.html` with MITRE ATT&CK matrix & risk score |
| **Desktop GUI (`nanga-ui.exe`)** | Lightweight Tauri v2 desktop app (~10–15 MB, zero external CDNs, bundled SQLite) providing one-click driver health/start/stop, 4-mode Capture Launcher (with live process/driver pickers & Medium-integrity `--de-elevate` spawn), 4 Hz Live Dashboard (sparkline, alerts, process tree, graceful Stop), and full Session Explorer (MITRE heatmap, paginated SQLite timeline, Artifact Diff, HTTP/TLS viewer, Hex/Strings dump inspector, SQL Console) |
| **Forensic Dumping** | Async `DumpWorkerThread` captures remote `NtWriteVirtualMemory` payloads, `NtProtectVirtualMemory` RW→RX/RWX unpacked regions, and pre-delete file snapshots |
| **Per-CPU Lock-Free Rings & LZ4 Archive** | 16 cache-line-isolated per-CPU lanes × 4096 × 920 B with seqlock sequence verification, hardened SYSTEM+Admin DACL, kernel-side filter policies, and rotating LZ4-compressed `.nbin` segments |
| **Dynamic SSN & Offset Overrides** | `ConfigureSsns` and `ConfigureOffsets` plus `RtlGetVersion` build detection survive Windows updates without recompiling |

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

### Shared Memory Wire Format (v2)

The ring buffer (`SYSCALL_LOG_BUFFER`, `NANGA_SHARED_VERSION = 2`) uses **16 cache-line-isolated per-CPU ring lanes** (`16 × 4096 = 65,536` slots, ~60 MB) secured by a **SYSTEM + Administrators DACL**. Each `SYSCALL_LOG_ENTRY` is **920 bytes** (8-byte aligned) committed via a seqlock `Sequence` sentinel:

| Field | Size | Description |
|---|---|---|
| Timestamp / Sequence | 8+4 B | `KeQuerySystemTimePrecise` (100ns UTC) + atomic seqlock commit sequence |
| ProcessId / ParentProcessId | 4+4 B | Caller and parent PIDs |
| ThreadId / TargetProcessId | 4+4 B | Caller thread, resolved target PID |
| SSN | 4 B | Syscall number (`bit 31` direct, `bit 30` driver origin, `bit 29` indirect, `bit 28` WoW64) |
| ImageName / TargetImageName | 16+16 B | Short image names |
| Param1–Param8 | 8×8 B | Raw syscall arguments |
| UserRip / StackFrames[6] | 8+48 B | Trap-frame RIP + top user-mode return addresses |
| StackDepth / EntryFlags / WrittenDataLen | 1+1+2 B | Stack frame count, entry flags (unbacked/WoW64/delete-snapshot/async), preview length |
| DataPayload / WrittenData | 256+256 B | Kernel-resolved path/key/device name + buffer preview |
| Returns | 216 B | Named output fields (`SYSCALL_RETURNS`) + `ResultStatus` |

### Synthetic SSN Assignments

| Range | Subsystem |
|---|---|
| `0x777` | Thread creation |
| `0x888 / 0x889` | Process create / exit |
| `0x999` | Registry callbacks |
| `0xA01–0xA05` | Win32k shadow SSDT hooks |
| `0xD01–0xD07` | Driver audit (info, IOCTL, IRP, kernel API, load, unload, async IOCTL done) |
| `0xF01–0xF0A` | File system (minifilter IRP_MJ + pre-delete snapshot `0xF0A`) |
| `0x4E01–0x4E0E` | WFP network callouts |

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
cl.exe /std:c++20 /O2 /EHsc /W3 /Ireader reader\reader.cpp ^
  /link psapi.lib tdh.lib advapi32.lib bcrypt.lib wintrust.lib crypt32.lib ^
  /OUT:reader\x64\Release\reader.exe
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

### Desktop GUI (recommended)

Launch `reader\x64\Release\nanga-ui.exe` (requests Administrator elevation via UAC):
- **Top bar**: Check Test-Signing & driver health, start/stop `Nanga_Core` and `Nanga_Minifilter` in safe order, sync live SSNs.
- **New Capture**: Choose **Spawn Executable** (with Medium-integrity `--de-elevate` enabled by default), **Attach to PID** (live process picker), **System-Wide EDR**, or **Kernel Driver Audit** (live loaded-driver picker).
- **Live Dashboard**: Monitor events/sec, ring drops, live behavioral alerts, and spawned processes, then click **Stop & Analyze** for graceful flush + automatic report opening.
- **Session Explorer**: Browse any run in `C:\NangaData\`, inspect MITRE ATT&CK hits, filter millions of events via paginated SQLite, view Hex/Strings of forensic dumps, open `capture.pcapng` in Wireshark, or run custom SQL queries.

### CLI (`reader.exe`)

```cmd
# Attach to a running process (with early-bird agent injection)
reader.exe -i <PID>

# Spawn and track a new process (capture-all + live detections + PCAPNG)
reader.exe -i -s cmd.exe /c ipconfig /all

# System-wide EDR mode with kernel noise filtering and 256 MB rotating LZ4 archive
reader.exe --edr --drop-noisy-queries --exclude-image MsMpEng.exe --max-disk-mb 256

# Audit a loaded kernel driver (IOCTLs, async IRPs, Zw calls, ntoskrnl inline APIs)
reader.exe -D target.sys
```

Outputs per run are saved under `C:\NangaData\<run>\`:
- `<run>.jsonl` — filtered semantic telemetry
- `processes.json` — enriched process identities (SHA-256, embedded/catalog Authenticode status & signer CN, Integrity Level, privileges, WoW64, PPID spoofing metadata)
- `alerts.jsonl` — live behavioral detection alerts
- `capture.pcapng` — Wireshark-ready packet capture with PID/image comments
- `writevm_*.bin` / `unpacked_*.bin` / `deleted_*.bin` — automated forensic dumps
- `*.seg000.nbin` — compact LZ4-compressed rotating raw archive
- **Auto-generated analysis suite** (skip with `--no-analyze`, or re-run offline via `python nanga_analyze.py <run_dir>`):
  - `report.html` — standalone offline interactive triage report (MITRE ATT&CK heatmap, risk score/verdict, filterable Alerts/Diff/Network/IOCs/Dumps/Timeline tabs)
  - `session.db` — indexed SQLite database with 8 prebuilt analyst views (`v_process_tree`, `v_injections`, `v_network_flows`, `v_file_changes`, `v_reg_changes`, `v_evasion_syscalls`, `v_driver_activity`, `v_unsigned_processes`)
  - `summary.json` — executive summary, risk score, MITRE ATT&CK hits, and System Artifact Diff (files created/written/deleted, registry keys set/deleted, named objects, DLLs, drivers)
  - `iocs.json`, `iocs.csv`, `iocs_stix.json` — defanged IOCs + STIX 2.1 indicator bundle
  - `http_streams.json` — reassembled plaintext HTTP/TLS/OpenSSL/WinHTTP/WinINet streams

### Offline Investigation CLI (`nanga_analyze.py`)

```powershell
# Re-run full analysis on a saved capture directory
python nanga_analyze.py C:\NangaData\<run>

# Print quick terminal analyst pivots (ATT&CK hits, unsigned processes, diff counts)
python nanga_analyze.py C:\NangaData\<run> --pivots

# Query session.db interactively with SQL (add --json for scriptable output)
python nanga_analyze.py C:\NangaData\<run> --sql "SELECT * FROM v_evasion_syscalls"
python nanga_analyze.py C:\NangaData\<run> --sql "SELECT * FROM v_unsigned_processes" --json
```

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
├── driver.c               # Core kernel driver: SSDT hooks, WFP, registry, process/thread + PPID spoof detection
├── driver_audit.c         # Multi-driver kernel auditing (MajorFunction IRP/IOCTL, async completion, ntoskrnl detours)
├── minifilter.c           # File system minifilter driver (stream context caching, pre-delete snapshots)
├── nanga_shared.h         # Shared wire format v2 (16 per-CPU seqlock lanes, filter policy, flags)
├── hde64.c / hde64.h      # Hacker Disassembler Engine 64 (SSN extraction from Zw* stubs)
├── table64.h              # HDE64 opcode table
├── nanga_analyze.py       # Pure-stdlib post-run analyzer: Artifact Diff, IOC/STIX 2.1, HTTP reassembly, SQLite, HTML report
│
├── reader/
│   ├── reader.cpp         # User-mode ring buffer reader, JSONL emitter, early-bird injector, dump worker
│   ├── nanga_compress.h   # Compact TLV + LZ4 rotating .nbin writer
│   ├── nanga_detect.h     # Real-time 11-rule behavioral detection engine (alerts.jsonl)
│   ├── nanga_pcapng.h     # Wireshark-ready PCAPNG writer with PID/image comments
│   └── nanga_procinfo.h   # Process identity enricher (SHA-256, embedded/catalog Authenticode, token integrity/privs)
│
├── agent-dll/
│   └── src/lib.rs         # Rust DLL: SChannel/OpenSSL TLS, WinHTTP/WinINet, DNS, Winsock, LdrLoadDll hooks
│
├── nanga-ui/
│   ├── src/               # Tauri v2 Rust backend (SCM driver control, named-pipe IPC, read-only SQLite engine)
│   └── ui/                # Zero-CDN offline dark-mode frontend (Launcher, Live Dashboard, Session Explorer)
│
├── Nanga_Manager.ps1      # PowerShell lifecycle script (Build/BuildUI/Sign/Install/Start/Stop/ConfigureSsns/ConfigureOffsets)
├── cmd.md                 # Raw build command reference
└── plan.md                # Capture-all-filter-at-stop design document
```

---

## License

This project is released for security research and educational purposes. Use responsibly and only on systems you are authorized to test.
