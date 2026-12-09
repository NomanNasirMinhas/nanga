#Requires -RunAsAdministrator

param(
    [Parameter(Mandatory=$false, Position=0)]
    [ValidateSet("Stop","Build","Sign","Install","Start","Uninstall","All","ConfigureSsns")]
    [string]$Command = "All"
)

$CoreSvc = "Nanga_Core"
$CoreSys = "driver.sys"
$MiniSvc = "Nanga_Minifilter"
$MiniSys = "minifilter.sys"

$CorePath = Join-Path $PWD $CoreSys
$MiniPath = Join-Path $PWD $MiniSys

# =====================================================================
# Helper Functions
# =====================================================================
function Check-TestSigning {
    $bcd = bcdedit | Out-String
    if ($bcd -notmatch "testsigning\s+Yes") {
        Write-Host "[!] WARNING: Windows Test Mode is OFF. Self-signed drivers will fail to start." -ForegroundColor Yellow
        Write-Host "[!] Run 'bcdedit /set testsigning on' and reboot." -ForegroundColor Yellow
    }
}

function Stop-DriverService ($Name) {
    $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if ($svc -and $svc.Status -eq 'Running') {
        Write-Host "[-] Stopping $Name..." -ForegroundColor Cyan
        sc.exe stop $Name | Out-Null
        Start-Sleep -Seconds 2
    }
}

function Install-DriverService ($Name, $Path, $IsMinifilter) {
    $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if (-not $svc) {
        Write-Host "[+] Installing $Name..." -ForegroundColor Cyan
        # Minifilters MUST be SERVICE_FILE_SYSTEM_DRIVER (Type=2). Without
        # this, FltMgr registers the filter but never auto-attaches it to
        # any volume — preops never fire, so no file-system events surface.
        $svcType = if ($IsMinifilter) { "filesys" } else { "kernel" }
        # Core driver depends on the BFE (Base Filtering Engine) service
        # because it registers WFP callouts in DriverEntry.  Without this
        # dependency the SCM may start the driver before BFE is ready,
        # causing FwpmEngineOpen0 to fail and WFP monitoring to be disabled.
        if ($IsMinifilter) {
            sc.exe create $Name type= $svcType binPath= $Path | Out-Null
        } else {
            sc.exe create $Name type= $svcType binPath= $Path depend= bfe | Out-Null
        }

        if ($IsMinifilter) {
            # Minifilters strictly require Instance registry keys to load via 'sc start'
            $regPath = "HKLM:\System\CurrentControlSet\Services\$Name"
            New-Item -Path "$regPath\Instances" -Force | Out-Null
            Set-ItemProperty -Path "$regPath\Instances" -Name "DefaultInstance" -Value "${Name}_Instance"
            New-Item -Path "$regPath\Instances\${Name}_Instance" -Force | Out-Null
            Set-ItemProperty -Path "$regPath\Instances\${Name}_Instance" -Name "Altitude" -Value "420000"
            Set-ItemProperty -Path "$regPath\Instances\${Name}_Instance" -Name "Flags" -Value 0
        }
    } else {
        Write-Host "[*] $Name is already installed." -ForegroundColor DarkGray
    }
}

# =====================================================================
# Action Blocks
# =====================================================================

# 1. & 6. STOP DRIVERS
if ($Command -in @("Stop", "All", "Uninstall")) {
    Write-Host "=== Stopping Drivers ===" -ForegroundColor Green
    Stop-DriverService $MiniSvc # Stop Minifilter first (Dependency)
    Stop-DriverService $CoreSvc # Stop Core second
}

# 7. UNINSTALL
if ($Command -in @("Uninstall", "All")) {
    Write-Host "=== Uninstalling Drivers ===" -ForegroundColor Green
    if (Get-Service -Name $MiniSvc -ErrorAction SilentlyContinue) { sc.exe delete $MiniSvc | Out-Null; Write-Host "[-] Deleted $MiniSvc" }
    if (Get-Service -Name $CoreSvc -ErrorAction SilentlyContinue) { sc.exe delete $CoreSvc | Out-Null; Write-Host "[-] Deleted $CoreSvc" }
}

# 2. BUILD
if ($Command -in @("Build", "All")) {
    # Stop running drivers and delete stale binaries so the linker can write
    # new .sys files without "file in use" errors.
    Write-Host "=== Pre-Build Cleanup ===" -ForegroundColor Green
    Stop-DriverService $MiniSvc
    Stop-DriverService $CoreSvc
    foreach ($sys in @($CoreSys, $MiniSys)) {
        if (Test-Path $sys) {
            Remove-Item -Force $sys
            Write-Host "[-] Deleted $sys" -ForegroundColor Cyan
        }
    }

    Write-Host "=== Building Drivers ===" -ForegroundColor Green
    if (-not (Get-Command cl.exe -ErrorAction SilentlyContinue)) {
        Write-Host "[!] ERROR: cl.exe not found. You must run this script from the 'x64 Native Tools Command Prompt for VS'." -ForegroundColor Red
        exit
    }

    # Build Core Driver
    Write-Host "[*] Compiling $CoreSys..." -ForegroundColor Cyan
    # fwpkclnt.lib + netio.lib are needed by the WFP network-monitor callouts
    # (FwpsCalloutRegister1, FwpmEngineOpen0, ...).
    # /INTEGRITYCHECK sets IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY in the PE
    # header. This is REQUIRED by PsSetCreateProcessNotifyRoutineEx (the Ex
    # callback we use to capture child-process command lines at create time).
    # Without it, the registration call returns STATUS_ACCESS_DENIED and
    # SSN 0x888 events carry no DataPayload.
    # /SECTION:.ntramp,RWE marks the driver-audit inline-hook trampoline pool
    # (g_DaTrampPool in driver_audit.c) as executable — .data is NX on x64,
    # so without this the phase-2 detour wrappers bugcheck on execute.
    $coreBuildCmd = 'cl.exe /W4 /kernel /D"_AMD64_" /I"C:\Program Files (x86)\Windows Kits\10\Include\10.0.26100.0\km" /I"C:\Program Files (x86)\Windows Kits\10\Include\10.0.26100.0\shared" driver.c hde64.c /link /DLL /SUBSYSTEM:NATIVE /DRIVER /INTEGRITYCHECK /SECTION:.ntramp,RWE /ENTRY:"DriverEntry" /OUT:"driver.sys" /LIBPATH:"C:\Program Files (x86)\Windows Kits\10\Lib\10.0.26100.0\km\x64" ntoskrnl.lib fwpkclnt.lib netio.lib ndis.lib'
    Invoke-Expression $coreBuildCmd

    # Build Minifilter (Links FltMgr.lib)
    Write-Host "[*] Compiling $MiniSys..." -ForegroundColor Cyan
    $miniBuildCmd = 'cl.exe /W4 /kernel /D"_AMD64_" /I"C:\Program Files (x86)\Windows Kits\10\Include\10.0.26100.0\km" /I"C:\Program Files (x86)\Windows Kits\10\Include\10.0.26100.0\shared" minifilter.c /link /DLL /SUBSYSTEM:NATIVE /DRIVER /ENTRY:"DriverEntry" /OUT:"minifilter.sys" /LIBPATH:"C:\Program Files (x86)\Windows Kits\10\Lib\10.0.26100.0\km\x64" ntoskrnl.lib FltMgr.lib'
    Invoke-Expression $miniBuildCmd

    # Build sheldon_agent.dll (Rust) and stage it next to reader.exe
    Write-Host "[*] Compiling sheldon_agent.dll..." -ForegroundColor Cyan
    if (-not (Get-Command cargo.exe -ErrorAction SilentlyContinue)) {
        Write-Host "[!] cargo.exe not found - install Rust toolchain (https://rustup.rs)" -ForegroundColor Red
    } else {
        Push-Location (Join-Path $PWD "agent-dll")
        cargo build --release
        $exit = $LASTEXITCODE
        Pop-Location
        if ($exit -ne 0) {
            Write-Host "[!] cargo build failed (exit $exit)" -ForegroundColor Red
        } else {
            $src = Join-Path $PWD "agent-dll\target\release\sheldon_agent.dll"
            $dst = Join-Path $PWD "reader\x64\Release"
            if (-not (Test-Path $dst)) { New-Item -ItemType Directory -Force -Path $dst | Out-Null }
            Copy-Item -Force $src (Join-Path $dst "sheldon_agent.dll")
            Write-Host "[+] sheldon_agent.dll staged at $dst" -ForegroundColor Cyan
        }
    }
}

# 3. SIGN
if ($Command -in @("Sign", "All")) {
    Write-Host "=== Signing Drivers ===" -ForegroundColor Green
    
    $pfxPath = "$env:TEMP\DriverTestCert.pfx"
    $certPass = "DriverTest123"

    # Generate Cert if it doesn't exist
    if (-not (Test-Path $pfxPath)) {
        Write-Host "[*] Generating new self-signed certificate..." -ForegroundColor Cyan
        $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject "CN=DriverTestCert" -CertStoreLocation Cert:\CurrentUser\My -NotAfter (Get-Date).AddYears(5)
        $password = ConvertTo-SecureString -String $certPass -Force -AsPlainText
        Export-PfxCertificate -Cert $cert -FilePath $pfxPath -Password $password | Out-Null
    }

    # Locate SignTool
    $programFiles = [Environment]::GetFolderPath('ProgramFilesX86')
    $signtoolPath = Join-Path $programFiles "Windows Kits\10\bin\10.0.22621.0\x64\signtool.exe"
    if (-not (Test-Path $signtoolPath)) {
        $kits = Get-ChildItem "${programFiles}\Windows Kits\10\bin" -Directory -ErrorAction SilentlyContinue
        $kit = $kits | Sort-Object Name -Descending | Select-Object -First 1
        if ($kit) { $signtoolPath = Join-Path $kit.FullName "x64\signtool.exe" }
    }

    # Execute SignTool
    if ($signtoolPath -and (Test-Path $signtoolPath)) {
        foreach ($driver in @($CoreSys, $MiniSys)) {
            if (Test-Path $driver) {
                & $signtoolPath sign /f $pfxPath /p $certPass /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 $driver | Out-Null
                Write-Host "[+] Signed successfully: $driver" -ForegroundColor Cyan
            } else {
                Write-Host "[!] Could not find $driver to sign." -ForegroundColor Yellow
            }
        }
    } else {
        Write-Host "[!] SignTool not found. Ensure Windows SDK is installed." -ForegroundColor Red
    }
}

# 4. INSTALL
if ($Command -in @("Install", "All")) {
    Write-Host "=== Installing Drivers ===" -ForegroundColor Green
    Install-DriverService -Name $CoreSvc -Path $CorePath -IsMinifilter $false
    Install-DriverService -Name $MiniSvc -Path $MiniPath -IsMinifilter $true
}

# ===== ConfigureSsns =====
# Auto-discover the current host's SSNs from its own ntdll.dll and write
# each one to HKLM\SYSTEM\CurrentControlSet\Services\Nanga_Core\Parameters\Ssns.
# The driver's INSTALL_HOOK macros consult this key BEFORE running runtime
# resolution, so a stale or wrong-on-this-build SSN can be patched without
# recompiling the .sys.  The value names match the Zw* string passed to
# INSTALL_HOOK in driver.c (e.g. "ZwWriteVirtualMemory").
if ($Command -eq "ConfigureSsns") {
    Write-Host "=== Configuring SSN overrides from current ntdll.dll ===" -ForegroundColor Green

    # Inline C# helper: load ntdll, GetProcAddress, scan for `B8 SSN` within
    # the first 8 bytes of the stub.  Mirrors what the driver does in
    # GetSyscallNumberFromNtdll() except the address space is this PS process.
    if (-not ('NangaSsn' -as [type])) {
        Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class NangaSsn {
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Ansi)]
    public static extern IntPtr LoadLibraryA(string lpFileName);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Ansi)]
    public static extern IntPtr GetProcAddress(IntPtr hModule, string procName);

    public static uint Get(string name) {
        IntPtr ntdll = LoadLibraryA("ntdll.dll");
        if (ntdll == IntPtr.Zero) return 0;
        IntPtr p = GetProcAddress(ntdll, name);
        if (p == IntPtr.Zero) return 0;
        byte[] b = new byte[8];
        Marshal.Copy(p, b, 0, 8);
        // Follow E9 rel32 thunk once.
        if (b[0] == 0xE9) {
            int rel = BitConverter.ToInt32(b, 1);
            p = new IntPtr(p.ToInt64() + 5 + rel);
            Marshal.Copy(p, b, 0, 8);
        }
        for (int i = 0; i < 5; i++) {
            if (b[i] == 0xB8) {
                uint ssn = (uint)(b[i+1] | (b[i+2]<<8) | (b[i+3]<<16) | (b[i+4]<<24));
                if (ssn < 0x1000) return ssn;
                return 0;
            }
        }
        return 0;
    }
}
"@
    }

    # The driver registers hooks under these Zw* keys (see INSTALL_HOOK /
    # INSTALL_HOOK_UM call sites in driver.c).  Add more rows here when you
    # extend the install list — the driver tolerates extras silently.
    $names = @(
        # Nt name (for SSN lookup)            Registry value name (Zw twin)
        @("NtAllocateVirtualMemory",          "ZwAllocateVirtualMemory"),
        @("NtProtectVirtualMemory",           "ZwProtectVirtualMemory"),
        @("NtWriteVirtualMemory",             "ZwWriteVirtualMemory"),
        @("NtReadVirtualMemory",              "ZwReadVirtualMemory"),
        @("NtFreeVirtualMemory",              "ZwFreeVirtualMemory"),
        @("NtQueryVirtualMemory",             "ZwQueryVirtualMemory"),
        @("NtQueueApcThread",                 "ZwQueueApcThread"),
        @("NtSetContextThread",               "ZwSetContextThread"),
        @("NtGetContextThread",               "ZwGetContextThread"),
        @("NtLoadDriver",                     "ZwLoadDriver"),
        @("NtDuplicateObject",                "ZwDuplicateObject"),
        @("NtSuspendThread",                  "ZwSuspendThread"),
        @("NtResumeThread",                   "ZwResumeThread"),
        @("NtAlertResumeThread",              "ZwAlertResumeThread"),
        @("NtQuerySystemInformation",         "ZwQuerySystemInformation"),
        @("NtMapViewOfSection",               "ZwMapViewOfSection"),
        @("NtUnmapViewOfSection",             "ZwUnmapViewOfSection"),
        @("NtOpenProcess",                    "ZwOpenProcess"),
        @("NtTerminateProcess",               "ZwTerminateProcess"),
        @("NtTerminateThread",                "ZwTerminateThread"),
        @("NtOpenProcessToken",               "ZwOpenProcessToken"),
        @("NtOpenProcessTokenEx",             "ZwOpenProcessTokenEx"),
        @("NtOpenThreadToken",                "ZwOpenThreadToken"),
        @("NtOpenThreadTokenEx",              "ZwOpenThreadTokenEx"),
        @("NtSetInformationProcess",          "ZwSetInformationProcess"),
        @("NtQueryInformationProcess",        "ZwQueryInformationProcess"),
        @("NtSetInformationThread",           "ZwSetInformationThread"),
        @("NtQueryInformationThread",         "ZwQueryInformationThread"),
        @("NtClose",                          "ZwClose"),
        @("NtDelayExecution",                 "ZwDelayExecution"),
        @("NtCreateThreadEx",                 "ZwCreateThreadEx"),
        @("NtCreateSection",                  "ZwCreateSection"),
        @("NtOpenSection",                    "ZwOpenSection"),
        @("NtCreateProcessEx",                "ZwCreateProcessEx"),
        @("NtAddAtom",                        "ZwAddAtom"),
        @("NtQueryInformationAtom",           "ZwQueryInformationAtom"),
        @("NtOpenThread",                     "ZwOpenThread"),
        # --- Process creation (Win10+/Win11 SSDT slot, ntdll fallback) ---
        @("NtCreateUserProcess",              "ZwCreateUserProcess"),
        # --- Token / privilege manipulation ---
        @("NtAdjustPrivilegesToken",          "ZwAdjustPrivilegesToken"),
        @("NtImpersonateAnonymousToken",      "ZwImpersonateAnonymousToken"),
        @("NtFilterToken",                    "ZwFilterToken"),
        @("NtSetInformationToken",            "ZwSetInformationToken"),
        # --- ALPC / local-IPC plumbing ---
        @("NtAlpcConnectPort",                "ZwAlpcConnectPort"),
        @("NtSecureConnectPort",              "ZwSecureConnectPort"),
        @("NtAlpcSendWaitReceivePort",        "ZwAlpcSendWaitReceivePort"),
        @("NtCreateNamedPipeFile",            "ZwCreateNamedPipeFile"),
        @("NtCreateWaitablePort",             "ZwCreateWaitablePort"),
        @("NtReplyWaitReceivePort",           "ZwReplyWaitReceivePort"),
        # --- System / debug / misc ---
        @("NtSetSystemInformation",           "ZwSetSystemInformation"),
        @("NtSystemDebugControl",             "ZwSystemDebugControl"),
        @("NtRaiseHardError",                 "ZwRaiseHardError"),
        @("NtCreateSymbolicLinkObject",       "ZwCreateSymbolicLinkObject"),
        @("NtAssignProcessToJobObject",       "ZwAssignProcessToJobObject"),
        @("NtCreateTransaction",              "ZwCreateTransaction"),
        # --- Driver-audit round (volume-gated in driver_audit.c) ---
        @("NtOpenFile",                       "ZwOpenFile"),
        @("NtCreateFile",                     "ZwCreateFile"),
        @("NtReadFile",                       "ZwReadFile"),
        @("NtWriteFile",                      "ZwWriteFile"),
        @("NtDevIoCtlFile",                   "ZwDeviceIoControlFile"),
        @("NtFsCtlFile",                      "ZwFsControlFile"),
        @("NtQueryInfoFile",                  "ZwQueryInformationFile"),
        @("NtSetInfoFile",                    "ZwSetInformationFile"),
        @("NtOpenKey",                        "ZwOpenKey"),
        @("NtCreateKey",                      "ZwCreateKey"),
        @("NtQueryValueKey",                  "ZwQueryValueKey"),
        @("NtSetValueKey",                    "ZwSetValueKey"),
        @("NtDeleteValueKey",                 "ZwDeleteValueKey"),
        @("NtDeleteKey",                      "ZwDeleteKey"),
        @("NtUnloadDrv",                      "ZwUnloadDriver"),
        @("NtCreateEvent",                    "ZwCreateEvent"),
        @("NtOpenEvent",                      "ZwOpenEvent"),
        @("NtSetEvent",                       "ZwSetEvent"),
        @("NtOpenDirObj",                     "ZwOpenDirectoryObject")
    )

    $regPath = "HKLM:\SYSTEM\CurrentControlSet\Services\$CoreSvc\Parameters\Ssns"
    if (-not (Test-Path $regPath)) {
        New-Item -Path $regPath -Force | Out-Null
        Write-Host "[+] Created $regPath" -ForegroundColor Cyan
    }

    $ok = 0; $miss = 0
    foreach ($pair in $names) {
        $ntName  = $pair[0]
        $regName = $pair[1]
        $ssn = [NangaSsn]::Get($ntName)
        if ($ssn -gt 0) {
            Set-ItemProperty -Path $regPath -Name $regName -Value $ssn -Type DWord
            Write-Host ("    {0,-32} -> 0x{1:X3}" -f $regName, $ssn) -ForegroundColor DarkGray
            $ok++
        } else {
            Write-Host ("    {0,-32} -> NOT FOUND in ntdll (skipped)" -f $regName) -ForegroundColor Yellow
            $miss++
        }
    }
    Write-Host "[+] Wrote $ok SSN override(s); $miss not found." -ForegroundColor Green
    Write-Host "[i] Reload the driver (Nanga_Manager.ps1 Stop; Start) to pick up the new SSNs." -ForegroundColor Cyan
}

# 5. START
if ($Command -in @("Start", "All")) {
    Write-Host "=== Starting Drivers ===" -ForegroundColor Green
    Check-TestSigning

    # Core MUST start first because Minifilter connects to its Shared Memory!
    Write-Host "[+] Starting $CoreSvc..." -ForegroundColor Cyan
    sc.exe start $CoreSvc | Out-Null
    Start-Sleep -Seconds 1

    Write-Host "[+] Starting $MiniSvc..." -ForegroundColor Cyan
    sc.exe start $MiniSvc | Out-Null
    
    Write-Host "=== Nanga SENSOR STACK IS LIVE ===" -ForegroundColor Magenta
}