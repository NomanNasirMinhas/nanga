#pragma once
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <math.h>
#include <string>
#include <vector>
#include <unordered_map>
#include <unordered_set>
#include "../nanga_shared.h"

// ============================================================================
// Live Streaming Behavioral Detection Engine + Payload Artifact Scanner
//
// Evaluates kernel & agent events in real time during DrainThread and writes
// structured alerts to alerts.jsonl alongside live console warnings.
// ============================================================================

struct NangaAlert {
    LONGLONG    timestamp;
    DWORD       pid;
    DWORD       targetPid;
    std::string severity;   // CRITICAL, HIGH, MEDIUM
    std::string rule;
    std::string image;
    std::string detail;
};

struct PidChainState {
    bool openedRemoteProc = false;
    bool allocRemoteMem   = false;
    bool wroteRemoteMem   = false;
    bool unmappedSection  = false;
    DWORD lastTargetPid   = 0;
};

class NangaDetector {
public:
    typedef void (*AlertCallbackFn)(const NangaAlert&);

    void SetAlertCallback(AlertCallbackFn cb) { m_alertCb = cb; }

    void Init(const std::string& alertFilePath) {
        InitializeCriticalSection(&m_lock);
        m_lockInit = true;
        m_fp = fopen(alertFilePath.c_str(), "w");
        m_alerts.clear();
        m_states.clear();
        m_dedupe.clear();
    }

    void SetSsnMap(ULONG allocVm, ULONG protectVm, ULONG writeVm, ULONG readVm,
                   ULONG openProc, ULONG createThreadEx, ULONG queueApc,
                   ULONG setCtx, ULONG resumeThr, ULONG unmapView,
                   ULONG loadDrv, ULONG adjPriv, ULONG impAnon, ULONG setTok,
                   ULONG setInfoThr, ULONG setInfoProc, ULONG openSec,
                   ULONG termProc = 0, ULONG createPipe = 0) {
        m_ssnAllocVM        = allocVm;
        m_ssnProtectVM      = protectVm;
        m_ssnWriteVM        = writeVm;
        m_ssnReadVM         = readVm;
        m_ssnOpenProc       = openProc;
        m_ssnCreateThreadEx = createThreadEx;
        m_ssnQueueApc       = queueApc;
        m_ssnSetCtx         = setCtx;
        m_ssnResumeThr      = resumeThr;
        m_ssnUnmapView      = unmapView;
        m_ssnLoadDrv        = loadDrv;
        m_ssnAdjPriv        = adjPriv;
        m_ssnImpAnon        = impAnon;
        m_ssnSetTok         = setTok;
        m_ssnSetInfoThr     = setInfoThr;
        m_ssnSetInfoProc    = setInfoProc;
        m_ssnOpenSec        = openSec;
        m_ssnTermProc       = termProc;
        m_ssnCreatePipe     = createPipe;
    }

    void ObserveLive(const SYSCALL_LOG_ENTRY& e) {
        if (!m_lockInit) return;
        ULONG rawSSN = e.SSN & ~SSN_ALL_FLAGS_MASK;
        if (rawSSN == 0) return;

        std::string img = SafeImg(e.ImageName);
        std::string tgtImg = SafeImg(e.TargetImageName);

        // 1. Direct Syscall
        if (e.SSN & SSN_FLAG_DIRECT_SYSCALL) {
            Emit(e.Timestamp.QuadPart, e.ProcessId, e.TargetProcessId,
                 "CRITICAL", "DIRECT_SYSCALL", img,
                 "User-mode SYSCALL outside ntdll.dll (RIP=" + Hex64(e.UserRip) + ", SSN=0x" + Hex32(rawSSN) + ")");
        }

        // 2. Indirect Syscall (stub SSN mismatch)
        if ((e.SSN & SSN_FLAG_INDIRECT_SYSCALL) || (e.EntryFlags & ENTRY_FLAG_INDIRECT_SYSCALL)) {
            Emit(e.Timestamp.QuadPart, e.ProcessId, e.TargetProcessId,
                 "CRITICAL", "INDIRECT_SYSCALL", img,
                 "Indirect syscall gadget mismatch inside ntdll (RIP=" + Hex64(e.UserRip) + ", SSN=0x" + Hex32(rawSSN) + ")");
        }

        // 3. Unbacked caller memory
        if (e.EntryFlags & ENTRY_FLAG_UNBACKED_CALLER) {
            Emit(e.Timestamp.QuadPart, e.ProcessId, e.TargetProcessId,
                 "HIGH", "UNBACKED_CALLER_MEMORY", img,
                 "Syscall call-stack frame originates from MEM_PRIVATE unbacked memory (SSN=0x" + Hex32(rawSSN) + ")");
        }

        // 3b. PPID Spoofing (ProcessCreate where real creator PID != declared ParentProcessId)
        if (rawSSN == 0x888 && (e.EntryFlags & ENTRY_FLAG_PPID_SPOOFED)) {
            Emit(e.Timestamp.QuadPart, (DWORD)e.Param1, (DWORD)e.Param2,
                 "CRITICAL", "PPID_SPOOFING", tgtImg,
                 "Child pid=" + std::to_string(e.Param1) + " declared ppid=" + std::to_string(e.Param2) +
                 " but real creator pid=" + std::to_string(e.Param3));
        }

        // 4. LSASS Credential Access
        if ((rawSSN == m_ssnOpenProc || rawSSN == m_ssnReadVM) &&
            e.TargetProcessId != e.ProcessId && StrContainsCI(tgtImg, "lsass.exe")) {
            ULONG64 acc = e.Param2;
            if (rawSSN == m_ssnReadVM || (acc & 0x0010 /* PROCESS_VM_READ */) || (acc & 0x001F0FFF)) {
                Emit(e.Timestamp.QuadPart, e.ProcessId, e.TargetProcessId,
                     "CRITICAL", "LSASS_CREDENTIAL_ACCESS", img,
                     "Cross-process memory access to lsass.exe (access=" + Hex64(acc) + ")");
            }
        }

        // 5. Remote Injection & Process Hollowing Chains
        bool isRemote = (e.TargetProcessId > 4 && e.TargetProcessId != e.ProcessId);
        if (isRemote) {
            EnterCriticalSection(&m_lock);
            PidChainState& st = m_states[e.ProcessId];
            st.lastTargetPid = e.TargetProcessId;
            if (rawSSN == m_ssnOpenProc)  st.openedRemoteProc = true;
            if (rawSSN == m_ssnAllocVM)   st.allocRemoteMem   = true;
            if (rawSSN == m_ssnWriteVM)   st.wroteRemoteMem   = true;
            if (rawSSN == m_ssnUnmapView) st.unmappedSection  = true;

            bool triggerExec = (rawSSN == m_ssnCreateThreadEx || rawSSN == m_ssnQueueApc || rawSSN == m_ssnSetCtx);
            bool hollowed    = (st.unmappedSection && st.wroteRemoteMem && (rawSSN == m_ssnSetCtx || rawSSN == m_ssnResumeThr));
            bool injected    = (st.wroteRemoteMem && triggerExec);
            LeaveCriticalSection(&m_lock);

            if (hollowed) {
                Emit(e.Timestamp.QuadPart, e.ProcessId, e.TargetProcessId,
                     "CRITICAL", "PROCESS_HOLLOWING", img,
                     "UnmapViewOfSection + WriteVirtualMemory + SetContext/Resume targeting " + tgtImg);
            } else if (injected) {
                Emit(e.Timestamp.QuadPart, e.ProcessId, e.TargetProcessId,
                     "CRITICAL", "REMOTE_INJECTION_CHAIN", img,
                     "Cross-process write + execution trigger targeting " + tgtImg + " (pid=" + std::to_string(e.TargetProcessId) + ")");
            }
        }

        // 6. RWX Unpacker Transition
        if (rawSSN == m_ssnProtectVM && (e.Param4 == 0x40 /* PAGE_EXECUTE_READWRITE */)) {
            Emit(e.Timestamp.QuadPart, e.ProcessId, e.TargetProcessId,
                 "HIGH", "RWX_MEMORY_PROTECTION", img,
                 "NtProtectVirtualMemory set PAGE_EXECUTE_READWRITE at " + Hex64(e.Returns.BaseAddress));
        }

        // 7. BYOVD / Physical Memory / Driver Abuse
        if (rawSSN == m_ssnLoadDrv || rawSSN == SSN_DRIVER_LOAD) {
            std::string pl((const char*)e.DataPayload);
            Emit(e.Timestamp.QuadPart, e.ProcessId, 0,
                 "HIGH", "KERNEL_DRIVER_LOAD", img,
                 "Driver load requested: " + pl);
        }
        if (rawSSN == SSN_DRIVER_API) {
            std::string api((const char*)e.DataPayload);
            if (StrContainsCI(api, "MmMapIoSpace") || StrContainsCI(api, "MmCopyVirtualMemory") ||
                StrContainsCI(api, "MmAllocateContiguousMemory")) {
                Emit(e.Timestamp.QuadPart, e.ProcessId, 0,
                     "CRITICAL", "BYOVD_DRIVER_ABUSE", img,
                     "Audited driver invoked high-risk kernel primitive: " + api);
            }
        }
        if (rawSSN == m_ssnOpenSec) {
            std::string pl((const char*)e.DataPayload);
            if (StrContainsCI(pl, "PhysicalMemory")) {
                Emit(e.Timestamp.QuadPart, e.ProcessId, 0,
                     "CRITICAL", "PHYSICAL_MEMORY_OPEN", img,
                     "Process opened \\Device\\PhysicalMemory");
            }
        }

        // 8. Token / Privilege Escalation
        if (rawSSN == m_ssnAdjPriv || rawSSN == m_ssnImpAnon) {
            Emit(e.Timestamp.QuadPart, e.ProcessId, e.TargetProcessId,
                 "MEDIUM", "TOKEN_PRIVILEGE_ABUSE", img,
                 rawSSN == m_ssnAdjPriv ? "NtAdjustPrivilegesToken invoked" : "NtImpersonateAnonymousToken invoked");
        }

        // 9. Defense Evasion (HideFromDebugger / Critical Process)
        if (rawSSN == m_ssnSetInfoThr && e.Param2 == 17 /* ThreadHideFromDebugger */) {
            Emit(e.Timestamp.QuadPart, e.ProcessId, e.TargetProcessId,
                 "HIGH", "ANTI_DEBUG_HIDE_THREAD", img,
                 "NtSetInformationThread(ThreadHideFromDebugger)");
        }
        if (rawSSN == m_ssnSetInfoProc && e.Param2 == 29 /* ProcessBreakOnTermination */) {
            Emit(e.Timestamp.QuadPart, e.ProcessId, e.TargetProcessId,
                 "HIGH", "CRITICAL_PROCESS_FLAG", img,
                 "NtSetInformationProcess(ProcessBreakOnTermination)");
        }

        // 10. Registry Persistence & Service Tampering
        if (rawSSN == 0x999 && (e.Param1 == 20 || e.Param1 == 1)) {
            CheckRegPersistence(e, img);
            std::string regPl((const char*)e.DataPayload);
            if (StrContainsCI(regPl, "\\currentcontrolset\\services\\") &&
                (StrContainsCI(regPl, "\\start") || StrContainsCI(regPl, "\\imagepath"))) {
                Emit(e.Timestamp.QuadPart, e.ProcessId, 0,
                     "HIGH", "SERVICE_TAMPERING", img,
                     "Service configuration key modified: " + regPl);
            }
            if (StrContainsCI(regPl, "\\taskcache\\tree\\")) {
                Emit(e.Timestamp.QuadPart, e.ProcessId, 0,
                     "HIGH", "SCHTASK_PERSISTENCE", img,
                     "Scheduled Task registry modified: " + regPl);
            }
        }

        // 11. AV / EDR Security Process Kill Attempt
        if ((m_ssnTermProc && rawSSN == m_ssnTermProc) ||
            (m_ssnOpenProc && rawSSN == m_ssnOpenProc && (e.Param2 & 0x0001 /* PROCESS_TERMINATE */))) {
            if (e.TargetProcessId > 4 && e.TargetProcessId != e.ProcessId && IsSecurityProcess(tgtImg)) {
                Emit(e.Timestamp.QuadPart, e.ProcessId, e.TargetProcessId,
                     "CRITICAL", "AV_EDR_KILL_ATTEMPT", img,
                     std::string(rawSSN == m_ssnTermProc ? "NtTerminateProcess" : "NtOpenProcess(PROCESS_TERMINATE)") +
                     " targeting security process " + tgtImg + " (pid=" + std::to_string(e.TargetProcessId) + ")");
            }
        }

        // 12. Shadow Copy Deletion / WMI / Schtasks Execution via ProcessCreate
        if (rawSSN == 0x888 && e.DataPayload[0] != 0) {
            std::string cmd((const char*)e.DataPayload);
            if ((StrContainsCI(cmd, "vssadmin") && StrContainsCI(cmd, "delete") && StrContainsCI(cmd, "shadow")) ||
                (StrContainsCI(cmd, "wmic") && StrContainsCI(cmd, "shadowcopy") && StrContainsCI(cmd, "delete")) ||
                (StrContainsCI(cmd, "bcdedit") && StrContainsCI(cmd, "recoveryenabled") && StrContainsCI(cmd, "no")) ||
                (StrContainsCI(cmd, "wbadmin") && StrContainsCI(cmd, "delete") && StrContainsCI(cmd, "catalog"))) {
                Emit(e.Timestamp.QuadPart, e.ProcessId, (DWORD)e.Param1,
                     "CRITICAL", "SHADOW_COPY_DELETION", img,
                     "Recovery/backup destruction command: " + cmd.substr(0, 220));
            } else if ((StrContainsCI(cmd, "schtasks") && (StrContainsCI(cmd, "/create") || StrContainsCI(cmd, "-create"))) ||
                       (StrContainsCI(cmd, "wmic") && StrContainsCI(cmd, "process") && StrContainsCI(cmd, "create"))) {
                Emit(e.Timestamp.QuadPart, e.ProcessId, (DWORD)e.Param1,
                     "HIGH", "WMI_OR_SCHTASK_EXEC", img,
                     "Scheduled task / WMI execution: " + cmd.substr(0, 220));
            } else if ((StrContainsCI(cmd, "sc.exe") || StrContainsCI(cmd, "sc ") || StrContainsCI(cmd, "net.exe") || StrContainsCI(cmd, "net ")) &&
                       (StrContainsCI(cmd, "stop ") || StrContainsCI(cmd, "delete ") || StrContainsCI(cmd, "disabled"))) {
                Emit(e.Timestamp.QuadPart, e.ProcessId, (DWORD)e.Param1,
                     "HIGH", "SERVICE_STOP_COMMAND", img,
                     "Service stop/disable command: " + cmd.substr(0, 220));
            }
        }

        // 13. Credential Hive / NTDS File Access
        if ((rawSSN == 0xF01 || rawSSN == 0xF04) && e.DataPayload[0] != 0) {
            std::string path((const char*)e.DataPayload);
            if (StrContainsCI(path, "\\system32\\config\\sam") ||
                StrContainsCI(path, "\\system32\\config\\security") ||
                StrContainsCI(path, "\\ntds\\ntds.dit")) {
                Emit(e.Timestamp.QuadPart, e.ProcessId, 0,
                     "CRITICAL", "CREDENTIAL_HIVE_ACCESS", img,
                     "Direct file access to credential store: " + path);
            }
        }

        // 14. Suspicious C2 Named Pipe Creation
        if (m_ssnCreatePipe && rawSSN == m_ssnCreatePipe && e.DataPayload[0] != 0) {
            std::string pipe((const char*)e.DataPayload);
            if (StrContainsCI(pipe, "msagent_") || StrContainsCI(pipe, "MSSE-") ||
                StrContainsCI(pipe, "postex_") || StrContainsCI(pipe, "status_") ||
                StrContainsCI(pipe, "DserNamePipe") || StrContainsCI(pipe, "gruntsvc")) {
                Emit(e.Timestamp.QuadPart, e.ProcessId, 0,
                     "HIGH", "NAMED_PIPE_C2", img,
                     "Suspicious C2 named pipe created: " + pipe);
            }
        }
    }

    // Scan dumped payload buffers for PE headers, high entropy, and shellcode indicators.
    void ScanDumpedBuffer(DWORD pid, const std::string& path, const uint8_t* buf, size_t len) {
        if (!buf || len < 32) return;
        bool hasMZ = (len >= 64 && buf[0] == 'M' && buf[1] == 'Z');
        double ent = ComputeEntropy(buf, len > 65536 ? 65536 : len);
        if (hasMZ) {
            Emit(0, pid, pid, "HIGH", "DUMPED_PE_PAYLOAD", "",
                 "MZ/PE image detected in memory dump: " + path + " (entropy=" + FmtDouble(ent) + ")");
        } else if (ent >= 7.2 && len >= 256) {
            Emit(0, pid, pid, "MEDIUM", "HIGH_ENTROPY_PAYLOAD", "",
                 "High-entropy/encrypted payload dumped: " + path + " (entropy=" + FmtDouble(ent) + ")");
        }
    }

    void PrintSummary() {
        EnterCriticalSection(&m_lock);
        printf("\n[detect] ===== Live Behavioral Detection Summary (%zu alerts) =====\n", m_alerts.size());
        size_t shown = 0;
        for (const auto& a : m_alerts) {
            if (shown++ < 30) {
                printf("[ALERT][%-8s] %-26s pid=%-6lu (%s) %s\n",
                       a.severity.c_str(), a.rule.c_str(), (unsigned long)a.pid,
                       a.image.c_str(), a.detail.c_str());
            }
        }
        if (m_alerts.size() > 30) {
            printf("[detect] ... and %zu more alerts (see alerts.jsonl)\n", m_alerts.size() - 30);
        }
        printf("[detect] =========================================================\n\n");
        LeaveCriticalSection(&m_lock);
    }

    void Close() {
        if (m_fp) { fclose(m_fp); m_fp = nullptr; }
        if (m_lockInit) { DeleteCriticalSection(&m_lock); m_lockInit = false; }
    }

    size_t AlertCount() {
        if (!m_lockInit) return 0;
        EnterCriticalSection(&m_lock);
        size_t n = m_alerts.size();
        LeaveCriticalSection(&m_lock);
        return n;
    }

private:
    void CheckRegPersistence(const SYSCALL_LOG_ENTRY& e, const std::string& img) {
        std::string key((const char*)e.DataPayload);
        if (StrContainsCI(key, "\\CurrentVersion\\Run") ||
            StrContainsCI(key, "\\Image File Execution Options\\") ||
            StrContainsCI(key, "\\Winlogon\\") ||
            StrContainsCI(key, "\\CurrentControlSet\\Services\\")) {
            Emit(e.Timestamp.QuadPart, e.ProcessId, 0,
                 "HIGH", "REGISTRY_PERSISTENCE", img,
                 "Persistence registry key modified: " + key);
        }
    }

    void Emit(LONGLONG ts, DWORD pid, DWORD targetPid, const char* sev,
              const char* rule, const std::string& image, const std::string& detail) {
        std::string key = std::string(rule) + ":" + std::to_string(pid) + ":" + std::to_string(targetPid);
        EnterCriticalSection(&m_lock);
        if (m_dedupe.count(key)) {
            LeaveCriticalSection(&m_lock);
            return;
        }
        m_dedupe.insert(key);
        NangaAlert a{ ts, pid, targetPid, sev, rule, image, detail };
        m_alerts.push_back(a);
        if (m_fp) {
            fprintf(m_fp,
                "{\"timestamp\":%I64d,\"severity\":\"%s\",\"rule\":\"%s\","
                "\"pid\":%lu,\"target_pid\":%lu,\"image\":\"%s\",\"detail\":\"%s\"}\n",
                ts, sev, rule, (unsigned long)pid, (unsigned long)targetPid,
                JsonEsc(image).c_str(), JsonEsc(detail).c_str());
            fflush(m_fp);
        }
        printf("[ALERT][%s] %s | pid=%lu (%s) | %s\n",
               sev, rule, (unsigned long)pid, image.c_str(), detail.c_str());
        AlertCallbackFn cb = m_alertCb;
        LeaveCriticalSection(&m_lock);
        if (cb) cb(a);
    }

    static bool IsSecurityProcess(const std::string& img) {
        static const char* kSecProcs[] = {
            "msmpeng", "mpdefendercore", "nissrv", "mssense", "senseir", "securityhealth",
            "csfalcon", "sentinelagent", "sentinelone", "cb.exe", "carbonblack", "cylancesvc",
            "ekrn.exe", "avp.exe", "mcshield", "sophos", "sysmon", "windefend", "edr", "crowdstrike"
        };
        for (const char* p : kSecProcs) {
            if (StrContainsCI(img, p)) return true;
        }
        return false;
    }

    static std::string SafeImg(const UCHAR* s) {
        std::string out;
        for (int i = 0; i < MAX_IMAGE_NAME && s[i]; i++) out.push_back((char)s[i]);
        return out;
    }
    static bool StrContainsCI(const std::string& hay, const char* needle) {
        size_t nlen = strlen(needle);
        if (nlen == 0 || hay.size() < nlen) return false;
        for (size_t i = 0; i + nlen <= hay.size(); i++) {
            bool ok = true;
            for (size_t j = 0; j < nlen; j++) {
                char a = hay[i + j], b = needle[j];
                if (a >= 'A' && a <= 'Z') a += 32;
                if (b >= 'A' && b <= 'Z') b += 32;
                if (a != b) { ok = false; break; }
            }
            if (ok) return true;
        }
        return false;
    }
    static std::string Hex64(ULONG64 v) { char b[32]; snprintf(b, sizeof(b), "0x%llX", (unsigned long long)v); return b; }
    static std::string Hex32(ULONG v)   { char b[16]; snprintf(b, sizeof(b), "%X", (unsigned)v); return b; }
    static std::string FmtDouble(double d) { char b[32]; snprintf(b, sizeof(b), "%.2f", d); return b; }
    static double ComputeEntropy(const uint8_t* p, size_t n) {
        size_t freq[256] = { 0 };
        for (size_t i = 0; i < n; i++) freq[p[i]]++;
        double ent = 0.0;
        for (int i = 0; i < 256; i++) {
            if (freq[i] == 0) continue;
            double prob = (double)freq[i] / (double)n;
            ent -= prob * log2(prob);
        }
        return ent;
    }
    static std::string JsonEsc(const std::string& s) {
        std::string o; o.reserve(s.size() + 8);
        for (unsigned char c : s) {
            if (c == '\\') o += "\\\\";
            else if (c == '"') o += "\\\"";
            else if (c < 0x20) o += ' ';
            else o.push_back((char)c);
        }
        return o;
    }

    CRITICAL_SECTION m_lock = {};
    bool m_lockInit = false;
    FILE* m_fp = nullptr;
    AlertCallbackFn m_alertCb = nullptr;
    std::vector<NangaAlert> m_alerts;
    std::unordered_map<DWORD, PidChainState> m_states;
    std::unordered_set<std::string> m_dedupe;

    ULONG m_ssnAllocVM = 0, m_ssnProtectVM = 0, m_ssnWriteVM = 0, m_ssnReadVM = 0;
    ULONG m_ssnOpenProc = 0, m_ssnCreateThreadEx = 0, m_ssnQueueApc = 0;
    ULONG m_ssnSetCtx = 0, m_ssnResumeThr = 0, m_ssnUnmapView = 0;
    ULONG m_ssnLoadDrv = 0, m_ssnAdjPriv = 0, m_ssnImpAnon = 0, m_ssnSetTok = 0;
    ULONG m_ssnSetInfoThr = 0, m_ssnSetInfoProc = 0, m_ssnOpenSec = 0;
    ULONG m_ssnTermProc = 0, m_ssnCreatePipe = 0;
};
