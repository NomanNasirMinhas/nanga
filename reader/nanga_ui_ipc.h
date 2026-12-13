#pragma once
#include <windows.h>
#include <sddl.h>
#include <stdio.h>
#include <stdint.h>
#include <string>
#include <vector>

// ============================================================================
// GUI Control & Live Telemetry Channel for reader.exe
//   --ui-pipe <\\.\pipe\...>   : NDJSON live telemetry (4 Hz stats + alerts + phases)
//   --stop-event <Global\...>  : Graceful shutdown trigger (replaces Ctrl+C for GUI / SYSTEM)
//   --de-elevate               : Spawn -s target at Medium integrity (desktop shell token)
// ============================================================================

class NangaUiChannel {
public:
    bool Connect(const std::string& pipeName) {
        if (pipeName.empty()) return false;
        InitializeCriticalSection(&m_lock);
        m_lockInit = true;
        // Wait briefly for the UI server pipe to be ready.
        for (int attempt = 0; attempt < 20; attempt++) {
            m_pipe = CreateFileA(
                pipeName.c_str(),
                GENERIC_WRITE,
                0, NULL, OPEN_EXISTING, 0, NULL);
            if (m_pipe != INVALID_HANDLE_VALUE) return true;
            if (GetLastError() == ERROR_PIPE_BUSY) {
                WaitNamedPipeA(pipeName.c_str(), 250);
            } else {
                Sleep(50);
            }
        }
        m_pipe = INVALID_HANDLE_VALUE;
        return false;
    }

    bool IsConnected() const { return m_pipe != INVALID_HANDLE_VALUE; }

    void Close() {
        if (m_lockInit) {
            EnterCriticalSection(&m_lock);
            if (m_pipe != INVALID_HANDLE_VALUE) {
                FlushFileBuffers(m_pipe);
                CloseHandle(m_pipe);
                m_pipe = INVALID_HANDLE_VALUE;
            }
            LeaveCriticalSection(&m_lock);
            DeleteCriticalSection(&m_lock);
            m_lockInit = false;
        }
    }

    void SendLine(const std::string& jsonLine) {
        if (!m_lockInit || m_pipe == INVALID_HANDLE_VALUE) return;
        std::string payload = jsonLine;
        if (payload.empty() || payload.back() != '\n') payload.push_back('\n');
        EnterCriticalSection(&m_lock);
        if (m_pipe != INVALID_HANDLE_VALUE) {
            DWORD written = 0;
            if (!WriteFile(m_pipe, payload.data(), (DWORD)payload.size(), &written, NULL)) {
                CloseHandle(m_pipe);
                m_pipe = INVALID_HANDLE_VALUE;
            }
        }
        LeaveCriticalSection(&m_lock);
    }

    void SendPhase(const char* phase, const std::string& runDir, const std::string& detail = "") {
        if (!IsConnected()) return;
        char buf[1024];
        snprintf(buf, sizeof(buf),
                 "{\"type\":\"phase\",\"phase\":\"%s\",\"run_dir\":\"%s\",\"detail\":\"%s\"}",
                 phase, Esc(runDir).c_str(), Esc(detail).c_str());
        SendLine(buf);
    }

    void SendStats(uint64_t totalEvents, uint64_t eventsPerSec, long dropped,
                   size_t trackedPids, size_t agentSessions, size_t dumps,
                   size_t alerts, long driverStatus, uint64_t diskBytes) {
        if (!IsConnected()) return;
        char buf[512];
        snprintf(buf, sizeof(buf),
                 "{\"type\":\"stats\",\"events\":%I64u,\"eps\":%I64u,\"dropped\":%ld,"
                 "\"tracked_pids\":%zu,\"agent_sessions\":%zu,\"dumps\":%zu,"
                 "\"alerts\":%zu,\"driver_status\":%ld,\"disk_bytes\":%I64u}",
                 (unsigned long long)totalEvents, (unsigned long long)eventsPerSec,
                 dropped, trackedPids, agentSessions, dumps, alerts,
                 driverStatus, (unsigned long long)diskBytes);
        SendLine(buf);
    }

    void SendAlert(LONGLONG ts, DWORD pid, DWORD targetPid, const std::string& sev,
                   const std::string& rule, const std::string& image, const std::string& detail) {
        if (!IsConnected()) return;
        std::string s = "{\"type\":\"alert\",\"timestamp\":" + std::to_string(ts)
            + ",\"severity\":\"" + Esc(sev)
            + "\",\"rule\":\"" + Esc(rule)
            + "\",\"pid\":" + std::to_string(pid)
            + ",\"target_pid\":" + std::to_string(targetPid)
            + ",\"image\":\"" + Esc(image)
            + "\",\"detail\":\"" + Esc(detail) + "\"}";
        SendLine(s);
    }

    void SendProcess(DWORD pid, DWORD ppid, const std::string& image,
                     const char* role = "child", const std::string& cmdline = "",
                     bool ppidSpoofed = false, DWORD realPpid = 0) {
        if (!IsConnected()) return;
        std::string s = "{\"type\":\"process\",\"pid\":" + std::to_string(pid)
            + ",\"ppid\":" + std::to_string(ppid)
            + ",\"image\":\"" + Esc(image)
            + "\",\"role\":\"" + Esc(role ? role : "child")
            + "\",\"status\":\"running\""
            + ",\"cmdline\":\"" + Esc(cmdline)
            + "\",\"ppid_spoofed\":" + (ppidSpoofed ? "true" : "false")
            + ",\"real_ppid\":" + std::to_string(realPpid) + "}";
        SendLine(s);
    }

    void SendProcessExit(DWORD pid, const std::string& image = "") {
        if (!IsConnected()) return;
        std::string s = "{\"type\":\"process_exit\",\"pid\":" + std::to_string(pid)
            + ",\"image\":\"" + Esc(image) + "\"}";
        SendLine(s);
    }

    void SendProcessRelation(DWORD srcPid, const std::string& srcImage,
                             DWORD dstPid, const std::string& dstImage,
                             const char* kind, const char* api) {
        if (!IsConnected()) return;
        std::string s = "{\"type\":\"relation\",\"src_pid\":" + std::to_string(srcPid)
            + ",\"src_image\":\"" + Esc(srcImage)
            + "\",\"dst_pid\":" + std::to_string(dstPid)
            + ",\"dst_image\":\"" + Esc(dstImage)
            + "\",\"kind\":\"" + Esc(kind ? kind : "interacted")
            + "\",\"api\":\"" + Esc(api ? api : "") + "\"}";
        SendLine(s);
    }

    void SendLiveEvent(LONGLONG ts, DWORD pid, DWORD targetPid,
                       const std::string& image, const std::string& targetImage,
                       const char* category, const char* eventName,
                       const std::string& payload, bool hasData) {
        if (!IsConnected()) return;
        std::string pl = payload.size() > 160 ? payload.substr(0, 160) : payload;
        std::string s = "{\"type\":\"event\",\"timestamp\":" + std::to_string(ts)
            + ",\"pid\":" + std::to_string(pid)
            + ",\"target_pid\":" + std::to_string(targetPid)
            + ",\"image\":\"" + Esc(image)
            + "\",\"target_image\":\"" + Esc(targetImage)
            + "\",\"category\":\"" + Esc(category ? category : "")
            + "\",\"event\":\"" + Esc(eventName ? eventName : "")
            + "\",\"payload\":\"" + Esc(pl)
            + "\",\"has_data\":" + (hasData ? "true" : "false") + "}";
        SendLine(s);
    }

    void SendLog(const std::string& msg) {
        if (!IsConnected()) return;
        SendLine("{\"type\":\"log\",\"msg\":\"" + Esc(msg) + "\"}");
    }

    static std::string Esc(const std::string& s) {
        std::string o; o.reserve(s.size() + 8);
        for (unsigned char c : s) {
            if (c == '\\') o += "\\\\";
            else if (c == '"') o += "\\\"";
            else if (c < 0x20) o += ' ';
            else o.push_back((char)c);
        }
        return o;
    }

private:
    HANDLE m_pipe = INVALID_HANDLE_VALUE;
    CRITICAL_SECTION m_lock = {};
    bool m_lockInit = false;
};

// Build a SECURITY_ATTRIBUTES granting SYSTEM + Built-in Administrators full control
// so an Admin UI and a SYSTEM (--etw-ti) reader.exe can share events/mutexes cleanly.
struct NangaAdminSecAttr {
    SECURITY_ATTRIBUTES sa = {};
    PSECURITY_DESCRIPTOR pSd = NULL;

    bool Init() {
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
                L"D:(A;;GA;;;SY)(A;;GA;;;BA)", SDDL_REVISION_1, &pSd, NULL)) {
            return false;
        }
        sa.nLength = sizeof(sa);
        sa.lpSecurityDescriptor = pSd;
        sa.bInheritHandle = FALSE;
        return true;
    }
    ~NangaAdminSecAttr() {
        if (pSd) LocalFree(pSd);
    }
};

// Spawn a suspended process at Medium integrity using the desktop shell (explorer.exe) token
// so malware launched from an elevated Nanga UI doesn't accidentally inherit Admin rights.
static BOOL SpawnMediumIntegritySuspended(const std::string& cmdLineA, PROCESS_INFORMATION* piOut) {
    HWND hShell = GetShellWindow();
    if (!hShell) return FALSE;
    DWORD shellPid = 0;
    GetWindowThreadProcessId(hShell, &shellPid);
    if (!shellPid) return FALSE;

    HANDLE hShellProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, shellPid);
    if (!hShellProc) return FALSE;

    HANDLE hShellTok = NULL;
    HANDLE hDupTok = NULL;
    BOOL ok = FALSE;
    if (OpenProcessToken(hShellProc, TOKEN_DUPLICATE, &hShellTok)) {
        if (DuplicateTokenEx(hShellTok,
                             TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY | TOKEN_DUPLICATE | TOKEN_ADJUST_DEFAULT | TOKEN_ADJUST_SESSIONID,
                             NULL, SecurityImpersonation, TokenPrimary, &hDupTok)) {
            int wlen = MultiByteToWideChar(CP_ACP, 0, cmdLineA.c_str(), -1, NULL, 0);
            if (wlen > 0) {
                std::vector<wchar_t> wcmd(wlen);
                MultiByteToWideChar(CP_ACP, 0, cmdLineA.c_str(), -1, wcmd.data(), wlen);
                STARTUPINFOW si = { 0 };
                si.cb = sizeof(si);
                ok = CreateProcessWithTokenW(
                    hDupTok, LOGON_WITH_PROFILE, NULL, wcmd.data(),
                    CREATE_SUSPENDED | CREATE_NEW_CONSOLE,
                    NULL, NULL, &si, piOut);
            }
            CloseHandle(hDupTok);
        }
        CloseHandle(hShellTok);
    }
    CloseHandle(hShellProc);
    return ok;
}

// Run a child command without flashing a black console window (for post-capture analyzer).
static DWORD RunHiddenCommand(const std::string& cmdLine) {
    STARTUPINFOA si = { 0 };
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi = { 0 };
    std::vector<char> buf(cmdLine.begin(), cmdLine.end());
    buf.push_back('\0');
    if (!CreateProcessA(NULL, buf.data(), NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
        return GetLastError();
    }
    WaitForSingleObject(pi.hProcess, 120000);
    DWORD exitCode = 0;
    GetExitCodeProcess(pi.hProcess, &exitCode);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return exitCode;
}
