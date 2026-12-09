#pragma once
#include <windows.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <softpub.h>
#include <mscat.h>
#include <bcrypt.h>
#include <stdio.h>
#include <string>
#include <vector>
#include <unordered_map>

#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "wintrust.lib")
#pragma comment(lib, "crypt32.lib")

// ============================================================================
// Process Identity Enrichment (SHA-256, Authenticode, Integrity, Privileges,
// WoW64, PPID Spoofing metadata) -> exports processes.json
// ============================================================================

struct FileIdentityCache {
    std::string sha256;
    std::string signedStatus; // "VALID", "UNSIGNED", "INVALID", "UNKNOWN"
    std::string signerName;
};

struct ProcessIdentity {
    DWORD       pid = 0;
    DWORD       ppid = 0;
    DWORD       realCreatorPid = 0;
    bool        ppidSpoofed = false;
    bool        isWow64 = false;
    bool        enriched = false;
    std::string image;
    std::string fullPath;
    std::string cmdline;
    std::string sha256;
    std::string signedStatus = "UNKNOWN";
    std::string signerName;
    std::string integrity = "Unknown";
    std::vector<std::string> privileges;
};

class NangaProcEnricher {
public:
    void Init() {
        InitializeCriticalSection(&m_lock);
        m_lockInit = true;
    }

    void Close() {
        if (m_lockInit) {
            DeleteCriticalSection(&m_lock);
            m_lockInit = false;
        }
    }

    void RecordSpawnMetadata(DWORD pid, DWORD ppid, DWORD realCreatorPid, bool spoofed,
                             const std::string& image, const std::string& cmdline, bool isWow64) {
        if (!m_lockInit || pid == 0) return;
        EnterCriticalSection(&m_lock);
        auto& p = m_procs[pid];
        p.pid = pid;
        if (ppid) p.ppid = ppid;
        if (realCreatorPid) p.realCreatorPid = realCreatorPid;
        if (spoofed) p.ppidSpoofed = true;
        if (isWow64) p.isWow64 = true;
        if (!image.empty() && p.image.empty()) p.image = image;
        if (!cmdline.empty() && p.cmdline.empty()) p.cmdline = cmdline;
        LeaveCriticalSection(&m_lock);
    }

    // Perform live OS enrichment once per PID (safe to call from DumpWorker / Drain / Main).
    void EnrichPidOnce(DWORD pid, const std::string& fallbackImage = "") {
        if (!m_lockInit || pid <= 4) return;
        EnterCriticalSection(&m_lock);
        auto& ref = m_procs[pid];
        ref.pid = pid;
        if (ref.image.empty() && !fallbackImage.empty()) ref.image = fallbackImage;
        if (ref.enriched) {
            LeaveCriticalSection(&m_lock);
            return;
        }
        ref.enriched = true; // mark early so we don't duplicate work across threads
        LeaveCriticalSection(&m_lock);

        HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if (!hProc) return;

        char pathBuf[MAX_PATH] = { 0 };
        DWORD pathLen = MAX_PATH;
        std::string fullPath;
        if (QueryFullProcessImageNameA(hProc, 0, pathBuf, &pathLen)) {
            fullPath = pathBuf;
        }

        BOOL wow = FALSE;
        bool isWow64 = (IsWow64Process(hProc, &wow) && wow != FALSE);

        std::string integrity = "Unknown";
        std::vector<std::string> privs;
        HANDLE hTok = NULL;
        if (OpenProcessToken(hProc, TOKEN_QUERY, &hTok)) {
            integrity = QueryTokenIntegrity(hTok);
            privs     = QueryEnabledPrivileges(hTok);
            CloseHandle(hTok);
        }
        CloseHandle(hProc);

        FileIdentityCache fcache;
        if (!fullPath.empty()) {
            fcache = GetOrComputeFileIdentity(fullPath);
        }

        EnterCriticalSection(&m_lock);
        auto& p = m_procs[pid];
        if (!fullPath.empty()) {
            p.fullPath = fullPath;
            size_t sl = fullPath.find_last_of("\\/");
            p.image = (sl != std::string::npos) ? fullPath.substr(sl + 1) : fullPath;
        }
        if (isWow64) p.isWow64 = true;
        p.integrity = integrity;
        p.privileges = std::move(privs);
        if (!fcache.sha256.empty()) p.sha256 = fcache.sha256;
        if (!fcache.signedStatus.empty()) p.signedStatus = fcache.signedStatus;
        if (!fcache.signerName.empty()) p.signerName = fcache.signerName;
        LeaveCriticalSection(&m_lock);
    }

    void ExportJson(const std::string& path) {
        if (!m_lockInit) return;
        FILE* fp = fopen(path.c_str(), "w");
        if (!fp) return;

        EnterCriticalSection(&m_lock);
        fprintf(fp, "[\n");
        size_t idx = 0;
        for (const auto& kv : m_procs) {
            const auto& p = kv.second;
            fprintf(fp, "%s  {\"pid\":%lu,\"ppid\":%lu,\"real_creator_pid\":%lu,"
                        "\"ppid_spoofed\":%s,\"is_wow64\":%s,"
                        "\"image\":\"%s\",\"full_path\":\"%s\",\"cmdline\":\"%s\","
                        "\"sha256\":\"%s\",\"signed_status\":\"%s\",\"signer\":\"%s\","
                        "\"integrity\":\"%s\",\"privileges\":[",
                    idx++ ? ",\n" : "",
                    (unsigned long)p.pid, (unsigned long)p.ppid, (unsigned long)p.realCreatorPid,
                    p.ppidSpoofed ? "true" : "false", p.isWow64 ? "true" : "false",
                    JsonEsc(p.image).c_str(), JsonEsc(p.fullPath).c_str(), JsonEsc(p.cmdline).c_str(),
                    JsonEsc(p.sha256).c_str(), JsonEsc(p.signedStatus).c_str(), JsonEsc(p.signerName).c_str(),
                    JsonEsc(p.integrity).c_str());
            for (size_t i = 0; i < p.privileges.size(); i++) {
                fprintf(fp, "%s\"%s\"", i ? "," : "", JsonEsc(p.privileges[i]).c_str());
            }
            fprintf(fp, "]}");
        }
        fprintf(fp, "\n]\n");
        LeaveCriticalSection(&m_lock);
        fclose(fp);
    }

private:
    FileIdentityCache GetOrComputeFileIdentity(const std::string& path) {
        EnterCriticalSection(&m_lock);
        auto it = m_fileCache.find(path);
        if (it != m_fileCache.end()) {
            FileIdentityCache copy = it->second;
            LeaveCriticalSection(&m_lock);
            return copy;
        }
        LeaveCriticalSection(&m_lock);

        FileIdentityCache res;
        res.sha256 = ComputeFileSha256(path);
        VerifyAuthenticode(path, res.signedStatus, res.signerName);

        EnterCriticalSection(&m_lock);
        m_fileCache[path] = res;
        LeaveCriticalSection(&m_lock);
        return res;
    }

    static std::string ComputeFileSha256(const std::string& path) {
        HANDLE hFile = CreateFileA(path.c_str(), GENERIC_READ,
                                   FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                   NULL, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);
        if (hFile == INVALID_HANDLE_VALUE) return "";

        BCRYPT_ALG_HANDLE hAlg = NULL;
        BCRYPT_HASH_HANDLE hHash = NULL;
        std::string hexOut;
        if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, NULL, 0) == 0) {
            DWORD objLen = 0, cbData = 0;
            BCryptGetProperty(hAlg, BCRYPT_OBJECT_LENGTH, (PUCHAR)&objLen, sizeof(objLen), &cbData, 0);
            std::vector<BYTE> hashObj(objLen);
            if (BCryptCreateHash(hAlg, &hHash, hashObj.data(), objLen, NULL, 0, 0) == 0) {
                BYTE buf[65536];
                DWORD got = 0;
                while (ReadFile(hFile, buf, sizeof(buf), &got, NULL) && got > 0) {
                    BCryptHashData(hHash, buf, got, 0);
                }
                BYTE digest[32] = { 0 };
                if (BCryptFinishHash(hHash, digest, 32, 0) == 0) {
                    static const char H[] = "0123456789abcdef";
                    hexOut.resize(64);
                    for (int i = 0; i < 32; i++) {
                        hexOut[2 * i]     = H[digest[i] >> 4];
                        hexOut[2 * i + 1] = H[digest[i] & 0xF];
                    }
                }
                BCryptDestroyHash(hHash);
            }
            BCryptCloseAlgorithmProvider(hAlg, 0);
        }
        CloseHandle(hFile);
        return hexOut;
    }

    static void ExtractSignerCN(const wchar_t* wfile, DWORD contentFlags, std::string& signerOut) {
        HCERTSTORE hStore = NULL;
        HCRYPTMSG hMsg = NULL;
        if (CryptQueryObject(CERT_QUERY_OBJECT_FILE, wfile,
                             contentFlags,
                             CERT_QUERY_FORMAT_FLAG_BINARY, 0, NULL, NULL, NULL,
                             &hStore, &hMsg, NULL)) {
            DWORD signerInfoSize = 0;
            if (CryptMsgGetParam(hMsg, CMSG_SIGNER_INFO_PARAM, 0, NULL, &signerInfoSize) && signerInfoSize > 0) {
                std::vector<BYTE> siBuf(signerInfoSize);
                if (CryptMsgGetParam(hMsg, CMSG_SIGNER_INFO_PARAM, 0, siBuf.data(), &signerInfoSize)) {
                    PCMSG_SIGNER_INFO pSi = (PCMSG_SIGNER_INFO)siBuf.data();
                    CERT_INFO ci = { 0 };
                    ci.Issuer       = pSi->Issuer;
                    ci.SerialNumber = pSi->SerialNumber;
                    PCCERT_CONTEXT pCert = CertFindCertificateInStore(
                        hStore, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                        0, CERT_FIND_SUBJECT_CERT, &ci, NULL);
                    if (pCert) {
                        char cn[256] = { 0 };
                        if (CertGetNameStringA(pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, NULL, cn, sizeof(cn)) > 1) {
                            signerOut = cn;
                        }
                        CertFreeCertificateContext(pCert);
                    }
                }
            }
            if (hMsg) CryptMsgClose(hMsg);
            if (hStore) CertCloseStore(hStore, 0);
        }
    }

    static void VerifyAuthenticode(const std::string& pathA, std::string& statusOut, std::string& signerOut) {
        statusOut = "UNSIGNED";
        signerOut.clear();

        int wlen = MultiByteToWideChar(CP_ACP, 0, pathA.c_str(), -1, NULL, 0);
        if (wlen <= 0) return;
        std::vector<wchar_t> wpath(wlen);
        MultiByteToWideChar(CP_ACP, 0, pathA.c_str(), -1, wpath.data(), wlen);

        WINTRUST_FILE_INFO fi = { 0 };
        fi.cbStruct = sizeof(fi);
        fi.pcwszFilePath = wpath.data();

        GUID policy = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        WINTRUST_DATA wd = { 0 };
        wd.cbStruct            = sizeof(wd);
        wd.dwUIChoice          = WTD_UI_NONE;
        wd.fdwRevocationChecks = WTD_REVOKE_NONE;
        wd.dwUnionChoice       = WTD_CHOICE_FILE;
        wd.pFile               = &fi;
        wd.dwStateAction       = WTD_STATEACTION_VERIFY;
        wd.dwProvFlags         = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE;

        LONG st = WinVerifyTrust(NULL, &policy, &wd);
        wd.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(NULL, &policy, &wd);

        if (st == ERROR_SUCCESS) {
            statusOut = "VALID";
            ExtractSignerCN(wpath.data(), CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED, signerOut);
            return;
        }
        if (st != TRUST_E_NOSIGNATURE) {
            statusOut = "INVALID";
            ExtractSignerCN(wpath.data(), CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED, signerOut);
            return;
        }

        // Fallback: check Windows Security Catalog (.cat) signature — most inbox
        // Windows binaries (cmd.exe, svchost.exe, etc.) are catalog-signed rather
        // than carrying an embedded PE Authenticode signature.
        HANDLE hFile = CreateFileW(wpath.data(), GENERIC_READ,
                                   FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                   NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hFile == INVALID_HANDLE_VALUE) return;

        typedef BOOL (WINAPI* PFN_AcquireCtx2)(HCATADMIN*, const GUID*, PCWSTR, PCCERT_STRONG_SIGN_PARA, DWORD);
        typedef BOOL (WINAPI* PFN_CalcHash2)(HCATADMIN, HANDLE, DWORD*, BYTE*, DWORD);
        HMODULE hWt = GetModuleHandleW(L"wintrust.dll");
        if (!hWt) hWt = LoadLibraryW(L"wintrust.dll");
        auto pAcquire2 = hWt ? (PFN_AcquireCtx2)GetProcAddress(hWt, "CryptCATAdminAcquireContext2") : nullptr;
        auto pCalcHash2 = hWt ? (PFN_CalcHash2)GetProcAddress(hWt, "CryptCATAdminCalcHashFromFileHandle2") : nullptr;

        HCATADMIN hCatAdmin = NULL;
        GUID driverAction = DRIVER_ACTION_VERIFY;
        BOOL useV2 = FALSE;
        if (pAcquire2 && pCalcHash2 &&
            pAcquire2(&hCatAdmin, &driverAction, BCRYPT_SHA256_ALGORITHM, NULL, 0)) {
            useV2 = TRUE;
        } else if (!CryptCATAdminAcquireContext(&hCatAdmin, &driverAction, 0)) {
            CloseHandle(hFile);
            return;
        }

        DWORD hashLen = 0;
        if (useV2) pCalcHash2(hCatAdmin, hFile, &hashLen, NULL, 0);
        else       CryptCATAdminCalcHashFromFileHandle(hFile, &hashLen, NULL, 0);

        if (hashLen > 0) {
            std::vector<BYTE> hash(hashLen);
            BOOL okHash = useV2
                ? pCalcHash2(hCatAdmin, hFile, &hashLen, hash.data(), 0)
                : CryptCATAdminCalcHashFromFileHandle(hFile, &hashLen, hash.data(), 0);
            if (okHash) {
                std::wstring memberTag;
                memberTag.reserve(hashLen * 2);
                static const wchar_t hexW[] = L"0123456789ABCDEF";
                for (DWORD i = 0; i < hashLen; i++) {
                    memberTag.push_back(hexW[hash[i] >> 4]);
                    memberTag.push_back(hexW[hash[i] & 0xF]);
                }

                // Win8+ WINTRUST_CATALOG_INFO adds trailing HCATADMIN hCatAdmin, which
                // is REQUIRED for SHA-256 catalog verification. Define an explicit layout
                // that works regardless of _WIN32_WINNT.
                struct WinTrustCatalogInfoV2 {
                    WINTRUST_CATALOG_INFO base;
#if (NTDDI_VERSION < NTDDI_WIN8)
                    HCATADMIN hCatAdmin;
#endif
                };

                HCATINFO hPrev = NULL;
                HCATINFO hCatInfo = NULL;
                bool matchedAny = false;
                while ((hCatInfo = CryptCATAdminEnumCatalogFromHash(hCatAdmin, hash.data(), hashLen, 0, &hPrev)) != NULL) {
                    matchedAny = true;
                    CATALOG_INFO catInfo = { 0 };
                    catInfo.cbStruct = sizeof(catInfo);
                    if (CryptCATCatalogInfoFromContext(hCatInfo, &catInfo, 0)) {
                        WinTrustCatalogInfoV2 wci = {};
                        wci.base.cbStruct             = useV2 ? sizeof(WinTrustCatalogInfoV2) : sizeof(WINTRUST_CATALOG_INFO);
                        wci.base.dwCatalogVersion     = useV2 ? 2 : 1;
                        wci.base.pcwszCatalogFilePath = catInfo.wszCatalogFile;
                        wci.base.pcwszMemberFilePath  = wpath.data();
                        wci.base.pcwszMemberTag       = memberTag.c_str();
                        wci.base.hMemberFile          = hFile;
                        wci.base.pbCalculatedFileHash = hash.data();
                        wci.base.cbCalculatedFileHash = hashLen;
                        if (useV2) {
#if (NTDDI_VERSION < NTDDI_WIN8)
                            wci.hCatAdmin = hCatAdmin;
#else
                            wci.base.hCatAdmin = hCatAdmin;
#endif
                        }

                        WINTRUST_DATA cwd = { 0 };
                        cwd.cbStruct            = sizeof(cwd);
                        cwd.dwUIChoice          = WTD_UI_NONE;
                        cwd.fdwRevocationChecks = WTD_REVOKE_NONE;
                        cwd.dwUnionChoice       = WTD_CHOICE_CATALOG;
                        cwd.pCatalog            = &wci.base;
                        cwd.dwStateAction       = WTD_STATEACTION_VERIFY;
                        cwd.dwProvFlags         = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE;

                        LONG cst = WinVerifyTrust(NULL, &policy, &cwd);
                        cwd.dwStateAction = WTD_STATEACTION_CLOSE;
                        WinVerifyTrust(NULL, &policy, &cwd);

                        if (cst == ERROR_SUCCESS) {
                            statusOut = "VALID";
                            ExtractSignerCN(catInfo.wszCatalogFile, CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED, signerOut);
                            CryptCATAdminReleaseCatalogContext(hCatAdmin, hCatInfo, 0);
                            hPrev = NULL;
                            break;
                        }
                    }
                    hPrev = hCatInfo;
                }
                if (hPrev) CryptCATAdminReleaseCatalogContext(hCatAdmin, hPrev, 0);
                if (matchedAny && statusOut != "VALID") statusOut = "INVALID";
            }
        }
        CryptCATAdminReleaseContext(hCatAdmin, 0);
        CloseHandle(hFile);
    }

    static std::string QueryTokenIntegrity(HANDLE hTok) {
        DWORD needed = 0;
        GetTokenInformation(hTok, TokenIntegrityLevel, NULL, 0, &needed);
        if (!needed) return "Unknown";
        std::vector<BYTE> buf(needed);
        if (!GetTokenInformation(hTok, TokenIntegrityLevel, buf.data(), needed, &needed))
            return "Unknown";
        PTOKEN_MANDATORY_LABEL ptml = (PTOKEN_MANDATORY_LABEL)buf.data();
        DWORD rid = *GetSidSubAuthority(ptml->Label.Sid,
            (DWORD)(UCHAR)(*GetSidSubAuthorityCount(ptml->Label.Sid) - 1));
        if (rid < SECURITY_MANDATORY_LOW_RID)    return "Untrusted";
        if (rid < SECURITY_MANDATORY_MEDIUM_RID) return "Low";
        if (rid < SECURITY_MANDATORY_HIGH_RID)   return "Medium";
        if (rid < SECURITY_MANDATORY_SYSTEM_RID) return "High";
        return "SYSTEM";
    }

    static std::vector<std::string> QueryEnabledPrivileges(HANDLE hTok) {
        std::vector<std::string> out;
        DWORD needed = 0;
        GetTokenInformation(hTok, TokenPrivileges, NULL, 0, &needed);
        if (!needed) return out;
        std::vector<BYTE> buf(needed);
        if (!GetTokenInformation(hTok, TokenPrivileges, buf.data(), needed, &needed))
            return out;
        PTOKEN_PRIVILEGES tp = (PTOKEN_PRIVILEGES)buf.data();
        static const char* kInteresting[] = {
            "SeDebugPrivilege", "SeLoadDriverPrivilege", "SeImpersonatePrivilege",
            "SeBackupPrivilege", "SeRestorePrivilege", "SeTakeOwnershipPrivilege",
            "SeTcbPrivilege", "SeAssignPrimaryTokenPrivilege"
        };
        for (DWORD i = 0; i < tp->PrivilegeCount; i++) {
            if (!(tp->Privileges[i].Attributes & SE_PRIVILEGE_ENABLED)) continue;
            char name[128] = { 0 };
            DWORD nlen = sizeof(name);
            if (LookupPrivilegeNameA(NULL, &tp->Privileges[i].Luid, name, &nlen)) {
                for (const char* interesting : kInteresting) {
                    if (_stricmp(name, interesting) == 0) {
                        out.push_back(name);
                        break;
                    }
                }
            }
        }
        return out;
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
    std::unordered_map<DWORD, ProcessIdentity> m_procs;
    std::unordered_map<std::string, FileIdentityCache> m_fileCache;
};
