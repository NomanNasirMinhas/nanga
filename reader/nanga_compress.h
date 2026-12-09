#pragma once
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <string>
#include <vector>
#include "../nanga_shared.h"

// ============================================================================
// Compact Variable-Length Event Encoding + Self-Contained LZ4 Block Compressor
// + Rotating Segment Archive (.nbin)
//
// Each 920-byte SYSCALL_LOG_ENTRY is typically ~75% zeros (unused SYSCALL_RETURNS,
// unused WrittenData, unused StackFrames, trailing payload bytes). Compact
// encoding + LZ4 block compression shrinks capture-all / EDR sessions by ~8-15x
// with zero external library dependencies.
// ============================================================================

#define NANGA_BIN_MAGIC    0x3242474Eu  // 'NGB2'
#define NANGA_BLK_RAW      0u
#define NANGA_BLK_LZ4      1u

// Compact binary entry format (little-endian):
//   [u64 seqIndex]  (logical 0-based index for async dump path lookup)
//   [i64 Timestamp] [u32 Pid] [u32 Ppid] [u32 Tid] [u32 TargetPid] [u32 SSN]
//   [u64 UserRip] [u8 StackDepth] [u8 EntryFlags] [u8 ImgLen] [u8 TgtImgLen]
//   [u8 ParamMask]  (bit i => Param(i+1) follows)
//   [u32 ReturnsMask] (bit i => Returns field i follows, 27 fields total)
//   [u16 PayloadLen] [u16 WrittenLen]
//   ... variable fields in order: Img, TgtImg, Params, Returns, StackFrames, Payload, WrittenData

static inline void CompactEncodeEntry(const SYSCALL_LOG_ENTRY& e, uint64_t logicalId, std::vector<uint8_t>& out) {
    auto pushBytes = [&](const void* p, size_t n) {
        const uint8_t* b = (const uint8_t*)p;
        out.insert(out.end(), b, b + n);
    };

    uint8_t imgLen = 0;
    while (imgLen < MAX_IMAGE_NAME && e.ImageName[imgLen]) imgLen++;
    uint8_t tgtLen = 0;
    while (tgtLen < MAX_IMAGE_NAME && e.TargetImageName[tgtLen]) tgtLen++;

    uint8_t paramMask = 0;
    const ULONG64* params = &e.Param1;
    for (int i = 0; i < 8; i++) {
        if (params[i] != 0) paramMask |= (uint8_t)(1u << i);
    }

    uint32_t retMask = 0;
    const ULONG64* rets = (const ULONG64*)&e.Returns;
    constexpr int kRetFields = sizeof(SYSCALL_RETURNS) / sizeof(ULONG64);
    for (int i = 0; i < kRetFields; i++) {
        if (rets[i] != 0) retMask |= (1u << i);
    }

    // For V6 / MAC WFP events, DataPayload holds binary bytes (up to MAX_PAYLOAD).
    ULONG rawSSN = e.SSN & ~SSN_ALL_FLAGS_MASK;
    uint16_t payloadLen = 0;
    if (rawSSN >= 0x4E01 && rawSSN <= 0x4E0E) {
        // Compute exact binary payload length needed
        size_t p6 = (size_t)e.Param6;
        if (rawSSN == 0x4E0D || rawSSN == 0x4E0E) payloadLen = (uint16_t)(6 + (p6 > MAX_PAYLOAD - 6 ? MAX_PAYLOAD - 6 : p6));
        else if (rawSSN == 0x4E02 || rawSSN == 0x4E04 || rawSSN == 0x4E06 || rawSSN == 0x4E08 || rawSSN == 0x4E0A || rawSSN == 0x4E0C)
            payloadLen = (uint16_t)(32 + (p6 > MAX_PAYLOAD - 32 ? MAX_PAYLOAD - 32 : p6));
        else payloadLen = (uint16_t)(p6 > MAX_PAYLOAD ? MAX_PAYLOAD : p6);
    } else {
        while (payloadLen < MAX_PAYLOAD && e.DataPayload[payloadLen]) payloadLen++;
    }

    uint16_t writtenLen = e.WrittenDataLen > MAX_WRITTEN_DATA ? MAX_WRITTEN_DATA : e.WrittenDataLen;
    uint8_t stackDepth = e.StackDepth > MAX_STACK_FRAMES ? MAX_STACK_FRAMES : e.StackDepth;

    pushBytes(&logicalId, sizeof(logicalId));
    int64_t ts = e.Timestamp.QuadPart;
    pushBytes(&ts, sizeof(ts));
    pushBytes(&e.ProcessId, 4);
    pushBytes(&e.ParentProcessId, 4);
    pushBytes(&e.ThreadId, 4);
    pushBytes(&e.TargetProcessId, 4);
    pushBytes(&e.SSN, 4);
    pushBytes(&e.UserRip, 8);
    out.push_back(stackDepth);
    out.push_back(e.EntryFlags);
    out.push_back(imgLen);
    out.push_back(tgtLen);
    out.push_back(paramMask);
    pushBytes(&retMask, 4);
    pushBytes(&payloadLen, 2);
    pushBytes(&writtenLen, 2);

    if (imgLen) pushBytes(e.ImageName, imgLen);
    if (tgtLen) pushBytes(e.TargetImageName, tgtLen);
    for (int i = 0; i < 8; i++) {
        if (paramMask & (1u << i)) pushBytes(&params[i], 8);
    }
    for (int i = 0; i < kRetFields; i++) {
        if (retMask & (1u << i)) pushBytes(&rets[i], 8);
    }
    if (stackDepth) pushBytes(e.StackFrames, stackDepth * sizeof(ULONG64));
    if (payloadLen) pushBytes(e.DataPayload, payloadLen);
    if (writtenLen) pushBytes(e.WrittenData, writtenLen);
}

static inline bool CompactDecodeEntry(const uint8_t* data, size_t len, size_t& pos,
                                      SYSCALL_LOG_ENTRY& e, uint64_t& logicalId) {
    auto need = [&](size_t n) -> bool { return pos + n <= len; };
    if (!need(8 + 8 + 20 + 8 + 5 + 4 + 4)) return false;

    memset(&e, 0, sizeof(e));
    memcpy(&logicalId, data + pos, 8); pos += 8;
    int64_t ts = 0;
    memcpy(&ts, data + pos, 8); pos += 8;
    e.Timestamp.QuadPart = ts;
    memcpy(&e.ProcessId, data + pos, 4); pos += 4;
    memcpy(&e.ParentProcessId, data + pos, 4); pos += 4;
    memcpy(&e.ThreadId, data + pos, 4); pos += 4;
    memcpy(&e.TargetProcessId, data + pos, 4); pos += 4;
    memcpy(&e.SSN, data + pos, 4); pos += 4;
    memcpy(&e.UserRip, data + pos, 8); pos += 8;
    uint8_t stackDepth = data[pos++];
    e.EntryFlags       = data[pos++];
    uint8_t imgLen     = data[pos++];
    uint8_t tgtLen     = data[pos++];
    uint8_t paramMask  = data[pos++];
    uint32_t retMask   = 0;
    memcpy(&retMask, data + pos, 4); pos += 4;
    uint16_t payloadLen = 0, writtenLen = 0;
    memcpy(&payloadLen, data + pos, 2); pos += 2;
    memcpy(&writtenLen, data + pos, 2); pos += 2;

    if (imgLen > MAX_IMAGE_NAME || tgtLen > MAX_IMAGE_NAME ||
        stackDepth > MAX_STACK_FRAMES || payloadLen > MAX_PAYLOAD ||
        writtenLen > MAX_WRITTEN_DATA) return false;

    if (imgLen) { if (!need(imgLen)) return false; memcpy(e.ImageName, data + pos, imgLen); pos += imgLen; }
    if (tgtLen) { if (!need(tgtLen)) return false; memcpy(e.TargetImageName, data + pos, tgtLen); pos += tgtLen; }

    ULONG64* params = &e.Param1;
    for (int i = 0; i < 8; i++) {
        if (paramMask & (1u << i)) {
            if (!need(8)) return false;
            memcpy(&params[i], data + pos, 8); pos += 8;
        }
    }
    ULONG64* rets = (ULONG64*)&e.Returns;
    constexpr int kRetFields = sizeof(SYSCALL_RETURNS) / sizeof(ULONG64);
    for (int i = 0; i < kRetFields; i++) {
        if (retMask & (1u << i)) {
            if (!need(8)) return false;
            memcpy(&rets[i], data + pos, 8); pos += 8;
        }
    }
    e.StackDepth = stackDepth;
    if (stackDepth) {
        size_t sb = stackDepth * sizeof(ULONG64);
        if (!need(sb)) return false;
        memcpy(e.StackFrames, data + pos, sb); pos += sb;
    }
    if (payloadLen) {
        if (!need(payloadLen)) return false;
        memcpy(e.DataPayload, data + pos, payloadLen); pos += payloadLen;
    }
    e.WrittenDataLen = writtenLen;
    if (writtenLen) {
        if (!need(writtenLen)) return false;
        memcpy(e.WrittenData, data + pos, writtenLen); pos += writtenLen;
    }
    return true;
}

// ----------------------------------------------------------------------------
// Self-contained LZ4-style fast block compressor / decompressor (zero deps).
// ----------------------------------------------------------------------------
static inline size_t Lz4CompressBlock(const uint8_t* src, size_t srcLen, std::vector<uint8_t>& dst) {
    dst.clear();
    if (srcLen == 0) return 0;
    dst.reserve(srcLen + srcLen / 16 + 16);

    static constexpr int HASH_BITS = 14;
    static constexpr int HASH_SIZE = 1 << HASH_BITS;
    int32_t table[HASH_SIZE];
    memset(table, -1, sizeof(table));

    auto hash4 = [](const uint8_t* p) -> uint32_t {
        uint32_t v; memcpy(&v, p, 4);
        return (v * 2654435761u) >> (32 - HASH_BITS);
    };

    size_t ip = 0, anchor = 0;
    size_t mflimit = (srcLen > 12) ? srcLen - 12 : 0;
    size_t matchLimit = (srcLen > 5) ? srcLen - 5 : 0;

    while (ip < mflimit) {
        uint32_t h = hash4(src + ip);
        int32_t ref = table[h];
        table[h] = (int32_t)ip;

        if (ref >= 0 && (ip - (size_t)ref) < 65535 && (ip - (size_t)ref) > 0 &&
            memcmp(src + ref, src + ip, 4) == 0) {
            size_t litLen = ip - anchor;
            size_t matchLen = 4;
            while (ip + matchLen < matchLimit && src[ref + matchLen] == src[ip + matchLen]) {
                matchLen++;
            }
            size_t tokIdx = dst.size();
            dst.push_back(0);
            uint8_t litTok = (litLen >= 15) ? 15 : (uint8_t)litLen;
            if (litLen >= 15) {
                size_t rem = litLen - 15;
                while (rem >= 255) { dst.push_back(255); rem -= 255; }
                dst.push_back((uint8_t)rem);
            }
            if (litLen > 0) dst.insert(dst.end(), src + anchor, src + anchor + litLen);

            uint16_t off = (uint16_t)(ip - (size_t)ref);
            dst.push_back((uint8_t)(off & 0xFF));
            dst.push_back((uint8_t)(off >> 8));

            size_t ml = matchLen - 4;
            uint8_t mlTok = (ml >= 15) ? 15 : (uint8_t)ml;
            dst[tokIdx] = (uint8_t)((litTok << 4) | mlTok);
            if (ml >= 15) {
                size_t rem = ml - 15;
                while (rem >= 255) { dst.push_back(255); rem -= 255; }
                dst.push_back((uint8_t)rem);
            }

            ip += matchLen;
            anchor = ip;
        } else {
            ip++;
        }
    }

    // Emit final literals
    size_t litLen = srcLen - anchor;
    uint8_t litTok = (litLen >= 15) ? 15 : (uint8_t)litLen;
    dst.push_back((uint8_t)(litTok << 4));
    if (litLen >= 15) {
        size_t rem = litLen - 15;
        while (rem >= 255) { dst.push_back(255); rem -= 255; }
        dst.push_back((uint8_t)rem);
    }
    if (litLen > 0) dst.insert(dst.end(), src + anchor, src + srcLen);
    return dst.size();
}

static inline bool Lz4DecompressBlock(const uint8_t* src, size_t srcLen, uint8_t* dst, size_t dstCap, size_t& outLen) {
    size_t ip = 0, op = 0;
    while (ip < srcLen) {
        uint8_t tok = src[ip++];
        size_t litLen = tok >> 4;
        if (litLen == 15) {
            uint8_t s;
            do {
                if (ip >= srcLen) return false;
                s = src[ip++];
                litLen += s;
            } while (s == 255);
        }
        if (ip + litLen > srcLen || op + litLen > dstCap) return false;
        if (litLen > 0) {
            memcpy(dst + op, src + ip, litLen);
            ip += litLen;
            op += litLen;
        }
        if (ip >= srcLen) break;

        if (ip + 2 > srcLen) return false;
        uint16_t off = (uint16_t)(src[ip] | (src[ip + 1] << 8));
        ip += 2;
        if (off == 0 || off > op) return false;

        size_t matchLen = (tok & 0x0F) + 4;
        if ((tok & 0x0F) == 15) {
            uint8_t s;
            do {
                if (ip >= srcLen) return false;
                s = src[ip++];
                matchLen += s;
            } while (s == 255);
        }
        if (op + matchLen > dstCap) return false;
        size_t ref = op - off;
        for (size_t i = 0; i < matchLen; i++) dst[op++] = dst[ref + i];
    }
    outLen = op;
    return true;
}

// ----------------------------------------------------------------------------
// Rotating Compressed Binary Archive Writer (.nbin segments)
// ----------------------------------------------------------------------------
#pragma pack(push, 1)
struct NangaBlockHeader {
    uint32_t magic;        // NANGA_BIN_MAGIC
    uint32_t flags;        // NANGA_BLK_RAW or NANGA_BLK_LZ4
    uint32_t rawSize;
    uint32_t compSize;
};
#pragma pack(pop)

class NangaBinWriter {
public:
    bool Open(const std::string& basePath, uint64_t maxDiskMb, bool compress) {
        m_basePath = basePath;
        m_maxBytes = maxDiskMb * 1024ULL * 1024ULL;
        m_segCap   = (m_maxBytes >= 32ULL * 1024 * 1024) ? (m_maxBytes / 4) : m_maxBytes;
        if (m_segCap < 8ULL * 1024 * 1024) m_segCap = 8ULL * 1024 * 1024;
        m_compress = compress;
        m_rawBuf.reserve(512 * 1024);
        m_compBuf.reserve(512 * 1024);
        return OpenNewSegment();
    }

    void Append(const SYSCALL_LOG_ENTRY& e, uint64_t logicalId) {
        CompactEncodeEntry(e, logicalId, m_rawBuf);
        m_totalRawBytes += sizeof(SYSCALL_LOG_ENTRY);
        if (m_rawBuf.size() >= 256 * 1024) {
            FlushBlock();
        }
    }

    void FlushBlock() {
        if (m_rawBuf.empty() || !m_fp) return;
        NangaBlockHeader hdr;
        hdr.magic   = NANGA_BIN_MAGIC;
        hdr.rawSize = (uint32_t)m_rawBuf.size();

        const uint8_t* writePtr = m_rawBuf.data();
        uint32_t writeLen = hdr.rawSize;
        hdr.flags = NANGA_BLK_RAW;

        if (m_compress && m_rawBuf.size() >= 64) {
            size_t clen = Lz4CompressBlock(m_rawBuf.data(), m_rawBuf.size(), m_compBuf);
            if (clen > 0 && clen < m_rawBuf.size()) {
                hdr.flags = NANGA_BLK_LZ4;
                writePtr  = m_compBuf.data();
                writeLen  = (uint32_t)clen;
            }
        }
        hdr.compSize = writeLen;

        fwrite(&hdr, sizeof(hdr), 1, m_fp);
        fwrite(writePtr, 1, writeLen, m_fp);
        uint64_t written = sizeof(hdr) + writeLen;
        m_curSegBytes   += written;
        m_totalDiskBytes += written;
        m_rawBuf.clear();

        if (m_maxBytes > 0 && m_curSegBytes >= m_segCap) {
            RotateSegment();
        }
    }

    void Close() {
        FlushBlock();
        if (m_fp) { fclose(m_fp); m_fp = nullptr; }
    }

    const std::vector<std::string>& Segments() const { return m_segments; }
    uint64_t TotalRawBytes() const { return m_totalRawBytes; }
    uint64_t TotalDiskBytes() const { return m_totalDiskBytes; }

private:
    bool OpenNewSegment() {
        char path[MAX_PATH];
        snprintf(path, sizeof(path), "%s.seg%03u.nbin", m_basePath.c_str(), m_nextSegIdx++);
        m_fp = fopen(path, "wb");
        if (!m_fp) return false;
        setvbuf(m_fp, nullptr, _IOFBF, 4 * 1024 * 1024);
        m_segments.push_back(path);
        m_curSegBytes = 0;
        return true;
    }

    void RotateSegment() {
        if (m_fp) { fclose(m_fp); m_fp = nullptr; }
        // Evict oldest segment if disk budget exceeded
        while (m_maxBytes > 0 && m_totalDiskBytes >= m_maxBytes && m_segments.size() >= 2) {
            std::string oldest = m_segments.front();
            WIN32_FILE_ATTRIBUTE_DATA fad;
            if (GetFileAttributesExA(oldest.c_str(), GetFileExInfoStandard, &fad)) {
                uint64_t sz = ((uint64_t)fad.nFileSizeHigh << 32) | fad.nFileSizeLow;
                if (m_totalDiskBytes > sz) m_totalDiskBytes -= sz;
                else m_totalDiskBytes = 0;
            }
            DeleteFileA(oldest.c_str());
            m_segments.erase(m_segments.begin());
        }
        OpenNewSegment();
    }

    std::string m_basePath;
    FILE* m_fp = nullptr;
    uint64_t m_maxBytes = 0;
    uint64_t m_segCap = 0;
    uint64_t m_curSegBytes = 0;
    uint64_t m_totalRawBytes = 0;
    uint64_t m_totalDiskBytes = 0;
    uint32_t m_nextSegIdx = 0;
    bool m_compress = true;
    std::vector<std::string> m_segments;
    std::vector<uint8_t> m_rawBuf;
    std::vector<uint8_t> m_compBuf;
};

template <typename Callback>
static inline void ReplayNangaSegments(const std::vector<std::string>& segments, Callback&& onRecord) {
    std::vector<uint8_t> compBuf, rawBuf;
    for (const auto& path : segments) {
        FILE* fp = fopen(path.c_str(), "rb");
        if (!fp) continue;
        NangaBlockHeader hdr;
        while (fread(&hdr, sizeof(hdr), 1, fp) == 1) {
            if (hdr.magic != NANGA_BIN_MAGIC || hdr.rawSize == 0 || hdr.rawSize > 32 * 1024 * 1024 ||
                hdr.compSize == 0 || hdr.compSize > 32 * 1024 * 1024) break;
            compBuf.resize(hdr.compSize);
            if (fread(compBuf.data(), 1, hdr.compSize, fp) != hdr.compSize) break;

            const uint8_t* blk = compBuf.data();
            size_t blkLen = hdr.compSize;
            if (hdr.flags == NANGA_BLK_LZ4) {
                rawBuf.resize(hdr.rawSize);
                size_t outLen = 0;
                if (!Lz4DecompressBlock(compBuf.data(), compBuf.size(), rawBuf.data(), rawBuf.size(), outLen))
                    continue;
                blk = rawBuf.data();
                blkLen = outLen;
            }
            size_t pos = 0;
            SYSCALL_LOG_ENTRY rec;
            uint64_t logicalId = 0;
            while (pos < blkLen) {
                if (!CompactDecodeEntry(blk, blkLen, pos, rec, logicalId)) break;
                onRecord(rec, logicalId);
            }
        }
        fclose(fp);
    }
}
