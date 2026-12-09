#pragma once
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <string>
#include <vector>
#include "../nanga_shared.h"

// ============================================================================
// Standards-Compliant PCAPNG Writer (Wireshark-ready)
//
// Synthesizes valid Ethernet + IPv4/IPv6 + TCP/UDP frames from WFP kernel
// events (0x4E01-0x4E08) and attaches PCAPNG opt_comment metadata carrying
// process attribution (`pid=<pid> image=<name> event=<evt>`).
// ============================================================================

class NangaPcapngWriter {
public:
    bool Open(const std::string& path) {
        m_fp = fopen(path.c_str(), "wb");
        if (!m_fp) return false;
        m_path = path;
        m_pktCount = 0;
        WriteSHB();
        WriteIDB();
        return true;
    }

    void WriteWfpEvent(const SYSCALL_LOG_ENTRY& e, const char* eventName, const std::string& image) {
        if (!m_fp) return;
        ULONG rawSSN = e.SSN & ~SSN_ALL_FLAGS_MASK;
        if (rawSSN < 0x4E01 || rawSSN > 0x4E08) return;

        bool isV6 = (rawSSN == 0x4E02 || rawSSN == 0x4E04 || rawSSN == 0x4E06 || rawSSN == 0x4E08);
        bool inbound = (rawSSN == 0x4E03 || rawSSN == 0x4E04 || rawSSN == 0x4E07 || rawSSN == 0x4E08);
        uint8_t proto = (uint8_t)e.Param5;
        uint16_t localPort  = (uint16_t)e.Param2;
        uint16_t remotePort = (uint16_t)e.Param4;
        uint16_t srcPort = inbound ? remotePort : localPort;
        uint16_t dstPort = inbound ? localPort  : remotePort;

        const uint8_t* payload = isV6 ? (e.DataPayload + 32) : e.DataPayload;
        size_t maxPl = isV6 ? (MAX_PAYLOAD - 32) : MAX_PAYLOAD;
        size_t payloadLen = (size_t)e.Param6;
        if (payloadLen > maxPl) payloadLen = maxPl;

        std::vector<uint8_t> pkt;
        pkt.reserve(14 + 40 + 20 + payloadLen);

        // 1. Synthetic Ethernet header (14 bytes)
        uint8_t eth[14] = { 0x02,0x00,0x00,0x00,0x00,0x02, 0x02,0x00,0x00,0x00,0x00,0x01,
                            (uint8_t)(isV6 ? 0x86 : 0x08), (uint8_t)(isV6 ? 0xDD : 0x00) };
        pkt.insert(pkt.end(), eth, eth + 14);

        size_t l4HdrLen = (proto == 17) ? 8 : ((proto == 6) ? 20 : 0);
        size_t l4Total  = l4HdrLen + payloadLen;

        // 2. IPv4 or IPv6 header
        if (!isV6) {
            uint32_t lIp = (uint32_t)e.Param1, rIp = (uint32_t)e.Param3;
            uint32_t srcIp = inbound ? rIp : lIp;
            uint32_t dstIp = inbound ? lIp : rIp;
            uint16_t ipTotal = (uint16_t)(20 + l4Total);
            uint8_t ip[20] = { 0 };
            ip[0] = 0x45;
            ip[2] = (uint8_t)(ipTotal >> 8); ip[3] = (uint8_t)(ipTotal & 0xFF);
            ip[8] = 64; ip[9] = proto;
            ip[12] = (uint8_t)(srcIp >> 24); ip[13] = (uint8_t)(srcIp >> 16);
            ip[14] = (uint8_t)(srcIp >> 8);  ip[15] = (uint8_t)(srcIp & 0xFF);
            ip[16] = (uint8_t)(dstIp >> 24); ip[17] = (uint8_t)(dstIp >> 16);
            ip[18] = (uint8_t)(dstIp >> 8);  ip[19] = (uint8_t)(dstIp & 0xFF);
            uint16_t csum = IpChecksum(ip, 20);
            ip[10] = (uint8_t)(csum >> 8); ip[11] = (uint8_t)(csum & 0xFF);
            pkt.insert(pkt.end(), ip, ip + 20);
        } else {
            uint8_t ip6[40] = { 0 };
            ip6[0] = 0x60;
            ip6[4] = (uint8_t)(l4Total >> 8); ip6[5] = (uint8_t)(l4Total & 0xFF);
            ip6[6] = proto; ip6[7] = 64;
            const uint8_t* l6 = e.DataPayload;
            const uint8_t* r6 = e.DataPayload + 16;
            memcpy(ip6 + 8,  inbound ? r6 : l6, 16);
            memcpy(ip6 + 24, inbound ? l6 : r6, 16);
            pkt.insert(pkt.end(), ip6, ip6 + 40);
        }

        // 3. TCP or UDP header
        if (proto == 17) {
            uint8_t udp[8] = {
                (uint8_t)(srcPort >> 8), (uint8_t)(srcPort & 0xFF),
                (uint8_t)(dstPort >> 8), (uint8_t)(dstPort & 0xFF),
                (uint8_t)(l4Total >> 8), (uint8_t)(l4Total & 0xFF),
                0, 0
            };
            pkt.insert(pkt.end(), udp, udp + 8);
        } else if (proto == 6) {
            uint8_t tcp[20] = { 0 };
            tcp[0] = (uint8_t)(srcPort >> 8); tcp[1] = (uint8_t)(srcPort & 0xFF);
            tcp[2] = (uint8_t)(dstPort >> 8); tcp[3] = (uint8_t)(dstPort & 0xFF);
            tcp[12] = 0x50; // data offset = 5 (20 bytes)
            tcp[13] = (rawSSN <= 0x4E04) ? 0x02 /* SYN */ : 0x18 /* PSH|ACK */;
            tcp[14] = 0xFA; tcp[15] = 0xF0;
            pkt.insert(pkt.end(), tcp, tcp + 20);
        }

        if (payloadLen > 0) pkt.insert(pkt.end(), payload, payload + payloadLen);

        // Convert Windows 100ns FILETIME (since 1601) -> Unix microseconds (since 1970)
        uint64_t ft = (uint64_t)e.Timestamp.QuadPart;
        uint64_t unixUs = (ft > 116444736000000000ULL)
            ? ((ft - 116444736000000000ULL) / 10ULL)
            : 0ULL;

        char comment[192];
        snprintf(comment, sizeof(comment), "pid=%lu image=%s event=%s",
                 (unsigned long)e.ProcessId, image.c_str(), eventName ? eventName : "NET");
        WriteEPB(unixUs, pkt.data(), (uint32_t)pkt.size(), comment);
        m_pktCount++;
    }

    void Close() {
        if (m_fp) { fclose(m_fp); m_fp = nullptr; }
    }

    uint64_t PacketCount() const { return m_pktCount; }
    const std::string& Path() const { return m_path; }

private:
    static uint32_t Pad4(uint32_t n) { return (n + 3u) & ~3u; }

    static uint16_t IpChecksum(const uint8_t* data, size_t len) {
        uint32_t sum = 0;
        for (size_t i = 0; i + 1 < len; i += 2) sum += ((uint32_t)data[i] << 8) | data[i + 1];
        while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
        return (uint16_t)(~sum);
    }

    void WriteU32(uint32_t v) { fwrite(&v, 4, 1, m_fp); }
    void WriteU16(uint16_t v) { fwrite(&v, 2, 1, m_fp); }
    void WriteZeros(uint32_t n) { static const uint8_t z[4] = {0}; if (n) fwrite(z, 1, n, m_fp); }

    void WriteSHB() {
        uint32_t totalLen = 28;
        WriteU32(0x0A0D0D0A); // Block Type: SHB
        WriteU32(totalLen);
        WriteU32(0x1A2B3C4D); // Byte-Order Magic
        WriteU16(1); WriteU16(0); // Version 1.0
        uint64_t secLen = 0xFFFFFFFFFFFFFFFFULL;
        fwrite(&secLen, 8, 1, m_fp);
        WriteU32(totalLen);
    }

    void WriteIDB() {
        uint32_t totalLen = 20;
        WriteU32(0x00000001); // Block Type: IDB
        WriteU32(totalLen);
        WriteU16(1);          // LinkType: LINKTYPE_ETHERNET
        WriteU16(0);
        WriteU32(65535);      // SnapLen
        WriteU32(totalLen);
    }

    void WriteEPB(uint64_t tsUs, const uint8_t* pkt, uint32_t pktLen, const char* comment) {
        uint32_t pktPad = Pad4(pktLen);
        uint16_t comLen = (uint16_t)strlen(comment);
        uint32_t optBytes = 0;
        if (comLen > 0) optBytes = 4 + Pad4(comLen) + 4; // opt_comment + opt_endofopt
        uint32_t totalLen = 32 + pktPad + optBytes;

        WriteU32(0x00000006); // Block Type: EPB
        WriteU32(totalLen);
        WriteU32(0);          // Interface ID 0
        WriteU32((uint32_t)(tsUs >> 32));
        WriteU32((uint32_t)(tsUs & 0xFFFFFFFF));
        WriteU32(pktLen);     // Captured len
        WriteU32(pktLen);     // Original len
        fwrite(pkt, 1, pktLen, m_fp);
        WriteZeros(pktPad - pktLen);
        if (comLen > 0) {
            WriteU16(1);      // opt_comment
            WriteU16(comLen);
            fwrite(comment, 1, comLen, m_fp);
            WriteZeros(Pad4(comLen) - comLen);
            WriteU16(0); WriteU16(0); // opt_endofopt
        }
        WriteU32(totalLen);
    }

    FILE* m_fp = nullptr;
    std::string m_path;
    uint64_t m_pktCount = 0;
};
