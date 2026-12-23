#include "decode.h"

#include <stdio.h>
#include <string.h>

/* Network byte order (big-endian) readers. Reading byte by byte avoids
 * alignment problems and works the same on any CPU. */
static inline uint16_t rd16(const uint8_t *p)
{
    return (uint16_t)((p[0] << 8) | p[1]);
}

static inline uint32_t rd32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

#define ETH_HEADER_LEN 14
#define ETHERTYPE_IPV4 0x0800
#define ETHERTYPE_ARP 0x0806
#define ETHERTYPE_VLAN 0x8100
#define ETHERTYPE_IPV6 0x86dd

#define IPPROTO_ICMP_NUM 1
#define IPPROTO_TCP_NUM 6
#define IPPROTO_UDP_NUM 17

static int decode_tcp(const uint8_t *seg, uint32_t len, struct packet_info *out)
{
    if (len < 20) {
        return -1;
    }
    uint32_t header_len = (uint32_t)(seg[12] >> 4) * 4;
    if (header_len < 20 || header_len > len) {
        return -1;
    }
    out->l4 = L4_TCP;
    out->src_port = rd16(seg);
    out->dst_port = rd16(seg + 2);
    out->tcp_seq = rd32(seg + 4);
    out->tcp_ack = rd32(seg + 8);
    out->tcp_flags = seg[13] & 0x3f;
    out->payload = seg + header_len;
    out->payload_len = len - header_len;
    return 0;
}

static int decode_udp(const uint8_t *seg, uint32_t len, struct packet_info *out)
{
    if (len < 8) {
        return -1;
    }
    out->l4 = L4_UDP;
    out->src_port = rd16(seg);
    out->dst_port = rd16(seg + 2);
    out->payload = seg + 8;
    out->payload_len = len - 8;
    return 0;
}

static int decode_icmp(const uint8_t *seg, uint32_t len, struct packet_info *out)
{
    if (len < 4) {
        return -1;
    }
    out->l4 = L4_ICMP;
    out->icmp_type = seg[0];
    out->icmp_code = seg[1];
    out->payload = seg + 4;
    out->payload_len = len - 4;
    return 0;
}

static int decode_ipv4(const uint8_t *pkt, uint32_t len, struct packet_info *out)
{
    if (len < 20 || (pkt[0] >> 4) != 4) {
        return -1;
    }
    uint32_t header_len = (uint32_t)(pkt[0] & 0x0f) * 4;
    uint32_t total_len = rd16(pkt + 2);
    if (header_len < 20 || header_len > len || total_len < header_len) {
        return -1;
    }
    /* Ethernet pads short frames, so trust the IP length, not the frame
     * length. A frame cut off by the capture is shorter than total_len. */
    if (total_len < len) {
        len = total_len;
    }
    out->l3 = L3_IPV4;
    out->ip_proto = pkt[9];
    out->src_ip = rd32(pkt + 12);
    out->dst_ip = rd32(pkt + 16);

    const uint8_t *seg = pkt + header_len;
    uint32_t seg_len = len - header_len;
    uint16_t frag_offset = rd16(pkt + 6) & 0x1fff;
    if (frag_offset != 0) {
        out->fragment = 1;
        out->l4 = L4_OTHER;
        out->payload = seg;
        out->payload_len = seg_len;
        return 0;
    }
    switch (out->ip_proto) {
    case IPPROTO_TCP_NUM:
        return decode_tcp(seg, seg_len, out);
    case IPPROTO_UDP_NUM:
        return decode_udp(seg, seg_len, out);
    case IPPROTO_ICMP_NUM:
        return decode_icmp(seg, seg_len, out);
    default:
        out->l4 = L4_OTHER;
        out->payload = seg;
        out->payload_len = seg_len;
        return 0;
    }
}

int decode_ethernet(const uint8_t *frame, uint32_t len, struct packet_info *out)
{
    memset(out, 0, sizeof *out);
    if (len < ETH_HEADER_LEN) {
        return -1;
    }
    uint16_t ethertype = rd16(frame + 12);
    uint32_t offset = ETH_HEADER_LEN;
    /* An 802.1Q tag inserts 4 bytes before the real EtherType. */
    if (ethertype == ETHERTYPE_VLAN) {
        if (len < ETH_HEADER_LEN + 4) {
            return -1;
        }
        ethertype = rd16(frame + 16);
        offset += 4;
    }
    switch (ethertype) {
    case ETHERTYPE_IPV4:
        return decode_ipv4(frame + offset, len - offset, out);
    case ETHERTYPE_ARP:
        out->l3 = L3_ARP;
        return 0;
    case ETHERTYPE_IPV6:
        out->l3 = L3_IPV6;
        return 0;
    default:
        out->l3 = L3_OTHER;
        return 0;
    }
}

void tcp_flags_to_string(uint8_t flags, char *buf)
{
    static const struct {
        uint8_t bit;
        char letter;
    } names[] = {{TCP_SYN, 'S'}, {TCP_FIN, 'F'}, {TCP_RST, 'R'},
                 {TCP_PSH, 'P'}, {TCP_ACK, 'A'}, {TCP_URG, 'U'}};
    size_t n = 0;
    for (size_t i = 0; i < sizeof names / sizeof names[0]; i++) {
        if (flags & names[i].bit) {
            buf[n++] = names[i].letter;
        }
    }
    if (n == 0) {
        buf[n++] = '.';
    }
    buf[n] = '\0';
}

void ipv4_to_string(uint32_t ip, char *buf, size_t buflen)
{
    snprintf(buf, buflen, "%u.%u.%u.%u", (ip >> 24) & 0xff, (ip >> 16) & 0xff,
             (ip >> 8) & 0xff, ip & 0xff);
}
