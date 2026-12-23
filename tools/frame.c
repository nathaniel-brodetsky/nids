#include "frame.h"

#include <string.h>

#define ETH_LEN 14
#define IP_LEN 20

static void wr16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static void wr32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

/* Internet checksum (RFC 1071): one's complement sum of 16-bit words. */
static uint32_t sum16(const uint8_t *p, size_t len, uint32_t sum)
{
    while (len > 1) {
        sum += (uint32_t)((p[0] << 8) | p[1]);
        p += 2;
        len -= 2;
    }
    if (len == 1) {
        sum += (uint32_t)(p[0] << 8);
    }
    return sum;
}

static uint16_t fold(uint32_t sum)
{
    while (sum >> 16) {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    return (uint16_t)~sum;
}

/* The last byte of each MAC address mirrors the last byte of the IP. */
static void put_ethernet(uint8_t *buf, uint32_t src, uint32_t dst, uint16_t ethertype)
{
    memset(buf, 0, 12);
    buf[5] = (uint8_t)dst;
    buf[11] = (uint8_t)src;
    wr16(buf + 12, ethertype);
}

static void put_ipv4(uint8_t *ip, uint32_t src, uint32_t dst, uint8_t proto,
                     size_t l4_len)
{
    ip[0] = 0x45;
    ip[1] = 0;
    wr16(ip + 2, (uint16_t)(IP_LEN + l4_len));
    wr16(ip + 4, 0);
    wr16(ip + 6, 0x4000);
    ip[8] = 64;
    ip[9] = proto;
    wr16(ip + 10, 0);
    wr32(ip + 12, src);
    wr32(ip + 16, dst);
    wr16(ip + 10, fold(sum16(ip, IP_LEN, 0)));
}

/* TCP and UDP checksums also cover a pseudo-header: addresses, protocol
 * and segment length. */
static uint16_t l4_checksum(const uint8_t *ip, const uint8_t *seg, size_t len)
{
    uint32_t sum = sum16(ip + 12, 8, 0);
    sum += ip[9];
    sum += (uint32_t)len;
    return fold(sum16(seg, len, sum));
}

size_t frame_tcp(uint8_t *buf, uint32_t src, uint32_t dst, uint16_t sport,
                 uint16_t dport, uint32_t seq, uint32_t ack, uint8_t flags,
                 const void *payload, size_t payload_len)
{
    uint8_t *ip = buf + ETH_LEN, *tcp = ip + IP_LEN;
    size_t tcp_len = 20 + payload_len;
    put_ethernet(buf, src, dst, 0x0800);
    put_ipv4(ip, src, dst, 6, tcp_len);
    wr16(tcp, sport);
    wr16(tcp + 2, dport);
    wr32(tcp + 4, seq);
    wr32(tcp + 8, ack);
    tcp[12] = 5 << 4;
    tcp[13] = flags;
    wr16(tcp + 14, 64240);
    wr16(tcp + 16, 0);
    wr16(tcp + 18, 0);
    if (payload_len > 0) {
        memcpy(tcp + 20, payload, payload_len);
    }
    wr16(tcp + 16, l4_checksum(ip, tcp, tcp_len));
    return ETH_LEN + IP_LEN + tcp_len;
}

size_t frame_udp(uint8_t *buf, uint32_t src, uint32_t dst, uint16_t sport,
                 uint16_t dport, const void *payload, size_t payload_len)
{
    uint8_t *ip = buf + ETH_LEN, *udp = ip + IP_LEN;
    size_t udp_len = 8 + payload_len;
    put_ethernet(buf, src, dst, 0x0800);
    put_ipv4(ip, src, dst, 17, udp_len);
    wr16(udp, sport);
    wr16(udp + 2, dport);
    wr16(udp + 4, (uint16_t)udp_len);
    wr16(udp + 6, 0);
    if (payload_len > 0) {
        memcpy(udp + 8, payload, payload_len);
    }
    wr16(udp + 6, l4_checksum(ip, udp, udp_len));
    return ETH_LEN + IP_LEN + udp_len;
}

size_t frame_icmp_echo(uint8_t *buf, uint32_t src, uint32_t dst, int reply)
{
    uint8_t *ip = buf + ETH_LEN, *icmp = ip + IP_LEN;
    size_t icmp_len = 8 + 32;
    put_ethernet(buf, src, dst, 0x0800);
    put_ipv4(ip, src, dst, 1, icmp_len);
    memset(icmp, 0, icmp_len);
    icmp[0] = reply ? 0 : 8;
    wr16(icmp + 4, 1);
    wr16(icmp + 6, 1);
    memset(icmp + 8, 'a', 32);
    wr16(icmp + 2, fold(sum16(icmp, icmp_len, 0)));
    return ETH_LEN + IP_LEN + icmp_len;
}

size_t frame_arp_request(uint8_t *buf, uint32_t src, uint32_t dst)
{
    uint8_t *arp = buf + ETH_LEN;
    put_ethernet(buf, src, dst, 0x0806);
    memset(buf, 0xff, 6);
    wr16(arp, 1);
    wr16(arp + 2, 0x0800);
    arp[4] = 6;
    arp[5] = 4;
    wr16(arp + 6, 1);
    memcpy(arp + 8, buf + 6, 6);
    wr32(arp + 14, src);
    memset(arp + 18, 0, 6);
    wr32(arp + 24, dst);
    return ETH_LEN + 28;
}

size_t frame_add_vlan(uint8_t *buf, size_t len, uint16_t vlan_id)
{
    memmove(buf + 16, buf + 12, len - 12);
    wr16(buf + 12, 0x8100);
    wr16(buf + 14, vlan_id & 0x0fff);
    return len + 4;
}
