/* Unit tests for the decoder. Each CHECK prints the failing line and the
 * program exits with a non-zero status if any check failed. */
#include <stdio.h>
#include <string.h>

#include "../src/decode.h"
#include "../tools/frame.h"

static int failures;

#define CHECK(cond) \
    do { \
        if (!(cond)) { \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            failures++; \
        } \
    } while (0)

static const uint32_t A = IP4(10, 0, 0, 1), B = IP4(10, 0, 0, 7);

static void test_tcp(void)
{
    uint8_t buf[1600];
    struct packet_info p;
    size_t n = frame_tcp(buf, A, B, 40000, 80, 111, 222, TCP_PSH | TCP_ACK, "abcde", 5);
    CHECK(decode_ethernet(buf, (uint32_t)n, &p) == 0);
    CHECK(p.l3 == L3_IPV4 && p.l4 == L4_TCP);
    CHECK(p.src_ip == A && p.dst_ip == B);
    CHECK(p.src_port == 40000 && p.dst_port == 80);
    CHECK(p.tcp_seq == 111 && p.tcp_ack == 222);
    CHECK(p.tcp_flags == (TCP_PSH | TCP_ACK));
    CHECK(p.payload_len == 5 && memcmp(p.payload, "abcde", 5) == 0);
}

static void test_udp_and_vlan(void)
{
    uint8_t buf[1600];
    struct packet_info p;
    size_t n = frame_udp(buf, A, B, 5353, 53, "xyz", 3);
    CHECK(decode_ethernet(buf, (uint32_t)n, &p) == 0);
    CHECK(p.l4 == L4_UDP && p.src_port == 5353 && p.dst_port == 53);
    CHECK(p.payload_len == 3);
    n = frame_add_vlan(buf, n, 10);
    CHECK(decode_ethernet(buf, (uint32_t)n, &p) == 0);
    CHECK(p.l4 == L4_UDP && p.dst_port == 53 && p.payload_len == 3);
}

static void test_icmp_and_arp(void)
{
    uint8_t buf[1600];
    struct packet_info p;
    size_t n = frame_icmp_echo(buf, A, B, 0);
    CHECK(decode_ethernet(buf, (uint32_t)n, &p) == 0);
    CHECK(p.l4 == L4_ICMP && p.icmp_type == 8 && p.icmp_code == 0);
    n = frame_arp_request(buf, A, B);
    CHECK(decode_ethernet(buf, (uint32_t)n, &p) == 0);
    CHECK(p.l3 == L3_ARP && p.l4 == L4_NONE);
}

static void test_padding_is_ignored(void)
{
    uint8_t buf[1600];
    struct packet_info p;
    size_t n = frame_tcp(buf, A, B, 1, 2, 0, 0, TCP_SYN, NULL, 0);
    memset(buf + n, 0, 6);
    CHECK(decode_ethernet(buf, (uint32_t)n + 6, &p) == 0);
    CHECK(p.payload_len == 0);
}

static void test_broken_frames_are_rejected(void)
{
    uint8_t buf[1600];
    struct packet_info p;
    size_t n = frame_tcp(buf, A, B, 1, 2, 0, 0, TCP_SYN, NULL, 0);
    for (uint32_t len = 0; len < n; len++) {
        int rc = decode_ethernet(buf, len, &p);
        CHECK(rc == -1);
    }
    buf[14] = 0x42; /* IP header length of 8 bytes is impossible */
    CHECK(decode_ethernet(buf, (uint32_t)n, &p) == -1);
    buf[14] = 0x45;
    buf[14 + 20 + 12] = 0x10; /* TCP header length of 4 bytes is impossible */
    CHECK(decode_ethernet(buf, (uint32_t)n, &p) == -1);
}

static void test_fragment_has_no_ports(void)
{
    uint8_t buf[1600];
    struct packet_info p;
    size_t n = frame_udp(buf, A, B, 5353, 53, "xyz", 3);
    buf[14 + 6] = 0x00;
    buf[14 + 7] = 0x10; /* fragment offset 16 */
    CHECK(decode_ethernet(buf, (uint32_t)n, &p) == 0);
    CHECK(p.fragment == 1 && p.l4 == L4_OTHER && p.src_port == 0);
}

static void test_flag_names(void)
{
    char s[7];
    tcp_flags_to_string(TCP_SYN | TCP_ACK, s);
    CHECK(strcmp(s, "SA") == 0);
    tcp_flags_to_string(0, s);
    CHECK(strcmp(s, ".") == 0);
    tcp_flags_to_string(0x3f, s);
    CHECK(strlen(s) == 6);
}

int main(void)
{
    test_tcp();
    test_udp_and_vlan();
    test_icmp_and_arp();
    test_padding_is_ignored();
    test_broken_frames_are_rejected();
    test_fragment_has_no_ports();
    test_flag_names();
    if (failures == 0) {
        printf("test_decode: all checks passed\n");
    }
    return failures == 0 ? 0 : 1;
}
