#ifndef NIDS_DECODE_H
#define NIDS_DECODE_H

#include <stddef.h>
#include <stdint.h>

enum l3_proto { L3_OTHER, L3_IPV4, L3_ARP, L3_IPV6 };
enum l4_proto { L4_NONE, L4_TCP, L4_UDP, L4_ICMP, L4_OTHER };

#define TCP_FIN 0x01
#define TCP_SYN 0x02
#define TCP_RST 0x04
#define TCP_PSH 0x08
#define TCP_ACK 0x10
#define TCP_URG 0x20

/* Everything the detectors need to know about one packet. Addresses and
 * ports are in host byte order. payload points into the original frame. */
struct packet_info {
    enum l3_proto l3;
    enum l4_proto l4;
    uint8_t ip_proto;
    uint32_t src_ip;
    uint32_t dst_ip;
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t tcp_flags;
    uint32_t tcp_seq;
    uint32_t tcp_ack;
    uint8_t icmp_type;
    uint8_t icmp_code;
    int fragment; /* not the first fragment: no transport header inside */
    const uint8_t *payload;
    uint32_t payload_len;
};

/* Returns 0 on success, -1 when the frame is cut off or malformed.
 * A frame of an unknown protocol is a success with l3 or l4 set to OTHER. */
int decode_ethernet(const uint8_t *frame, uint32_t len, struct packet_info *out);

/* Writes "S", "SA", "FA" and so on; "." when no flag is set. buf needs 7 bytes. */
void tcp_flags_to_string(uint8_t flags, char *buf);

/* Dotted form of a host-order IPv4 address. buf needs 16 bytes. */
void ipv4_to_string(uint32_t ip, char *buf, size_t buflen);

#endif
