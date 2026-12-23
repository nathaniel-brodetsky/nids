#ifndef NIDS_FRAME_H
#define NIDS_FRAME_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include "../src/pcapw.h"

/* Builders for synthetic Ethernet frames, used to make test captures
 * without touching a real network. Each returns the frame length.
 * buf must hold at least 1600 bytes. IP addresses are host byte order. */
#define IP4(a, b, c, d) \
    (((uint32_t)(a) << 24) | ((uint32_t)(b) << 16) | ((uint32_t)(c) << 8) | (uint32_t)(d))

size_t frame_tcp(uint8_t *buf, uint32_t src, uint32_t dst, uint16_t sport,
                 uint16_t dport, uint32_t seq, uint32_t ack, uint8_t flags,
                 const void *payload, size_t payload_len);
size_t frame_udp(uint8_t *buf, uint32_t src, uint32_t dst, uint16_t sport,
                 uint16_t dport, const void *payload, size_t payload_len);
size_t frame_icmp_echo(uint8_t *buf, uint32_t src, uint32_t dst, int reply);
size_t frame_arp_request(uint8_t *buf, uint32_t src, uint32_t dst);

/* Inserts an 802.1Q tag into an existing frame; returns the new length. */
size_t frame_add_vlan(uint8_t *buf, size_t len, uint16_t vlan_id);

#endif
