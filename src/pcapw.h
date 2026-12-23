#ifndef NIDS_PCAPW_H
#define NIDS_PCAPW_H

#include <stdint.h>
#include <stdio.h>

/* Classic pcap writer: microsecond timestamps, Ethernet link type, host byte
 * order (readers detect the order from the magic number). Both return 0 on
 * success and -1 on a write error. */
int pcap_write_header(FILE *f);
int pcap_write_packet(FILE *f, uint32_t sec, uint32_t usec, const uint8_t *data,
                      uint32_t caplen, uint32_t origlen);

#endif
