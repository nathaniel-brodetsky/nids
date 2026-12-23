#include "pcapw.h"

static int put_u32(FILE *f, uint32_t v)
{
    return fwrite(&v, sizeof v, 1, f) == 1 ? 0 : -1;
}

static int put_u16(FILE *f, uint16_t v)
{
    return fwrite(&v, sizeof v, 1, f) == 1 ? 0 : -1;
}

int pcap_write_header(FILE *f)
{
    /* magic, version 2.4, timezone 0, accuracy 0, snap length, Ethernet */
    return put_u32(f, 0xa1b2c3d4u) | put_u16(f, 2) | put_u16(f, 4) | put_u32(f, 0) |
           put_u32(f, 0) | put_u32(f, 65535) | put_u32(f, 1);
}

int pcap_write_packet(FILE *f, uint32_t sec, uint32_t usec, const uint8_t *data,
                      uint32_t caplen, uint32_t origlen)
{
    if (put_u32(f, sec) | put_u32(f, usec) | put_u32(f, caplen) | put_u32(f, origlen)) {
        return -1;
    }
    return fwrite(data, 1, caplen, f) == caplen ? 0 : -1;
}
