#ifndef NIDS_TABLE_H
#define NIDS_TABLE_H

#include <stddef.h>
#include <stdint.h>

/* Fixed-size hash map from a 64-bit key to a 32-bit value, with open
 * addressing and linear probing. It never grows: when it is 70% full,
 * inserts fail. A fixed size keeps memory bounded even when an attacker
 * sends packets from millions of random addresses. */
struct u64map {
    uint64_t *keys;
    uint32_t *vals;
    uint8_t *used;
    size_t cap; /* power of two */
    size_t count;
};

/* capacity is rounded up to a power of two. Returns 0 or -1 on no memory. */
int u64map_init(struct u64map *m, size_t capacity);
void u64map_free(struct u64map *m);
void u64map_clear(struct u64map *m);

/* Pointer to the value of key, or NULL when the key is absent. */
uint32_t *u64map_find(const struct u64map *m, uint64_t key);

/* Pointer to the value of key, inserting it with value 0 when absent.
 * *is_new tells whether it was inserted. NULL when the map is full. */
uint32_t *u64map_insert(struct u64map *m, uint64_t key, int *is_new);

#endif
