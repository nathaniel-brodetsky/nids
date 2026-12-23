#include "table.h"

#include <stdlib.h>
#include <string.h>

/* splitmix64 finaliser: spreads nearby keys (consecutive IPs and ports)
 * over the whole table. */
static uint64_t mix(uint64_t x)
{
    x ^= x >> 30;
    x *= 0xbf58476d1ce4e5b9ULL;
    x ^= x >> 27;
    x *= 0x94d049bb133111ebULL;
    x ^= x >> 31;
    return x;
}

int u64map_init(struct u64map *m, size_t capacity)
{
    size_t cap = 16;
    while (cap < capacity) {
        cap <<= 1;
    }
    m->keys = calloc(cap, sizeof *m->keys);
    m->vals = calloc(cap, sizeof *m->vals);
    m->used = calloc(cap, sizeof *m->used);
    m->cap = cap;
    m->count = 0;
    if (m->keys == NULL || m->vals == NULL || m->used == NULL) {
        u64map_free(m);
        return -1;
    }
    return 0;
}

void u64map_free(struct u64map *m)
{
    free(m->keys);
    free(m->vals);
    free(m->used);
    memset(m, 0, sizeof *m);
}

void u64map_clear(struct u64map *m)
{
    memset(m->used, 0, m->cap);
    m->count = 0;
}

uint32_t *u64map_find(const struct u64map *m, uint64_t key)
{
    size_t mask = m->cap - 1;
    for (size_t i = mix(key) & mask;; i = (i + 1) & mask) {
        if (!m->used[i]) {
            return NULL;
        }
        if (m->keys[i] == key) {
            return &m->vals[i];
        }
    }
}

uint32_t *u64map_insert(struct u64map *m, uint64_t key, int *is_new)
{
    size_t mask = m->cap - 1;
    for (size_t i = mix(key) & mask;; i = (i + 1) & mask) {
        if (!m->used[i]) {
            /* Keep 30% free so probe chains stay short. */
            if ((m->count + 1) * 10 > m->cap * 7) {
                return NULL;
            }
            m->used[i] = 1;
            m->keys[i] = key;
            m->vals[i] = 0;
            m->count++;
            *is_new = 1;
            return &m->vals[i];
        }
        if (m->keys[i] == key) {
            *is_new = 0;
            return &m->vals[i];
        }
    }
}
