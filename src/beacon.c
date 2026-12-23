#include "beacon.h"

#include <math.h>
#include <stdlib.h>
#include <string.h>

#include "table.h"

#define PAIR_CAPACITY (1u << 15)
#define GRID_STEPS 81      /* period search: 81 values within +-10% */
#define GRID_SPAN 0.10
#define TWO_PI 6.283185307179586

struct pair {
    uint32_t src, dst;
    double times[BEACON_RING];
    uint32_t total;    /* events ever recorded */
    double last;
    uint8_t dirty;     /* got events since the last test */
    uint8_t alarm;
    struct beacon_result last_result;
};

struct beacon {
    struct beacon_config cfg;
    struct u64map index;
    struct pair *pairs;
    uint32_t npairs;
    uint64_t dropped;
};

void beacon_default_config(struct beacon_config *cfg)
{
    cfg->debounce = 0.5;
    cfg->min_period = 5.0;
    cfg->max_period = 3600.0;
    cfg->min_events = 8;
    /* p = exp(-Z) ~ 2e-6 for one test. The test is repeated at every new
     * event and over a grid of periods, so the per-test level is kept far
     * below the false-alarm rate wanted per pair (measured: 0 of 2000
     * random-timing pairs over 64 events, tools/rhythm_eval). */
    cfg->z_alarm = 13.0;
    cfg->z_rearm = 4.6;    /* p ~ 1e-2 */
    cfg->same_period = 0.02;
    cfg->same_phase = 0.05;
}

struct beacon *beacon_new(const struct beacon_config *cfg)
{
    struct beacon *b = calloc(1, sizeof *b);
    if (b == NULL) {
        return NULL;
    }
    b->cfg = *cfg;
    b->pairs = calloc(PAIR_CAPACITY, sizeof *b->pairs);
    if (b->pairs == NULL || u64map_init(&b->index, PAIR_CAPACITY * 2) != 0) {
        beacon_free(b);
        return NULL;
    }
    return b;
}

void beacon_free(struct beacon *b)
{
    if (b == NULL) {
        return;
    }
    u64map_free(&b->index);
    free(b->pairs);
    free(b);
}

void beacon_event(struct beacon *b, double t, uint32_t src, uint32_t dst)
{
    int is_new;
    uint64_t key = ((uint64_t)src << 32) | dst;
    uint32_t *idx = u64map_find(&b->index, key);
    if (idx == NULL) {
        if (b->npairs >= PAIR_CAPACITY || (idx = u64map_insert(&b->index, key, &is_new)) == NULL) {
            b->dropped++;
            return;
        }
        *idx = b->npairs++;
        b->pairs[*idx].src = src;
        b->pairs[*idx].dst = dst;
        b->pairs[*idx].last = -1e300;
    }
    struct pair *p = &b->pairs[*idx];
    /* A burst of packets (retries, several connections at once) is one event. */
    if (t - p->last < b->cfg.debounce) {
        return;
    }
    p->last = t;
    p->times[p->total % BEACON_RING] = t;
    p->total++;
    p->dirty = 1;
}

/* Copies the stored events, oldest first; returns how many. */
static unsigned events(const struct pair *p, double *out)
{
    unsigned n = p->total < BEACON_RING ? p->total : BEACON_RING;
    uint32_t first = p->total - n;
    for (unsigned i = 0; i < n; i++) {
        out[i] = p->times[(first + i) % BEACON_RING];
    }
    return n;
}

static int cmp_double(const void *a, const void *b)
{
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

double beacon_fold(const double *times, unsigned n, double period, double *phase)
{
    double c = 0, s = 0;
    for (unsigned i = 0; i < n; i++) {
        double angle = TWO_PI * fmod(times[i], period) / period;
        c += cos(angle);
        s += sin(angle);
    }
    if (phase != NULL) {
        double a = atan2(s, c) / TWO_PI;
        *phase = a < 0 ? a + 1.0 : a;
    }
    return n > 0 ? sqrt(c * c + s * s) / n : 0.0;
}

/* Rough period from the median gap, then the period in a +-10% grid that
 * gathers the phases best (epoch folding). Returns 0 when out of range. */
static int test_pair(const struct beacon *b, const struct pair *p, struct beacon_result *out)
{
    double t[BEACON_RING], gaps[BEACON_RING];
    unsigned n = events(p, t);
    memset(out, 0, sizeof *out);
    out->src = p->src;
    out->dst = p->dst;
    out->n = n;
    if (n < b->cfg.min_events) {
        return 0;
    }
    for (unsigned i = 1; i < n; i++) {
        gaps[i - 1] = t[i] - t[i - 1];
    }
    qsort(gaps, n - 1, sizeof gaps[0], cmp_double);
    double rough = gaps[(n - 1) / 2];
    if (rough < b->cfg.min_period || rough > b->cfg.max_period) {
        return 0;
    }
    /* When more than half the beats are lost the median gap is two or three
     * periods, so rough/2 and rough/3 are searched too. The longer period
     * wins ties: events with period P also gather at P/2. */
    double best_r = -1, best_p = rough, best_phase = 0;
    for (int k = 1; k <= 3; k++) {
        double centre = rough / k;
        if (centre < b->cfg.min_period) {
            break;
        }
        for (int i = 0; i < GRID_STEPS; i++) {
            double period = centre * (1.0 - GRID_SPAN + 2.0 * GRID_SPAN * i / (GRID_STEPS - 1));
            double phase;
            double r = beacon_fold(t, n, period, &phase);
            if (r > best_r + 1e-9) {
                best_r = r;
                best_p = period;
                best_phase = phase;
            }
        }
    }
    out->period = best_p;
    out->r = best_r;
    out->z = n * best_r * best_r;
    out->phase = best_phase;
    return 1;
}

static double phase_gap(double a, double b)
{
    double d = fabs(a - b);
    return d > 0.5 ? 1.0 - d : d;
}

/* Other alarmed sources with the same period and phase: one schedule. */
static void find_group(const struct beacon *b, const struct pair *self, struct beacon_result *r)
{
    double t[BEACON_RING];
    r->ngroup = 0;
    for (uint32_t i = 0; i < b->npairs && r->ngroup < BEACON_GROUP; i++) {
        const struct pair *q = &b->pairs[i];
        if (q == self || !q->alarm || q->src == self->src) {
            continue;
        }
        double other = q->last_result.period;
        if (fabs(other - r->period) / r->period > b->cfg.same_period) {
            continue;
        }
        double phase;
        unsigned n = events(q, t);
        beacon_fold(t, n, r->period, &phase);
        if (phase_gap(phase, r->phase) <= b->cfg.same_phase) {
            r->group[r->ngroup++] = q->src;
        }
    }
}

void beacon_evaluate(struct beacon *b, double now, beacon_fn fn, void *ctx)
{
    for (uint32_t i = 0; i < b->npairs; i++) {
        struct pair *p = &b->pairs[i];
        if (!p->dirty) {
            continue;
        }
        p->dirty = 0;
        struct beacon_result r;
        if (!test_pair(b, p, &r)) {
            continue;
        }
        r.time = now;
        if (!p->alarm && r.z > b->cfg.z_alarm) {
            p->alarm = 1;
            r.is_start = 1;
            find_group(b, p, &r);
            p->last_result = r;
            if (fn != NULL) {
                fn(&r, ctx);
            }
        } else if (p->alarm && r.z < b->cfg.z_rearm) {
            p->alarm = 0;
            r.is_start = 0;
            p->last_result = r;
            if (fn != NULL) {
                fn(&r, ctx);
            }
        } else {
            p->last_result = r;
        }
    }
}

void beacon_visit(const struct beacon *b, beacon_visit_fn fn, void *ctx)
{
    double t[BEACON_RING];
    for (uint32_t i = 0; i < b->npairs; i++) {
        const struct pair *p = &b->pairs[i];
        struct beacon_result r;
        if (!test_pair(b, p, &r)) {
            continue;
        }
        unsigned n = events(p, t);
        fn(&r, p->alarm, t, n, ctx);
    }
}

unsigned beacon_pairs(const struct beacon *b)
{
    return b->npairs;
}

uint64_t beacon_dropped(const struct beacon *b)
{
    return b->dropped;
}
