#ifndef NIDS_BEACON_H
#define NIDS_BEACON_H

#include <stdint.h>

/* Rhythm detector. For every (source, destination) pair it keeps the start
 * times of recent interactions, folds them onto a circle of the period P,
 * and tests whether they gather at one phase (Rayleigh test). */

#define BEACON_RING 32
#define BEACON_GROUP 4

struct beacon_config {
    double debounce;     /* events closer than this are one event, seconds */
    double min_period;   /* shortest period considered, seconds */
    double max_period;   /* longest period considered, seconds */
    unsigned min_events; /* no decision with fewer events */
    double z_alarm;      /* Z = n R^2 above this raises the alarm */
    double z_rearm;      /* an alarmed pair is cleared below this */
    double same_period;  /* relative period difference inside one schedule */
    double same_phase;   /* phase difference (fraction of a cycle) inside one schedule */
};

struct beacon_result {
    uint32_t src;
    uint32_t dst;
    unsigned n;      /* events used, at most BEACON_RING */
    double period;   /* seconds */
    double r;        /* mean resultant length, 0..1 */
    double z;        /* Rayleigh statistic n R^2 */
    double phase;    /* mean phase, fraction of a cycle 0..1 */
    int is_start;    /* 1 = alarm raised, 0 = cleared */
    double time;     /* when the decision was made */
    int ngroup;      /* other sources on the same schedule */
    uint32_t group[BEACON_GROUP];
};

typedef void (*beacon_fn)(const struct beacon_result *r, void *ctx);

struct beacon;

void beacon_default_config(struct beacon_config *cfg);
struct beacon *beacon_new(const struct beacon_config *cfg);
void beacon_free(struct beacon *b);

/* An interaction from src to dst started at time t (seconds). */
void beacon_event(struct beacon *b, double t, uint32_t src, uint32_t dst);

/* Re-test every pair that got new events; fn is called for every alarm
 * raised or cleared. */
void beacon_evaluate(struct beacon *b, double now, beacon_fn fn, void *ctx);

/* Visit every pair that has enough events and a period in range, with its
 * latest result and its event times (oldest first). */
typedef void (*beacon_visit_fn)(const struct beacon_result *r, int alarm,
                                const double *times, unsigned n, void *ctx);
void beacon_visit(const struct beacon *b, beacon_visit_fn fn, void *ctx);

unsigned beacon_pairs(const struct beacon *b);
uint64_t beacon_dropped(const struct beacon *b);

/* Exposed for tests: fold times with period p, return R and the mean phase. */
double beacon_fold(const double *times, unsigned n, double p, double *phase);

#endif
