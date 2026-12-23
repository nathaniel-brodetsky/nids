/* Experiment for the rhythm detector. Simulates one (source, destination)
 * pair with a 10 s beacon and measures, over many seeds:
 *   - detection rate against sleep-style jitter: gap = P * (1 - j * U)
 *   - detection rate against missed beats: each beat dropped with prob. q
 *   - false alarms on random (Poisson) timing with the same mean gap
 * Output is CSV on stdout: curve,x,rate,median_events
 * usage: rhythm_eval [seeds] [events] */
#include <math.h>
#include <stdio.h>
#include <stdlib.h>

#include "../src/beacon.h"

static uint64_t rng = 0x9e3779b97f4a7c15ull;

static double uniform(void)
{
    rng ^= rng << 13;
    rng ^= rng >> 7;
    rng ^= rng << 17;
    return (double)(rng >> 11) / 9007199254740992.0;
}

static int detected_at;
static int events_so_far;

static void on_result(const struct beacon_result *r, void *ctx)
{
    (void)ctx;
    if (r->is_start && detected_at == 0) {
        detected_at = events_so_far;
    }
}

enum kind { JITTER, MISSED, POISSON };

/* Runs one pair; returns the event count at detection, 0 if never. */
static int run(const struct beacon_config *cfg, enum kind kind, double x, int events)
{
    const double period = 10.0;
    struct beacon *b = beacon_new(cfg);
    if (b == NULL) {
        fprintf(stderr, "out of memory\n");
        exit(1);
    }
    double t = period * uniform();
    detected_at = 0;
    events_so_far = 0;
    for (int i = 0; i < events;) {
        if (kind == JITTER) {
            t += period * (1.0 - x * uniform());
        } else if (kind == MISSED) {
            t += period + 0.2 * (uniform() - 0.5);
            if (uniform() < x) {
                continue; /* this beat is lost; time still moves on */
            }
        } else {
            t += -period * log(1.0 - uniform());
        }
        i++;
        events_so_far = i;
        beacon_event(b, t, 1, 2);
        beacon_evaluate(b, t, on_result, NULL);
    }
    beacon_free(b);
    return detected_at;
}

static int cmp_int(const void *a, const void *b)
{
    return *(const int *)a - *(const int *)b;
}

static void curve(const struct beacon_config *cfg, const char *name, enum kind kind,
                  double x, int seeds, int events)
{
    int *at = malloc((size_t)seeds * sizeof *at);
    int hits = 0;
    for (int s = 0; s < seeds; s++) {
        int n = run(cfg, kind, x, events);
        if (n > 0) {
            at[hits++] = n;
        }
    }
    qsort(at, (size_t)hits, sizeof at[0], cmp_int);
    printf("%s,%.2f,%.4f,%d\n", name, x, (double)hits / seeds, hits ? at[hits / 2] : 0);
    fflush(stdout);
    free(at);
}

int main(int argc, char **argv)
{
    int seeds = argc > 1 ? atoi(argv[1]) : 200;
    int events = argc > 2 ? atoi(argv[2]) : 64;
    if (seeds <= 0 || events <= 0) {
        fprintf(stderr, "usage: %s [seeds] [events]\n", argv[0]);
        return 2;
    }
    struct beacon_config cfg;
    beacon_default_config(&cfg);
    printf("curve,x,rate,median_events\n");
    static const double jitter[] = {0, 0.1, 0.2, 0.3, 0.35, 0.4, 0.45, 0.5, 0.6, 0.8};
    for (size_t i = 0; i < sizeof jitter / sizeof jitter[0]; i++) {
        curve(&cfg, "sleep_jitter", JITTER, jitter[i], seeds, events);
    }
    static const double missed[] = {0, 0.1, 0.25, 0.4, 0.5, 0.6, 0.7};
    for (size_t i = 0; i < sizeof missed / sizeof missed[0]; i++) {
        curve(&cfg, "missed_beats", MISSED, missed[i], seeds, events);
    }
    curve(&cfg, "poisson_false_alarm", POISSON, 0, seeds * 5, events);
    return 0;
}
