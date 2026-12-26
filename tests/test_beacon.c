/* Unit tests for the rhythm detector: folding, period search, the Rayleigh
 * decision, missed beats, random timing, sleep-style jitter, shared
 * schedules, debouncing, clearing, and the alert raised through the
 * detector. */
#include <math.h>
#include <stdio.h>
#include <string.h>

#include "../src/beacon.h"
#include "../src/detect.h"
#include "../tools/frame.h"

static int failures;

#define CHECK(cond) \
    do { \
        if (!(cond)) { \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            failures++; \
        } \
    } while (0)

#define MAX_RESULTS 64
static struct beacon_result res[MAX_RESULTS];
static int nres;

static void collect(const struct beacon_result *r, void *ctx)
{
    (void)ctx;
    if (nres < MAX_RESULTS) {
        res[nres++] = *r;
    }
}

/* Deterministic generator so the tests never flake. */
static uint64_t rng = 88172645463325252ull;
static double uniform(void)
{
    rng ^= rng << 13;
    rng ^= rng >> 7;
    rng ^= rng << 17;
    return (double)(rng >> 11) / 9007199254740992.0;
}

static const uint32_t BOT = IP4(10, 0, 0, 3);
static const uint32_t C2 = IP4(198, 51, 100, 10);

static struct beacon *fresh(void)
{
    struct beacon_config cfg;
    beacon_default_config(&cfg);
    nres = 0;
    return beacon_new(&cfg);
}

static int starts(void)
{
    int n = 0;
    for (int i = 0; i < nres; i++) {
        n += res[i].is_start;
    }
    return n;
}

/* Feeds one event, then evaluates, the way the detector does per window. */
static void step(struct beacon *b, double t, uint32_t src, uint32_t dst)
{
    beacon_event(b, t, src, dst);
    beacon_evaluate(b, t, collect, NULL);
}

static void test_fold(void)
{
    double t[10];
    double phase;
    for (int i = 0; i < 10; i++) {
        t[i] = 3.0 + 10.0 * i;
    }
    CHECK(fabs(beacon_fold(t, 10, 10.0, &phase) - 1.0) < 1e-9);
    CHECK(fabs(phase - 0.3) < 1e-9);
    /* Half the events at phase 0, half at phase 0.5: they cancel. */
    for (int i = 0; i < 10; i++) {
        t[i] = 5.0 * i;
    }
    CHECK(beacon_fold(t, 10, 10.0, NULL) < 1e-9);
}

static void test_periodic(void)
{
    struct beacon *b = fresh();
    for (int i = 0; i < 20; i++) {
        step(b, 3.0 + 10.0 * i + 0.4 * (uniform() - 0.5), BOT, C2);
    }
    CHECK(starts() == 1);
    CHECK(nres >= 1 && fabs(res[0].period - 10.0) < 0.1);
    CHECK(nres >= 1 && res[0].r > 0.95);
    CHECK(nres >= 1 && res[0].src == BOT && res[0].dst == C2);
    /* Z = n R^2 > 13 with R near 1 means n >= 14. */
    CHECK(nres >= 1 && res[0].n >= 14 && res[0].n <= 15);
    beacon_free(b);
}

static void test_too_few(void)
{
    struct beacon *b = fresh();
    for (int i = 0; i < 7; i++) {
        step(b, 10.0 * i, BOT, C2);
    }
    CHECK(nres == 0);
    beacon_free(b);
}

static void test_random(void)
{
    struct beacon *b = fresh();
    double t = 0;
    for (int i = 0; i < 200; i++) {
        t += -10.0 * log(1.0 - uniform()); /* exponential gaps, mean 10 s */
        step(b, t, BOT, C2);
    }
    CHECK(starts() == 0);
    beacon_free(b);
}

static void test_missed_beats(void)
{
    struct beacon *b = fresh();
    for (int i = 0; i < 40; i++) {
        if (i % 4 == 3) {
            continue; /* every fourth beat is skipped */
        }
        step(b, 8.0 + 15.0 * i + 0.4 * (uniform() - 0.5), BOT, C2);
    }
    CHECK(starts() == 1);
    CHECK(nres >= 1 && fabs(res[0].period - 15.0) < 0.2);
    beacon_free(b);
}

static void test_sleep_jitter(void)
{
    /* Sleep-style jitter of 80%: each gap is 12 s times (1 - 0.8 U). The
     * phase drifts like a random walk, so the times do not gather on any
     * circle. Not detected (rhythm_eval: detection falls from 100% at 30%
     * jitter to under 20% at 50%). */
    struct beacon *b = fresh();
    double t = 0;
    for (int i = 0; i < 100; i++) {
        t += 12.0 * (1.0 - 0.8 * uniform());
        step(b, t, BOT, C2);
    }
    CHECK(starts() == 0);
    beacon_free(b);
}

static void test_short_period_ignored(void)
{
    struct beacon *b = fresh();
    for (int i = 0; i < 40; i++) {
        step(b, 1.0 * i, BOT, C2); /* 1 s: below min_period */
    }
    CHECK(nres == 0);
    beacon_free(b);
}

static void test_debounce(void)
{
    struct beacon *b = fresh();
    for (int i = 0; i < 14; i++) {
        /* A burst of five connections every 10 s is one event. */
        for (int k = 0; k < 5; k++) {
            beacon_event(b, 10.0 * i + 0.05 * k, BOT, C2);
        }
        beacon_evaluate(b, 10.0 * i, collect, NULL);
    }
    CHECK(starts() == 1);
    CHECK(nres >= 1 && fabs(res[0].period - 10.0) < 0.05);
    beacon_free(b);
}

static void test_group(void)
{
    struct beacon *b = fresh();
    const uint32_t bots[3] = {IP4(10, 0, 0, 3), IP4(10, 0, 0, 8), IP4(10, 0, 0, 9)};
    const uint32_t c2[3] = {IP4(198, 51, 100, 10), IP4(198, 51, 100, 11), IP4(198, 51, 100, 12)};
    const uint32_t other = IP4(10, 0, 0, 4);
    for (int i = 0; i < 20; i++) {
        double base = 3.0 + 10.0 * i;
        for (int k = 0; k < 3; k++) {
            beacon_event(b, base + 0.2 * (uniform() - 0.5), bots[k], c2[k]);
        }
        /* Same period, opposite phase: not the same schedule. */
        beacon_event(b, base + 5.0, other, C2);
        beacon_evaluate(b, base + 5.0, collect, NULL);
    }
    CHECK(starts() == 4);
    const struct beacon_result *last_bot = NULL, *lone = NULL;
    for (int i = 0; i < nres; i++) {
        if (res[i].src == bots[2]) {
            last_bot = &res[i];
        }
        if (res[i].src == other) {
            lone = &res[i];
        }
    }
    CHECK(last_bot != NULL && last_bot->ngroup == 2);
    CHECK(last_bot != NULL && last_bot->group[0] == bots[0] && last_bot->group[1] == bots[1]);
    CHECK(lone != NULL && lone->ngroup == 0);
    beacon_free(b);
}

static void test_clear(void)
{
    struct beacon *b = fresh();
    double t = 0;
    for (int i = 0; i < 20; i++) {
        t = 10.0 * i;
        step(b, t, BOT, C2);
    }
    CHECK(starts() == 1);
    /* Then the timing turns random: the alarm clears once the window of
     * 32 events is dominated by random gaps. */
    for (int i = 0; i < 64; i++) {
        t += -10.0 * log(1.0 - uniform());
        step(b, t, BOT, C2);
    }
    int clears = 0;
    for (int i = 0; i < nres; i++) {
        clears += !res[i].is_start;
    }
    CHECK(clears >= 1);
    CHECK(nres >= 2 && res[1].is_start == 0);
    beacon_free(b);
}

#define MAX_ALERTS 16
static struct alert alerts[MAX_ALERTS];
static int nalerts;

static void on_alert(const struct alert *a, void *ctx)
{
    (void)ctx;
    if (nalerts < MAX_ALERTS) {
        alerts[nalerts++] = *a;
    }
}

static void test_through_detector(void)
{
    struct detector_config cfg;
    detector_default_config(&cfg);
    struct detector *d = detector_new(&cfg, on_alert, NULL);
    struct packet_info p;
    memset(&p, 0, sizeof p);
    p.l3 = L3_IPV4;
    p.l4 = L4_TCP;
    p.src_ip = BOT;
    p.dst_ip = C2;
    p.src_port = 50000;
    p.dst_port = 443;
    p.tcp_flags = TCP_SYN;
    for (int i = 0; i < 20; i++) {
        detector_packet(d, 3.0 + 10.0 * i, &p);
    }
    detector_finish(d);
    int found = 0;
    for (int i = 0; i < nalerts; i++) {
        if (alerts[i].signal == SIG_BEACON && alerts[i].is_start) {
            found++;
            CHECK(alerts[i].ip == BOT && alerts[i].peer == C2);
            CHECK(fabs(alerts[i].period - 10.0) < 0.05);
            CHECK(fabs(alerts[i].phase - 0.3) < 0.01);
        }
    }
    CHECK(found == 1);
    CHECK(strcmp(signal_name(SIG_BEACON), "beacon") == 0);
    detector_free(d);
}

int main(void)
{
    test_fold();
    test_periodic();
    test_too_few();
    test_random();
    test_missed_beats();
    test_sleep_jitter();
    test_short_period_ignored();
    test_debounce();
    test_group();
    test_clear();
    test_through_detector();
    if (failures) {
        fprintf(stderr, "test_beacon: %d check(s) failed\n", failures);
        return 1;
    }
    printf("test_beacon: all checks passed\n");
    return 0;
}
