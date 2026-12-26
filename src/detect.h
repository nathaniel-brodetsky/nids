#ifndef NIDS_DETECT_H
#define NIDS_DETECT_H

#include <stdint.h>
#include <stdio.h>

#include "beacon.h"
#include "decode.h"

/* Every signal is a count per host per time window. Source signals
 * describe what a host does, victim signals describe what is done to it. */
enum signal_id {
    SIG_PORT_SCAN,      /* source: distinct destination ports it tried */
    SIG_HOST_SCAN,      /* source: distinct hosts it tried */
    SIG_NEW_PEERS,      /* source: hosts it never contacted before */
    SIG_SYN_UNANSWERED, /* source: SYNs sent minus SYN/ACKs received */
    SIG_SYN_FLOOD,      /* victim: SYNs received */
    SIG_FAN_IN,         /* victim: distinct hosts that contacted it */
    SIG_COUNT,
    SIG_BEACON = SIG_COUNT /* source: talks to one peer on a fixed schedule (not a CUSUM signal) */
};

struct detector_config {
    double window;          /* window length, seconds */
    unsigned warmup;        /* first windows only learn the normal level */
    double alpha;           /* weight of a new window in the learned mean */
    unsigned many_sources;  /* victim alerts: this many sources = spoofed or botnet */
    double k[SIG_COUNT];    /* CUSUM slack: growth above the mean that is still normal */
    double h[SIG_COUNT];    /* CUSUM alarm threshold */
    struct beacon_config beacon;
};

#define ALERT_TOP 3

struct alert {
    enum signal_id signal;
    int is_start;      /* 1 = alarm raised, 0 = alarm cleared */
    double time;       /* end of the window, seconds from the first packet */
    uint32_t ip;       /* attacker for source signals, victim for victim signals */
    double value;      /* signal value in this window */
    double mean;       /* learned normal level */
    double sum;        /* CUSUM value */
    double threshold;  /* h */
    double duration;   /* for cleared alarms: how long the alarm lasted */
    uint32_t peers;    /* distinct hosts on the other side in this window */
    int many_sources;  /* victim alerts only */
    int ntop;
    uint32_t top_ip[ALERT_TOP];
    uint32_t top_count[ALERT_TOP];
    /* Rhythm alerts only. */
    uint32_t peer;
    unsigned n;
    double period, r, z, phase;
    int ngroup;
    uint32_t group[BEACON_GROUP];
};

struct detector_stats {
    uint64_t windows;
    uint64_t alerts;
    uint64_t hosts;
    uint64_t hosts_dropped; /* packets ignored because the host table was full */
    uint64_t edges_dropped;
    uint64_t flows_dropped;
    uint64_t beacon_pairs;
    uint64_t beacon_dropped;
};

/* One host as the trace export sees it after a window closes. */
struct host_view {
    uint32_t ip;
    double x[SIG_COUNT];    /* signal values in the window */
    double s[SIG_COUNT];    /* CUSUM sums */
    double mean[SIG_COUNT]; /* learned normal level */
    uint32_t alarm_mask;    /* bit s set = signal s in alarm */
};

struct detector;
typedef void (*alert_fn)(const struct alert *a, void *ctx);
typedef void (*window_fn)(const struct detector *d, double t_end, void *ctx);
typedef void (*edge_fn)(uint32_t src, uint32_t dst, uint32_t count, void *ctx);
typedef void (*host_fn)(const struct host_view *h, void *ctx);

void detector_default_config(struct detector_config *cfg);
const char *signal_name(enum signal_id s);
int signal_is_victim(enum signal_id s);

/* Returns NULL when memory runs out. fn is called for every alert. */
struct detector *detector_new(const struct detector_config *cfg, alert_fn fn, void *ctx);

/* t = seconds since the first packet. Packets must come in time order. */
void detector_packet(struct detector *d, double t, const struct packet_info *p);

/* Closes the last window; call once after the last packet. */
void detector_finish(struct detector *d);

void detector_get_stats(const struct detector *d, struct detector_stats *out);

/* Called after every window closes, before its counts are reset. Inside it
 * the visits below show that window: hosts with activity, CUSUM above zero
 * or an alarm; the window graph edges; and the rhythm pairs with enough
 * events. */
void detector_set_window_hook(struct detector *d, window_fn fn, void *ctx);
void detector_hosts_visit(const struct detector *d, host_fn fn, void *ctx);
void detector_edges_visit(const struct detector *d, edge_fn fn, void *ctx);
void detector_beacons_visit(const struct detector *d, beacon_visit_fn fn, void *ctx);
void detector_free(struct detector *d);

/* Alert output: one human-readable line with its newline, or one JSON
 * object without a newline (the caller ends the line). */
void alert_print(FILE *out, const struct alert *a);
void alert_print_json(FILE *out, const struct alert *a);

#endif
