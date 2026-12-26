#include "detect.h"

#include <stdlib.h>
#include <string.h>

#include "table.h"

#define HOST_CAPACITY (1u << 15)
#define EDGE_CAPACITY (1u << 17)
#define PORT_CAPACITY (1u << 17)
#define KNOWN_CAPACITY (1u << 18)
#define FLOW_CAPACITY (1u << 17)
#define FLOW_GENERATION 10.0 /* seconds per generation of the UDP flow table */
#define FLOW_REPLY 2.0       /* an answer comes within this many seconds */
#define MAX_EMPTY_WINDOWS 30

static const char *const names[SIG_COUNT + 1] = {
    "port_scan", "host_scan", "new_peers", "syn_unanswered", "syn_flood", "fan_in", "beacon",
};

struct host {
    uint32_t ip;
    /* Counts for the current window, reset when it closes. */
    uint32_t out_ports;
    uint32_t out_hosts;
    uint32_t new_peers;
    uint32_t syn_out;
    uint32_t synack_in;
    uint32_t syn_in;
    uint32_t in_peers;
    /* CUSUM state, one per signal, kept across windows. */
    double mean[SIG_COUNT];
    double sum[SIG_COUNT];
    double alarm_start[SIG_COUNT];
    uint8_t alarm[SIG_COUNT];
};

struct detector {
    struct detector_config cfg;
    alert_fn fn;
    void *ctx;
    int started;
    uint64_t window; /* index of the open window */
    struct u64map host_index; /* ip -> index in hosts */
    struct host *hosts;
    uint32_t nhosts;
    struct u64map edges; /* this window: (src << 32 | dst) -> initiating packets */
    struct u64map ports; /* this window: (src << 16 | dst port) */
    struct u64map known; /* every (src, dst) pair seen in earlier windows */
    /* UDP flows seen recently -> time of their last datagram (1/100 s + 1),
     * in two generations. The older generation is dropped every
     * FLOW_GENERATION seconds, so memory stays bounded under any flood. */
    struct u64map flows[2];
    int flow_cur;
    double flow_start;
    struct beacon *beacon;
    window_fn window_hook;
    void *window_ctx;
    struct detector_stats stats;
};

void detector_default_config(struct detector_config *cfg)
{
    static const double k[SIG_COUNT] = {10, 5, 5, 20, 100, 20};
    static const double h[SIG_COUNT] = {50, 25, 25, 200, 500, 100};
    cfg->window = 1.0;
    cfg->warmup = 5;
    cfg->alpha = 0.05;
    cfg->many_sources = 50;
    memcpy(cfg->k, k, sizeof k);
    memcpy(cfg->h, h, sizeof h);
    beacon_default_config(&cfg->beacon);
}

const char *signal_name(enum signal_id s)
{
    return names[s];
}

int signal_is_victim(enum signal_id s)
{
    return s == SIG_SYN_FLOOD || s == SIG_FAN_IN;
}

struct detector *detector_new(const struct detector_config *cfg, alert_fn fn, void *ctx)
{
    struct detector *d = calloc(1, sizeof *d);
    if (d == NULL) {
        return NULL;
    }
    d->cfg = *cfg;
    d->fn = fn;
    d->ctx = ctx;
    d->hosts = calloc(HOST_CAPACITY, sizeof *d->hosts);
    if (d->hosts == NULL || u64map_init(&d->host_index, HOST_CAPACITY * 2) != 0 ||
        u64map_init(&d->edges, EDGE_CAPACITY) != 0 ||
        u64map_init(&d->ports, PORT_CAPACITY) != 0 ||
        u64map_init(&d->known, KNOWN_CAPACITY) != 0 ||
        u64map_init(&d->flows[0], FLOW_CAPACITY) != 0 ||
        u64map_init(&d->flows[1], FLOW_CAPACITY) != 0 ||
        (d->beacon = beacon_new(&cfg->beacon)) == NULL) {
        detector_free(d);
        return NULL;
    }
    return d;
}

void detector_free(struct detector *d)
{
    if (d == NULL) {
        return;
    }
    u64map_free(&d->host_index);
    u64map_free(&d->edges);
    u64map_free(&d->ports);
    u64map_free(&d->known);
    u64map_free(&d->flows[0]);
    u64map_free(&d->flows[1]);
    beacon_free(d->beacon);
    free(d->hosts);
    free(d);
}

/* Index of a host, added on first sight. NULL when the table is full. */
static struct host *host_get(struct detector *d, uint32_t ip)
{
    int is_new = 0;
    uint32_t *idx = d->nhosts < HOST_CAPACITY ? u64map_insert(&d->host_index, ip, &is_new)
                                              : u64map_find(&d->host_index, ip);
    if (idx == NULL) {
        return NULL;
    }
    if (is_new) {
        *idx = d->nhosts++;
        d->hosts[*idx].ip = ip;
    }
    return &d->hosts[*idx];
}

static double signal_value(const struct host *h, enum signal_id s)
{
    switch (s) {
    case SIG_PORT_SCAN:
        return h->out_ports;
    case SIG_HOST_SCAN:
        return h->out_hosts;
    case SIG_NEW_PEERS:
        return h->new_peers;
    case SIG_SYN_UNANSWERED:
        return h->syn_out > h->synack_in ? (double)(h->syn_out - h->synack_in) : 0.0;
    case SIG_SYN_FLOOD:
        return h->syn_in;
    case SIG_FAN_IN:
        return h->in_peers;
    default:
        return 0.0;
    }
}

/* "Where does it come from": the busiest hosts on the other side of the
 * alarmed host in this window. Ties are broken by address so the output
 * does not depend on the hash table layout. */
static void fill_peers(const struct detector *d, uint32_t ip, int victim, struct alert *a)
{
    const struct u64map *m = &d->edges;
    a->ntop = 0;
    a->peers = 0;
    for (size_t i = 0; i < m->cap; i++) {
        if (!m->used[i]) {
            continue;
        }
        uint32_t src = (uint32_t)(m->keys[i] >> 32), dst = (uint32_t)m->keys[i];
        if ((victim ? dst : src) != ip) {
            continue;
        }
        uint32_t other = victim ? src : dst, count = m->vals[i];
        a->peers++;
        int pos = a->ntop;
        while (pos > 0 && (count > a->top_count[pos - 1] ||
                           (count == a->top_count[pos - 1] && other < a->top_ip[pos - 1]))) {
            pos--;
        }
        if (pos >= ALERT_TOP) {
            continue;
        }
        int last = a->ntop < ALERT_TOP ? a->ntop : ALERT_TOP - 1;
        for (int j = last; j > pos; j--) {
            a->top_ip[j] = a->top_ip[j - 1];
            a->top_count[j] = a->top_count[j - 1];
        }
        a->top_ip[pos] = other;
        a->top_count[pos] = count;
        if (a->ntop < ALERT_TOP) {
            a->ntop++;
        }
    }
}

static void deliver(struct detector *d, const struct alert *a)
{
    if (a->is_start) {
        d->stats.alerts++;
    }
    if (d->fn != NULL) {
        d->fn(a, d->ctx);
    }
}

static void emit(struct detector *d, struct host *h, enum signal_id s, int start,
                 double t_end, double x)
{
    struct alert a;
    memset(&a, 0, sizeof a);
    a.signal = s;
    a.is_start = start;
    a.time = t_end;
    a.ip = h->ip;
    a.value = x;
    a.mean = h->mean[s];
    a.sum = h->sum[s];
    a.threshold = d->cfg.h[s];
    if (start) {
        fill_peers(d, h->ip, signal_is_victim(s), &a);
        a.many_sources = signal_is_victim(s) && a.peers >= d->cfg.many_sources;
    } else {
        a.duration = t_end - h->alarm_start[s];
    }
    deliver(d, &a);
}

/* CUSUM step for one host and one signal:
 *   S = clamp(S + x - mean - k, 0, 2h);  alarm when S > h, clear when S = 0.
 * The mean is learned only outside alarms, so an attack cannot teach the
 * detector that it is normal. The upper clamp lets the alarm clear soon
 * after a huge flood ends. */
static void cusum(struct detector *d, struct host *h, enum signal_id s, double t_end,
                  int learning)
{
    double x = signal_value(h, s);
    double k = d->cfg.k[s], limit = d->cfg.h[s];
    if (learning) {
        h->mean[s] += d->cfg.alpha * (x - h->mean[s]);
        return;
    }
    double sum = h->sum[s] + x - h->mean[s] - k;
    if (sum < 0) {
        sum = 0;
    }
    if (sum > 2 * limit) {
        sum = 2 * limit;
    }
    h->sum[s] = sum;
    if (!h->alarm[s] && sum > limit) {
        h->alarm[s] = 1;
        h->alarm_start[s] = t_end;
        emit(d, h, s, 1, t_end, x);
    } else if (h->alarm[s] && sum == 0) {
        h->alarm[s] = 0;
        emit(d, h, s, 0, t_end, x);
    }
    if (!h->alarm[s]) {
        h->mean[s] += d->cfg.alpha * (x - h->mean[s]);
    }
}

static void on_beacon(const struct beacon_result *r, void *ctx)
{
    struct detector *d = ctx;
    struct alert a;
    memset(&a, 0, sizeof a);
    a.signal = SIG_BEACON;
    a.is_start = r->is_start;
    a.time = r->time;
    a.ip = r->src;
    a.peer = r->dst;
    a.n = r->n;
    a.period = r->period;
    a.r = r->r;
    a.z = r->z;
    a.phase = r->phase;
    a.threshold = d->cfg.beacon.z_alarm;
    a.ngroup = r->ngroup;
    memcpy(a.group, r->group, sizeof a.group);
    deliver(d, &a);
}

static void close_window(struct detector *d)
{
    double t_end = (double)(d->window + 1) * d->cfg.window;
    int learning = d->stats.windows < d->cfg.warmup;
    d->stats.windows++;

    for (uint32_t i = 0; i < d->nhosts; i++) {
        for (int s = 0; s < SIG_COUNT; s++) {
            cusum(d, &d->hosts[i], (enum signal_id)s, t_end, learning);
        }
    }
    /* Rhythm is judged only after warm-up; events gathered meanwhile wait. */
    if (!learning) {
        beacon_evaluate(d->beacon, t_end, on_beacon, d);
    }
    if (d->window_hook != NULL) {
        d->window_hook(d, t_end, d->window_ctx);
    }
    /* Pairs seen in this window are no longer new in the next ones. */
    for (size_t i = 0; i < d->edges.cap; i++) {
        int is_new;
        if (d->edges.used[i] && u64map_insert(&d->known, d->edges.keys[i], &is_new) == NULL) {
            break;
        }
    }
    for (uint32_t i = 0; i < d->nhosts; i++) {
        struct host *h = &d->hosts[i];
        h->out_ports = h->out_hosts = h->new_peers = 0;
        h->syn_out = h->synack_in = h->syn_in = h->in_peers = 0;
    }
    u64map_clear(&d->edges);
    u64map_clear(&d->ports);
}

/* 64-bit key of a directed UDP flow (src, sport) -> (dst, dport). The two
 * halves are mixed so that the reverse flow gets an unrelated key. */
static uint64_t flow_key(uint32_t src, uint16_t sport, uint32_t dst, uint16_t dport)
{
    uint64_t x = ((uint64_t)src << 32) | dst;
    uint64_t y = ((uint64_t)sport << 16) | dport;
    x ^= (y + 0x9e3779b97f4a7c15ull) * 0xbf58476d1ce4e5b9ull;
    x ^= x >> 31;
    x *= 0x94d049bb133111ebull;
    return x ^ (x >> 29);
}

/* A UDP datagram is an answer when the other direction of the same flow
 * sent something during the last FLOW_REPLY seconds; otherwise it starts
 * something. Ports alone cannot tell: DHCP answers from port 67 to 68, NTP
 * from 123 to 123. The limit is shorter than the shortest rhythm period
 * (5 s): with a longer one, a UDP beacon that keeps its ports and gets an
 * answer every time would look like a stream of answers and stay hidden.
 * When the other direction was never seen (the capture began mid-flow), a
 * datagram from a port below 1024 to a port from 1024 up counts as an answer. */
static int udp_initiation(struct detector *d, double t, const struct packet_info *p)
{
    if (t - d->flow_start >= FLOW_GENERATION) {
        if (t - d->flow_start >= 2 * FLOW_GENERATION) {
            u64map_clear(&d->flows[d->flow_cur]); /* both generations are stale */
        }
        d->flow_cur ^= 1;
        u64map_clear(&d->flows[d->flow_cur]);
        d->flow_start = t;
    }
    uint32_t now = (uint32_t)(t * 100.0) + 1;
    uint64_t back = flow_key(p->dst_ip, p->dst_port, p->src_ip, p->src_port);
    uint32_t last = 0;
    for (int g = 0; g < 2; g++) {
        uint32_t *v = u64map_find(&d->flows[g], back);
        if (v != NULL && *v > last) {
            last = *v;
        }
    }
    int is_new;
    uint32_t *mine = u64map_insert(&d->flows[d->flow_cur],
                                   flow_key(p->src_ip, p->src_port, p->dst_ip, p->dst_port), &is_new);
    if (mine == NULL) {
        d->stats.flows_dropped++;
    } else {
        *mine = now;
    }
    if (last != 0) {
        return now - last > (uint32_t)(FLOW_REPLY * 100.0);
    }
    return !(p->src_port < 1024 && p->dst_port >= 1024);
}

static void advance(struct detector *d, double t)
{
    uint64_t w = (uint64_t)(t / d->cfg.window);
    if (!d->started) {
        d->started = 1;
        d->window = w;
        return;
    }
    if (w <= d->window) {
        return;
    }
    close_window(d);
    /* Windows with no packets still count: CUSUM sums decay in them. */
    uint64_t empty = w - d->window - 1;
    if (empty > MAX_EMPTY_WINDOWS) {
        empty = MAX_EMPTY_WINDOWS;
    }
    for (uint64_t i = 0; i < empty; i++) {
        d->window++;
        close_window(d);
    }
    d->window = w;
}

void detector_packet(struct detector *d, double t, const struct packet_info *p)
{
    advance(d, t);
    if (p->l3 != L3_IPV4 || p->fragment) {
        return;
    }
    struct host *src = host_get(d, p->src_ip);
    struct host *dst = host_get(d, p->dst_ip);
    if (src == NULL || dst == NULL) {
        d->stats.hosts_dropped++;
        return;
    }

    /* Only packets that start something count as contacts: a SYN, a ping,
     * a UDP datagram that does not answer an earlier one. Replies of a busy
     * server must not look like a scan. */
    int initiation = 0;
    if (p->l4 == L4_TCP) {
        int syn = (p->tcp_flags & TCP_SYN) != 0, ack = (p->tcp_flags & TCP_ACK) != 0;
        if (syn && !ack) {
            initiation = 1;
            src->syn_out++;
            dst->syn_in++;
        } else if (syn && ack) {
            dst->synack_in++;
        }
    } else if (p->l4 == L4_ICMP) {
        initiation = (p->icmp_type == 8);
    } else if (p->l4 == L4_UDP) {
        initiation = udp_initiation(d, t, p);
    }
    if (!initiation) {
        return;
    }
    beacon_event(d->beacon, t, p->src_ip, p->dst_ip);

    int is_new;
    uint64_t edge = ((uint64_t)p->src_ip << 32) | p->dst_ip;
    uint32_t *count = u64map_insert(&d->edges, edge, &is_new);
    if (count == NULL) {
        d->stats.edges_dropped++;
    } else {
        (*count)++;
        if (is_new) {
            src->out_hosts++;
            dst->in_peers++;
            if (u64map_find(&d->known, edge) == NULL) {
                src->new_peers++;
            }
        }
    }
    if (p->l4 == L4_TCP || p->l4 == L4_UDP) {
        uint64_t port = ((uint64_t)p->src_ip << 16) | p->dst_port;
        if (u64map_insert(&d->ports, port, &is_new) != NULL && is_new) {
            src->out_ports++;
        }
    }
}

void detector_finish(struct detector *d)
{
    if (d->started) {
        close_window(d);
        d->started = 0;
    }
}

void detector_get_stats(const struct detector *d, struct detector_stats *out)
{
    *out = d->stats;
    out->hosts = d->nhosts;
    out->beacon_pairs = beacon_pairs(d->beacon);
    out->beacon_dropped = beacon_dropped(d->beacon);
}

void detector_set_window_hook(struct detector *d, window_fn fn, void *ctx)
{
    d->window_hook = fn;
    d->window_ctx = ctx;
}

void detector_hosts_visit(const struct detector *d, host_fn fn, void *ctx)
{
    struct host_view v;
    for (uint32_t i = 0; i < d->nhosts; i++) {
        const struct host *h = &d->hosts[i];
        int busy = 0;
        v.ip = h->ip;
        v.alarm_mask = 0;
        for (int s = 0; s < SIG_COUNT; s++) {
            v.x[s] = signal_value(h, (enum signal_id)s);
            v.s[s] = h->sum[s];
            v.mean[s] = h->mean[s];
            v.alarm_mask |= (uint32_t)h->alarm[s] << s;
            busy |= v.x[s] > 0 || v.s[s] > 0;
        }
        if (busy || v.alarm_mask) {
            fn(&v, ctx);
        }
    }
}

void detector_edges_visit(const struct detector *d, edge_fn fn, void *ctx)
{
    const struct u64map *m = &d->edges;
    for (size_t i = 0; i < m->cap; i++) {
        if (m->used[i]) {
            fn((uint32_t)(m->keys[i] >> 32), (uint32_t)m->keys[i], m->vals[i], ctx);
        }
    }
}

void detector_beacons_visit(const struct detector *d, beacon_visit_fn fn, void *ctx)
{
    beacon_visit(d->beacon, fn, ctx);
}

static void ip_str(uint32_t ip, char *buf)
{
    ipv4_to_string(ip, buf, 16);
}

void alert_print(FILE *out, const struct alert *a)
{
    char ip[16], peer[16];
    ip_str(a->ip, ip);
    if (a->signal == SIG_BEACON) {
        ip_str(a->peer, peer);
        if (!a->is_start) {
            fprintf(out, "[%8.1f] CLEAR beacon         source %-15s -> %s rhythm lost (Z=%.1f)\n",
                    a->time, ip, peer, a->z);
            return;
        }
        fprintf(out, "[%8.1f] ALERT beacon         source %-15s -> %s period=%.2fs R=%.3f Z=%.1f/%.1f n=%u phase=%.2f",
                a->time, ip, peer, a->period, a->r, a->z, a->threshold, a->n, a->phase);
        for (int i = 0; i < a->ngroup; i++) {
            ip_str(a->group[i], peer);
            fprintf(out, "%s%s", i == 0 ? " same schedule as: " : ", ", peer);
        }
        fputc('\n', out);
        return;
    }
    const char *role = signal_is_victim(a->signal) ? "victim" : "source";
    if (!a->is_start) {
        fprintf(out, "[%8.1f] CLEAR %-14s %s %-15s after %.0f s\n", a->time,
                signal_name(a->signal), role, ip, a->duration);
        return;
    }
    fprintf(out, "[%8.1f] ALERT %-14s %s %-15s x=%.0f mean=%.1f S=%.0f/%.0f %s=%u%s",
            a->time, signal_name(a->signal), role, ip, a->value, a->mean, a->sum, a->threshold,
            signal_is_victim(a->signal) ? "sources" : "targets", a->peers,
            a->many_sources ? " (spoofed or botnet)" : "");
    for (int i = 0; i < a->ntop; i++) {
        ip_str(a->top_ip[i], peer);
        fprintf(out, "%s%s x%u", i == 0 ? " top: " : ", ", peer, a->top_count[i]);
    }
    fputc('\n', out);
}

void alert_print_json(FILE *out, const struct alert *a)
{
    char ip[16], peer[16];
    ip_str(a->ip, ip);
    fprintf(out, "{\"time\":%.3f,\"event\":\"%s\",\"signal\":\"%s\",\"role\":\"%s\",\"ip\":\"%s\"",
            a->time, a->is_start ? "alert" : "clear", signal_name(a->signal),
            signal_is_victim(a->signal) ? "victim" : "source", ip);
    if (a->signal == SIG_BEACON) {
        ip_str(a->peer, peer);
        fprintf(out, ",\"peer\":\"%s\",\"period\":%.4f,\"r\":%.4f,\"z\":%.2f,\"threshold\":%.2f,"
                     "\"n\":%u,\"phase\":%.4f,\"group\":[",
                peer, a->period, a->r, a->z, a->threshold, a->n, a->phase);
        for (int i = 0; i < a->ngroup; i++) {
            ip_str(a->group[i], peer);
            fprintf(out, "%s\"%s\"", i ? "," : "", peer);
        }
        fputs("]}", out);
        return;
    }
    if (!a->is_start) {
        fprintf(out, ",\"duration\":%.3f}", a->duration);
        return;
    }
    fprintf(out, ",\"value\":%.0f,\"mean\":%.3f,\"cusum\":%.1f,\"threshold\":%.0f,\"peers\":%u,"
                 "\"many_sources\":%s,\"top\":[",
            a->value, a->mean, a->sum, a->threshold, a->peers, a->many_sources ? "true" : "false");
    for (int i = 0; i < a->ntop; i++) {
        ip_str(a->top_ip[i], peer);
        fprintf(out, "%s{\"ip\":\"%s\",\"count\":%u}", i ? "," : "", peer, a->top_count[i]);
    }
    fputs("]}", out);
}
