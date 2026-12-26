/* Unit tests for the hash map and the CUSUM detectors. Packets are built
 * as packet_info structs directly, so no capture or decoding is involved. */
#include <stdio.h>
#include <string.h>

#include "../src/detect.h"
#include "../src/table.h"
#include "../tools/frame.h"

static int failures;

#define CHECK(cond) \
    do { \
        if (!(cond)) { \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            failures++; \
        } \
    } while (0)

#define MAX_ALERTS 32
static struct alert got[MAX_ALERTS];
static int ngot;

static void collect(const struct alert *a, void *ctx)
{
    (void)ctx;
    if (ngot < MAX_ALERTS) {
        got[ngot++] = *a;
    }
}

static const uint32_t SERVER = IP4(10, 0, 0, 7);

static struct packet_info syn(uint32_t src, uint32_t dst, uint16_t dport)
{
    struct packet_info p;
    memset(&p, 0, sizeof p);
    p.l3 = L3_IPV4;
    p.l4 = L4_TCP;
    p.src_ip = src;
    p.dst_ip = dst;
    p.src_port = 40000;
    p.dst_port = dport;
    p.tcp_flags = TCP_SYN;
    return p;
}

static int count_alerts(enum signal_id s, int start)
{
    int n = 0;
    for (int i = 0; i < ngot; i++) {
        n += got[i].signal == s && got[i].is_start == start;
    }
    return n;
}

static const struct alert *find_alert(enum signal_id s)
{
    for (int i = 0; i < ngot; i++) {
        if (got[i].signal == s && got[i].is_start) {
            return &got[i];
        }
    }
    return NULL;
}

/* Ten quiet windows: one client opens one connection per second. */
static struct detector *quiet_start(void)
{
    struct detector_config cfg;
    detector_default_config(&cfg);
    struct detector *d = detector_new(&cfg, collect, NULL);
    ngot = 0;
    for (int w = 0; w < 10; w++) {
        struct packet_info p = syn(IP4(10, 0, 0, 1), SERVER, 80);
        detector_packet(d, w + 0.5, &p);
    }
    return d;
}

static void test_map(void)
{
    struct u64map m;
    int is_new;
    CHECK(u64map_init(&m, 16) == 0);
    uint32_t *v = u64map_insert(&m, 42, &is_new);
    CHECK(v != NULL && is_new == 1);
    *v = 7;
    v = u64map_insert(&m, 42, &is_new);
    CHECK(v != NULL && is_new == 0 && *v == 7);
    CHECK(u64map_find(&m, 43) == NULL);
    int stored = 0;
    for (uint64_t k = 100; k < 200; k++) {
        stored += u64map_insert(&m, k, &is_new) != NULL;
    }
    CHECK(stored == 10); /* 16 slots, 70% limit = 11 keys including 42 */
    u64map_clear(&m);
    CHECK(u64map_find(&m, 42) == NULL && m.count == 0);
    u64map_free(&m);
}

static void test_quiet_traffic_raises_nothing(void)
{
    struct detector *d = quiet_start();
    detector_finish(d);
    CHECK(ngot == 0);
    detector_free(d);
}

static void test_fast_scan_is_found_with_its_target(void)
{
    struct detector *d = quiet_start();
    uint32_t scanner = IP4(10, 0, 0, 66);
    for (uint16_t port = 1; port <= 200; port++) {
        struct packet_info p = syn(scanner, SERVER, port);
        detector_packet(d, 10.5, &p);
    }
    detector_finish(d);
    const struct alert *a = find_alert(SIG_PORT_SCAN);
    CHECK(a != NULL);
    if (a != NULL) {
        CHECK(a->ip == scanner && a->value == 200);
        CHECK(a->ntop == 1 && a->top_ip[0] == SERVER && a->top_count[0] == 200);
    }
    detector_free(d);
}

/* 22 ports per window never crosses a one-window threshold of 50, but the
 * CUSUM adds about 10 per window and fires after a few windows. */
static void test_slow_scan_accumulates(void)
{
    struct detector *d = quiet_start();
    uint32_t scanner = IP4(10, 0, 0, 4);
    uint16_t port = 1000;
    int fired_at = -1;
    for (int w = 10; w < 25 && fired_at < 0; w++) {
        for (int i = 0; i < 22; i++) {
            struct packet_info p = syn(scanner, SERVER, port++);
            detector_packet(d, w + 0.5, &p);
        }
        struct packet_info tick = syn(IP4(10, 0, 0, 1), SERVER, 80);
        detector_packet(d, w + 1.1, &tick);
        if (count_alerts(SIG_PORT_SCAN, 1) > 0) {
            fired_at = w;
        }
    }
    CHECK(fired_at >= 13 && fired_at <= 18);
    detector_free(d);
}

static void test_flood_names_its_sources_and_clears(void)
{
    struct detector *d = quiet_start();
    for (int i = 0; i < 700; i++) {
        struct packet_info a = syn(IP4(10, 0, 0, 2), SERVER, 80);
        struct packet_info b = syn(IP4(10, 0, 0, 3), SERVER, 80);
        detector_packet(d, 10.5, &a);
        detector_packet(d, 10.5, &b);
    }
    for (int w = 11; w < 40; w++) {
        struct packet_info p = syn(IP4(10, 0, 0, 1), SERVER, 80);
        detector_packet(d, w + 0.5, &p);
    }
    detector_finish(d);
    const struct alert *a = find_alert(SIG_SYN_FLOOD);
    CHECK(a != NULL);
    if (a != NULL) {
        CHECK(a->ip == SERVER && a->many_sources == 0);
        CHECK(a->ntop == 2 && a->top_ip[0] == IP4(10, 0, 0, 2) && a->top_ip[1] == IP4(10, 0, 0, 3));
        CHECK(a->top_count[0] == 700 && a->top_count[1] == 700);
    }
    CHECK(count_alerts(SIG_SYN_FLOOD, 0) == 1);
    detector_free(d);
}

static void test_spoofed_flood_is_flagged(void)
{
    struct detector *d = quiet_start();
    for (uint32_t i = 0; i < 1000; i++) {
        struct packet_info p = syn(IP4(172, 16, 0, 0) | i, SERVER, 80);
        detector_packet(d, 10.5, &p);
    }
    detector_finish(d);
    const struct alert *a = find_alert(SIG_SYN_FLOOD);
    CHECK(a != NULL && a->many_sources == 1 && a->peers == 1000);
    CHECK(find_alert(SIG_FAN_IN) != NULL);
    detector_free(d);
}

static struct packet_info udp(uint32_t src, uint16_t sport, uint32_t dst, uint16_t dport)
{
    struct packet_info p;
    memset(&p, 0, sizeof p);
    p.l3 = L3_IPV4;
    p.l4 = L4_UDP;
    p.src_ip = src;
    p.dst_ip = dst;
    p.src_port = sport;
    p.dst_port = dport;
    return p;
}

/* Edges of every closed window, recorded by a window hook. */
static int saw_edge;
static uint32_t edge_src, edge_dst;

static void find_edge(uint32_t src, uint32_t dst, uint32_t count, void *ctx)
{
    (void)count;
    (void)ctx;
    if (src == edge_src && dst == edge_dst) {
        saw_edge = 1;
    }
}

static void on_window(const struct detector *d, double t_end, void *ctx)
{
    (void)t_end;
    (void)ctx;
    detector_edges_visit(d, find_edge, NULL);
}

/* DHCP: the client asks from port 68 to 67, the router answers from 67 to
 * 68. Both ports are below 1024, so a port rule would take the answer for
 * a new contact. The flow table sees the request in the other direction. */
static void test_dhcp_answer_is_a_reply(void)
{
    const uint32_t ROUTER = IP4(192, 168, 1, 1), LAPTOP = IP4(192, 168, 1, 102);
    struct detector_config cfg;
    detector_default_config(&cfg);
    struct detector *d = detector_new(&cfg, collect, NULL);
    ngot = 0;
    detector_set_window_hook(d, on_window, NULL);
    saw_edge = 0;
    edge_src = ROUTER;
    edge_dst = LAPTOP;
    for (int i = 0; i < 20; i++) {
        struct packet_info req = udp(LAPTOP, 68, ROUTER, 67), ack = udp(ROUTER, 67, LAPTOP, 68);
        detector_packet(d, 10.0 + 90.0 * i, &req);
        detector_packet(d, 10.01 + 90.0 * i, &ack);
    }
    detector_finish(d);
    CHECK(saw_edge == 0);
    /* The requests do run on a 90 s schedule: that rhythm is real. */
    int router_beacon = 0, laptop_beacon = 0;
    for (int i = 0; i < ngot; i++) {
        if (got[i].signal == SIG_BEACON && got[i].is_start) {
            router_beacon += got[i].ip == ROUTER;
            laptop_beacon += got[i].ip == LAPTOP;
        }
    }
    CHECK(router_beacon == 0);
    CHECK(laptop_beacon == 1);
    detector_free(d);
}

/* A datagram is an answer only if the other side spoke within 2 s; later
 * it starts something again, even on the same ports. */
static void test_udp_flow_expires(void)
{
    const uint32_t A = IP4(10, 0, 0, 1), B = IP4(10, 0, 0, 2);
    struct detector_config cfg;
    detector_default_config(&cfg);
    struct detector *d = detector_new(&cfg, collect, NULL);
    detector_set_window_hook(d, on_window, NULL);
    edge_src = B;
    edge_dst = A;
    struct packet_info out = udp(A, 5000, B, 6000), back = udp(B, 6000, A, 5000);
    saw_edge = 0;
    detector_packet(d, 1.0, &out);
    detector_packet(d, 1.2, &back);
    detector_packet(d, 3.0, &out); /* closes the windows holding the answer */
    CHECK(saw_edge == 0);
    detector_packet(d, 3.5, &back); /* answers the datagram of 3.0 */
    detector_packet(d, 5.0, &out);
    CHECK(saw_edge == 0);
    detector_packet(d, 10.0, &back); /* 7 s after A last spoke */
    detector_packet(d, 12.0, &out);
    CHECK(saw_edge == 1);
    detector_free(d);
}

/* A DNS answer seen without its query (capture started mid-flow) is still
 * a reply: it comes from port 53 to a high port. */
static void test_reply_without_query_falls_back_to_ports(void)
{
    const uint32_t DNS = IP4(10, 0, 0, 53), C = IP4(10, 0, 0, 1);
    struct detector_config cfg;
    detector_default_config(&cfg);
    struct detector *d = detector_new(&cfg, collect, NULL);
    detector_set_window_hook(d, on_window, NULL);
    edge_src = DNS;
    edge_dst = C;
    saw_edge = 0;
    struct packet_info ans = udp(DNS, 53, C, 41000), later = udp(C, 41000, DNS, 53);
    detector_packet(d, 1.0, &ans);
    detector_packet(d, 3.0, &later);
    CHECK(saw_edge == 0);
    detector_free(d);
}

/* A UDP beacon that keeps its ports and is answered every time: each new
 * datagram comes long after the last answer, so each one is a contact and
 * the rhythm is found. */
static void test_udp_beacon_with_answers_is_found(void)
{
    const uint32_t BOT = IP4(10, 0, 0, 3), C2 = IP4(198, 51, 100, 10);
    struct detector_config cfg;
    detector_default_config(&cfg);
    struct detector *d = detector_new(&cfg, collect, NULL);
    ngot = 0;
    for (int i = 0; i < 20; i++) {
        struct packet_info ask = udp(BOT, 40000, C2, 53), ans = udp(C2, 53, BOT, 40000);
        detector_packet(d, 3.0 + 6.0 * i, &ask);
        detector_packet(d, 3.05 + 6.0 * i, &ans);
    }
    detector_finish(d);
    int found = 0;
    for (int i = 0; i < ngot; i++) {
        found += got[i].signal == SIG_BEACON && got[i].is_start && got[i].ip == BOT;
    }
    CHECK(found == 1);
    detector_free(d);
}

int main(void)
{
    test_map();
    test_quiet_traffic_raises_nothing();
    test_fast_scan_is_found_with_its_target();
    test_slow_scan_accumulates();
    test_flood_names_its_sources_and_clears();
    test_spoofed_flood_is_flagged();
    test_dhcp_answer_is_a_reply();
    test_udp_flow_expires();
    test_reply_without_query_falls_back_to_ports();
    test_udp_beacon_with_answers_is_found();
    if (failures == 0) {
        printf("test_detect: all checks passed\n");
    }
    return failures == 0 ? 0 : 1;
}
