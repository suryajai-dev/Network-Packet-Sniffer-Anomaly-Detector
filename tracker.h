#ifndef TRACKER_H
#define TRACKER_H

#include <stdint.h>
#include <time.h>

#define HASH_TABLE_SIZE     4096  /* Must be a power of 2 */
#define WINDOW_SECONDS      5

/* Detection thresholds (tunable for your network) */
#define PORT_SCAN_THRESHOLD 15    /* Unique dst ports in one window */
#define SYN_FLOOD_THRESHOLD 100   /* SYNs with near-zero ACKs in one window */
#define PKT_FLOOD_THRESHOLD 500   /* Total packets from one IP in one window */

typedef struct ip_node {
    uint32_t ip;
    time_t   window_start;
    uint32_t pkt_count;
    uint32_t syn_count;
    uint32_t ack_count;
    uint32_t unique_ports;
    uint8_t  port_bitmap[8192];   /* 65536 bits = 8 KB exact port tracker */

    /* Prevent spamming duplicate alerts within the same window */
    uint8_t  alerted_port_scan;
    uint8_t  alerted_syn_flood;
    uint8_t  alerted_pkt_flood;

    struct ip_node *next;
} ip_node_t;

typedef struct {
    ip_node_t *buckets[HASH_TABLE_SIZE];
    uint64_t   total_alerts;
} tracker_t;

void tracker_init(tracker_t *t);
void tracker_record_packet(tracker_t *t, uint32_t src_ip, uint16_t dst_port,
                           uint8_t proto, uint8_t tcp_flags, time_t now);
void tracker_free(tracker_t *t);
void format_ipv4(uint32_t ip_net, char *buf, size_t buf_size);

#endif /* TRACKER_H */