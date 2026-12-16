#include "tracker.h"
#include "headers.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint32_t hash_ip(uint32_t ip) {
    /* Knuth multiplicative hash */
    return (ip * 2654435761u) & (HASH_TABLE_SIZE - 1);
}

void format_ipv4(uint32_t ip_net, char *buf, size_t buf_size) {
    const uint8_t *b = (const uint8_t *)&ip_net;
    snprintf(buf, buf_size, "%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
}

void tracker_init(tracker_t *t) {
    memset(t, 0, sizeof(*t));
}

static ip_node_t *get_or_create_node(tracker_t *t, uint32_t src_ip, time_t now) {
    uint32_t idx = hash_ip(src_ip);
    ip_node_t *curr = t->buckets[idx];

    while (curr != NULL) {
        if (curr->ip == src_ip) {
            return curr;
        }
        curr = curr->next;
    }

    ip_node_t *node = (ip_node_t *)calloc(1, sizeof(ip_node_t));
    if (!node) {
        return NULL;
    }
    node->ip = src_ip;
    node->window_start = now;
    node->next = t->buckets[idx];
    t->buckets[idx] = node;
    return node;
}

static void reset_window(ip_node_t *node, time_t now) {
    node->window_start = now;
    node->pkt_count = 0;
    node->syn_count = 0;
    node->ack_count = 0;
    node->unique_ports = 0;
    node->alerted_port_scan = 0;
    node->alerted_syn_flood = 0;
    node->alerted_pkt_flood = 0;
    memset(node->port_bitmap, 0, sizeof(node->port_bitmap));
}

void tracker_record_packet(tracker_t *t, uint32_t src_ip, uint16_t dst_port,
                           uint8_t proto, uint8_t tcp_flags, time_t now) {
    ip_node_t *node = get_or_create_node(t, src_ip, now);
    if (!node) {
        return;
    }

    if (now - node->window_start >= WINDOW_SECONDS) {
        reset_window(node, now);
    }

    node->pkt_count++;

    /* Track unique destination ports using the 8 KB bitset */
    uint32_t byte_idx = dst_port >> 3;
    uint8_t  bit_mask = (uint8_t)(1u << (dst_port & 7));
    if (!(node->port_bitmap[byte_idx] & bit_mask)) {
        node->port_bitmap[byte_idx] |= bit_mask;
        node->unique_ports++;
    }

    /* Track TCP SYN vs ACK flags */
    if (proto == PROTO_TCP) {
        if ((tcp_flags & TCP_SYN) && !(tcp_flags & TCP_ACK)) {
            node->syn_count++;
        }
        if (tcp_flags & TCP_ACK) {
            node->ack_count++;
        }
    }

    char ip_str[16];
    format_ipv4(src_ip, ip_str, sizeof(ip_str));

    /* Rule 1: Port Scan Detection */
    if (!node->alerted_port_scan && node->unique_ports >= PORT_SCAN_THRESHOLD) {
        node->alerted_port_scan = 1;
        t->total_alerts++;
        printf("[ALERT][PORT SCAN]  Src: %-15s | %u unique dst ports in %ds\n",
               ip_str, node->unique_ports, WINDOW_SECONDS);
    }

    /* Rule 2: SYN Flood Detection */
    if (!node->alerted_syn_flood &&
        node->syn_count >= SYN_FLOOD_THRESHOLD &&
        node->syn_count > (node->ack_count * 3 + 10)) {
        node->alerted_syn_flood = 1;
        t->total_alerts++;
        printf("[ALERT][SYN FLOOD]  Src: %-15s | SYNs: %u, ACKs: %u in %ds\n",
               ip_str, node->syn_count, node->ack_count, WINDOW_SECONDS);
    }

    /* Rule 3: High-Rate Traffic Spike */
    if (!node->alerted_pkt_flood && node->pkt_count >= PKT_FLOOD_THRESHOLD) {
        node->alerted_pkt_flood = 1;
        t->total_alerts++;
        printf("[ALERT][PKT SPIKE]  Src: %-15s | %u packets in %ds\n",
               ip_str, node->pkt_count, WINDOW_SECONDS);
    }
}

void tracker_free(tracker_t *t) {
    for (int i = 0; i < HASH_TABLE_SIZE; i++) {
        ip_node_t *curr = t->buckets[i];
        while (curr != NULL) {
            ip_node_t *next = curr->next;
            free(curr);
            curr = next;
        }
        t->buckets[i] = NULL;
    }
}