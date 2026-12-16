#include <winsock2.h>
#include <windows.h>
#include <pcap.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>

#include "headers.h"
#include "tracker.h"

typedef struct {
    tracker_t *tracker;
    int        datalink;
    uint64_t   total_packets;
    uint64_t   ipv4_packets;
    uint64_t   tcp_packets;
    uint64_t   udp_packets;
} capture_ctx_t;

static pcap_t *g_handle = NULL;

static void handle_sigint(int sig) {
    (void)sig;
    if (g_handle) {
        pcap_breakloop(g_handle);
    }
}

static void packet_callback(u_char *user, const struct pcap_pkthdr *header,
                            const u_char *packet) {
    capture_ctx_t *ctx = (capture_ctx_t *)user;
    ctx->total_packets++;

    uint32_t offset = 0;

    if (ctx->datalink == DLT_EN10MB) {
        if (header->caplen < sizeof(eth_header_t)) return;
        const eth_header_t *eth = (const eth_header_t *)packet;
        if (ntohs(eth->ethertype) != ETHERTYPE_IPV4) return;
        offset = sizeof(eth_header_t);
    } else if (ctx->datalink == DLT_NULL) {
        if (header->caplen < 4) return;
        uint32_t family = 0;
        memcpy(&family, packet, 4);
        if (family != AF_INET) return;
        offset = 4;
    } else {
        return;
    }

    /* Validate and parse IPv4 header */
    if (header->caplen < offset + sizeof(ipv4_header_t)) return;
    const ipv4_header_t *ip = (const ipv4_header_t *)(packet + offset);
    uint8_t version = (ip->ver_ihl >> 4) & 0x0F;
    uint32_t ip_hdr_len = (ip->ver_ihl & 0x0F) * 4;
    if (version != 4 || ip_hdr_len < 20) return;
    if (header->caplen < offset + ip_hdr_len) return;

    ctx->ipv4_packets++;
    offset += ip_hdr_len;

    uint16_t dst_port = 0;
    uint8_t  tcp_flags = 0;

    if (ip->proto == PROTO_TCP) {
        if (header->caplen < offset + sizeof(tcp_header_t)) return;
        const tcp_header_t *tcp = (const tcp_header_t *)(packet + offset);
        dst_port = ntohs(tcp->dst_port);
        tcp_flags = tcp->flags;
        ctx->tcp_packets++;
    } else if (ip->proto == PROTO_UDP) {
        if (header->caplen < offset + sizeof(udp_header_t)) return;
        const udp_header_t *udp = (const udp_header_t *)(packet + offset);
        dst_port = ntohs(udp->dst_port);
        ctx->udp_packets++;
    } else {
        return;
    }

    tracker_record_packet(ctx->tracker, ip->src_ip, dst_port,
                          ip->proto, tcp_flags, (time_t)header->ts.tv_sec);
}

int main(void) {
    pcap_if_t *alldevs = NULL;
    char errbuf[PCAP_ERRBUF_SIZE];

    if (pcap_findalldevs(&alldevs, errbuf) == -1) {
        fprintf(stderr, "Error listing devices: %s\n", errbuf);
        return 1;
    }

    int count = 0;
    printf("Available Network Interfaces:\n");
    for (pcap_if_t *d = alldevs; d != NULL; d = d->next) {
        printf("  [%d] %s\n", ++count, d->description ? d->description : d->name);
    }

    if (count == 0) {
        fprintf(stderr, "No interfaces found. Ensure Npcap is running.\n");
        return 1;
    }

    int choice = 0;
    printf("\nSelect interface number (1-%d): ", count);
    if (scanf("%d", &choice) != 1 || choice < 1 || choice > count) {
        fprintf(stderr, "Invalid selection.\n");
        pcap_freealldevs(alldevs);
        return 1;
    }

    pcap_if_t *selected = alldevs;
    for (int i = 1; i < choice; i++) {
        selected = selected->next;
    }

    /* Open adapter: snaplen 128 bytes (enough for all headers), promiscuous = 1, timeout = 100ms */
    g_handle = pcap_open_live(selected->name, 128, 1, 100, errbuf);
    if (!g_handle) {
        fprintf(stderr, "Could not open adapter: %s\n", errbuf);
        pcap_freealldevs(alldevs);
        return 1;
    }

    int datalink = pcap_datalink(g_handle);
    if (datalink != DLT_EN10MB && datalink != DLT_NULL) {
        fprintf(stderr, "Unsupported datalink type (%d). Choose Wi-Fi, Ethernet, or Loopback.\n", datalink);
        pcap_close(g_handle);
        pcap_freealldevs(alldevs);
        return 1;
    }

    printf("\nMonitoring: %s\nPress Ctrl+C to stop and print summary...\n\n",
           selected->description ? selected->description : selected->name);
    pcap_freealldevs(alldevs);

    tracker_t tracker;
    tracker_init(&tracker);

    capture_ctx_t ctx = {
        .tracker = &tracker,
        .datalink = datalink,
        .total_packets = 0,
        .ipv4_packets = 0,
        .tcp_packets = 0,
        .udp_packets = 0
    };

    signal(SIGINT, handle_sigint);
    ULONGLONG start_ms = GetTickCount64();

    pcap_loop(g_handle, 0, packet_callback, (u_char *)&ctx);

    ULONGLONG elapsed_ms = GetTickCount64() - start_ms;
    double elapsed_sec = elapsed_ms > 0 ? (double)elapsed_ms / 1000.0 : 0.001;

    printf("\n--- Capture Summary ---\n");
    printf("Elapsed time : %.2f s\n", elapsed_sec);
    printf("Total packets: %llu (%.1f pkt/sec)\n",
           (unsigned long long)ctx.total_packets,
           (double)ctx.total_packets / elapsed_sec);
    printf("IPv4 / TCP / UDP: %llu / %llu / %llu\n",
           (unsigned long long)ctx.ipv4_packets,
           (unsigned long long)ctx.tcp_packets,
           (unsigned long long)ctx.udp_packets);
    printf("Alerts fired : %llu\n", (unsigned long long)tracker.total_alerts);

    tracker_free(&tracker);
    pcap_close(g_handle);
    return 0;
}