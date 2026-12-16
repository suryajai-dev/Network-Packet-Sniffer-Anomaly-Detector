#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "headers.h"
#include "tracker.h"

int main(void) {
    char buf[16];
    /* 192.168.1.10 in network byte order (little-endian host: 0x0A01A8C0) */
    uint32_t ip1 = 0x0A01A8C0u;
    format_ipv4(ip1, buf, sizeof(buf));
    assert(strcmp(buf, "192.168.1.10") == 0);

    tracker_t t;
    tracker_init(&t);
    time_t now = 1000;

    /* 1. Port scan: 15 unique ports within window */
    for (uint16_t p = 1; p <= PORT_SCAN_THRESHOLD; p++) {
        tracker_record_packet(&t, ip1, p, PROTO_TCP, TCP_SYN, now);
    }
    assert(t.total_alerts == 1);

    /* Duplicate port scan in same window should not re-alert */
    tracker_record_packet(&t, ip1, 9999, PROTO_TCP, TCP_SYN, now);
    assert(t.total_alerts == 1);

    /* 2. Window reset after WINDOW_SECONDS: should allow new alert */
    now += WINDOW_SECONDS;
    for (uint16_t p = 1; p <= PORT_SCAN_THRESHOLD; p++) {
        tracker_record_packet(&t, ip1, p, PROTO_TCP, TCP_SYN, now);
    }
    assert(t.total_alerts == 2);

    /* 3. SYN flood: 100 SYNs on same port with 0 ACKs */
    uint32_t ip2 = 0x0B01A8C0u; /* 192.168.1.11 */
    for (int i = 0; i < SYN_FLOOD_THRESHOLD; i++) {
        tracker_record_packet(&t, ip2, 80, PROTO_TCP, TCP_SYN, now);
    }
    assert(t.total_alerts == 3);

    /* 4. Packet spike: 500 UDP packets on same port */
    uint32_t ip3 = 0x0C01A8C0u; /* 192.168.1.12 */
    for (int i = 0; i < PKT_FLOOD_THRESHOLD; i++) {
        tracker_record_packet(&t, ip3, 53, PROTO_UDP, 0, now);
    }
    assert(t.total_alerts == 4);

    tracker_free(&t);
    printf("All tracker unit tests passed (total_alerts=%llu).\n",
           (unsigned long long)t.total_alerts);
    return 0;
}
