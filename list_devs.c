#include <stdio.h>
#include <pcap.h>

int main(void) {
    pcap_if_t *alldevs = NULL;
    char errbuf[PCAP_ERRBUF_SIZE];

    if (pcap_findalldevs(&alldevs, errbuf) == -1) {
        fprintf(stderr, "Error in pcap_findalldevs: %s\n", errbuf);
        return 1;
    }

    int i = 0;
    for (pcap_if_t *d = alldevs; d != NULL; d = d->next) {
        printf("%d. %s\n", ++i, d->name);
        printf("   Description: %s\n", d->description ? d->description : "None");
    }

    if (i == 0) {
        printf("No interfaces found. Ensure the Npcap service is running.\n");
    }

    pcap_freealldevs(alldevs);
    return 0;
}