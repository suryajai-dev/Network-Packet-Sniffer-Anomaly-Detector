#ifndef HEADERS_H
#define HEADERS_H

#include <stdint.h>

#define ETHERTYPE_IPV4 0x0800
#define PROTO_TCP      6
#define PROTO_UDP      17

#define TCP_FIN 0x01
#define TCP_SYN 0x02
#define TCP_RST 0x04
#define TCP_PSH 0x08
#define TCP_ACK 0x10

/* 14-byte Ethernet header */
typedef struct __attribute__((packed)) {
    uint8_t  dst_mac[6];
    uint8_t  src_mac[6];
    uint16_t ethertype;
} eth_header_t;

/* 20-byte minimum IPv4 header */
typedef struct __attribute__((packed)) {
    uint8_t  ver_ihl;       /* Version (4 bits) + Header length (4 bits) */
    uint8_t  tos;
    uint16_t total_len;
    uint16_t id;
    uint16_t flags_frag;
    uint8_t  ttl;
    uint8_t  proto;
    uint16_t checksum;
    uint32_t src_ip;        /* Network byte order */
    uint32_t dst_ip;        /* Network byte order */
} ipv4_header_t;

/* 20-byte minimum TCP header */
typedef struct __attribute__((packed)) {
    uint16_t src_port;
    uint16_t dst_port;
    uint32_t seq_num;
    uint32_t ack_num;
    uint8_t  data_offset;   /* Upper 4 bits = header length in 32-bit words */
    uint8_t  flags;
    uint16_t window;
    uint16_t checksum;
    uint16_t urgent_ptr;
} tcp_header_t;

/* 8-byte UDP header */
typedef struct __attribute__((packed)) {
    uint16_t src_port;
    uint16_t dst_port;
    uint16_t length;
    uint16_t checksum;
} udp_header_t;

#endif /* HEADERS_H */