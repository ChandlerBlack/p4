#ifndef LAB_H
#define LAB_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

/* ------------------------------------------------------------------ */
/* Layer 1: pcap reader. Works on bytes already in memory, never I/O.  */
/* ------------------------------------------------------------------ */

#define PCAP_FILE_HDR_LEN 24u
#define PCAP_REC_HDR_LEN 16u

typedef enum
{
  PCAP_OK = 0,           /* a record was returned                      */
  PCAP_END,              /* no more records, the capture ended cleanly */
  PCAP_ERR_SHORT_HEADER, /* fewer than 24 bytes                        */
  PCAP_ERR_PCAPNG,       /* file is pcapng, not pcap                   */
  PCAP_ERR_MAGIC,        /* magic number wrong in both byte orders     */
  PCAP_ERR_VERSION,      /* major version is not 2                     */
  PCAP_ERR_LINKTYPE,     /* link type is not 1 (Ethernet)              */
  PCAP_ERR_SHORT_RECORD_HEADER, /* record header runs past the end     */
  PCAP_ERR_SHORT_RECORD_DATA,   /* record data runs past the end       */
  PCAP_ERR_CAPLEN        /* captured length > original length          */
} pcap_status;

typedef struct
{
  const uint8_t *buf; /* whole capture, not owned */
  size_t len;
  size_t pos;         /* offset of the next record header */
  bool big_endian;    /* byte order of the pcap headers */
  uint32_t snaplen;
} pcap_reader;

typedef struct
{
  uint32_t ts_sec;
  uint32_t ts_usec;
  uint32_t caplen;
  uint32_t origlen;
  const uint8_t *data; /* points into the capture, caplen bytes */
} pcap_record;

/** Validate the file header and prepare to read records. Returns PCAP_OK or an error. */
pcap_status pcap_open(pcap_reader *r, const uint8_t *buf, size_t len);

/** Return the next record. PCAP_OK, PCAP_END at a clean end, or an error. */
pcap_status pcap_next(pcap_reader *r, pcap_record *rec);

/** Human readable text for a status. Never NULL. */
const char *pcap_strerror(pcap_status st);

/* ------------------------------------------------------------------ */
/* Layer 2: header parsers. Pointer + length, no I/O, no allocation.   */
/* Each returns true only if the header fits in len and is legal.      */
/* ------------------------------------------------------------------ */

#define ETH_HDR_LEN 14u
#define ARP_LEN 28u
#define IPV4_MIN_HDR_LEN 20u
#define TCP_MIN_HDR_LEN 20u
#define UDP_HDR_LEN 8u

#define ETHERTYPE_IPV4 0x0800u
#define ETHERTYPE_ARP 0x0806u
#define IP_PROTO_TCP 6u
#define IP_PROTO_UDP 17u

#define TCP_FIN 0x01u
#define TCP_SYN 0x02u
#define TCP_RST 0x04u
#define TCP_PSH 0x08u
#define TCP_ACK 0x10u
#define TCP_URG 0x20u
#define TCP_ECE 0x40u
#define TCP_CWR 0x80u

typedef struct
{
  uint8_t dst[6];
  uint8_t src[6];
  uint16_t ethertype;
} eth_hdr;

typedef struct
{
  uint16_t op;
  uint8_t sha[6]; /* sender hardware address */
  uint8_t spa[4]; /* sender protocol address */
  uint8_t tha[6]; /* target hardware address */
  uint8_t tpa[4]; /* target protocol address */
} arp_pkt;

typedef struct
{
  size_t hdr_len;      /* IHL * 4 */
  uint16_t total_len;
  uint16_t id;
  bool more_fragments;
  uint16_t frag_offset; /* in 8 byte units */
  uint8_t ttl;
  uint8_t proto;
  uint16_t cksum;
  uint8_t src[4];
  uint8_t dst[4];
} ipv4_hdr;

typedef struct
{
  uint16_t src_port;
  uint16_t dst_port;
  uint32_t seq;
  uint32_t ack;
  size_t hdr_len;      /* data offset * 4 */
  uint8_t flags;
  uint16_t window;
  uint16_t cksum;
} tcp_hdr;

typedef struct
{
  uint16_t src_port;
  uint16_t dst_port;
  uint16_t length;
  uint16_t cksum;
} udp_hdr;

/** Needs 14 bytes. */
bool eth_parse(const uint8_t *buf, size_t len, eth_hdr *out);

/** Needs 28 bytes and Ethernet/IPv4 (htype 1, ptype 0x0800, hlen 6, plen 4). */
bool arp_parse(const uint8_t *buf, size_t len, arp_pkt *out);

/**
 * Checks version, IHL, and total length. A total length beyond len is
 * accepted only when snapped is true (the capture's snaplen cut the frame).
 */
bool ipv4_parse(const uint8_t *buf, size_t len, bool snapped, ipv4_hdr *out);

/** True if the IPv4 header checksum verifies. buf must hold hdr_len bytes. */
bool ipv4_header_cksum_ok(const uint8_t *buf, size_t hdr_len);

/** Needs 20 bytes, data offset >= 5, and the header inside len. */
bool tcp_parse(const uint8_t *buf, size_t len, tcp_hdr *out);

/**
 * Needs 8 bytes, a UDP length >= 8, and a UDP length <= ip_payload_len
 * (the IPv4 total length minus the IPv4 header length).
 */
bool udp_parse(const uint8_t *buf, size_t len, size_t ip_payload_len, udp_hdr *out);

/** Add len bytes to a running 16 bit one's complement sum. An odd last byte is padded with zero. */
uint32_t cksum_add(uint32_t sum, const uint8_t *buf, size_t len);

/** Fold carries into 16 bits and complement. */
uint16_t cksum_finish(uint32_t sum);

/** Internet checksum of buf. A buffer that includes a correct checksum gives 0. */
uint16_t inet_cksum(const uint8_t *buf, size_t len);

/** Checksum over the IPv4 pseudo header plus seg_len bytes of segment (0 means it verifies). */
uint16_t transport_cksum(const uint8_t src[4], const uint8_t dst[4], uint8_t proto,
                         size_t total_len, const uint8_t *seg, size_t seg_len);

#define MAC_STR_LEN 18u
#define IP_STR_LEN 16u
#define FLAGS_STR_LEN 16u

/** "aa:bb:cc:dd:ee:ff" into out (MAC_STR_LEN bytes). */
void fmt_mac(char *out, const uint8_t mac[6]);

/** "a.b.c.d" into out (IP_STR_LEN bytes). */
void fmt_ip(char *out, const uint8_t ip[4]);

/** TCP flags in F S R P U E W order then '.' for ACK, or "none". out holds FLAGS_STR_LEN bytes. */
void fmt_tcp_flags(char *out, uint8_t flags);

/* ------------------------------------------------------------------ */
/* Layer 3: decoding and reporting.                                    */
/* ------------------------------------------------------------------ */

#define DECODE_LINE_MAX 256u

typedef struct
{
  uint8_t proto;
  uint8_t a_ip[4];
  uint8_t b_ip[4];
  uint16_t a_port;
  uint16_t b_port;
  uint64_t packets;
  uint64_t bytes;
} flow;

typedef struct
{
  flow *items;
  size_t count;
  size_t cap;
} flow_table;

/** Result of decoding one frame besides its text. */
typedef struct
{
  bool is_flow; /* the frame got a TCP or UDP line */
  uint8_t proto;
  uint8_t src_ip[4];
  uint8_t dst_ip[4];
  uint16_t src_port;
  uint16_t dst_port;
} frame_info;

/**
 * Decode one frame down the stack. Writes the description (no frame number,
 * no newline) into line, which holds DECODE_LINE_MAX bytes. caplen is the
 * bytes in frame, origlen the length on the wire.
 */
void decode_frame(const uint8_t *frame, size_t caplen, size_t origlen,
                  char *line, frame_info *info);

void flow_table_init(flow_table *t);
void flow_table_free(flow_table *t);

/** Count a frame in its flow, creating the flow if new. False only when out of memory. */
bool flow_table_add(flow_table *t, const frame_info *info, size_t origlen);

/** "TCP a:p <> b:q packets=n bytes=n" into out (DECODE_LINE_MAX bytes). */
void flow_format(const flow *f, char *out);

/**
 * Run a whole capture held in memory and write the report to out.
 * Returns 0 on success, 2 if the capture is not well formed (a message goes
 * to err, frames before the problem are still printed, and no summary is written).
 */
int report_run(const uint8_t *buf, size_t len, bool summary_only, FILE *out, FILE *err);

#endif // LAB_H
