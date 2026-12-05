#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include "harness/unity.h"
#include "../src/lab.h"

void setUp(void) {}
void tearDown(void) {}

/* ---------------- helpers that build bytes ---------------- */

static const uint8_t SRC_IP[4] = {10, 0, 0, 1};
static const uint8_t DST_IP[4] = {10, 0, 0, 2};

static void put16(uint8_t *p, unsigned v)
{
  p[0] = (uint8_t)(v >> 8);
  p[1] = (uint8_t)v;
}

static void put32(uint8_t *p, uint32_t v)
{
  put16(p, v >> 16);
  put16(p + 2, v & 0xffffu);
}

static void put32pcap(uint8_t *p, uint32_t v, bool be)
{
  for (int i = 0; i < 4; i++)
  {
    p[be ? 3 - i : i] = (uint8_t)(v >> (8 * i));
  }
}

/* pcap file header, 24 bytes */
static size_t pcap_hdr(uint8_t *b, bool be, unsigned major, unsigned link)
{
  memset(b, 0, 24);
  put32pcap(b, 0xa1b2c3d4u, be);
  b[be ? 5 : 4] = (uint8_t)major;
  b[be ? 7 : 6] = 4;
  put32pcap(b + 16, 65535, be);
  put32pcap(b + 20, link, be);
  return 24;
}

/* append a record, returns the new length */
static size_t pcap_rec(uint8_t *b, size_t pos, bool be, uint32_t sec, uint32_t usec,
                       const uint8_t *data, uint32_t caplen, uint32_t origlen)
{
  put32pcap(b + pos, sec, be);
  put32pcap(b + pos + 4, usec, be);
  put32pcap(b + pos + 8, caplen, be);
  put32pcap(b + pos + 12, origlen, be);
  memcpy(b + pos + 16, data, caplen);
  return pos + 16 + caplen;
}

static void fix_ip_cksum(uint8_t *ip)
{
  size_t hl = (size_t)(ip[0] & 0xf) * 4;
  ip[10] = ip[11] = 0;
  put16(ip + 10, inet_cksum(ip, hl));
}

/*
 * Build an Ethernet + IPv4 + TCP/UDP frame with valid checksums.
 * ihl: IPv4 header words, l4: transport header bytes, payload bytes, pad bytes of
 * Ethernet padding after the datagram. Returns the frame length.
 */
static size_t build(uint8_t *f, uint8_t proto, size_t ihl, size_t l4, size_t payload, size_t pad)
{
  size_t total = ihl * 4 + l4 + payload;
  memset(f, 0, 14 + total + pad);
  memset(f, 0xaa, 6);
  memset(f + 6, 0xbb, 6);
  put16(f + 12, 0x0800);
  uint8_t *ip = f + 14;
  ip[0] = (uint8_t)(0x40 | ihl);
  put16(ip + 2, (unsigned)total);
  ip[8] = 64;
  ip[9] = proto;
  memcpy(ip + 12, SRC_IP, 4);
  memcpy(ip + 16, DST_IP, 4);
  for (size_t i = 20; i < ihl * 4; i++)
  {
    ip[i] = 1; /* NOP options */
  }
  uint8_t *seg = ip + ihl * 4;
  put16(seg, 1234);
  put16(seg + 2, 80);
  for (size_t i = 0; i < payload; i++)
  {
    seg[l4 + i] = (uint8_t)(i * 7 + 1);
  }
  size_t cko;
  if (proto == 6)
  {
    put32(seg + 4, 3127851020u);
    put32(seg + 8, 55);
    seg[12] = (uint8_t)((l4 / 4) << 4);
    seg[13] = TCP_PSH | TCP_ACK;
    put16(seg + 14, 502);
    cko = 16;
  }
  else
  {
    put16(seg + 4, (unsigned)(l4 + payload));
    cko = 6;
  }
  put16(seg + cko, transport_cksum(SRC_IP, DST_IP, proto, l4 + payload, seg, l4 + payload));
  fix_ip_cksum(ip);
  return 14 + total + pad;
}

static char linebuf[DECODE_LINE_MAX];
static char *dec_snap(const uint8_t *f, size_t cap, size_t orig)
{
  frame_info info;
  decode_frame(f, cap, orig, linebuf, &info);
  return linebuf;
}
static char *dec(const uint8_t *f, size_t len)
{
  return dec_snap(f, len, len);
}

static uint8_t F[2048];

/* ---------------- pcap reader ---------------- */

static void test_pcap_both_byte_orders(void)
{
  for (int be = 0; be < 2; be++)
  {
    uint8_t b[128];
    uint8_t data[4] = {1, 2, 3, 4};
    size_t n = pcap_hdr(b, be, 2, 1);
    n = pcap_rec(b, n, be, 0x01020304, 0x00050607, data, 4, 60);
    pcap_reader r;
    pcap_record rec;
    TEST_ASSERT_EQUAL(PCAP_OK, pcap_open(&r, b, n));
    TEST_ASSERT_EQUAL(be, r.big_endian);
    TEST_ASSERT_EQUAL_UINT32(65535, r.snaplen);
    TEST_ASSERT_EQUAL(PCAP_OK, pcap_next(&r, &rec));
    TEST_ASSERT_EQUAL_UINT32(0x01020304, rec.ts_sec);
    TEST_ASSERT_EQUAL_UINT32(0x00050607, rec.ts_usec);
    TEST_ASSERT_EQUAL_UINT32(4, rec.caplen);
    TEST_ASSERT_EQUAL_UINT32(60, rec.origlen);
    TEST_ASSERT_EQUAL_MEMORY(data, rec.data, 4);
    TEST_ASSERT_EQUAL(PCAP_END, pcap_next(&r, &rec));
  }
}

static void test_pcap_file_header_errors(void)
{
  uint8_t b[64];
  pcap_reader r;
  pcap_hdr(b, false, 2, 1);
  TEST_ASSERT_EQUAL(PCAP_ERR_SHORT_HEADER, pcap_open(&r, b, 0));
  TEST_ASSERT_EQUAL(PCAP_ERR_SHORT_HEADER, pcap_open(&r, b, 3));
  TEST_ASSERT_EQUAL(PCAP_ERR_SHORT_HEADER, pcap_open(&r, b, 7));
  TEST_ASSERT_EQUAL(PCAP_ERR_SHORT_HEADER, pcap_open(&r, b, 23));
  TEST_ASSERT_EQUAL(PCAP_OK, pcap_open(&r, b, 24));

  uint8_t ng[32] = {0x0a, 0x0d, 0x0d, 0x0a};
  TEST_ASSERT_EQUAL(PCAP_ERR_PCAPNG, pcap_open(&r, ng, 32));
  TEST_ASSERT_EQUAL(PCAP_ERR_PCAPNG, pcap_open(&r, ng, 4));

  uint8_t junk[32] = {1, 2, 3, 4};
  TEST_ASSERT_EQUAL(PCAP_ERR_MAGIC, pcap_open(&r, junk, 32));

  pcap_hdr(b, false, 3, 1);
  TEST_ASSERT_EQUAL(PCAP_ERR_VERSION, pcap_open(&r, b, 24));
  pcap_hdr(b, true, 3, 1);
  TEST_ASSERT_EQUAL(PCAP_ERR_VERSION, pcap_open(&r, b, 24));
  pcap_hdr(b, false, 2, 101);
  TEST_ASSERT_EQUAL(PCAP_ERR_LINKTYPE, pcap_open(&r, b, 24));
}

static void test_pcap_record_errors(void)
{
  uint8_t b[128];
  uint8_t data[8] = {0};
  pcap_reader r;
  pcap_record rec;
  size_t n = pcap_hdr(b, false, 2, 1);
  size_t full = pcap_rec(b, n, false, 1, 2, data, 8, 8);

  /* cut inside the record header */
  TEST_ASSERT_EQUAL(PCAP_OK, pcap_open(&r, b, n + 5));
  TEST_ASSERT_EQUAL(PCAP_ERR_SHORT_RECORD_HEADER, pcap_next(&r, &rec));
  /* cut inside the record data */
  TEST_ASSERT_EQUAL(PCAP_OK, pcap_open(&r, b, full - 1));
  TEST_ASSERT_EQUAL(PCAP_ERR_SHORT_RECORD_DATA, pcap_next(&r, &rec));
  /* huge caplen must not overflow the bounds check */
  put32pcap(b + n + 8, 0xffffffffu, false);
  put32pcap(b + n + 12, 0xffffffffu, false);
  TEST_ASSERT_EQUAL(PCAP_OK, pcap_open(&r, b, full));
  TEST_ASSERT_EQUAL(PCAP_ERR_SHORT_RECORD_DATA, pcap_next(&r, &rec));
  /* caplen larger than origlen */
  put32pcap(b + n + 8, 8, false);
  put32pcap(b + n + 12, 7, false);
  TEST_ASSERT_EQUAL(PCAP_OK, pcap_open(&r, b, full));
  TEST_ASSERT_EQUAL(PCAP_ERR_CAPLEN, pcap_next(&r, &rec));
  /* header only: no records */
  TEST_ASSERT_EQUAL(PCAP_OK, pcap_open(&r, b, n));
  TEST_ASSERT_EQUAL(PCAP_END, pcap_next(&r, &rec));
}

static void test_pcap_strerror(void)
{
  for (int s = PCAP_OK; s <= PCAP_ERR_CAPLEN; s++)
  {
    TEST_ASSERT_NOT_NULL(pcap_strerror((pcap_status)s));
    TEST_ASSERT_TRUE(strlen(pcap_strerror((pcap_status)s)) > 0);
  }
  TEST_ASSERT_NOT_NULL(strstr(pcap_strerror(PCAP_ERR_PCAPNG), "pcapng"));
  TEST_ASSERT_NOT_NULL(pcap_strerror((pcap_status)99));
}

/* ---------------- checksum and formatting ---------------- */

static void test_checksum(void)
{
  /* RFC 1071 example: 00 01 f2 03 f4 f5 f6 f7 sums to 0xddf2 */
  const uint8_t ex[] = {0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7};
  TEST_ASSERT_EQUAL_HEX16(0x220d, inet_cksum(ex, sizeof ex));
  TEST_ASSERT_EQUAL_HEX16(0xffff, inet_cksum(ex, 0));
  /* odd length: last byte is the high byte of a padded word */
  const uint8_t odd[] = {0x12, 0x34, 0x56};
  TEST_ASSERT_EQUAL_HEX16((uint16_t)~(0x1234 + 0x5600), inet_cksum(odd, 3));
  /* sum that carries twice when folded */
  TEST_ASSERT_EQUAL_HEX16(0x0000, cksum_finish(0xffffffffu));
  TEST_ASSERT_EQUAL_HEX16(0xfffe, cksum_finish(0x00010000u));
  /* appending the checksum makes the whole thing verify */
  uint8_t with[10];
  memcpy(with, ex, 8);
  put16(with + 8, inet_cksum(ex, 8));
  TEST_ASSERT_EQUAL_HEX16(0, inet_cksum(with, 10));
  /* running sum is additive */
  TEST_ASSERT_EQUAL_UINT32(cksum_add(0, ex, 8), cksum_add(cksum_add(0, ex, 4), ex + 4, 4));
}

static void test_transport_cksum(void)
{
  size_t n = build(F, 17, 5, 8, 5, 0);
  TEST_ASSERT_EQUAL_HEX16(0, transport_cksum(SRC_IP, DST_IP, 17, 13, F + 34, 13));
  F[n - 1] ^= 1;
  TEST_ASSERT_NOT_EQUAL(0, transport_cksum(SRC_IP, DST_IP, 17, 13, F + 34, 13));
}

static void test_fmt(void)
{
  char m[MAC_STR_LEN], ip[IP_STR_LEN], fl[FLAGS_STR_LEN];
  const uint8_t mac[6] = {0x00, 0x22, 0x5f, 0x4d, 0xAB, 0xff};
  fmt_mac(m, mac);
  TEST_ASSERT_EQUAL_STRING("00:22:5f:4d:ab:ff", m);
  const uint8_t a[4] = {255, 255, 255, 255};
  fmt_ip(ip, a);
  TEST_ASSERT_EQUAL_STRING("255.255.255.255", ip);
  fmt_tcp_flags(fl, 0);
  TEST_ASSERT_EQUAL_STRING("none", fl);
  fmt_tcp_flags(fl, TCP_SYN);
  TEST_ASSERT_EQUAL_STRING("S", fl);
  fmt_tcp_flags(fl, TCP_SYN | TCP_ACK);
  TEST_ASSERT_EQUAL_STRING("S.", fl);
  fmt_tcp_flags(fl, TCP_ACK);
  TEST_ASSERT_EQUAL_STRING(".", fl);
  fmt_tcp_flags(fl, 0xff);
  TEST_ASSERT_EQUAL_STRING("FSRPUEW.", fl);
  fmt_tcp_flags(fl, TCP_FIN | TCP_PSH | TCP_ACK);
  TEST_ASSERT_EQUAL_STRING("FP.", fl);
}

/* ---------------- header parsers ---------------- */

static void test_eth_parse(void)
{
  uint8_t b[14] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 0x08, 0x06};
  eth_hdr e;
  TEST_ASSERT_FALSE(eth_parse(b, 13, &e));
  TEST_ASSERT_FALSE(eth_parse(b, 0, &e));
  TEST_ASSERT_TRUE(eth_parse(b, 14, &e));
  TEST_ASSERT_EQUAL_UINT8(1, e.dst[0]);
  TEST_ASSERT_EQUAL_UINT8(7, e.src[0]);
  TEST_ASSERT_EQUAL_HEX16(0x0806, e.ethertype);
}

static void arp_bytes(uint8_t *a)
{
  memset(a, 0, 28);
  put16(a, 1);
  put16(a + 2, 0x0800);
  a[4] = 6;
  a[5] = 4;
  put16(a + 6, 1);
  for (int i = 0; i < 6; i++)
  {
    a[8 + i] = (uint8_t)(0x10 + i);
    a[18 + i] = (uint8_t)(0x20 + i);
  }
  memcpy(a + 14, SRC_IP, 4);
  memcpy(a + 24, DST_IP, 4);
}

static void test_arp_parse(void)
{
  uint8_t a[28];
  arp_pkt p;
  arp_bytes(a);
  TEST_ASSERT_TRUE(arp_parse(a, 28, &p));
  TEST_ASSERT_EQUAL_UINT16(1, p.op);
  TEST_ASSERT_EQUAL_UINT8(0x10, p.sha[0]);
  TEST_ASSERT_EQUAL_UINT8(0x20, p.tha[0]);
  TEST_ASSERT_EQUAL_UINT8(10, p.spa[0]);
  TEST_ASSERT_EQUAL_UINT8(2, p.tpa[3]);
  TEST_ASSERT_FALSE(arp_parse(a, 27, &p));
  a[1] = 6;
  TEST_ASSERT_FALSE(arp_parse(a, 28, &p));
  arp_bytes(a);
  a[3] = 0x06;
  TEST_ASSERT_FALSE(arp_parse(a, 28, &p));
  arp_bytes(a);
  a[4] = 8;
  TEST_ASSERT_FALSE(arp_parse(a, 28, &p));
  arp_bytes(a);
  a[5] = 16;
  TEST_ASSERT_FALSE(arp_parse(a, 28, &p));
}

static void test_ipv4_parse(void)
{
  size_t n = build(F, 6, 5, 8, 4, 0);
  uint8_t *ip = F + 14;
  size_t len = n - 14;
  ipv4_hdr h;
  TEST_ASSERT_TRUE(ipv4_parse(ip, len, false, &h));
  TEST_ASSERT_EQUAL_UINT(20, h.hdr_len);
  TEST_ASSERT_EQUAL_UINT16(32, h.total_len);
  TEST_ASSERT_EQUAL_UINT8(6, h.proto);
  TEST_ASSERT_EQUAL_UINT8(64, h.ttl);
  TEST_ASSERT_FALSE(h.more_fragments);
  TEST_ASSERT_EQUAL_UINT16(0, h.frag_offset);
  TEST_ASSERT_EQUAL_UINT8(10, h.src[0]);
  TEST_ASSERT_EQUAL_UINT8(2, h.dst[3]);
  TEST_ASSERT_TRUE(ipv4_header_cksum_ok(ip, 20));

  TEST_ASSERT_FALSE(ipv4_parse(ip, 19, false, &h)); /* too short */
  TEST_ASSERT_FALSE(ipv4_parse(ip, len - 1, false, &h)); /* total longer than captured */
  TEST_ASSERT_TRUE(ipv4_parse(ip, len - 1, true, &h));   /* ... but snaplen cut it */

  ip[0] = 0x65; /* version 6 */
  TEST_ASSERT_FALSE(ipv4_parse(ip, len, false, &h));
  ip[0] = 0x44; /* IHL 4 */
  TEST_ASSERT_FALSE(ipv4_parse(ip, len, false, &h));
  ip[0] = 0x4f; /* IHL 15 = 60 bytes, beyond the 32 captured */
  TEST_ASSERT_FALSE(ipv4_parse(ip, len, false, &h));
  ip[0] = 0x45;
  put16(ip + 2, 19); /* total length below header */
  TEST_ASSERT_FALSE(ipv4_parse(ip, len, false, &h));

  put16(ip + 2, 32);
  put16(ip + 6, 0x2000 | 0x0123);
  TEST_ASSERT_TRUE(ipv4_parse(ip, len, false, &h));
  TEST_ASSERT_TRUE(h.more_fragments);
  TEST_ASSERT_EQUAL_UINT16(0x123, h.frag_offset);
  fix_ip_cksum(ip);
  TEST_ASSERT_TRUE(ipv4_header_cksum_ok(ip, 20));
  ip[8] ^= 1;
  TEST_ASSERT_FALSE(ipv4_header_cksum_ok(ip, 20));
}

static void test_tcp_parse(void)
{
  size_t n = build(F, 6, 5, 24, 3, 0);
  uint8_t *seg = F + 34;
  tcp_hdr t;
  TEST_ASSERT_TRUE(tcp_parse(seg, n - 34, &t));
  TEST_ASSERT_EQUAL_UINT16(1234, t.src_port);
  TEST_ASSERT_EQUAL_UINT16(80, t.dst_port);
  TEST_ASSERT_EQUAL_UINT32(3127851020u, t.seq);
  TEST_ASSERT_EQUAL_UINT32(55, t.ack);
  TEST_ASSERT_EQUAL_UINT(24, t.hdr_len);
  TEST_ASSERT_EQUAL_UINT8(TCP_PSH | TCP_ACK, t.flags);
  TEST_ASSERT_EQUAL_UINT16(502, t.window);
  TEST_ASSERT_FALSE(tcp_parse(seg, 19, &t));
  TEST_ASSERT_FALSE(tcp_parse(seg, 23, &t)); /* header runs past the bytes */
  seg[12] = 0x40;                            /* data offset 4 */
  TEST_ASSERT_FALSE(tcp_parse(seg, n - 34, &t));
}

static void test_udp_parse(void)
{
  uint8_t u[12] = {0x04, 0xd2, 0x00, 0x35, 0x00, 0x0c, 0xab, 0xcd};
  udp_hdr h;
  TEST_ASSERT_TRUE(udp_parse(u, 12, 12, &h));
  TEST_ASSERT_EQUAL_UINT16(1234, h.src_port);
  TEST_ASSERT_EQUAL_UINT16(53, h.dst_port);
  TEST_ASSERT_EQUAL_UINT16(12, h.length);
  TEST_ASSERT_EQUAL_HEX16(0xabcd, h.cksum);
  TEST_ASSERT_FALSE(udp_parse(u, 7, 12, &h));
  TEST_ASSERT_FALSE(udp_parse(u, 12, 11, &h)); /* length beyond IPv4 payload */
  put16(u + 4, 7);
  TEST_ASSERT_FALSE(udp_parse(u, 12, 12, &h)); /* length under 8 */
  put16(u + 4, 8);
  TEST_ASSERT_TRUE(udp_parse(u, 8, 8, &h));
}

/* ---------------- decode_frame ---------------- */

static void test_decode_ethernet(void)
{
  uint8_t f[20] = {0};
  TEST_ASSERT_EQUAL_STRING("malformed Ethernet", dec(f, 13));
  put16(f + 12, 0x86dd);
  TEST_ASSERT_EQUAL_STRING("Ethernet type=0x86dd", dec(f, 20));
  put16(f + 12, 0x0042);
  TEST_ASSERT_EQUAL_STRING("Ethernet type=0x0042", dec(f, 14));
}

static void test_decode_arp(void)
{
  uint8_t f[60] = {0};
  put16(f + 12, 0x0806);
  arp_bytes(f + 14);
  TEST_ASSERT_EQUAL_STRING("ARP request who-has 10.0.0.2 tell 10.0.0.1", dec(f, 42));
  put16(f + 14 + 6, 2);
  TEST_ASSERT_EQUAL_STRING("ARP reply 10.0.0.1 is-at 10:11:12:13:14:15", dec(f, 60));
  put16(f + 14 + 6, 9);
  TEST_ASSERT_EQUAL_STRING("ARP op=9", dec(f, 60));
  TEST_ASSERT_EQUAL_STRING("malformed ARP", dec(f, 41));
  f[14 + 4] = 8;
  TEST_ASSERT_EQUAL_STRING("malformed ARP", dec(f, 60));
}

static void test_decode_tcp(void)
{
  size_t n = build(F, 6, 5, 20, 57, 0);
  TEST_ASSERT_EQUAL_STRING("TCP 10.0.0.1:1234 > 10.0.0.2:80 [P.] seq=3127851020 ack=55 win=502 "
                           "len=57 cksum=ok",
                           dec(F, n));
  /* corrupt a payload byte */
  F[n - 1] ^= 0xff;
  TEST_ASSERT_NOT_NULL(strstr(dec(F, n), "len=57 cksum=bad"));
  F[n - 1] ^= 0xff;
  /* Ethernet padding is ignored: 0 byte payload padded to 60 */
  n = build(F, 6, 5, 20, 0, 6);
  TEST_ASSERT_EQUAL_UINT(60, n);
  TEST_ASSERT_NOT_NULL(strstr(dec(F, n), "len=0 cksum=ok"));
  /* no flags */
  F[14 + 20 + 13] = 0;
  TEST_ASSERT_NOT_NULL(strstr(dec(F, n), "[none]"));
}

static void test_decode_ip_options(void)
{
  size_t n = build(F, 6, 8, 20, 10, 0); /* 32 byte IPv4 header */
  TEST_ASSERT_NOT_NULL(strstr(dec(F, n), "TCP 10.0.0.1:1234 > 10.0.0.2:80 [P.]"));
  TEST_ASSERT_NOT_NULL(strstr(dec(F, n), "len=10 cksum=ok"));
  n = build(F, 17, 7, 8, 3, 0);
  TEST_ASSERT_EQUAL_STRING("UDP 10.0.0.1:1234 > 10.0.0.2:80 len=3 cksum=ok", dec(F, n));
}

static void test_decode_snaplen(void)
{
  size_t n = build(F, 6, 5, 20, 200, 0);
  /* cut to 96 bytes: headers are there, the segment is not */
  char *s = dec_snap(F, 96, n);
  TEST_ASSERT_NOT_NULL(strstr(s, "len=200 cksum=partial"));
  /* the same cut with no snaplen is a malformed IPv4 header */
  TEST_ASSERT_EQUAL_STRING("malformed IPv4", dec(F, 96));
  /* UDP cut short */
  n = build(F, 17, 5, 8, 200, 0);
  TEST_ASSERT_NOT_NULL(strstr(dec_snap(F, 96, n), "len=200 cksum=partial"));
  /* snaplen cuts inside the TCP header */
  n = build(F, 6, 5, 20, 200, 0);
  TEST_ASSERT_EQUAL_STRING("malformed TCP", dec_snap(F, 14 + 20 + 10, n));
  /* snaplen exactly at the end of the datagram is a whole segment */
  n = build(F, 6, 5, 20, 10, 0);
  TEST_ASSERT_NOT_NULL(strstr(dec_snap(F, n, n + 5), "cksum=ok"));
}

static void test_decode_udp(void)
{
  size_t n = build(F, 17, 5, 8, 31, 0);
  TEST_ASSERT_EQUAL_STRING("UDP 10.0.0.1:1234 > 10.0.0.2:80 len=31 cksum=ok", dec(F, n));
  F[n - 3] ^= 0x55;
  TEST_ASSERT_NOT_NULL(strstr(dec(F, n), "cksum=bad"));
  F[n - 3] ^= 0x55;
  put16(F + 14 + 20 + 6, 0);
  TEST_ASSERT_NOT_NULL(strstr(dec(F, n), "len=31 cksum=none"));
  /* padded frame: 8 + 0 payload, padded to 60 */
  n = build(F, 17, 5, 8, 0, 18);
  TEST_ASSERT_EQUAL_UINT(60, n);
  TEST_ASSERT_NOT_NULL(strstr(dec(F, n), "len=0 cksum=ok"));
}

static void test_decode_malformed_ipv4(void)
{
  size_t n = build(F, 6, 5, 20, 0, 6);
  TEST_ASSERT_EQUAL_STRING("malformed IPv4", dec(F, 14 + 19));
  F[14] = 0x65;
  TEST_ASSERT_EQUAL_STRING("malformed IPv4", dec(F, n));
  F[14] = 0x44;
  TEST_ASSERT_EQUAL_STRING("malformed IPv4", dec(F, n));
  F[14] = 0x4f;
  TEST_ASSERT_EQUAL_STRING("malformed IPv4", dec(F, n));
  F[14] = 0x45;
  put16(F + 16, 19);
  TEST_ASSERT_EQUAL_STRING("malformed IPv4", dec(F, n));
  put16(F + 16, 4000);
  TEST_ASSERT_EQUAL_STRING("malformed IPv4", dec(F, n));
}

static void test_decode_ipv4_other(void)
{
  size_t n = build(F, 6, 5, 20, 0, 6);
  uint8_t *ip = F + 14;
  /* bad header checksum is reported before anything else */
  ip[8] ^= 0x10;
  TEST_ASSERT_EQUAL_STRING("IPv4 10.0.0.1 > 10.0.0.2 proto=6 bad-header-cksum", dec(F, n));
  ip[8] ^= 0x10;
  /* fragments */
  put16(ip + 6, 0x2000);
  fix_ip_cksum(ip);
  TEST_ASSERT_EQUAL_STRING("IPv4 10.0.0.1 > 10.0.0.2 proto=6 fragment", dec(F, n));
  put16(ip + 6, 0x0010);
  fix_ip_cksum(ip);
  TEST_ASSERT_EQUAL_STRING("IPv4 10.0.0.1 > 10.0.0.2 proto=6 fragment", dec(F, n));
  put16(ip + 6, 0x4000); /* don't fragment is not a fragment */
  ip[9] = 1;
  fix_ip_cksum(ip);
  TEST_ASSERT_EQUAL_STRING("IPv4 10.0.0.1 > 10.0.0.2 proto=1", dec(F, n));
}

static void test_decode_malformed_tcp_udp(void)
{
  /* TCP: total length leaves fewer than 20 bytes */
  size_t n = build(F, 6, 5, 20, 0, 6);
  uint8_t *ip = F + 14;
  put16(ip + 2, 30);
  fix_ip_cksum(ip);
  TEST_ASSERT_EQUAL_STRING("malformed TCP", dec(F, n));
  put16(ip + 2, 40);
  ip[20 + 12] = 0x40; /* data offset 4 */
  fix_ip_cksum(ip);
  TEST_ASSERT_EQUAL_STRING("malformed TCP", dec(F, n));
  ip[20 + 12] = 0xf0; /* header of 60 bytes in a 20 byte segment */
  TEST_ASSERT_EQUAL_STRING("malformed TCP", dec(F, n));

  /* UDP: total length leaves fewer than 8 bytes */
  n = build(F, 17, 5, 8, 0, 18);
  put16(ip + 2, 26);
  fix_ip_cksum(ip);
  TEST_ASSERT_EQUAL_STRING("malformed UDP", dec(F, n));
  /* UDP length under 8 */
  put16(ip + 2, 28);
  put16(ip + 20 + 4, 7);
  fix_ip_cksum(ip);
  TEST_ASSERT_EQUAL_STRING("malformed UDP", dec(F, n));
  /* UDP length longer than the IPv4 payload */
  put16(ip + 20 + 4, 9);
  TEST_ASSERT_EQUAL_STRING("malformed UDP", dec(F, n));
}

/* ---------------- flows ---------------- */

static frame_info mk_info(uint8_t proto, const uint8_t *s, uint16_t sp, const uint8_t *d, uint16_t dp)
{
  frame_info i;
  memset(&i, 0, sizeof i);
  i.is_flow = true;
  i.proto = proto;
  memcpy(i.src_ip, s, 4);
  memcpy(i.dst_ip, d, 4);
  i.src_port = sp;
  i.dst_port = dp;
  return i;
}

static void test_flow_table(void)
{
  flow_table t;
  flow_table_init(&t);
  frame_info fwd = mk_info(6, SRC_IP, 1000, DST_IP, 80);
  frame_info rev = mk_info(6, DST_IP, 80, SRC_IP, 1000);
  TEST_ASSERT_TRUE(flow_table_add(&t, &fwd, 60));
  TEST_ASSERT_TRUE(flow_table_add(&t, &rev, 100));
  TEST_ASSERT_TRUE(flow_table_add(&t, &fwd, 40));
  TEST_ASSERT_EQUAL_UINT(1, t.count);
  TEST_ASSERT_EQUAL_UINT64(3, t.items[0].packets);
  TEST_ASSERT_EQUAL_UINT64(200, t.items[0].bytes);
  TEST_ASSERT_EQUAL_UINT16(1000, t.items[0].a_port);

  /* same endpoints over UDP, a different port, a different address: new flows */
  frame_info udp = mk_info(17, SRC_IP, 1000, DST_IP, 80);
  frame_info port = mk_info(6, SRC_IP, 1001, DST_IP, 80);
  frame_info addr = mk_info(6, SRC_IP, 1000, SRC_IP, 80);
  frame_info half = mk_info(6, DST_IP, 1000, DST_IP, 80);
  TEST_ASSERT_TRUE(flow_table_add(&t, &udp, 1));
  TEST_ASSERT_TRUE(flow_table_add(&t, &port, 1));
  TEST_ASSERT_TRUE(flow_table_add(&t, &addr, 1));
  TEST_ASSERT_TRUE(flow_table_add(&t, &half, 1));
  frame_info rport = mk_info(6, DST_IP, 81, SRC_IP, 1000); /* dst matches side A only */
  TEST_ASSERT_TRUE(flow_table_add(&t, &rport, 1));
  TEST_ASSERT_EQUAL_UINT(6, t.count);
  /* grow past the first allocation of 8 */
  for (uint16_t p = 0; p < 20; p++)
  {
    frame_info x = mk_info(17, SRC_IP, (uint16_t)(2000 + p), DST_IP, 53);
    TEST_ASSERT_TRUE(flow_table_add(&t, &x, 1));
  }
  TEST_ASSERT_EQUAL_UINT(26, t.count);

  char out[DECODE_LINE_MAX];
  flow_format(&t.items[0], out);
  TEST_ASSERT_EQUAL_STRING("TCP 10.0.0.1:1000 <> 10.0.0.2:80 packets=3 bytes=200", out);
  flow_format(&t.items[1], out);
  TEST_ASSERT_EQUAL_STRING("UDP 10.0.0.1:1000 <> 10.0.0.2:80 packets=1 bytes=1", out);
  flow_table_free(&t);
  TEST_ASSERT_NULL(t.items);
  TEST_ASSERT_EQUAL_UINT(0, t.count);
}

/* ---------------- whole report ---------------- */

static uint8_t CAP[8192];
static char OUT[8192];
static char ERR[1024];

static int run(size_t len, bool summary)
{
  FILE *o = tmpfile();
  FILE *e = tmpfile();
  TEST_ASSERT_NOT_NULL(o);
  TEST_ASSERT_NOT_NULL(e);
  int rc = report_run(CAP, len, summary, o, e);
  rewind(o);
  size_t n = fread(OUT, 1, sizeof OUT - 1, o);
  OUT[n] = '\0';
  rewind(e);
  n = fread(ERR, 1, sizeof ERR - 1, e);
  ERR[n] = '\0';
  fclose(o);
  fclose(e);
  return rc;
}

static size_t sample_capture(bool be)
{
  uint8_t arp[60] = {0};
  put16(arp + 12, 0x0806);
  arp_bytes(arp + 14);
  size_t pos = pcap_hdr(CAP, be, 2, 1);
  pos = pcap_rec(CAP, pos, be, 100, 999999, arp, 42, 42);
  size_t n = build(F, 6, 5, 20, 0, 6);
  pos = pcap_rec(CAP, pos, be, 101, 500000, F, (uint32_t)n, (uint32_t)n);
  /* reply, same flow reversed */
  memcpy(F + 14 + 12, DST_IP, 4);
  memcpy(F + 14 + 16, SRC_IP, 4);
  put16(F + 14 + 20, 80);
  put16(F + 14 + 22, 1234);
  fix_ip_cksum(F + 14);
  pos = pcap_rec(CAP, pos, be, 101, 500001, F, (uint32_t)n, (uint32_t)n);
  n = build(F, 17, 5, 8, 20, 0);
  pos = pcap_rec(CAP, pos, be, 102, 0, F, (uint32_t)n, (uint32_t)n);
  uint8_t v6[20] = {0};
  put16(v6 + 12, 0x86dd);
  pos = pcap_rec(CAP, pos, be, 102, 1, v6, 20, 20);
  return pos;
}

static void test_report_full(void)
{
  const char *expect =
      "1 0.000000 ARP request who-has 10.0.0.2 tell 10.0.0.1\n"
      "2 0.500001 TCP 10.0.0.1:1234 > 10.0.0.2:80 [P.] seq=3127851020 ack=55 win=502 len=0 "
      "cksum=ok\n"
      "3 0.500002 TCP 10.0.0.2:80 > 10.0.0.1:1234 [P.] seq=3127851020 ack=55 win=502 len=0 "
      "cksum=ok\n"
      "4 1.000001 UDP 10.0.0.1:1234 > 10.0.0.2:80 len=20 cksum=ok\n"
      "5 1.000002 Ethernet type=0x86dd\n"
      "\n"
      "TCP 10.0.0.1:1234 <> 10.0.0.2:80 packets=2 bytes=120\n"
      "UDP 10.0.0.1:1234 <> 10.0.0.2:80 packets=1 bytes=62\n";
  for (int be = 0; be < 2; be++)
  {
    size_t n = sample_capture(be);
    TEST_ASSERT_EQUAL(0, run(n, false));
    TEST_ASSERT_EQUAL_STRING(expect, OUT);
    TEST_ASSERT_EQUAL_STRING("", ERR);
  }
}

static void test_report_summary_only(void)
{
  size_t n = sample_capture(false);
  TEST_ASSERT_EQUAL(0, run(n, true));
  TEST_ASSERT_EQUAL_STRING("TCP 10.0.0.1:1234 <> 10.0.0.2:80 packets=2 bytes=120\n"
                           "UDP 10.0.0.1:1234 <> 10.0.0.2:80 packets=1 bytes=62\n",
                           OUT);
}

static void test_report_time_goes_backwards(void)
{
  uint8_t arp[42] = {0};
  put16(arp + 12, 0x0806);
  arp_bytes(arp + 14);
  size_t pos = pcap_hdr(CAP, false, 2, 1);
  pos = pcap_rec(CAP, pos, false, 10, 0, arp, 42, 42);
  pos = pcap_rec(CAP, pos, false, 9, 500000, arp, 42, 42);
  TEST_ASSERT_EQUAL(0, run(pos, false));
  TEST_ASSERT_NOT_NULL(strstr(OUT, "2 -0.500000 ARP"));
}

static void test_report_errors(void)
{
  size_t n = sample_capture(false);
  /* file cut inside the header: nothing printed */
  TEST_ASSERT_EQUAL(2, run(7, false));
  TEST_ASSERT_EQUAL_STRING("", OUT);
  TEST_ASSERT_NOT_NULL(strstr(ERR, "shorter"));
  /* cut inside the last record's data: frames 1-4 printed, no summary, message names frame 5 */
  TEST_ASSERT_EQUAL(2, run(n - 1, false));
  TEST_ASSERT_NOT_NULL(strstr(OUT, "4 1.000001 UDP"));
  TEST_ASSERT_NULL(strstr(OUT, "\n5 "));
  TEST_ASSERT_NULL(strstr(OUT, "packets="));
  TEST_ASSERT_NOT_NULL(strstr(ERR, "frame 5"));
  /* with -s the summary is skipped too */
  TEST_ASSERT_EQUAL(2, run(n - 1, true));
  TEST_ASSERT_EQUAL_STRING("", OUT);
  /* pcapng */
  CAP[0] = 0x0a;
  CAP[1] = 0x0d;
  CAP[2] = 0x0d;
  CAP[3] = 0x0a;
  TEST_ASSERT_EQUAL(2, run(n, false));
  TEST_ASSERT_NOT_NULL(strstr(ERR, "pcapng"));
}

int main(void) {
  UNITY_BEGIN();
  RUN_TEST(test_pcap_both_byte_orders);
  RUN_TEST(test_pcap_file_header_errors);
  RUN_TEST(test_pcap_record_errors);
  RUN_TEST(test_pcap_strerror);
  RUN_TEST(test_checksum);
  RUN_TEST(test_transport_cksum);
  RUN_TEST(test_fmt);
  RUN_TEST(test_eth_parse);
  RUN_TEST(test_arp_parse);
  RUN_TEST(test_ipv4_parse);
  RUN_TEST(test_tcp_parse);
  RUN_TEST(test_udp_parse);
  RUN_TEST(test_decode_ethernet);
  RUN_TEST(test_decode_arp);
  RUN_TEST(test_decode_tcp);
  RUN_TEST(test_decode_ip_options);
  RUN_TEST(test_decode_snaplen);
  RUN_TEST(test_decode_udp);
  RUN_TEST(test_decode_malformed_ipv4);
  RUN_TEST(test_decode_ipv4_other);
  RUN_TEST(test_decode_malformed_tcp_udp);
  RUN_TEST(test_flow_table);
  RUN_TEST(test_report_full);
  RUN_TEST(test_report_summary_only);
  RUN_TEST(test_report_time_goes_backwards);
  RUN_TEST(test_report_errors);
  return UNITY_END();
}
