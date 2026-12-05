#include "lab.h"
#include <inttypes.h>
#include <stdlib.h>
#include <string.h>

/* ---------------- byte helpers (network order, one byte at a time) ---------------- */

static uint16_t be16(const uint8_t *p)
{
  return (uint16_t)((p[0] << 8) | p[1]);
}

static uint32_t be32(const uint8_t *p)
{
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static uint32_t le32(const uint8_t *p)
{
  return ((uint32_t)p[3] << 24) | ((uint32_t)p[2] << 16) | ((uint32_t)p[1] << 8) | (uint32_t)p[0];
}

static uint16_t le16(const uint8_t *p)
{
  return (uint16_t)((p[1] << 8) | p[0]);
}

/* ---------------- Layer 1: pcap reader ---------------- */

static uint32_t rd32(const pcap_reader *r, const uint8_t *p)
{
  return r->big_endian ? be32(p) : le32(p);
}

pcap_status pcap_open(pcap_reader *r, const uint8_t *buf, size_t len)
{
  static const uint8_t pcapng_magic[4] = {0x0a, 0x0d, 0x0d, 0x0a};
  r->buf = buf;
  r->len = len;
  r->pos = 0;
  r->big_endian = false;
  r->snaplen = 0;

  if (len >= 4 && memcmp(buf, pcapng_magic, 4) == 0)
  {
    return PCAP_ERR_PCAPNG;
  }
  if (len < PCAP_FILE_HDR_LEN)
  {
    return PCAP_ERR_SHORT_HEADER;
  }
  if (le32(buf) == 0xa1b2c3d4u)
  {
    r->big_endian = false;
  }
  else if (be32(buf) == 0xa1b2c3d4u)
  {
    r->big_endian = true;
  }
  else
  {
    return PCAP_ERR_MAGIC;
  }
  uint16_t major = r->big_endian ? be16(buf + 4) : le16(buf + 4);
  if (major != 2)
  {
    return PCAP_ERR_VERSION;
  }
  r->snaplen = rd32(r, buf + 16);
  if (rd32(r, buf + 20) != 1)
  {
    return PCAP_ERR_LINKTYPE;
  }
  r->pos = PCAP_FILE_HDR_LEN;
  return PCAP_OK;
}

pcap_status pcap_next(pcap_reader *r, pcap_record *rec)
{
  if (r->pos == r->len)
  {
    return PCAP_END;
  }
  if (r->len - r->pos < PCAP_REC_HDR_LEN)
  {
    return PCAP_ERR_SHORT_RECORD_HEADER;
  }
  const uint8_t *h = r->buf + r->pos;
  uint32_t caplen = rd32(r, h + 8);
  uint32_t origlen = rd32(r, h + 12);
  if (caplen > r->len - r->pos - PCAP_REC_HDR_LEN)
  {
    return PCAP_ERR_SHORT_RECORD_DATA;
  }
  if (caplen > origlen)
  {
    return PCAP_ERR_CAPLEN;
  }
  rec->ts_sec = rd32(r, h);
  rec->ts_usec = rd32(r, h + 4);
  rec->caplen = caplen;
  rec->origlen = origlen;
  rec->data = h + PCAP_REC_HDR_LEN;
  r->pos += PCAP_REC_HDR_LEN + caplen;
  return PCAP_OK;
}

const char *pcap_strerror(pcap_status st)
{
  switch (st)
  {
  case PCAP_OK:
    return "no error";
  case PCAP_END:
    return "end of capture";
  case PCAP_ERR_SHORT_HEADER:
    return "file is shorter than the 24 byte pcap header";
  case PCAP_ERR_PCAPNG:
    return "file is pcapng, not pcap (save as Wireshark/tcpdump/... - pcap)";
  case PCAP_ERR_MAGIC:
    return "not a pcap file (bad magic number)";
  case PCAP_ERR_VERSION:
    return "unsupported pcap major version";
  case PCAP_ERR_LINKTYPE:
    return "link type is not Ethernet";
  case PCAP_ERR_SHORT_RECORD_HEADER:
    return "record header runs past the end of the file";
  case PCAP_ERR_SHORT_RECORD_DATA:
    return "record data runs past the end of the file";
  case PCAP_ERR_CAPLEN:
  default:
    return "record captured length is larger than its original length";
  }
}

/* ---------------- Layer 2: header parsers ---------------- */

bool eth_parse(const uint8_t *buf, size_t len, eth_hdr *out)
{
  if (len < ETH_HDR_LEN)
  {
    return false;
  }
  memcpy(out->dst, buf, 6);
  memcpy(out->src, buf + 6, 6);
  out->ethertype = be16(buf + 12);
  return true;
}

bool arp_parse(const uint8_t *buf, size_t len, arp_pkt *out)
{
  if (len < ARP_LEN)
  {
    return false;
  }
  if (be16(buf) != 1 || be16(buf + 2) != ETHERTYPE_IPV4 || buf[4] != 6 || buf[5] != 4)
  {
    return false;
  }
  out->op = be16(buf + 6);
  memcpy(out->sha, buf + 8, 6);
  memcpy(out->spa, buf + 14, 4);
  memcpy(out->tha, buf + 18, 6);
  memcpy(out->tpa, buf + 24, 4);
  return true;
}

bool ipv4_parse(const uint8_t *buf, size_t len, bool snapped, ipv4_hdr *out)
{
  if (len < IPV4_MIN_HDR_LEN)
  {
    return false;
  }
  if ((buf[0] >> 4) != 4)
  {
    return false;
  }
  unsigned ihl = buf[0] & 0x0fu;
  if (ihl < 5)
  {
    return false;
  }
  size_t hdr_len = (size_t)ihl * 4;
  if (hdr_len > len)
  {
    return false;
  }
  uint16_t total = be16(buf + 2);
  if (total < hdr_len)
  {
    return false;
  }
  if (total > len && !snapped)
  {
    return false;
  }
  uint16_t ff = be16(buf + 6);
  out->hdr_len = hdr_len;
  out->total_len = total;
  out->id = be16(buf + 4);
  out->more_fragments = (ff & 0x2000u) != 0;
  out->frag_offset = ff & 0x1fffu;
  out->ttl = buf[8];
  out->proto = buf[9];
  out->cksum = be16(buf + 10);
  memcpy(out->src, buf + 12, 4);
  memcpy(out->dst, buf + 16, 4);
  return true;
}

bool ipv4_header_cksum_ok(const uint8_t *buf, size_t hdr_len)
{
  return inet_cksum(buf, hdr_len) == 0;
}

bool tcp_parse(const uint8_t *buf, size_t len, tcp_hdr *out)
{
  if (len < TCP_MIN_HDR_LEN)
  {
    return false;
  }
  unsigned off = (unsigned)(buf[12] >> 4);
  if (off < 5)
  {
    return false;
  }
  size_t hdr_len = (size_t)off * 4;
  if (hdr_len > len)
  {
    return false;
  }
  out->src_port = be16(buf);
  out->dst_port = be16(buf + 2);
  out->seq = be32(buf + 4);
  out->ack = be32(buf + 8);
  out->hdr_len = hdr_len;
  out->flags = buf[13];
  out->window = be16(buf + 14);
  out->cksum = be16(buf + 16);
  return true;
}

bool udp_parse(const uint8_t *buf, size_t len, size_t ip_payload_len, udp_hdr *out)
{
  if (len < UDP_HDR_LEN)
  {
    return false;
  }
  uint16_t length = be16(buf + 4);
  if (length < UDP_HDR_LEN || length > ip_payload_len)
  {
    return false;
  }
  out->src_port = be16(buf);
  out->dst_port = be16(buf + 2);
  out->length = length;
  out->cksum = be16(buf + 6);
  return true;
}

uint32_t cksum_add(uint32_t sum, const uint8_t *buf, size_t len)
{
  size_t i = 0;
  for (; i + 1 < len; i += 2)
  {
    sum += be16(buf + i);
  }
  if (i < len)
  {
    sum += (uint32_t)buf[i] << 8;
  }
  return sum;
}

uint16_t cksum_finish(uint32_t sum)
{
  while (sum >> 16)
  {
    sum = (sum & 0xffffu) + (sum >> 16);
  }
  return (uint16_t)~sum;
}

uint16_t inet_cksum(const uint8_t *buf, size_t len)
{
  return cksum_finish(cksum_add(0, buf, len));
}

uint16_t transport_cksum(const uint8_t src[4], const uint8_t dst[4], uint8_t proto,
                         size_t total_len, const uint8_t *seg, size_t seg_len)
{
  uint8_t ph[12];
  memcpy(ph, src, 4);
  memcpy(ph + 4, dst, 4);
  ph[8] = 0;
  ph[9] = proto;
  ph[10] = (uint8_t)(total_len >> 8);
  ph[11] = (uint8_t)(total_len & 0xffu);
  return cksum_finish(cksum_add(cksum_add(0, ph, sizeof ph), seg, seg_len));
}

void fmt_mac(char *out, const uint8_t mac[6])
{
  snprintf(out, MAC_STR_LEN, "%02x:%02x:%02x:%02x:%02x:%02x", mac[0], mac[1], mac[2], mac[3],
           mac[4], mac[5]);
}

void fmt_ip(char *out, const uint8_t ip[4])
{
  snprintf(out, IP_STR_LEN, "%u.%u.%u.%u", ip[0], ip[1], ip[2], ip[3]);
}

void fmt_tcp_flags(char *out, uint8_t flags)
{
  static const struct
  {
    uint8_t bit;
    char letter;
  } order[] = {{TCP_FIN, 'F'}, {TCP_SYN, 'S'}, {TCP_RST, 'R'}, {TCP_PSH, 'P'},
               {TCP_URG, 'U'}, {TCP_ECE, 'E'}, {TCP_CWR, 'W'}};
  size_t n = 0;
  for (size_t i = 0; i < sizeof order / sizeof order[0]; i++)
  {
    if (flags & order[i].bit)
    {
      out[n++] = order[i].letter;
    }
  }
  if (flags & TCP_ACK)
  {
    out[n++] = '.';
  }
  if (n == 0)
  {
    strcpy(out, "none");
    return;
  }
  out[n] = '\0';
}

/* ---------------- Layer 3: decoding and reporting ---------------- */

static void decode_transport(const uint8_t *ip, size_t cap_len, const ipv4_hdr *h, char *line,
                             frame_info *info)
{
  /* cap_len: IPv4 bytes captured and inside the total length (padding removed) */
  char s[IP_STR_LEN], d[IP_STR_LEN];
  fmt_ip(s, h->src);
  fmt_ip(d, h->dst);
  const uint8_t *seg = ip + h->hdr_len;
  size_t seg_cap = cap_len - h->hdr_len;
  size_t seg_total = (size_t)h->total_len - h->hdr_len;
  bool whole = seg_cap == seg_total;

  if (h->proto == IP_PROTO_TCP)
  {
    tcp_hdr t;
    if (!tcp_parse(seg, seg_cap, &t))
    {
      strcpy(line, "malformed TCP");
      return;
    }
    char fl[FLAGS_STR_LEN];
    fmt_tcp_flags(fl, t.flags);
    const char *ck = "partial";
    if (whole)
    {
      ck = transport_cksum(h->src, h->dst, h->proto, seg_total, seg, seg_cap) == 0 ? "ok" : "bad";
    }
    snprintf(line, DECODE_LINE_MAX,
             "TCP %s:%u > %s:%u [%s] seq=%" PRIu32 " ack=%" PRIu32 " win=%u len=%zu cksum=%s", s,
             t.src_port, d, t.dst_port, fl, t.seq, t.ack, t.window, seg_total - t.hdr_len, ck);
    info->src_port = t.src_port;
    info->dst_port = t.dst_port;
  }
  else
  {
    udp_hdr u;
    if (!udp_parse(seg, seg_cap, seg_total, &u))
    {
      strcpy(line, "malformed UDP");
      return;
    }
    const char *ck = "partial";
    if (u.cksum == 0)
    {
      ck = "none";
    }
    else if (seg_cap >= u.length)
    {
      ck = transport_cksum(h->src, h->dst, h->proto, u.length, seg, u.length) == 0 ? "ok" : "bad";
    }
    snprintf(line, DECODE_LINE_MAX, "UDP %s:%u > %s:%u len=%u cksum=%s", s, u.src_port, d,
             u.dst_port, (unsigned)(u.length - UDP_HDR_LEN), ck);
    info->src_port = u.src_port;
    info->dst_port = u.dst_port;
  }
  info->is_flow = true;
  info->proto = h->proto;
  memcpy(info->src_ip, h->src, 4);
  memcpy(info->dst_ip, h->dst, 4);
}

static void decode_ipv4(const uint8_t *ip, size_t len, bool snapped, char *line, frame_info *info)
{
  ipv4_hdr h;
  if (!ipv4_parse(ip, len, snapped, &h))
  {
    strcpy(line, "malformed IPv4");
    return;
  }
  char s[IP_STR_LEN], d[IP_STR_LEN];
  fmt_ip(s, h.src);
  fmt_ip(d, h.dst);
  if (!ipv4_header_cksum_ok(ip, h.hdr_len))
  {
    snprintf(line, DECODE_LINE_MAX, "IPv4 %s > %s proto=%u bad-header-cksum", s, d, h.proto);
    return;
  }
  if (h.more_fragments || h.frag_offset != 0)
  {
    snprintf(line, DECODE_LINE_MAX, "IPv4 %s > %s proto=%u fragment", s, d, h.proto);
    return;
  }
  if (h.proto != IP_PROTO_TCP && h.proto != IP_PROTO_UDP)
  {
    snprintf(line, DECODE_LINE_MAX, "IPv4 %s > %s proto=%u", s, d, h.proto);
    return;
  }
  size_t cap_len = len < h.total_len ? len : h.total_len;
  decode_transport(ip, cap_len, &h, line, info);
}

void decode_frame(const uint8_t *frame, size_t caplen, size_t origlen, char *line,
                  frame_info *info)
{
  memset(info, 0, sizeof *info);
  eth_hdr e;
  if (!eth_parse(frame, caplen, &e))
  {
    strcpy(line, "malformed Ethernet");
    return;
  }
  const uint8_t *payload = frame + ETH_HDR_LEN;
  size_t plen = caplen - ETH_HDR_LEN;
  if (e.ethertype == ETHERTYPE_ARP)
  {
    arp_pkt a;
    if (!arp_parse(payload, plen, &a))
    {
      strcpy(line, "malformed ARP");
      return;
    }
    char s[IP_STR_LEN], t[IP_STR_LEN], m[MAC_STR_LEN];
    fmt_ip(s, a.spa);
    fmt_ip(t, a.tpa);
    fmt_mac(m, a.sha);
    if (a.op == 1)
    {
      snprintf(line, DECODE_LINE_MAX, "ARP request who-has %s tell %s", t, s);
    }
    else if (a.op == 2)
    {
      snprintf(line, DECODE_LINE_MAX, "ARP reply %s is-at %s", s, m);
    }
    else
    {
      snprintf(line, DECODE_LINE_MAX, "ARP op=%u", a.op);
    }
  }
  else if (e.ethertype == ETHERTYPE_IPV4)
  {
    decode_ipv4(payload, plen, caplen < origlen, line, info);
  }
  else
  {
    snprintf(line, DECODE_LINE_MAX, "Ethernet type=0x%04x", e.ethertype);
  }
}

void flow_table_init(flow_table *t)
{
  t->items = NULL;
  t->count = 0;
  t->cap = 0;
}

void flow_table_free(flow_table *t)
{
  free(t->items);
  flow_table_init(t);
}

static bool same_ep(const uint8_t *ip1, uint16_t p1, const uint8_t *ip2, uint16_t p2)
{
  return p1 == p2 && memcmp(ip1, ip2, 4) == 0;
}

bool flow_table_add(flow_table *t, const frame_info *info, size_t origlen)
{
  flow *f = NULL;
  for (size_t i = 0; i < t->count; i++)
  {
    flow *c = &t->items[i];
    if (c->proto != info->proto)
    {
      continue;
    }
    if ((same_ep(c->a_ip, c->a_port, info->src_ip, info->src_port) &&
         same_ep(c->b_ip, c->b_port, info->dst_ip, info->dst_port)) ||
        (same_ep(c->a_ip, c->a_port, info->dst_ip, info->dst_port) &&
         same_ep(c->b_ip, c->b_port, info->src_ip, info->src_port)))
    {
      f = c;
      break;
    }
  }
  if (f == NULL)
  {
    if (t->count == t->cap)
    {
      size_t ncap = t->cap ? t->cap * 2 : 8;
      flow *n = realloc(t->items, ncap * sizeof *n);
      if (n == NULL) // GCOVR_EXCL_START
      {
        return false;
      } // GCOVR_EXCL_STOP
      t->items = n;
      t->cap = ncap;
    }
    f = &t->items[t->count++];
    f->proto = info->proto;
    memcpy(f->a_ip, info->src_ip, 4);
    memcpy(f->b_ip, info->dst_ip, 4);
    f->a_port = info->src_port;
    f->b_port = info->dst_port;
    f->packets = 0;
    f->bytes = 0;
  }
  f->packets++;
  f->bytes += origlen;
  return true;
}

void flow_format(const flow *f, char *out)
{
  char a[IP_STR_LEN], b[IP_STR_LEN];
  fmt_ip(a, f->a_ip);
  fmt_ip(b, f->b_ip);
  snprintf(out, DECODE_LINE_MAX, "%s %s:%u <> %s:%u packets=%" PRIu64 " bytes=%" PRIu64,
           f->proto == IP_PROTO_TCP ? "TCP" : "UDP", a, f->a_port, b, f->b_port, f->packets,
           f->bytes);
}

int report_run(const uint8_t *buf, size_t len, bool summary_only, FILE *out, FILE *err)
{
  pcap_reader r;
  pcap_status st = pcap_open(&r, buf, len);
  if (st != PCAP_OK)
  {
    fprintf(err, "myapp: %s\n", pcap_strerror(st));
    return 2;
  }
  flow_table table;
  flow_table_init(&table);
  pcap_record rec;
  unsigned long n = 0;
  int rc = 0;
  int64_t base = 0;
  char line[DECODE_LINE_MAX];
  frame_info info;

  for (;;)
  {
    st = pcap_next(&r, &rec);
    if (st == PCAP_END)
    {
      break;
    }
    n++;
    if (st != PCAP_OK)
    {
      fprintf(err, "myapp: frame %lu: %s\n", n, pcap_strerror(st));
      rc = 2;
      break;
    }
    int64_t us = (int64_t)rec.ts_sec * 1000000 + (int64_t)rec.ts_usec;
    if (n == 1)
    {
      base = us;
    }
    int64_t d = us - base;
    decode_frame(rec.data, rec.caplen, rec.origlen, line, &info);
    if (info.is_flow && !flow_table_add(&table, &info, rec.origlen)) // GCOVR_EXCL_START
    {
      fprintf(err, "myapp: out of memory\n");
      rc = 2;
      break;
    } // GCOVR_EXCL_STOP
    if (!summary_only)
    {
      fprintf(out, "%lu %s%" PRId64 ".%06" PRId64 " %s\n", n, d < 0 ? "-" : "",
              (d < 0 ? -d : d) / 1000000, (d < 0 ? -d : d) % 1000000, line);
    }
  }

  if (rc == 0)
  {
    if (!summary_only)
    {
      fputc('\n', out);
    }
    for (size_t i = 0; i < table.count; i++)
    {
      flow_format(&table.items[i], line);
      fprintf(out, "%s\n", line);
    }
  }
  flow_table_free(&table);
  return rc;
}
