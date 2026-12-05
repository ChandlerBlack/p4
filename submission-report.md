# Submission Report

- Submission generated at 12/05/2026 at 02:33:10

- Machine info: Linux runnervm5g69j 7.0.0-1020-azure #21-Ubuntu SMP PREEMPT Tue Oct 27 22:34:38 UTC 2026 x86_64 GNU/Linux

## Note to Students

Please read this report carefully before submission.
Ensure that all sections are complete and accurate.
Look for any errors in the build or test outputs.
If you find any issues, correct them before submitting.
Post any questions on the class discussion board for help.


---

## README

# P4 - Packet Capture and Analysis

- Name: Chandler Black
- Email: chandlerblack@u.boisestate.edu
- Class: CS425-001

## Known Bugs or Issues

- None known.
- A TCP segment with no flags prints `[none]` (the way tcpdump does). None of the provided
  captures contains one, so `malformed.txt` does not confirm this choice.

## Design

The code is in three layers, all declared in `src/lab.h`.

1. **pcap reader** (`pcap_open`, `pcap_next`, `pcap_strerror`). It works on a buffer that is
   already in memory and never touches a file, so a test can hand it any bytes. It reads
   every pcap header field one byte at a time with shifts, choosing little or big endian from
   the magic number. Each length is compared against the bytes that remain before it is used
   (`caplen > len - pos - 16`, so a huge value cannot overflow). It recognizes pcapng by its
   first four bytes and says so.
2. **Header parsers** (`eth_parse`, `arp_parse`, `ipv4_parse`, `ipv4_header_cksum_ok`,
   `tcp_parse`, `udp_parse`, the checksum functions, `fmt_mac`, `fmt_ip`, `fmt_tcp_flags`).
   Each takes a pointer and a length, reads nothing past the length, fills in a struct, and
   returns `false` if the header does not fit or is not legal. No I/O and no allocation.
   `ipv4_parse` takes a `snapped` flag so a total length beyond the captured bytes is
   accepted only when the snaplen cut the frame. `udp_parse` takes the IPv4 payload length
   to check the UDP length against.
3. **Decoding and reporting** (`decode_frame`, the flow table, `report_run`).
   `decode_frame` walks one frame Ethernet, ARP or IPv4, TCP or UDP, in the order the
   assignment lists, and writes its description. Before decoding the transport header it cuts
   the datagram to the IPv4 total length, which removes Ethernet padding. `report_run` writes
   the report to a `FILE *`, so tests point it at `tmpfile()`.

`main.c` reads the file into memory, parses options with `getopt`, and calls `report_run`.

Checksum status: `ok` or `bad` when the whole segment was captured, `partial` when the
snaplen cut it, and (UDP only) `none` for a zero checksum field.

## Testing

`make check` runs 26 Unity tests that build every frame from byte arrays: both pcap byte
orders, files cut in the file header, a record header and a record body, each malformed case
from Task 1, IPv4 options, Ethernet padding, a snaplen cut, an odd length checksum, a sum that
carries twice, and a flow seen in both directions. `make report` shows 100% line and branch
coverage of `src/lab.c`. The only exclusions are the `malloc` and `realloc` failure branches.
`make leak-test` is clean under AddressSanitizer.

## Wireshark

I checked `day-in-the-life.pcap` with `tshark` (the command line version of Wireshark, same
dissectors) using `-z conv,tcp -z conv,udp`, with TCP and UDP checksum validation turned on,
and with relative sequence numbers turned off.

| Flow | My packets | My bytes | Wireshark packets | Wireshark bytes |
|------|-----------|----------|-------------------|-----------------|
| UDP 0.0.0.0:68 <> 255.255.255.255:67 | 2 | 684 | 2 | 684 |
| UDP 68.85.2.1:67 <> 255.255.255.255:68 | 2 | 684 | 2 | 684 |
| UDP 68.85.2.101:51334 <> 68.87.71.226:53 | 2 | 164 | 2 | 164 |
| TCP 68.85.2.101:49152 <> 64.233.169.105:80 | 13 | 4403 | 13 | 4403 |
| UDP 68.85.2.101:41337 <> 64.233.169.105:33434 | 1 | 82 | 1 | 82 |

**Disagreements:** none. The numbers matched on the first run, so I have no parser bug to
report from this comparison. Wireshark flags exactly one frame with a bad checksum
(frame 15), the same frame my program prints as `cksum=bad`. The raw sequence numbers,
acknowledgment numbers, window values and payload lengths I print for frames 10 to 17 are
the same as `tcp.seq_raw`, `tcp.ack_raw`, `tcp.window_size_value` and `tcp.len`. Frame 24
shows ICMP type 11 code 0 (time exceeded) in Wireshark.

**snaplen.pcap frame 15:** Wireshark reports 1514 bytes on the wire and 96 captured, marks the
TCP checksum and the IPv4 header checksum `Unverified`, and adds the note "Packet size limited
during capture: HTTP truncated". My program prints `cksum=partial` for that frame, and
still shows `len=1460` because the length comes from the headers, not from the captured bytes.
In `snaplen.pcap` the DHCP frames also print `partial`, and so does every TCP segment
with a payload past the cut (13, 15, 16, 18). The flow packet and byte counts are unchanged
because bytes use the original length.

### Questions

- **Why do the first DHCP messages come from 0.0.0.0 and go to 255.255.255.255?** (frames 1
  and 3) My laptop has no IP address yet, so it uses 0.0.0.0 as its source. It does not
  know the DHCP server's address either, so it broadcasts to 255.255.255.255 and the server
  that hears it replies (frames 2 and 4).
- **The ARP request is 42 bytes and the reply is 60. Why?** The request (frame 6) is 14 bytes
  of Ethernet plus 28 bytes of ARP. My laptop sent it, and the capture was taken before the
  network card padded it. The reply (frame 7) was received, so it arrives padded to the 60
  byte Ethernet minimum.
- **Which frame has a bad checksum, and what did TCP do about it?** Frame 15, a 1460 byte
  segment from the web server with seq=2215467234. My laptop's TCP discarded it. Frame 16
  (seq=2215468694) arrived intact but was out of order, so my laptop answered with frame 17,
  a duplicate ACK still asking for 2215467234. The server retransmitted the same sequence
  range as frame 18 (`cksum=ok`), and frame 19 then acknowledged everything up to 2215469350.
- **What is frame 24, and what made the router send it?** It is an ICMP time exceeded
  message (type 11, code 0) from the router 68.85.2.1. Frame 23 is a traceroute probe, a UDP
  datagram to port 33434 with a TTL of 1. The router decremented the TTL to 0, dropped the
  probe, and reported that back to the sender.
---


## Build Output

This section was generated by running `make all` in the project root directory.

```bash
make[1]: Entering directory '/home/runner/work/p4/p4'
mkdir -p build/debug
cc -g -O0 -DDEBUG -fno-omit-frame-pointer -fsanitize=address -c src/main.c -o build/debug/main.c.o
mkdir -p build/debug
cc -g -O0 -DDEBUG -fno-omit-frame-pointer -fsanitize=address -c src/lab.c -o build/debug/lab.c.o
cc -g -O0 -DDEBUG -fno-omit-frame-pointer -fsanitize=address build/debug/main.c.o build/debug/lab.c.o -o build/debug/myapp_d -fsanitize=address
make[1]: Leaving directory '/home/runner/work/p4/p4'
make[1]: Entering directory '/home/runner/work/p4/p4'
mkdir -p build/release
cc -Wall -Wextra -O2 -fPIE -MMD -MP -Wformat -Wformat=2 -Wconversion -Wsign-conversion -Wimplicit-fallthrough -fstack-protector-strong -Werror=format-security -Werror=implicit -Werror=incompatible-pointer-types -Werror=int-conversion -c src/main.c -o build/release/main.c.o
mkdir -p build/release
cc -Wall -Wextra -O2 -fPIE -MMD -MP -Wformat -Wformat=2 -Wconversion -Wsign-conversion -Wimplicit-fallthrough -fstack-protector-strong -Werror=format-security -Werror=implicit -Werror=incompatible-pointer-types -Werror=int-conversion -c src/lab.c -o build/release/lab.c.o
cc -Wall -Wextra -O2 -fPIE -MMD -MP -Wformat -Wformat=2 -Wconversion -Wsign-conversion -Wimplicit-fallthrough -fstack-protector-strong -Werror=format-security -Werror=implicit -Werror=incompatible-pointer-types -Werror=int-conversion build/release/main.c.o build/release/lab.c.o -o build/release/myapp 
make[1]: Leaving directory '/home/runner/work/p4/p4'
make[1]: Entering directory '/home/runner/work/p4/p4'
mkdir -p build/tests
cc -g -O0 -DTEST -fprofile-arcs -ftest-coverage -c src/main.c -o build/tests/main.c.o
mkdir -p build/tests
cc -g -O0 -DTEST -fprofile-arcs -ftest-coverage -c src/lab.c -o build/tests/lab.c.o
mkdir -p build/tests/
cc -g -O0 -DTEST -fprofile-arcs -ftest-coverage -c tests/lab-test.c -o build/tests/lab-test.c.o
mkdir -p build/tests/harness/
cc -g -O0 -DTEST -fprofile-arcs -ftest-coverage -c tests/harness/unity.c -o build/tests/harness/unity.c.o
cc -g -O0 -DTEST -fprofile-arcs -ftest-coverage build/tests/main.c.o build/tests/lab.c.o build/tests/lab-test.c.o build/tests/harness/unity.c.o -o build/tests/myapp_t -fprofile-arcs -ftest-coverage
make[1]: Leaving directory '/home/runner/work/p4/p4'
make[1]: Entering directory '/home/runner/work/p4/p4'
mkdir -p build/debug-test
cc -g -O0 -DDEBUG -DTEST -fno-omit-frame-pointer -fsanitize=address -c src/main.c -o build/debug-test/main.c.o
mkdir -p build/debug-test
cc -g -O0 -DDEBUG -DTEST -fno-omit-frame-pointer -fsanitize=address -c src/lab.c -o build/debug-test/lab.c.o
mkdir -p build/debug-test/
cc -g -O0 -DDEBUG -DTEST -fno-omit-frame-pointer -fsanitize=address -c tests/lab-test.c -o build/debug-test/lab-test.c.o
mkdir -p build/debug-test/harness/
cc -g -O0 -DDEBUG -DTEST -fno-omit-frame-pointer -fsanitize=address -c tests/harness/unity.c -o build/debug-test/harness/unity.c.o
cc -g -O0 -DDEBUG -DTEST -fno-omit-frame-pointer -fsanitize=address build/debug-test/main.c.o build/debug-test/lab.c.o build/debug-test/lab-test.c.o build/debug-test/harness/unity.c.o -o build/debug-test/myapp_td -fsanitize=address
make[1]: Leaving directory '/home/runner/work/p4/p4'
Builds completed. You can run the application with: ./build/release/myapp
You can run the debug build with: ./build/debug/myapp_d
You can run the test build with: ./build/tests/myapp_t
You can run the debug-test build with: ./build/debug-test/myapp_td
```

---

## Coverage Report

This section was generated by running `make report` in the project root directory.

```bash
tests/lab-test.c:744:test_pcap_both_byte_orders:PASS
tests/lab-test.c:745:test_pcap_file_header_errors:PASS
tests/lab-test.c:746:test_pcap_record_errors:PASS
tests/lab-test.c:747:test_pcap_strerror:PASS
tests/lab-test.c:748:test_checksum:PASS
tests/lab-test.c:749:test_transport_cksum:PASS
tests/lab-test.c:750:test_fmt:PASS
tests/lab-test.c:751:test_eth_parse:PASS
tests/lab-test.c:752:test_arp_parse:PASS
tests/lab-test.c:753:test_ipv4_parse:PASS
tests/lab-test.c:754:test_tcp_parse:PASS
tests/lab-test.c:755:test_udp_parse:PASS
tests/lab-test.c:756:test_decode_ethernet:PASS
tests/lab-test.c:757:test_decode_arp:PASS
tests/lab-test.c:758:test_decode_tcp:PASS
tests/lab-test.c:759:test_decode_ip_options:PASS
tests/lab-test.c:760:test_decode_snaplen:PASS
tests/lab-test.c:761:test_decode_udp:PASS
tests/lab-test.c:762:test_decode_malformed_ipv4:PASS
tests/lab-test.c:763:test_decode_ipv4_other:PASS
tests/lab-test.c:764:test_decode_malformed_tcp_udp:PASS
tests/lab-test.c:765:test_flow_table:PASS
tests/lab-test.c:766:test_report_full:PASS
tests/lab-test.c:767:test_report_summary_only:PASS
tests/lab-test.c:768:test_report_time_goes_backwards:PASS
tests/lab-test.c:769:test_report_errors:PASS

-----------------------
26 Tests 0 Failures 0 Ignored 
OK
./build/tests/myapp_t
tests/lab-test.c:744:test_pcap_both_byte_orders:PASS
tests/lab-test.c:745:test_pcap_file_header_errors:PASS
tests/lab-test.c:746:test_pcap_record_errors:PASS
tests/lab-test.c:747:test_pcap_strerror:PASS
tests/lab-test.c:748:test_checksum:PASS
tests/lab-test.c:749:test_transport_cksum:PASS
tests/lab-test.c:750:test_fmt:PASS
tests/lab-test.c:751:test_eth_parse:PASS
tests/lab-test.c:752:test_arp_parse:PASS
tests/lab-test.c:753:test_ipv4_parse:PASS
tests/lab-test.c:754:test_tcp_parse:PASS
tests/lab-test.c:755:test_udp_parse:PASS
tests/lab-test.c:756:test_decode_ethernet:PASS
tests/lab-test.c:757:test_decode_arp:PASS
tests/lab-test.c:758:test_decode_tcp:PASS
tests/lab-test.c:759:test_decode_ip_options:PASS
tests/lab-test.c:760:test_decode_snaplen:PASS
tests/lab-test.c:761:test_decode_udp:PASS
tests/lab-test.c:762:test_decode_malformed_ipv4:PASS
tests/lab-test.c:763:test_decode_ipv4_other:PASS
tests/lab-test.c:764:test_decode_malformed_tcp_udp:PASS
tests/lab-test.c:765:test_flow_table:PASS
tests/lab-test.c:766:test_report_full:PASS
tests/lab-test.c:767:test_report_summary_only:PASS
tests/lab-test.c:768:test_report_time_goes_backwards:PASS
tests/lab-test.c:769:test_report_errors:PASS

-----------------------
26 Tests 0 Failures 0 Ignored 
OK
mkdir -p ./build/report/html
mkdir -p ./build/report/txt
gcovr -r . --html --html-details --exclude-directories build/tests/harness --exclude '.*main\.c$' --exclude '.*test\.c$' -o ./build/report/html/coverage_report.html
gcovr -r . --txt                 --exclude-directories build/tests/harness --exclude '.*main\.c$' --exclude '.*test\.c$'
------------------------------------------------------------------------------
                           GCC Code Coverage Report
Directory: .
------------------------------------------------------------------------------
File                                         Lines     Exec  Cover   Missing
------------------------------------------------------------------------------
src/lab.c                                      345      345   100%
------------------------------------------------------------------------------
TOTAL                                          345      345   100%
------------------------------------------------------------------------------
```

---

## Address Sanitizer Report

This section was generated by running `make leak-test` in the project root directory.

```bash
tests/lab-test.c:744:test_pcap_both_byte_orders:PASS
tests/lab-test.c:745:test_pcap_file_header_errors:PASS
tests/lab-test.c:746:test_pcap_record_errors:PASS
tests/lab-test.c:747:test_pcap_strerror:PASS
tests/lab-test.c:748:test_checksum:PASS
tests/lab-test.c:749:test_transport_cksum:PASS
tests/lab-test.c:750:test_fmt:PASS
tests/lab-test.c:751:test_eth_parse:PASS
tests/lab-test.c:752:test_arp_parse:PASS
tests/lab-test.c:753:test_ipv4_parse:PASS
tests/lab-test.c:754:test_tcp_parse:PASS
tests/lab-test.c:755:test_udp_parse:PASS
tests/lab-test.c:756:test_decode_ethernet:PASS
tests/lab-test.c:757:test_decode_arp:PASS
tests/lab-test.c:758:test_decode_tcp:PASS
tests/lab-test.c:759:test_decode_ip_options:PASS
tests/lab-test.c:760:test_decode_snaplen:PASS
tests/lab-test.c:761:test_decode_udp:PASS
tests/lab-test.c:762:test_decode_malformed_ipv4:PASS
tests/lab-test.c:763:test_decode_ipv4_other:PASS
tests/lab-test.c:764:test_decode_malformed_tcp_udp:PASS
tests/lab-test.c:765:test_flow_table:PASS
tests/lab-test.c:766:test_report_full:PASS
tests/lab-test.c:767:test_report_summary_only:PASS
tests/lab-test.c:768:test_report_time_goes_backwards:PASS
tests/lab-test.c:769:test_report_errors:PASS

-----------------------
26 Tests 0 Failures 0 Ignored 
OK
```

---

## Src Files
### lab.c

```c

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

```

### lab.h

```c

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

```

### main.c

```c

#include "lab.h"
#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>

#ifdef TEST
#define main main_exclude
#endif

static void usage(FILE *f)
{
  fprintf(f, "Usage: myapp [-s] <capture>\n"
             "\n"
             "  -s         print only the flow summary\n"
             "  <capture>  a pcap file of Ethernet frames\n");
}

/* Read the whole file into a malloc'd buffer. Returns NULL on failure. */
static uint8_t *read_file(const char *path, size_t *len_out)
{
  FILE *f = fopen(path, "rb");
  if (f == NULL)
  {
    return NULL;
  }
  size_t cap = 1 << 16, len = 0;
  uint8_t *buf = malloc(cap);
  while (buf != NULL)
  {
    if (len == cap)
    {
      uint8_t *nb = realloc(buf, cap * 2);
      if (nb == NULL)
      {
        break;
      }
      buf = nb;
      cap *= 2;
    }
    size_t n = fread(buf + len, 1, cap - len, f);
    len += n;
    if (n == 0)
    {
      if (ferror(f))
      {
        break;
      }
      fclose(f);
      *len_out = len;
      return buf;
    }
  }
  free(buf);
  fclose(f);
  return NULL;
}

int main(int argc, char *argv[])
{
  if (argc == 1)
  {
    usage(stdout);
    return 0;
  }
  bool summary_only = false;
  int opt;
  while ((opt = getopt(argc, argv, "s")) != -1)
  {
    if (opt == 's')
    {
      summary_only = true;
    }
    else
    {
      usage(stderr);
      return 1;
    }
  }
  if (argc - optind != 1)
  {
    usage(stderr);
    return 1;
  }
  size_t len = 0;
  uint8_t *buf = read_file(argv[optind], &len);
  if (buf == NULL)
  {
    fprintf(stderr, "myapp: cannot read %s\n", argv[optind]);
    return 2;
  }
  int rc = report_run(buf, len, summary_only, stdout, stderr);
  free(buf);
  return rc;
}

```

## Tests Files
### lab-test.c

```c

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

```

## Scripts Files
Report generated on 12/05/2026 at 02:33:12


---

## End of Report

SHA-256 Hash of the report: 49aacd84a26815e0f63514135b865c87f1418e63f703b5b8ee867909f4e5b8fa

Do not edit the generated report. Any changes will be reported as academic dishonesty

---
## GitHub Info
- GitHub repo name: ChandlerBlack/p4
- The repository visibility is public.
- The workflow was triggered by ChandlerBlack
