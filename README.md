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