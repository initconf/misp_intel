#!/usr/bin/env python3
"""Build the synthetic traces for the tests. Standard library only; no TCP checksums
(run zeek with -C).

    python3 make-trace.py [output-directory]

10.1.0.0/16 is the local network in the tests; servers are documentation addresses.
The indicators are in tests/Files/test.intel: the domain malware.example and the
addresses 203.0.113.81 (feed A) and 203.0.113.82 (feed B), all from MISP events, and
the address 203.0.113.83 from a source that is not MISP. A "large" answer is 5000
bytes, above the default threshold of 4096; a "small" one is 3 bytes.

misp-intel.pcap:

  1. 10.1.0.20 -> 203.0.113.80  Host: malware.example, large  -> record (domain)
  2. 10.1.0.21 -> 203.0.113.81  large                         -> record (address)
  3. 10.1.0.22 -> 203.0.113.81  small                         -> nothing, unless the
                                                                 threshold is lowered
  4. 198.51.100.60 -> 10.1.0.30 Host: malware.example, large  -> nothing: not from inside
  5. 10.1.0.23 -> 203.0.113.82  large                         -> record, unless feed B
                                                                 is ignored
  6. 10.1.0.24 -> 203.0.113.90  large, no indicator           -> nothing
  7. 10.1.0.25 -> 203.0.113.83  large                         -> nothing: the source
                                                                 is not MISP
  8. 10.1.0.21 -> 203.0.113.81  large                         -> nothing: the host was
  9. 10.1.0.21 -> 203.0.113.81  large                            logged for it in 2

For the cluster test the flows are also written alternating into
misp-intel-part1.pcap (1, 3, 5, 7, 9) and misp-intel-part2.pcap (2, 4, 6, 8). There all
connections are opened first; then comes one unrelated UDP packet to port 9, at
which the test's workers hold the trace until the matches have come back from
the manager; then the connections are closed, and the same UDP packet follows
twice, twelve and thirteen seconds later: Zeek's timers run when a packet
arrives, up to the time of the packet before it, so it takes two to get the
closed connections removed while the worker is still running.
"""
import os
import struct
import sys

OUT_DIR = sys.argv[1] if len(sys.argv) > 1 else os.path.dirname(os.path.abspath(__file__))
BASE_TIME = 1798761600      # fixed, so that the traces are the same on every run


def ip(a):
    return bytes(int(x) for x in a.split("."))


def pkt(src, sport, dst, dport, seq, ack, flags, payload=b""):
    eth = bytes.fromhex("020000000002") + bytes.fromhex("020000000001") + b"\x08\x00"
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 65535, 0, 0) + payload
    iph = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 1, 0, 64, 6, 0, ip(src), ip(dst))
    return eth + iph + tcp


def udp(src, sport, dst, dport, payload):
    eth = bytes.fromhex("020000000002") + bytes.fromhex("020000000001") + b"\x08\x00"
    u = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    iph = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(u), 1, 0, 64, 17, 0, ip(src), ip(dst))
    return eth + iph + u


def get(host):
    return ("GET /index.html HTTP/1.1\r\nHost: %s\r\nUser-Agent: zeek-test/1.0\r\nAccept: */*\r\n\r\n"
            % host).encode()


def response(size):
    body = b"x" * size
    return ("HTTP/1.1 200 OK\r\nServer: test\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n\r\n"
            % size).encode() + body


flows = [
    ("10.1.0.20", "203.0.113.80", "malware.example", 5000),
    ("10.1.0.21", "203.0.113.81", "www.example.org", 5000),
    ("10.1.0.22", "203.0.113.81", "www.example.org", 3),
    ("198.51.100.60", "10.1.0.30", "malware.example", 5000),
    ("10.1.0.23", "203.0.113.82", "www.example.net", 5000),
    ("10.1.0.24", "203.0.113.90", "www.example.com", 5000),
    ("10.1.0.25", "203.0.113.83", "www.example.org", 5000),
    ("10.1.0.21", "203.0.113.81", "www.example.org", 5000),
    ("10.1.0.21", "203.0.113.81", "www.example.org", 5000),
]


def frames_of(i, cli, srv, host, size):
    """(opening packets, closing packets) of one connection."""
    sport, cs, ss = 40000 + i, 1000, 5000
    req, resp = get(host), response(size)
    opening, closing = [], []
    opening.append(pkt(cli, sport, srv, 80, cs, 0, 0x02)); cs += 1            # SYN
    opening.append(pkt(srv, 80, cli, sport, ss, cs, 0x12)); ss += 1           # SYN/ACK
    opening.append(pkt(cli, sport, srv, 80, cs, ss, 0x10))                    # ACK
    opening.append(pkt(cli, sport, srv, 80, cs, ss, 0x18, req)); cs += len(req)
    for off in range(0, len(resp), 1400):
        chunk = resp[off:off + 1400]
        opening.append(pkt(srv, 80, cli, sport, ss, cs, 0x18, chunk)); ss += len(chunk)
        opening.append(pkt(cli, sport, srv, 80, cs, ss, 0x10))
    closing.append(pkt(cli, sport, srv, 80, cs, ss, 0x11)); cs += 1           # FIN
    closing.append(pkt(srv, 80, cli, sport, ss, cs, 0x11)); ss += 1
    closing.append(pkt(cli, sport, srv, 80, cs, ss, 0x10))
    return opening, closing


built = [frames_of(i, *f) for i, f in enumerate(flows)]
MARKER = udp("10.1.0.30", 40000, "10.1.0.31", 9, b"marker\n")


def write(name, selected, spread):
    path = os.path.join(OUT_DIR, name)
    timed = []
    if spread:
        opening = [p for o, _ in selected for p in o]
        closing = [p for _, c in selected for p in c]
        timed += [(n * 0.005, p) for n, p in enumerate(opening)]
        timed.append((2.0, MARKER))
        timed += [(4.0 + n * 0.005, p) for n, p in enumerate(closing)]
        timed.append((16.0, MARKER))
        timed.append((17.0, MARKER))
    else:
        frames = [p for o, c in selected for p in o + c]
        timed = [(n * 0.01, p) for n, p in enumerate(frames)]
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for t, fr in timed:
            usec = int(round(t * 1000000))
            f.write(struct.pack("<IIII", BASE_TIME + usec // 1000000, usec % 1000000, len(fr), len(fr)) + fr)
    print(path, len(timed), "frames")


write("misp-intel.pcap", built, False)
write("misp-intel-part1.pcap", built[0::2], True)
write("misp-intel-part2.pcap", built[1::2], True)
