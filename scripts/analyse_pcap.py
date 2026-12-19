#!/usr/bin/env python3
"""
analyse_pcap.py — stdlib-only pcap analyser (companion to lab entry 02).

Parses an Ethernet/IPv4 pcap (the format make_lab_pcap.py writes, and the
format Wireshark/tcpdump write by default) and reports:
  * packet / protocol inventory
  * DNS queries, flagging long-label (tunnelling-pattern) names
  * TCP streams with a Follow-TCP-Stream style payload dump
  * plaintext credential patterns (HTTP Basic auth) in TCP payloads

This mirrors, in scriptable form, the manual Wireshark steps in lab entry 02
(Statistics → Protocol Hierarchy, dns.qry.name filter, Follow TCP Stream).
It is an analysis aid, not a Wireshark replacement.

Usage: python3 analyse_pcap.py <capture.pcap>
"""
import base64
import re
import struct
import sys
from collections import Counter, defaultdict

LONG_LABEL = 30  # DNS label length that starts looking like encoded payload


def ip_str(b: bytes) -> str:
    return ".".join(str(x) for x in b)


def parse_dns_name(data: bytes, offset: int):
    labels, jumped, end = [], False, offset
    while True:
        length = data[offset]
        if length == 0:
            offset += 1
            break
        if length & 0xC0 == 0xC0:
            if not jumped:
                end = offset + 2
            offset = struct.unpack("!H", data[offset:offset + 2])[0] & 0x3FFF
            jumped = True
            continue
        offset += 1
        labels.append(data[offset:offset + length].decode("utf-8", "replace"))
        offset += length
    return ".".join(labels), (end if jumped else offset)


def analyse(path: str) -> int:
    with open(path, "rb") as fh:
        raw = fh.read()
    magic = raw[:4]
    if magic == b"\xd4\xc3\xb2\xa1":
        endian = "<"
    elif magic == b"\xa1\xb2\xc3\xd4":
        endian = ">"
    else:
        print("Not a classic pcap file (bad magic).")
        return 1

    offset = 24
    packets = []
    while offset + 16 <= len(raw):
        _ts, _us, incl, _orig = struct.unpack(endian + "IIII", raw[offset:offset + 16])
        offset += 16
        packets.append(raw[offset:offset + incl])
        offset += incl

    protocols = Counter()
    dns_queries = []
    streams = defaultdict(list)  # (src,sport,dst,dport) -> payload bytes list
    findings = []

    for frame in packets:
        if len(frame) < 14 or struct.unpack("!H", frame[12:14])[0] != 0x0800:
            protocols["non-IPv4"] += 1
            continue
        ip = frame[14:]
        ihl = (ip[0] & 0x0F) * 4
        proto = ip[9]
        src, dst = ip_str(ip[12:16]), ip_str(ip[16:20])
        payload = ip[ihl:]

        if proto == 17:  # UDP
            sport, dport = struct.unpack("!HH", payload[:4])
            protocols["UDP"] += 1
            if dport == 53 or sport == 53:
                protocols["DNS"] += 1
                dns = payload[8:]
                flags, qdcount = struct.unpack("!HH", dns[2:6])
                if qdcount and not (flags & 0x8000):  # query, not response
                    name, _ = parse_dns_name(dns, 12)
                    dns_queries.append(name)
                    longest = max((len(p) for p in name.split(".")), default=0)
                    if longest >= LONG_LABEL:
                        findings.append(
                            f"DNS tunnelling pattern: label length {longest} in '{name}'")
        elif proto == 6:  # TCP
            sport, dport = struct.unpack("!HH", payload[:4])
            doff = (payload[12] >> 4) * 4
            data = payload[doff:]
            protocols["TCP"] += 1
            if dport == 80 or sport == 80:
                protocols["HTTP"] += 1
            if data:
                key = tuple(sorted([(src, sport), (dst, dport)]))
                streams[key].append((src, data))
                m = re.search(rb"Authorization:\s*Basic\s+([A-Za-z0-9+/=]+)", data)
                if m:
                    try:
                        decoded = base64.b64decode(m.group(1)).decode("utf-8", "replace")
                    except Exception:
                        decoded = "(undecodable)"
                    findings.append(
                        f"Plaintext HTTP Basic credentials from {src}: '{decoded}' "
                        f"(base64 is encoding, not encryption)")

    print(f"Packets: {len(packets)}")
    print("Protocol hierarchy:")
    for name, count in protocols.most_common():
        print(f"  {name:<10} {count}")
    print(f"\nDNS queries ({len(dns_queries)}):")
    for q in dns_queries:
        flag = "  <-- long label" if max(len(p) for p in q.split(".")) >= LONG_LABEL else ""
        print(f"  {q}{flag}")
    print(f"\nTCP streams with payload: {len(streams)}")
    for key, chunks in streams.items():
        print(f"  Stream {key[0][0]}:{key[0][1]} <-> {key[1][0]}:{key[1][1]}")
        for src, data in chunks:
            text = data.decode("utf-8", "replace").replace("\r", "")
            for line in text.split("\n"):
                if line.strip():
                    print(f"    [{src}] {line}")
    print(f"\nFindings ({len(findings)}):")
    for f in findings:
        print(f"  ! {f}")
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(__doc__)
        raise SystemExit(2)
    raise SystemExit(analyse(sys.argv[1]))
