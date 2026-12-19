#!/usr/bin/env python3
"""
make_lab_pcap.py — generate a small, REAL pcap file with the Python stdlib.

The capture is synthetic in content (invented lab hosts, RFC 5737 TEST-NET
addresses, fake credentials) but the file format is genuine: Ethernet / IPv4 /
UDP / TCP frames with correct checksums, readable by Wireshark/tshark/tcpdump.
It exists so lab entry 02 (Wireshark analysis) has an artefact anyone can open
and verify, and so the companion analyser (analyse_pcap.py) has real input.

Frames generated:
  1. DNS query + response for a normal lookup (example.lab)
  2. Three DNS queries with long, high-entropy labels (tunnelling pattern)
  3. TCP handshake + HTTP GET carrying a plaintext Basic-auth header
     (the classic "credentials in cleartext" finding)
  4. TCP FIN teardown

Usage: python3 make_lab_pcap.py [output.pcap]
"""
import base64
import struct
import sys
import time

CLIENT_IP = bytes([192, 0, 2, 10])    # RFC 5737 TEST-NET-1 (documentation range)
SERVER_IP = bytes([198, 51, 100, 53]) # RFC 5737 TEST-NET-2
CLIENT_MAC = bytes.fromhex("020000000010")
SERVER_MAC = bytes.fromhex("020000000053")


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def ipv4(src: bytes, dst: bytes, proto: int, payload: bytes, ident: int) -> bytes:
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), ident,
                         0x4000, 64, proto, 0, src, dst)
    header = header[:10] + struct.pack("!H", checksum(header)) + header[12:]
    return header + payload


def eth(dst: bytes, src: bytes, payload: bytes) -> bytes:
    return dst + src + struct.pack("!H", 0x0800) + payload


def udp(src_ip, dst_ip, sport, dport, payload):
    length = 8 + len(payload)
    pseudo = src_ip + dst_ip + struct.pack("!BBH", 0, 17, length)
    header = struct.pack("!HHHH", sport, dport, length, 0)
    csum = checksum(pseudo + header + payload) or 0xFFFF
    return struct.pack("!HHHH", sport, dport, length, csum) + payload


def tcp(src_ip, dst_ip, sport, dport, seq, ack, flags, payload=b""):
    offset_flags = (5 << 12) | flags
    header = struct.pack("!HHIIHHHH", sport, dport, seq, ack, offset_flags,
                         65535, 0, 0)
    pseudo = src_ip + dst_ip + struct.pack("!BBH", 0, 6, len(header) + len(payload))
    csum = checksum(pseudo + header + payload)
    header = header[:16] + struct.pack("!H", csum) + header[18:]
    return header + payload


def dns_query(txid: int, name: str) -> bytes:
    qname = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"
    return struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", 1, 1)


def dns_response(txid: int, name: str, answer_ip: bytes) -> bytes:
    qname = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"
    question = qname + struct.pack("!HH", 1, 1)
    answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 300, 4) + answer_ip
    return struct.pack("!HHHHHH", txid, 0x8180, 1, 1, 0, 0) + question + answer


def build_frames():
    frames = []
    ident = 1

    def add(src_ip, dst_ip, proto, payload):
        nonlocal ident
        src_mac = CLIENT_MAC if src_ip == CLIENT_IP else SERVER_MAC
        dst_mac = SERVER_MAC if src_ip == CLIENT_IP else CLIENT_MAC
        frames.append(eth(dst_mac, src_mac, ipv4(src_ip, dst_ip, proto, payload, ident)))
        ident += 1

    # 1) Normal DNS lookup
    add(CLIENT_IP, SERVER_IP, 17, udp(CLIENT_IP, SERVER_IP, 5353, 53, dns_query(0x1001, "example.lab")))
    add(SERVER_IP, CLIENT_IP, 17, udp(SERVER_IP, CLIENT_IP, 53, 5353, dns_response(0x1001, "example.lab", bytes([203, 0, 113, 7]))))

    # 2) DNS-tunnelling pattern: long base32-ish labels under one domain
    for i, label in enumerate([
        "mfrgg2dfmztw6ytboi3damjrgq2tmnzzgq3tknjthe2dknzygq",
        "nbswy3dpeb2gs3tbnfxgq2lbnrsxg43fmfrgg2dfmztw6ytboi",
        "ojqws3tbnfxgq2lbnrsxg43fmfrgg2dfmztw6ytboijqws3tbn",
    ]):
        add(CLIENT_IP, SERVER_IP, 17, udp(CLIENT_IP, SERVER_IP, 5353, 53,
                                          dns_query(0x2001 + i, f"{label}.tunnel.example.lab")))

    # 3) TCP handshake + HTTP GET with plaintext Basic auth (synthetic creds)
    cport, sport = 49152, 80
    add(CLIENT_IP, SERVER_IP, 6, tcp(CLIENT_IP, SERVER_IP, cport, sport, 1000, 0, 0x02))
    add(SERVER_IP, CLIENT_IP, 6, tcp(SERVER_IP, CLIENT_IP, sport, cport, 5000, 1001, 0x12))
    add(CLIENT_IP, SERVER_IP, 6, tcp(CLIENT_IP, SERVER_IP, cport, sport, 1001, 5001, 0x10))
    creds = base64.b64encode(b"labuser:labpass123").decode()
    http = (f"GET /admin HTTP/1.1\r\nHost: example.lab\r\n"
            f"Authorization: Basic {creds}\r\nUser-Agent: lab-browser\r\n\r\n").encode()
    add(CLIENT_IP, SERVER_IP, 6, tcp(CLIENT_IP, SERVER_IP, cport, sport, 1001, 5001, 0x18, http))
    resp = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"
    add(SERVER_IP, CLIENT_IP, 6, tcp(SERVER_IP, CLIENT_IP, sport, cport, 5001, 1001 + len(http), 0x18, resp))

    # 4) Teardown
    add(CLIENT_IP, SERVER_IP, 6, tcp(CLIENT_IP, SERVER_IP, cport, sport, 1001 + len(http), 5001 + len(resp), 0x11))
    add(SERVER_IP, CLIENT_IP, 6, tcp(SERVER_IP, CLIENT_IP, sport, cport, 5001 + len(resp), 1002 + len(http), 0x11))
    return frames


def main() -> int:
    out = sys.argv[1] if len(sys.argv) > 1 else "lab-capture.pcap"
    frames = build_frames()
    base_ts = int(time.time())
    with open(out, "wb") as fh:
        fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))  # Ethernet
        for i, frame in enumerate(frames):
            fh.write(struct.pack("<IIII", base_ts + i, i * 1000, len(frame), len(frame)))
            fh.write(frame)
    print(f"Wrote {len(frames)} frames to {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
