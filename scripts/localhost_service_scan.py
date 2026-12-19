#!/usr/bin/env python3
"""
localhost_service_scan.py — TCP connect scan of THIS machine only.

Purpose (lab entry 01 companion): produce a real, executed service-discovery
artefact for the home-lab notes when Nmap is not installed in the build VM.
This is NOT Nmap and its output is not presented as Nmap output. It performs
the same first step Nmap's -sT connect scan performs (full TCP handshake via
the OS connect() call) against 127.0.0.1 only, then grabs a service banner
where the service speaks first (HTTP).

Authorised targets: 127.0.0.1 (this machine) only. The target is hard-coded;
there is deliberately no way to point this script at another host.

Usage: python3 localhost_service_scan.py [--json]
"""
import json
import socket
import sys
import time

TARGET = "127.0.0.1"  # hard-coded: own machine only, by design

# Curated service ports + ports discovered listening on this VM at build time.
PORTS = [
    21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445,
    993, 995, 1723, 3000, 3100, 3109, 3306, 3389, 5432,
    5900, 6379, 8000, 8080, 8443, 27017, 40001,
]

SERVICE_HINTS = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain",
    80: "http", 110: "pop3", 135: "msrpc", 139: "netbios-ssn",
    143: "imap", 443: "https", 445: "microsoft-ds", 993: "imaps",
    995: "pop3s", 1723: "pptp", 3000: "http-alt (dev server)",
    3100: "http-alt (dev server)", 3109: "http-alt (dev server)",
    3306: "mysql", 3389: "ms-wbt-server (RDP)", 5432: "postgresql",
    5900: "vnc", 6379: "redis", 8000: "http-alt", 8080: "http-proxy",
    8443: "https-alt", 27017: "mongodb", 40001: "unknown (local tooling)",
}


def probe(port: int, timeout: float = 0.4) -> dict:
    """One TCP connect probe; banner-grab if the service answers HTTP."""
    result = {"port": port, "service_hint": SERVICE_HINTS.get(port, "unknown"),
              "state": "closed", "banner": None}
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        if sock.connect_ex((TARGET, port)) != 0:
            return result
        result["state"] = "open"
        # Banner grab: HTTP services answer a HEAD request.
        try:
            sock.sendall(b"HEAD / HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n")
            data = sock.recv(512)
            if data:
                first = data.split(b"\r\n")[0].decode("utf-8", "replace").strip()
                server = ""
                for line in data.split(b"\r\n"):
                    if line.lower().startswith(b"server:"):
                        server = line.decode("utf-8", "replace").strip()
                result["banner"] = (first + (" | " + server if server else ""))[:160]
        except OSError:
            result["banner"] = "(no banner: service did not answer HTTP HEAD)"
    finally:
        sock.close()
    return result


def main() -> int:
    started = time.time()
    results = [probe(p) for p in PORTS]
    elapsed = time.time() - started
    open_ports = [r for r in results if r["state"] == "open"]

    report = {
        "tool": "localhost_service_scan.py (Python TCP connect scan; not Nmap)",
        "target": TARGET,
        "ports_scanned": len(PORTS),
        "elapsed_seconds": round(elapsed, 2),
        "open": open_ports,
        "closed_count": len(results) - len(open_ports),
    }

    if "--json" in sys.argv:
        print(json.dumps(report, indent=2))
        return 0

    print(f"TCP connect scan of {TARGET} — {len(PORTS)} ports, {elapsed:.2f}s")
    print("(Python connect() scan of own machine; not Nmap output.)\n")
    print(f"{'PORT':<10}{'STATE':<8}{'SERVICE HINT':<28}BANNER")
    for r in open_ports:
        print(f"{str(r['port']) + '/tcp':<10}{'open':<8}{r['service_hint']:<28}{r['banner'] or ''}")
    print(f"\n{report['closed_count']} ports closed/filtered (connect refused or timed out).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
