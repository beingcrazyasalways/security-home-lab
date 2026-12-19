# Lab 02 — Packet-capture analysis with Wireshark

**Date:** 19 Dec 2026 · **Status:** ✅ **Executed analysis on a generated capture.** [`artefacts/lab-capture.pcap`](../artefacts/lab-capture.pcap) is a genuine pcap file (Ethernet/IPv4, correct checksums) produced by [`scripts/make_lab_pcap.py`](../scripts/make_lab_pcap.py); its *content* is synthetic lab traffic (RFC 5737 TEST-NET addresses, invented hosts, fake credentials). The analysis below was **executed** with [`scripts/analyse_pcap.py`](../scripts/analyse_pcap.py) — real output in [`artefacts/pcap-analysis.txt`](../artefacts/pcap-analysis.txt) — and each step is paired with the equivalent Wireshark action so the same findings reproduce in the GUI. Open the pcap in Wireshark and follow along; the display filters are given per step.

Background: my B.Tech coursework included analysing a ransomware simulation's traffic with Wireshark and Sysinternals; this entry turns that workflow into a repeatable, verifiable artefact.

## Objective

From a raw capture, answer three analyst questions: *What protocols are talking? Is anything leaking credentials? Is DNS being abused as a covert channel?*

## Lab setup

- **Capture source:** `lab-capture.pcap` (12 frames). To capture your own lab traffic instead: run Wireshark/tcpdump on the analyst VM's lab interface while generating traffic from the target VM — isolated network only.
- **Tools:** Wireshark (GUI steps) + `scripts/analyse_pcap.py` (scriptable mirror, stdlib-only).

## Procedure and findings

### Step 1 — Protocol hierarchy

- **Wireshark:** Statistics → Protocol Hierarchy.
- **Script:** `python3 scripts/analyse_pcap.py artefacts/lab-capture.pcap`

```
Packets: 12
Protocol hierarchy:
  TCP        7
  HTTP       7
  UDP        5
  DNS        5
```

12 frames: one DNS exchange, three suspicious DNS queries, one TCP/HTTP session with teardown. In a real capture this view is where unexpected protocols (telnet, FTP, plain HTTP to the internet) jump out first.

### Step 2 — DNS query review (tunnelling pattern)

- **Wireshark filter:** `dns.flags.response == 0` — then sort by query name length, or filter `dns.qry.name contains "tunnel"`.

```
DNS queries (4):
  example.lab
  mfrgg2dfmztw6ytboi3damjrgq2tmnzzgq3tknjthe2dknzygq.tunnel.example.lab  <-- long label
  nbswy3dpeb2gs3tbnfxgq2lbnrsxg43fmfrgg2dfmztw6ytboi.tunnel.example.lab  <-- long label
  ojqws3tbnfxgq2lbnrsxg43fmfrgg2dfmztw6ytboijqws3tbn.tunnel.example.lab  <-- long label
```

**Finding:** three queries carry 50-character, high-entropy first labels under one domain — the shape of data encoded into DNS names (tunnelling/exfiltration). Legitimate lookups are short and dictionary-like (`example.lab`). Detection logic used by the script: flag any label ≥ 30 chars; production detectors add query-volume and entropy thresholds per domain. This is the same pattern as query 06 in my [SPL query pack](https://github.com/beingcrazyasalways/soc-log-triage) for soc-log-triage.

### Step 3 — Follow the TCP stream (plaintext credentials)

- **Wireshark:** right-click a TCP packet → Follow → TCP Stream; or filter `http.request.method == "GET"`.

```
Stream 192.0.2.10:49152 <-> 198.51.100.53:80
  [192.0.2.10] GET /admin HTTP/1.1
  [192.0.2.10] Host: example.lab
  [192.0.2.10] Authorization: Basic bGFidXNlcjpsYWJwYXNzMTIz
  ...
Finding: Plaintext HTTP Basic credentials from 192.0.2.10: 'labuser:labpass123'
         (base64 is encoding, not encryption)
```

**Finding:** an `/admin` request over plain HTTP carries Basic-auth credentials. Base64 decodes trivially — anyone on the path owns this password. In coursework ransomware analysis the same Follow-Stream step is how C2 beacons and payload downloads get reconstructed; here it proves the credential-leak case.

### Step 4 — Corroborate before concluding

- The DNS tunnelling queries and the HTTP session come from the same client (192.0.2.10) in the same capture window — in a real incident that correlation (one host, two anomalies) raises severity and prioritises isolating that host.
- Synthetic-data honesty: these anomalies were planted by the generator script, so "detection" here validates the *method* (filters, thresholds, stream reconstruction), not a real-world catch. The pcap is in the repo precisely so anyone can re-run the method.

## Defensive takeaway

- Enforce HTTPS everywhere (HSTS); treat any Basic-auth-over-HTTP as a credential-compromise event requiring password rotation.
- Log and alert on DNS: long labels, high query volume per domain, and rare TLDs are cheap, high-signal detections.
- Keep captures: a pcap is evidence. Hash it, note capture time/interface, and analyse a copy.

## Mapping to my SOC work

These three checks (protocol inventory → DNS abuse → stream reconstruction) are the packet-level version of the triage flow in [soc-log-triage](https://github.com/beingcrazyasalways/soc-log-triage): inventory the alert, look for the covert-channel pattern, reconstruct the session, then decide severity. Lab 04 makes the mapping explicit.
