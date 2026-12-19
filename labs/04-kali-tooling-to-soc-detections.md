# Lab 04 — Kali tooling tour, mapped to SOC detections

**Date:** 19 Dec 2026 · **Status:** ✅ **Executed mapping** (the detection side runs today in [soc-log-triage](https://github.com/beingcrazyasalways/soc-log-triage) and its SPL pack) · ⚠️ Kali commands are runbook (Kali is not installed in the build VM).

## Objective

Connect the offensive-side tools I study (Kali's standard kit) to the defensive detections I build. Every lab technique should end as a detection idea; every detection should name the technique it catches. This entry is that bridge.

## The Kali tools I actually use in the lab (and why)

| Tool | Lab use | Entry |
|---|---|---|
| **Nmap** | Service discovery, version detection, script checks | [Lab 01](01-nmap-service-discovery.md) |
| **Wireshark** (GUI) / tshark | Capture analysis, stream reconstruction | [Lab 02](02-wireshark-capture-analysis.md) |
| **Metasploit Framework** | Controlled exploitation of lab targets | [Lab 03](03-metasploit-lab-workflow.md) |
| **tcpdump** | Headless capture on the analyst VM (`tcpdump -i eth1 -w lab.pcap host <target>`) feeding Lab 02 | Lab 02 |
| **Hydra** (lab only) | Demonstrates why lockout/MFA matter: credential guessing against my own lab VM's SSH/FTP, watched from the defender side | This entry |
| **John the Ripper** (lab only) | Shows offline-cracking speed against hashes *I generated* for the lab — the argument for strong password hashing (bcrypt/argon2) and long passphrases | This entry |

Tools I deliberately do **not** claim: wireless attack suites, phishing frameworks, and evasion tooling are outside my current coursework/lab scope. My phishing-awareness work is defensive (a [trainer demo](https://github.com/beingcrazyasalways/phishing-awareness-trainer) built from a local-business awareness campaign), not offensive phishing.

## Technique → detection mapping (executed side)

Each row's detection exists today as a rule/query in my SOC work — console logic in [soc-log-triage](https://github.com/beingcrazyasalways/soc-log-triage), Splunk-style equivalents in its `spl-queries/` pack.

| Lab technique (Kali side) | Telemetry | My detection (SOC side) |
|---|---|---|
| Nmap port scan (Lab 01) | Many destination ports, one source, short window | SPL 07 port-scan query; console severity scoring weights scan bursts |
| Nmap version probes / banner grabs | Service-log probe strings, rapid connect/disconnect | Console "recon" event class feeding triage queue |
| DNS tunnelling (Lab 02 finding) | Long/high-entropy labels, high query volume per domain | SPL 06 DNS-tunnelling query (label-length + volume thresholds) |
| Plaintext HTTP credentials (Lab 02 finding) | Basic-auth header over port 80 | Analyser finding in `scripts/analyse_pcap.py`; SPL-side: cleartext-credential hunting on proxy logs |
| Metasploit scanner module (Lab 03) | Service-specific probe patterns | SPL 05 suspicious-process-tree + probe-string rules |
| Reverse shell after exploit (Lab 03) | Server-initiated outbound connection, shell spawned by service process | SPL 05 (office/service → shell process tree); console CRITICAL severity path |
| Hydra credential guessing | Failed-login burst per account/IP | SPL 01 brute-force + SPL 02 failures-then-success queries |
| John offline cracking (lab hashes) | No network telemetry — defence is preventive | Policy detection: weak-hash audit; console guidance notes MFA + lockout |
| Ransomware behaviour (coursework simulation) | Mass file modification, shadow-copy deletion attempts | SPL 04 malware/ransomware query; my [ransomware-detection-simulation](https://github.com/beingcrazyasalways/ransomware-detection-simulation) lab repo |

## Worked example — brute force, both sides

- **Offensive (lab, runbook):** `hydra -l labuser -P <small-lab-wordlist> ssh://<target-lab-ip>` against my own lab VM with a deliberately weak lab password, watching auth logs fill with failures.
- **Defensive (executed):** SPL 01 counts failures per source in a 10-minute window (threshold fires at 86 failures/10m in the pack's synthetic dataset); SPL 02 escalates when a success follows the burst — the "they got in" moment that turns noise into an incident. The console's severity score (SPL 10 replicates the arithmetic) ranks it CRITICAL.
- **Mitigations to verify in the lab:** account lockout / fail2ban-style throttling, key-only SSH auth, MFA — re-run the Hydra step and watch the detection *and* the defence respond.

## Defensive takeaway

Tool knowledge without detection mapping is trivia; detection rules without technique knowledge are guesswork. Studying both sides of the same event — generate it in the lab, catch it in the console — is how I build SOC judgement I can defend in an interview: every rule I wrote has a technique behind it, and every technique I practised has a rule watching for it.

## Honest scope

Kali here is a study environment for coursework-level techniques on my own VMs. My professional direction is defensive (SOC triage, tech-support security, awareness training); the offensive tooling is lab literacy in service of better detections, not a pentesting practice.
