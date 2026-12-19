# Lab 01 — Service discovery with Nmap (own lab VM)

**Date:** 19 Dec 2026 · **Status:** ⚠️ **Runbook + executed companion artefact.** Nmap is not installed in the build VM used to prepare this repo, so the Nmap commands below are a precise runbook to execute in the home lab. The companion Python connect scan in [`scripts/localhost_service_scan.py`](../scripts/localhost_service_scan.py) **was executed** against 127.0.0.1 and its real output is in [`artefacts/`](../artefacts/). Nothing in this entry presents Python output as Nmap output.

## Objective

Map the listening services on a machine I own, identify versions, and decide what should not be exposed — the first step of any authorised assessment and the inventory a defender needs before hardening.

## Lab setup (authorised targets only)

- **Attacker/analyst VM:** Kali Linux (or any Linux with Nmap) on an isolated host-only / internal virtual network.
- **Target:** a second VM I own on the same isolated network (e.g. a Linux server VM, or Metasploitable for later labs). Note its lab IP, e.g. `192.168.56.101`.
- **Rule:** scans run only against the lab target IP and localhost. Never against networks or hosts I don't own or lack written authorisation for.

## Procedure (Nmap runbook — execute in home lab)

```bash
# 1. Host discovery on the lab segment (who is alive?)
nmap -sn 192.168.56.0/24

# 2. Default script + version scan of the lab target
nmap -sV -sC 192.168.56.101

# 3. Full TCP port scan (all 65535 ports), then version-detect what is open
nmap -p- --min-rate 1000 192.168.56.101
nmap -sV -p <open-ports-from-step-3> 192.168.56.101

# 4. UDP top-ports (slower; DNS/SNMP often hide here)
sudo nmap -sU --top-ports 50 192.168.56.101

# 5. Save machine-readable output for diffing later
nmap -sV -sC -oA lab01-target 192.168.56.101   # .nmap / .gnmap / .xml
```

### What to observe

- **Open vs closed vs filtered:** `filtered` usually means a firewall dropped the probe — absence of evidence is not evidence of absence.
- **Version banners** (`-sV`): exact service versions are what you match against CVE data; an outdated banner is a finding even before any exploit.
- **Script output** (`-sC`): e.g. `http-title`, `ssh-hostkey`, `ssl-cert` (expiry dates and weak ciphers show up here).
- **Unexpected listeners:** anything listening that you didn't deliberately install (dev servers, debug ports, databases bound to 0.0.0.0) is the classic home-lab-to-production leak.

## Executed companion artefact (real run, 19 Dec 2026)

`scripts/localhost_service_scan.py` performs the TCP-connect step against **127.0.0.1 only** (target hard-coded) and grabs HTTP banners. Real output from the build VM:

```
TCP connect scan of 127.0.0.1 — 28 ports, 0.09s
(Python connect() scan of own machine; not Nmap output.)

PORT      STATE   SERVICE HINT                BANNER
3100/tcp  open    http-alt (dev server)       HTTP/1.1 200 OK
3109/tcp  open    http-alt (dev server)       HTTP/1.1 200 OK
40001/tcp open    unknown (local tooling)

25 ports closed/filtered (connect refused or timed out).
```

Full text + JSON: [`artefacts/localhost-scan.txt`](../artefacts/localhost-scan.txt), [`artefacts/localhost-scan.json`](../artefacts/localhost-scan.json).

### Interpretation (the actual analysis skill)

- Two HTTP dev servers (3100, 3109) answer on localhost — expected on a dev VM, but the finding to carry into real environments: **dev servers must bind to localhost or be firewalled**, never exposed on a LAN interface by default.
- Port 40001 is open but does not answer an HTTP HEAD — an unidentified listener. In a real review this is the item you chase down (`ss -tlnp` / `lsof -i :40001`) until it has a name and an owner.
- 25 curated ports refused connections — no SSH, database, or RDP surface on this VM, which matches its role.

## Defensive takeaway

Service discovery is inventory. You cannot patch, firewall, or monitor a listener you don't know exists. The defender's loop: scan your own estate on a schedule, diff against the last scan (`ndiff` on the `-oA` XML from step 5), and treat every *new* open port as a change to explain.

## Mapping to my SOC work

Open-port and banner data is exactly what feeds triage context in my [soc-log-triage](https://github.com/beingcrazyasalways/soc-log-triage) console: an alert on a host means more when you know which services that host legitimately runs. Lab 04 maps these findings to console detections.
