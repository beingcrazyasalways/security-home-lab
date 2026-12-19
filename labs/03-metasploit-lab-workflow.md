# Lab 03 — Metasploit workflow against a deliberately vulnerable lab VM

**Date:** 19 Dec 2026 · **Status:** ⚠️ **Runbook — execute in home lab.** Metasploit is not installed in the build VM used to prepare this repo, and no exploit output is presented here. This entry is the exact, authorised procedure I follow in my home lab, written so it can be executed and checked step by step. It will be upgraded to an executed entry (with real console output and screenshots) after the next home-lab session; until then it proves *method*, and I describe it that way in interviews.

## Objective

Walk the full authorised-assessment loop on a target built to be vulnerable: recon → vulnerability confirmation → controlled exploitation → post-exploitation enumeration → mitigation. The point is not the shell; the point is understanding what the defender sees at each step.

## Lab setup (authorised targets only)

- **Analyst VM:** Kali Linux (Metasploit Framework preinstalled) on an isolated host-only/internal network — **no route to the internet or home LAN**.
- **Target VM:** Metasploitable 2 (or an equivalent deliberately vulnerable image) on the same isolated network, snapshot taken before starting so it can be reset.
- **Authorisation:** both VMs are mine, on my hardware, on an isolated segment. This procedure is never run against systems I don't own or lack written permission to test.

## Procedure

### 1. Recon (from Lab 01)

```bash
nmap -sV -sC -oA lab03-recon <target-lab-ip>
```

Pick **one** service/version finding to pursue (e.g. an outdated FTP or SMB service). One thread at a time keeps the exercise interpretable.

### 2. Vulnerability confirmation (no exploitation yet)

```bash
# In msfconsole: find modules matching the service/version from recon
search <service> <version>
# Prefer auxiliary/scanner modules first — confirm the condition exists
use auxiliary/scanner/<matching-check>
set RHOSTS <target-lab-ip>
run
```

A scanner hit confirms the vulnerable condition without firing an exploit — the same discipline as validating an alert before escalating it.

### 3. Controlled exploitation

```bash
use exploit/<matching-module>
show options          # read every required option; set only what's needed
set RHOSTS <target-lab-ip>
set PAYLOAD <lab-appropriate payload>
check                 # if the module supports it — confirm before exploiting
exploit
```

Rules I hold in the lab: one exploit attempt at a time; note the exact module, options, and time; if it fails, read the error and the module notes before retrying — no blind module-spraying.

### 4. Post-exploitation enumeration (defender's view)

From the session, enumerate only what a defender would need to scope impact:

```bash
whoami; id; hostname; ip a        # whose context, which host
cat /etc/os-release               # patch level story
ss -tlnp                          # what else is listening (compare Lab 01 scan)
ls /home                          # blast radius: whose data is reachable
```

Then stop. No persistence, no credential dumping, no lateral movement — those exceed the learning objective of this lab and are out of scope for my current skill claims.

### 5. Teardown and mitigation notes

- Reset the target VM from snapshot.
- Write the mitigation for the exploited service: patch/upgrade path, configuration hardening, network control (e.g. service should not be reachable from user segments), and the **detection** that would have caught it (log source + rule idea — fed into Lab 04's mapping).

## What the defender sees (the part that matters for SOC work)

| Attack step | Telemetry it generates | Detection idea |
|---|---|---|
| Port/service scan | Burst of connections to many ports from one source | Threshold alert on distinct destination ports per source per minute |
| Scanner module run | Service-specific probe patterns in service logs | Signature/anomaly rule on probe strings |
| Exploit attempt | Service crash or anomalous request, then a new outbound connection (reverse shell) | Alert on server-initiated outbound connections to new destinations |
| Post-exploitation enum | Rapid `whoami`/`id`/network commands in a service account context | Alert on shell spawned by a service process (e.g. web/FTP daemon → shell) |

## Honest scope

This is coursework-plus-self-study level: B.Tech CSE (Cyber Security) labs and Google Cybersecurity Certificate material, practised in a home lab. I am not a professional penetration tester and don't claim production pentest experience. What this lab does prove: I can run the standard workflow methodically, stay inside authorisation, and translate each step into the telemetry a SOC analyst would triage — which is the direction my career is aimed (SOC/support-security roles).
