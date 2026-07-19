# Network IDS/IPS — Intrusion Detection & Prevention System

A multi-layer network security lab that detects real attacks in real time, automatically blocks attackers, and visualizes everything on a live dashboard — built with Snort, Docker, Python, and machine learning.

## Overview

This project simulates a small network with an attacker machine and a protected server. It combines three layers of detection — signature-based rules, protocol-level analysis, and machine learning anomaly detection — with an automated response system that blocks malicious traffic without human intervention.

## Architecture

```
[Attacker container(s)]  ---attack--->  [Victim container]
   Kali Linux, Nmap, Hydra                  - Snort IDS engine
                                             - Python auto-block script
                                             - Python AI anomaly detector
                                             - Flask live dashboard
```

**Design note:** The IDS engine runs directly on the victim machine (host-based IDS) rather than a separate network sensor, after discovering that Docker's default bridge networking doesn't allow a third container to observe traffic between two other containers without advanced port mirroring.

## Tech Stack

| Tool | Purpose |
|---|---|
| Docker | Isolated container network simulating attacker/victim machines |
| Snort | Industry-standard IDS/IPS engine |
| Python | Automated response, AI detection, dashboard backend |
| Flask | Live web dashboard |
| scikit-learn | Isolation Forest — ML-based anomaly detection |
| iptables | Firewall enforcement for automated blocking |
| Nmap / Hydra | Attack simulation tools (port scanning, brute-force) |

## Detection Rules

13 custom Snort rules covering:
- **Reconnaissance** — Port scan detection
- **Availability attacks** — SYN Flood / DoS detection
- **Credential attacks** — SSH brute-force detection
- **Protocol-level analysis** — ICMP type-specific rules (Echo Request/Reply, Destination Unreachable, Redirect/MITM)
- **Web application attacks (OWASP Top 10)** — SQL Injection and XSS payload detection

See [`local.rules`](./local.rules) for the full rule set with inline documentation.

## Machine Learning Layer

An Isolation Forest model (`ai_detector.py`) continuously learns each source IP's normal traffic volume and flags statistically unusual spikes — catching attack patterns that don't match any specific pre-written rule, rather than relying solely on fixed thresholds.

## Automated Response (IPS)

`auto_block.py` watches both the Snort alert log and the AI detection log. When a high-severity threat is identified, it automatically blocks the attacker's IP via `iptables` — with:
- **Severity classification** (only high-severity events trigger blocking)
- **Whitelist protection** to prevent blocking trusted IPs

## Live Dashboard

`dashboard.py` serves a real-time Flask web dashboard showing total alerts, blocked IPs (with reasons), AI-flagged anomalies, and the full alert log — auto-refreshing every 3 seconds.

## Proof of Concept

Before/after connectivity test demonstrating the full detect → block pipeline:

```
BEFORE attack:  3 packets transmitted, 3 received, 0% packet loss
[attack detected, IP automatically blocked]
AFTER attack:   3 packets transmitted, 0 received, 100% packet loss
```

## Challenges & Solutions

| Challenge | Solution |
|---|---|
| VirtualBox VMs repeatedly crashed | Switched to Docker for lighter, more reliable containers |
| Sensor container couldn't see attacker↔victim traffic | Moved Snort to run directly on the victim (host-based IDS pattern) |
| Docker blocked firewall modification by default | Recreated container with `--cap-add=NET_ADMIN` |

## Future Improvements

- Tune SSH brute-force rule thresholds for more consistent detection
- Build a labeled dataset with confusion matrix evaluation for the ML layer
- Add auto-unblock after a cooldown period
- Persist logs in a database for historical trend analysis
- Deploy a test web application to fully exercise the SQLi/XSS rules

## Files

| File | Description |
|---|---|
| `local.rules` | Custom Snort detection rules |
| `auto_block.py` | Automated IP blocking with severity classification and whitelist |
| `ai_detector.py` | Machine learning anomaly detection (Isolation Forest) |
| `dashboard.py` | Live Flask web dashboard |
| `whitelist.txt` | Trusted IPs excluded from auto-blocking |
