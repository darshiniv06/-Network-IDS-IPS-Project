#!/usr/bin/env python3
import subprocess
import time
import re
import os

SNORT_LOG = "/var/log/snort/alert"
AI_LOG = "/root/ai_detections.log"
BLOCKLOG = "/root/blocked_ips.log"
WHITELIST_FILE = "/root/whitelist.txt"

blocked_ips = set()

def load_whitelist():
    if os.path.exists(WHITELIST_FILE):
        with open(WHITELIST_FILE) as f:
            return set(line.strip() for line in f if line.strip())
    return set()

def get_severity(msg):
    if "Port Scan" in msg or "Brute Force" in msg:
        return "HIGH"
    elif "MITM" in msg or "Redirect" in msg:
        return "HIGH"
    elif "Destination Unreachable" in msg:
        return "MEDIUM"
    else:
        return "LOW"

def block_ip(ip, reason):
    whitelist = load_whitelist()
    if ip in whitelist:
        print(f"[SKIPPED] {ip} is whitelisted, not blocking")
        return
    if ip not in blocked_ips:
        print(f"[ALERT] Detected attack from {ip} ({reason})")
        subprocess.run(["iptables", "-A", "INPUT", "-s", ip, "-j", "DROP"])
        print(f"[BLOCKED] {ip} has been blocked ({reason})")
        blocked_ips.add(ip)
        with open(BLOCKLOG, "a") as bf:
            bf.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} - BLOCKED {ip} - Reason: {reason}\n")

print("Starting auto-block monitor (Snort rules + AI anomalies)...")

snort_pos = 0
ai_pos = 0
if os.path.exists(SNORT_LOG):
    with open(SNORT_LOG, "r") as f:
        f.seek(0, 2)
        snort_pos = f.tell()
if os.path.exists(AI_LOG):
    with open(AI_LOG, "r") as f:
        f.seek(0, 2)
        ai_pos = f.tell()

while True:
    if os.path.exists(SNORT_LOG):
        with open(SNORT_LOG, "r") as f:
            f.seek(snort_pos)
            new_lines = f.readlines()
            snort_pos = f.tell()
        for line in new_lines:
            match = re.search(r'(\d+\.\d+\.\d+\.\d+):?\d* ->', line)
            if match:
                ip = match.group(1)
                if ip.startswith("172.20.0.2"):
                    severity = get_severity(line)
                    if severity == "HIGH":
                        block_ip(ip, "Rule-based detection (HIGH severity)")

    if os.path.exists(AI_LOG):
        with open(AI_LOG, "r") as f:
            f.seek(ai_pos)
            new_lines = f.readlines()
            ai_pos = f.tell()
        for line in new_lines:
            match = re.search(r'(\d+\.\d+\.\d+\.\d+) sent', line)
            if match:
                ip = match.group(1)
                if ip.startswith("172.20.0.2"):
                    block_ip(ip, "AI anomaly detection")

    time.sleep(2)
