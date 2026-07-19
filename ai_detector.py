#!/usr/bin/env python3
import time
import re
import os
from collections import defaultdict
from sklearn.ensemble import IsolationForest
import numpy as np

LOGFILE = "/var/log/snort/alert"
AI_LOG = "/root/ai_detections.log"
WINDOW_SECONDS = 5

def new_baseline():
    return [1, 1, 0, 1, 2, 1, 0, 1, 1, 2]

print("Starting AI anomaly detector...")
open(AI_LOG, "a").close()

with open(LOGFILE, "r") as f:
    f.seek(0, 2)
    position = f.tell()

ip_counts_history = defaultdict(new_baseline)

while True:
    with open(LOGFILE, "r") as f:
        f.seek(position)
        lines = f.readlines()
        position = f.tell()

    window_counts = defaultdict(int)
    for line in lines:
        match = re.search(r'(\d+\.\d+\.\d+\.\d+):?\d* ->', line)
        if match:
            ip = match.group(1)
            window_counts[ip] += 1

    for ip, count in window_counts.items():
        history = ip_counts_history[ip][-15:]
        X = np.array(history).reshape(-1, 1)
        model = IsolationForest(contamination=0.15, random_state=42)
        model.fit(X)
        prediction = model.predict([[count]])

        if prediction[0] == -1:
            msg = f"{time.strftime('%Y-%m-%d %H:%M:%S')} - AI FLAGGED ANOMALY: {ip} sent {count} alerts in {WINDOW_SECONDS}s (baseline avg ~{np.mean(history):.1f})"
            print(msg)
            with open(AI_LOG, "a") as af:
                af.write(msg + "\n")

        ip_counts_history[ip].append(count)

    time.sleep(WINDOW_SECONDS)
