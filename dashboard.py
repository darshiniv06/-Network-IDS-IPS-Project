from flask import Flask, render_template_string
import re

app = Flask(__name__)
LOGFILE = "/var/log/snort/alert"
BLOCKLOG = "/root/blocked_ips.log"
AI_LOG = "/root/ai_detections.log"

HTML = """
<!DOCTYPE html>
<html><head><title>IDS/IPS Live Dashboard</title>
<meta http-equiv="refresh" content="3">
<style>
body{font-family:Arial;background:#0f1115;color:#e8e9ec;padding:30px}
h1{font-size:22px}
h2{font-size:16px;margin-top:30px;color:#e5484d}
table{width:100%;border-collapse:collapse;margin-top:12px}
th,td{padding:10px;border-bottom:1px solid #2a2f3a;text-align:left;font-size:13px}
th{color:#9aa0ac}
.stat{display:inline-block;background:#171a21;border:1px solid #2a2f3a;border-radius:10px;padding:16px 24px;margin-right:14px}
.stat .n{font-size:26px;font-weight:600;color:#e5484d}
.stat .l{font-size:12px;color:#9aa0ac}
.badge{background:#3a1414;color:#ff6b6b;padding:3px 10px;border-radius:20px;font-size:11px;font-weight:600}
.badge-ai{background:#1a2e3a;color:#5aa9e6;padding:3px 10px;border-radius:20px;font-size:11px;font-weight:600}
</style></head>
<body>
<h1>Network IDS/IPS Live Dashboard</h1>
<div class="stat"><div class="n">{{count}}</div><div class="l">Total alerts</div></div>
<div class="stat"><div class="n">{{blocked_count}}</div><div class="l">IPs blocked</div></div>
<div class="stat"><div class="n">{{ai_count}}</div><div class="l">AI anomalies flagged</div></div>

<h2>Blocked IPs (IPS action taken)</h2>
<table>
<tr><th>Time</th><th>IP</th><th>Reason</th><th>Status</th></tr>
{% for b in blocks %}
<tr><td>{{b.time}}</td><td>{{b.ip}}</td><td>{{b.reason}}</td><td><span class="badge">BLOCKED</span></td></tr>
{% endfor %}
</table>

<h2>AI Anomaly Detections</h2>
<table>
<tr><th>Time</th><th>Detail</th></tr>
{% for a in ai_alerts %}
<tr><td>{{a}}</td><td><span class="badge-ai">AI FLAGGED</span></td></tr>
{% endfor %}
</table>

<h2>Alert log (IDS detection)</h2>
<table>
<tr><th>Time</th><th>Alert</th><th>Source</th><th>Destination</th></tr>
{% for a in alerts %}
<tr><td>{{a.time}}</td><td>{{a.msg}}</td><td>{{a.src}}</td><td>{{a.dst}}</td></tr>
{% endfor %}
</table>
</body></html>
"""

@app.route("/")
def index():
    alerts = []
    try:
        with open(LOGFILE) as f:
            for line in f:
                m = re.match(r'([\d/:.\-]+)\s+\[\*\*\].*?\]\s+(.*?)\s+\[\*\*\].*?\{.*?\}\s+(\S+)\s+->\s+(\S+)', line)
                if m:
                    alerts.append({"time": m.group(1), "msg": m.group(2), "src": m.group(3), "dst": m.group(4)})
    except FileNotFoundError:
        pass

    blocks = []
    try:
        with open(BLOCKLOG) as f:
            for line in f:
                parts = line.strip().split(" - BLOCKED ")
                if len(parts) == 2:
                    rest = parts[1].split(" - Reason: ")
                    ip = rest[0]
                    reason = rest[1] if len(rest) > 1 else "Unknown"
                    blocks.append({"time": parts[0], "ip": ip, "reason": reason})
    except FileNotFoundError:
        pass

    ai_alerts = []
    try:
        with open(AI_LOG) as f:
            ai_alerts = [line.strip() for line in f.readlines()]
    except FileNotFoundError:
        pass

    return render_template_string(HTML, alerts=alerts[::-1], count=len(alerts),
                                   blocks=blocks[::-1], blocked_count=len(blocks),
                                   ai_alerts=ai_alerts[::-1], ai_count=len(ai_alerts))

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
