import re, subprocess
from statistics import median
from pathlib import Path

NAT = "198.51.100.7"
THRESHOLD = 2

BASE = Path(__file__).resolve().parent
CAPTURE_FILE = BASE / "capture-3_1.pcap"

cmd = ["tshark", "-r", CAPTURE_FILE, 
        "-Y", f"ip.src == {NAT}", 
        "-T", "fields",
        "-e", "tcp.stream", "-e", "tcp.analysis.ack_rtt",
        "-e", "http.request.method", "-e", "http.request.uri", "-e", "http.request.line"]

result = subprocess.run(cmd, capture_output=True, text=True)
if result.returncode != 0: 
    raise Exception("tshark execution error.")

result = result.stdout
packets = {}
admin_n = None
for line in result.splitlines():
    conn_n, ack_rtt, method, uri, headers = line.split("\t")
    # The first time the TCP stream is added to the dictionary
    p = packets.setdefault(conn_n, {"rtt": [], "parts": []})
    # RTT sample is added to the connection
    if ack_rtt:
        p["rtt"].append(float(ack_rtt))
    # X-Trace-6 digit variable is extracted, if the request contains it
    if "X-Trace: " in headers:
        p["parts"].extend(re.findall(r"X-Trace: (\d)-(\w{6})", headers))
    # Trace which connection performed the POST request to log in
    if method == "POST" and uri == "/admin/login":
        admin_n = conn_n

# Median RTT
medians = {s: median(p["rtt"]) * 1000 for s, p in packets.items() if p["rtt"]}

# If median RTT is close to the POST RTT, the host is the same 
flag = {}
for s, m in medians.items():
    # Threshold is given as constant to make the task easier
    if abs(m - medians[admin_n]) <= THRESHOLD:
        for n, h in packets[s]["parts"]:
            flag[int(n)] = h

# Sort elements and join them to obtain the flag
print("netsec{" + "".join(flag[n] for n in sorted(flag)) + "}")

# netsec{c9c6deaf53b3c18bd02028fcb19d1198d99c654edc253160}