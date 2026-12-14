import subprocess
from pathlib import Path
from collections import defaultdict

BASE = Path(__file__).resolve().parent
CAPTURE_FILE = BASE / "capture-3_2.pcap"
CLEARTEXT_FILE = BASE / "expense-form.txt"

cmd = ["tshark", "-r", CAPTURE_FILE, 
        "-Y", "wlan.ta==3c:22:fb:d1:fe:f5 && wlan.fc.type==2 && wlan.fc.protected==1 && wlan.fc.retry==0 && data.len>56", 
        "-T", "fields",
        "-e", "wlan.ccmp.extiv",
        "-e", "frame.number", 
        "-e", "data.data"]

result = subprocess.run(cmd, capture_output=True, text=True)
if result.returncode != 0:
    raise Exception("tshark exited with errors.")

fields = result.stdout

# group frames by PN
groups = defaultdict(list)
for line in fields.splitlines():
    parts = line.split()
    # Invalid line
    if len(parts) < 3:
        continue
    pn, frame, data = parts[0], parts[1], parts[2]
    groups[pn].append(data)

cleartext_file = open(CLEARTEXT_FILE, "rb").read()

for pn, data in groups.items():
    if len(data) < 2:
        continue
    # Bitwise XOR, skipping the first 48 bytes 
    pad = bytes(x ^ y for x, y in zip(bytes.fromhex(data[0]), bytes.fromhex(data[1])))[48:]
    for off in range(len(cleartext_file)):
        # XOR between pad and offset, keeping only the TCP payload
        guess = bytes(pad[k] ^ cleartext_file[off + k] for k in range(min(len(pad), len(cleartext_file) - off)))[:-8]
        if "netsec" in guess.decode():
            print(guess)
            break

# netsec{c404583e6823216e80adc3885aa0c35c}