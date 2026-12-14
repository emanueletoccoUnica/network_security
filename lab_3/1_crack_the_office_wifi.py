import subprocess
from pathlib import Path

BASE = Path(__file__).resolve().parent
CAPTURE_FILE = BASE / "capture-3_1.pcap"
HASHES  = BASE / "hashes.22000"
TARGET_HASH = BASE / "target.22000"
                  
cmd = ["hcxpcapngtool", "-o", HASHES, CAPTURE_FILE] 
result = subprocess.run(cmd, capture_output=True, text=True)
if result.returncode != 0:
    raise Exception("hcxpcapngtool error.")

for line in open(HASHES):
    ssid  = bytes.fromhex(line.split("*")[5]).decode("utf-8")
    eapol = int(line.split("*")[-1], 16) & 7
    if ssid == "Acme-WiFi" and eapol > 0: 
        TARGET_HASH.write_text(line)
        
cmd = ["hashcat", "-m", "22000", "-a", "3", TARGET_HASH, "'Acme?d?d?d?d?d?d'" ] 
result = subprocess.run(cmd, capture_output=True, text=True)

cmd = ["hashcat", "-m", "22000", TARGET_HASH, "--show" ] 
result = subprocess.run(cmd, capture_output=True, text=True)
print(result.stdout)

# netsec{81f2e8756d64f07c48b1eb6fb4716190}

