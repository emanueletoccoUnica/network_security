import subprocess
from pathlib import Path

BASE = Path(__file__).resolve().parent
CAPTURE_FILE = BASE / "capture-3_1.pcap"

cmd = [
    "tshark", "-2" ,
    "-r", CAPTURE_FILE,
    "-Y", 'bluetooth.src == a4:c1:38:b5:e8:37 && btatt.opcode == 0x1b && btatt.handle == 0x0032',
    "-T", "fields",
    "-e", "btatt.value",
]

result = subprocess.run(cmd, capture_output=True, text=True)
if result.returncode != 0: 
    raise Exception("tshark execution error.")

result = result.stdout
stream = {}
for l in result.splitlines():
    # Split notification (sequence (2 little-endian bytes) | text)
    n = int.from_bytes(bytes.fromhex(l[:2]), "little")
    value = bytes.fromhex(l[2:]).decode()
    stream[n] = value

result = "".join(stream[i] for i in sorted(stream))
print(result)

# netsec{d08b7ba2aef747f76d841279100d49b1}


