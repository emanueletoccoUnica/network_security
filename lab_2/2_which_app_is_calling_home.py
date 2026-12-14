import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
CAPTURE_FILE = HERE / "capture-3_2.pcap"

# The server name must contain syncbridge and extract ja_4 fingerprint
cmd = [
    "tshark", "-r", CAPTURE_FILE,
    "-Y", 'tls.handshake.type == 1 and tls.handshake.extensions_server_name contains "syncbridge"',
    "-T", "fields",
    "-e", "tls.handshake.ja4",
]

result = subprocess.run(cmd, capture_output=True, text=True)
if result.returncode != 0:
    raise Exception("tshark exited with errors.")

ja_4 = result.stdout

# Filter by ja_4 to obtain every connection, host-independent
cmd = [
    "tshark", "-r", CAPTURE_FILE,
    "-Y", f"tls.handshake.ja4 == {ja_4}",
    "-T", "fields",
    "-e", "tls.handshake.extensions_server_name",
]

result = subprocess.run(cmd, capture_output=True, text=True)

result = result.stdout.strip().splitlines()
# Only SNI is preserved to obtain the flag
flag = "".join(l.split(".")[0] for l in result)
print(f"netsec{{{flag}}}")

# netsec{3a21522a5daf1c627ddfe655857cfea69bbfdedcc7231018}