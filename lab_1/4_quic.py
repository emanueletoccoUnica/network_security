import asyncio
import hashlib
from pathlib import Path
from hypercorn.asyncio import serve
from hypercorn.config import Config
from quart import Quart, Response, request

BASE = Path(__file__).resolve().parent
CERT_FILE = BASE / "server.crt"
KEY_FILE = BASE / "server.key"
PORT = 4433

app = Quart(__name__)

@app.get("/")
async def index():
    return ""

@app.get("/proto")
async def proto():
    return Response(f"HTTP/{request.http_version}", content_type="text/plain")


@app.post("/hash")
async def hash():
    body = await request.get_data()
    return Response(hashlib.sha256(body).hexdigest(), content_type="text/plain")


def make_config():
    config = Config()
    config.certfile = CERT_FILE
    config.keyfile = KEY_FILE
    # TCP port is being served
    config.bind = [f"0.0.0.0:{PORT}"]
    # UDP port is being served
    config.quic_bind = [f"0.0.0.0:{PORT}"]
    # Alt-Svc header to let clients upgrade from TCP to HTTP/3
    config.alt_svc_headers = [f'h3=":{PORT}"']
    return config


if __name__ == "__main__":
    asyncio.run(serve(app, make_config()))

# netsec{UDP_bu7_w1th_f33l1ng5_04d23e8e}