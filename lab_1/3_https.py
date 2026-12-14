from flask import Flask, jsonify, request, make_response, session
import ssl 
import threading
import secrets
from pathlib import Path

BASE = Path(__file__).resolve().parent
CERT_FILE = BASE / "server.crt"
KEY_FILE = BASE / "server.key"
CA_FILE = BASE / "ca.crt"

app = Flask(__name__)

app.secret_key = secrets.token_urlsafe()
app.config.update(
    SESSION_COOKIE_SECURE=True,
    SESSION_COOKIE_HTTPONLY=True,
)

@app.route("/")
def status():
    return ""

@app.route("/login", methods = ['POST'])
def login():

    login = request.get_json()

    user = login.get("user")
    password = login.get("password")

    if password != "netsec":
        return jsonify("wrong password"), 401

    session["user"] = user
    return jsonify({"user": user})

@app.route("/me")
def me():
    user = session.get("user")
    if user:
        return jsonify({"user": user})
    
    return jsonify("no cookies"), 401

@app.route("/whoami")
def whoami():
    cn = request.environ["werkzeug.socket"].getpeercert()["subject"][0][0][1]
    return cn

# create a context for the server 
def create_context():
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certfile=CERT_FILE, keyfile=KEY_FILE)
    return context

def tls_server(context : ssl.SSLContext):
    app.run(host="0.0.0.0", port=8443, ssl_context=context)

def mtls_server(context : ssl.SSLContext):
    app.run(host="0.0.0.0", port=8444, ssl_context=context)

if __name__ == "__main__":
    
    tls_context = create_context()
    mtls_context = create_context()
    mtls_context.load_verify_locations(cafile=CA_FILE)
    mtls_context.verify_mode = ssl.CERT_REQUIRED

    # Threading to keep both servers in the same file
    tls = threading.Thread(target=tls_server, args=(tls_context, ))
    mtls = threading.Thread(target=mtls_server, args=(mtls_context, ))

    tls.start()
    mtls.start()

    tls.join()
    mtls.join()

# netsec{mTLS_wh0_4r3_y0u_dc88874c}