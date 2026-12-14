from flask import Flask, Response, request

HOST = "0.0.0.0"
PORT = 8090

app = Flask(__name__)

last_token = ""

def text(body, status=200):
    return Response(body, status=status, mimetype="text/plain")


@app.get("/")
def index():
    return ""


@app.post("/claim")
def claim_post():
    # Global variable to share the token in memory
    global last_token
    last_token = request.get_data(as_text=True).strip()
    return "OK", 200


@app.get("/claim")
def claim_get():
    return last_token


if __name__ == "__main__":
    app.run(host=HOST, port=PORT)

# netsec{h1dd3n_bu7_n0t_f0rg0tt3n_48138699}