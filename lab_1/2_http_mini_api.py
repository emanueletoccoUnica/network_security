from flask import Flask, jsonify, request
from itertools import count

HOST = "0.0.0.0"
PORT = 8080

app = Flask(__name__)

notes = {}
next_id = count()

@app.route("/")
def status():
    return ""

@app.route("/echo")
def echo(): 
    msg = request.args.get('msg')
    return jsonify({"msg": msg})

@app.route("/notes", methods = ['POST'])
def create_note():
    if request.content_type != "application/json":
        return jsonify("Not JSON"), 415
    
    note = request.get_json(silent=True)
    if note is None:
        return jsonify("Malformed JSON"), 400

    if "text" not in note.keys():
        return jsonify("Not text"), 400

    if not isinstance(note["text"], str):
        return jsonify("Not string"), 400

    if note:
        note_id = next(next_id)
        notes[note_id] = note["text"]
        return jsonify({"id": note_id}), 201

@app.route("/notes/<int:note_id>", methods = ['GET', 'DELETE'])
def get_note(note_id):
    if request.method == 'DELETE' and note_id in notes.keys():
        notes.pop(note_id)
        return jsonify(f"Deleted {note_id}"), 204
            
    if note_id in notes.keys():
        return jsonify({"id": note_id, "text": notes[note_id]})
    
    return jsonify("Not found"), 404

if __name__ == "__main__":
    app.run(host=HOST, port=PORT)

# netsec{1m_4_t34p0t_418_85a23403}