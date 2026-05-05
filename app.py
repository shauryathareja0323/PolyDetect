from flask import Flask, request, jsonify, send_file
from flask_cors import CORS
from detector import dispatch_analyse, MAX_FILE_SIZE
import os

app = Flask(__name__)
CORS(app)  # Allow cross-origin requests from frontend served on a different port

# Reject uploads larger than 10 MB before they reach the analyser
app.config["MAX_CONTENT_LENGTH"] = MAX_FILE_SIZE


@app.errorhandler(413)
def request_entity_too_large(e):
    return jsonify({"error": f"File too large. Maximum allowed size is {MAX_FILE_SIZE // (1024 * 1024)} MB."}), 413


@app.route("/")
def index():
    return send_file("index.html")


@app.route("/scan", methods=["POST"])
def scan():
    if "file" not in request.files:
        return jsonify({"error": "No file uploaded"}), 400

    f = request.files["file"]
    content = f.read()
    file_name = f.filename or "unknown"

    report = dispatch_analyse(content, file_name)
    return jsonify(report.__dict__)


if __name__ == "__main__":
    # Use FLASK_DEBUG=true env var to enable debug mode; off by default
    debug = os.getenv("FLASK_DEBUG", "false").lower() == "true"
    app.run(debug=debug)
