from flask import Flask, request, jsonify, send_from_directory
from flask_cors import CORS
from scanner import scan_url, scan_file
import os

app = Flask(__name__)
CORS(app)  # Fix: allow browser requests from the HTML frontend
app.config["MAX_CONTENT_LENGTH"] = 32 * 1024 * 1024  # 32 MB max upload


@app.route("/")
def index():
    # Fix: render_template only works for files inside a /templates folder.
    # send_from_directory works for files in the same directory as app.py.
    return send_from_directory(os.path.dirname(__file__), "LinkShield_frontend.html")


@app.route("/scan/url", methods=["POST"])
def api_scan_url():
    body = request.get_json(silent=True) or {}
    url = (body.get("url") or "").strip()
    if not url:
        return jsonify({"error": "No URL provided"}), 400
    result = scan_url(url)
    return jsonify(result)


@app.route("/scan/file", methods=["POST"])
def api_scan_file():
    f = request.files.get("file")
    if not f:
        return jsonify({"error": "No file uploaded"}), 400
    data = f.read()
    result = scan_file(f.filename, data)
    return jsonify(result)


if __name__ == "__main__":
    app.run(debug=True, port=5000)
