"""PhishGuard web interface.

    python phishguard/app.py [port]      ->  http://127.0.0.1:5050

Port 5050 by default, so it never collides with other Flask projects on Flask's usual 5000.
"""

import sys

from flask import Flask, jsonify, render_template, request

from engine import PhishGuard

app = Flask(__name__)
guard = PhishGuard.load()


@app.get("/")
def index():
    return render_template("index.html")


@app.post("/api/check")
def check():
    url = (request.get_json(silent=True) or {}).get("url", "").strip()
    if not url or len(url) > 2048:
        return jsonify(error="Enter a URL up to 2,048 characters."), 400
    return jsonify(guard.classify(url))


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(sys.argv[1]) if len(sys.argv) > 1 else 5050)
