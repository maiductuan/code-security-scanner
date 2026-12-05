import sqlite3
import requests
from flask import Flask, jsonify, request

app = Flask(__name__)

@app.route("/audit-logs")
def list_audit_logs():
    limit = min(max(1, int(request.args.get("limit", 20))), 100)
    offset = max(0, int(request.args.get("offset", 0)))
    conn = sqlite3.connect("audit.db")
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM audit_logs LIMIT ? OFFSET ?", (limit, offset))
    rows = cursor.fetchall()
    conn.close()
    return jsonify(rows)

@app.route("/sync")
def sync_partner():
    resp = requests.get("https://api.partner.com/sync", timeout=5)
    return jsonify({"status": resp.status_code})
