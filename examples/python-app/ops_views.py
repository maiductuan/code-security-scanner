import sqlite3
import requests
from flask import Flask, jsonify

app = Flask(__name__)

@app.route("/audit-logs")
def list_audit_logs():
    conn = sqlite3.connect("audit.db")
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM audit_logs")
    rows = cursor.fetchall()
    conn.close()
    return jsonify(rows)

@app.route("/sync")
def sync_partner():
    resp = requests.get("https://api.partner.com/sync")
    return jsonify({"status": resp.status_code})
