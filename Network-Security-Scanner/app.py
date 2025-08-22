import os
import sqlite3
from datetime import datetime
from flask import Flask, render_template, request, redirect, url_for, jsonify
import nmap  # requires Nmap installed

DB_PATH = os.path.join(os.path.dirname(__file__), "scanner.db")

app = Flask(__name__)

def init_db():
    con = sqlite3.connect(DB_PATH)
    cur = con.cursor()
    cur.execute("""
    CREATE TABLE IF NOT EXISTS scans(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        target TEXT NOT NULL,
        ports TEXT,
        arguments TEXT,
        result_json TEXT,
        created_at TEXT NOT NULL
    )
    """)
    con.commit()
    con.close()

@app.route("/")
def index():
    con = sqlite3.connect(DB_PATH)
    cur = con.cursor()
    cur.execute("SELECT id, target, ports, arguments, created_at FROM scans ORDER BY id DESC LIMIT 50")
    rows = cur.fetchall()
    con.close()
    return render_template("index.html", scans=rows)

@app.route("/scan", methods=["POST"])
def scan():
    target = request.form.get("target", "").strip()
    ports = request.form.get("ports", "").strip()  # e.g., "1-1024" or "22,80,443"
    extra = request.form.get("arguments", "-T4 -Pn").strip()

    if not target:
        return jsonify({"error": "Target required"}), 400

    nm = nmap.PortScanner()
    try:
        if ports:
            nm.scan(hosts=target, ports=ports, arguments=extra)
        else:
            nm.scan(hosts=target, arguments="-F " + extra)  # fast top ports
    except Exception as e:
        return jsonify({"error": f"Scan failed: {e}"}), 500

    result = nm._scan_result
    result_json = jsonify(result).get_data(as_text=True)

    con = sqlite3.connect(DB_PATH)
    cur = con.cursor()
    cur.execute("INSERT INTO scans (target, ports, arguments, result_json, created_at) VALUES (?, ?, ?, ?, ?)",
                (target, ports, extra, result_json, datetime.utcnow().isoformat()))
    con.commit()
    scan_id = cur.lastrowid
    con.close()

    return jsonify({"ok": True, "scan_id": scan_id})

@app.route("/scan/<int:scan_id>")
def scan_detail(scan_id):
    con = sqlite3.connect(DB_PATH)
    cur = con.cursor()
    cur.execute("SELECT result_json FROM scans WHERE id=?", (scan_id,))
    row = cur.fetchone()
    con.close()
    if not row:
        return "Not found", 404
    return row[0], 200, {"Content-Type": "application/json"}

@app.route("/delete/<int:scan_id>", methods=["POST"])
def delete_scan(scan_id):
    con = sqlite3.connect(DB_PATH)
    cur = con.cursor()
    cur.execute("DELETE FROM scans WHERE id=?", (scan_id,))
    con.commit()
    con.close()
    return redirect(url_for("index"))

if __name__ == "__main__":
    init_db()
    app.run(debug=True)
