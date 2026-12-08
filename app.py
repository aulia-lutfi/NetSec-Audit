import subprocess
import xml.etree.ElementTree as ET
import sqlite3
import json
import ipaddress
import re
import os
import time
from datetime import datetime
from flask import Flask, render_template, request, redirect, url_for, flash, Response, jsonify

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY", "dev-only-change-me")
DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "audit.db")

def init_db():
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS authorized_targets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                asset_name TEXT NOT NULL,
                target_ip TEXT UNIQUE NOT NULL,
                approval_ref TEXT NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target_ip TEXT NOT NULL,
                scanned_at TEXT NOT NULL,
                duration TEXT,
                results_json TEXT NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS asset_baselines (
                target_ip TEXT PRIMARY KEY,
                scan_id INTEGER NOT NULL,
                updated_at TEXT NOT NULL
            )
        """)
        conn.execute("""
            INSERT OR IGNORE INTO authorized_targets (asset_name, target_ip, approval_ref)
            VALUES ('Localhost Kali Workstation', '127.0.0.1', 'LAB-INT-001'),
                   ('Nmap Official Test Server', 'scanme.nmap.org', 'EXT-TEST-002')
        """)

def assess_risk(port_id, service):
    high_ports = {"21", "23", "3306", "445", "5432", "3389", "5900"}
    medium_ports = {"22", "80", "8080"}
    if port_id in high_ports or service in {"telnet", "ftp", "mysql", "postgresql"}:
        return "High", "Layanan tidak terenkripsi atau berisiko tinggi jika terbuka luas."
    if port_id in medium_ports or service in {"ssh", "http"}:
        return "Medium", "Perlu pembatasan akses atau enkripsi (mis. HTTPS/SSH key)."
    if port_id == "443" or service in {"https", "ssl", "https-alt"}:
        return "Low", "Layanan terenkripsi standar; pastikan konfigurasi TLS tetap mutakhir."
    return "Low", "Layanan standar teridentifikasi."

def valid_target(value):
    value = (value or "").strip()
    if len(value) > 253 or not value:
        return False
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        if not re.fullmatch(r"(?i)(?=.{1,253}\.?$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))*\.?", value):
            return False
        return True

def parse_and_diff(xml_output, baseline_json=None):
    root = ET.fromstring(xml_output)
    finished = root.find(".//finished")
    duration = finished.get("elapsed") if finished is not None else "0"

    current_ports = []
    for port in root.findall(".//port"):
        state_el = port.find("state")
        if state_el is None or state_el.get("state") != "open":
            continue
        port_id = port.get("portid")
        proto = port.get("protocol")
        svc_el = port.find("service")
        service = svc_el.get("name") if svc_el is not None else "unknown"
        product = svc_el.get("product", "-") if svc_el is not None else "-"
        version = svc_el.get("version", "") if svc_el is not None else ""
        full_product = f"{product} {version}".strip()
        risk_level, risk_note = assess_risk(port_id, service)

        current_ports.append({
            "port": f"{port_id}/{proto}",
            "service": service,
            "product": full_product,
            "risk_level": risk_level,
            "risk_note": risk_note
        })

    prev_map = {p["port"]: p for p in json.loads(baseline_json)} if baseline_json else {}
    curr_map = {p["port"]: p for p in current_ports}
    final_findings = []

    for port_key, item in curr_map.items():
        if not baseline_json:
            status = "BASELINE"
        elif port_key not in prev_map:
            status = "NEW_PORT"
        elif (item["product"] != prev_map[port_key].get("product")
              or item["service"] != prev_map[port_key].get("service")):
            status = "MODIFIED"
        else:
            status = "UNCHANGED"
        final_findings.append({**item, "diff_status": status})

    for port_key, item in prev_map.items():
        if port_key not in curr_map:
            final_findings.append({**item, "diff_status": "CLOSED_PORT"})

    return duration, final_findings

def get_dashboard_summary():
    """Build executive metrics from each whitelisted asset's latest scan and active baseline."""
    with sqlite3.connect(DB_PATH) as conn:
        assets = conn.execute("""
            SELECT a.target_ip,
                (SELECT h.results_json FROM scan_history h
                 WHERE h.target_ip = a.target_ip ORDER BY h.id DESC LIMIT 1) AS latest_results,
                (SELECT h.results_json FROM asset_baselines b
                 JOIN scan_history h ON h.id = b.scan_id
                 WHERE b.target_ip = a.target_ip) AS baseline_results
            FROM authorized_targets a
        """).fetchall()

    summary = {
        "total_assets": len(assets),
        "baseline_assets": 0,
        "unbaselined_assets": 0,
        "safe_assets": 0,
        "drift_assets": 0,
        "high_risk_ports": 0,
    }

    for _target, latest_json, baseline_json in assets:
        if baseline_json:
            summary["baseline_assets"] += 1
        else:
            summary["unbaselined_assets"] += 1
        if not latest_json:
            continue

        latest = json.loads(latest_json)
        # CLOSED_PORT entries describe ports absent from the latest scan.
        latest_open = {f["port"]: f for f in latest if f.get("diff_status") != "CLOSED_PORT"}
        summary["high_risk_ports"] += sum(
            1 for finding in latest_open.values() if finding.get("risk_level") == "High"
        )

        if not baseline_json:
            continue
        baseline = json.loads(baseline_json)
        baseline_open = {f["port"]: f for f in baseline if f.get("diff_status") != "CLOSED_PORT"}
        drift = set(latest_open) != set(baseline_open) or any(
            latest_open[port].get("product") != baseline_open[port].get("product")
            or latest_open[port].get("service") != baseline_open[port].get("service")
            for port in set(latest_open) & set(baseline_open)
        )
        if drift:
            summary["drift_assets"] += 1
        elif not any(f.get("risk_level") == "High" for f in latest_open.values()):
            summary["safe_assets"] += 1

    summary["drift_tone"] = "warning" if summary["drift_assets"] else "neutral"
    summary["high_tone"] = "danger" if summary["high_risk_ports"] else "safe"
    return summary

@app.route("/")
def index():
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        targets = conn.execute("SELECT * FROM authorized_targets").fetchall()
        history = conn.execute("SELECT * FROM scan_history ORDER BY id DESC LIMIT 10").fetchall()
        baselines = {r["target_ip"]: r["scan_id"] for r in conn.execute("SELECT target_ip, scan_id FROM asset_baselines")}

    parsed_history = []
    for h in history:
        parsed_history.append({
            "id": h["id"],
            "target_ip": h["target_ip"],
            "scanned_at": h["scanned_at"],
            "duration": h["duration"],
            "findings": json.loads(h["results_json"])
        })
    return render_template("index.html", targets=targets, history=parsed_history,
                           baselines=baselines, summary=get_dashboard_summary())

@app.route("/api/summary")
def api_summary():
    return jsonify(get_dashboard_summary())

@app.route("/add_target", methods=["POST"])
def add_target():
    name = request.form.get("asset_name", "").strip()
    ip = request.form.get("target_ip", "").strip()
    ref = request.form.get("approval_ref", "").strip()
    if not name or not ip or not ref:
        flash("Semua kolom wajib diisi: nama aset, IP/host, dan referensi izin.", "danger")
        return redirect(url_for("index"))
    if len(name) > 120 or len(ref) > 120:
        flash("Nama aset dan referensi izin maksimal 120 karakter.", "danger")
        return redirect(url_for("index"))
    if not valid_target(ip):
        flash("IP/hostname tidak valid. Masukkan alamat IP atau hostname tanpa protokol/path.", "danger")
        return redirect(url_for("index"))

    try:
        with sqlite3.connect(DB_PATH) as conn:
            conn.execute(
                "INSERT INTO authorized_targets (asset_name, target_ip, approval_ref) VALUES (?, ?, ?)",
                (name, ip, ref)
            )
        flash(f"Aset '{name}' berhasil ditambahkan ke whitelist.", "success")
    except sqlite3.IntegrityError:
        flash("IP/Host tersebut sudah terdaftar di whitelist.", "warning")
    return redirect(url_for("index"))

@app.route("/scan", methods=["POST"])
def run_scan():
    target_ip = request.form.get("target_ip", "").strip()
    with sqlite3.connect(DB_PATH) as conn:
        allowed = conn.execute(
            "SELECT id FROM authorized_targets WHERE target_ip = ?", (target_ip,)
        ).fetchone()

    if not allowed:
        flash("DITOLAK: Target tidak terdaftar dalam daftar izin administrator!", "danger")
        return redirect(url_for("index"))

    if not valid_target(target_ip):
        flash("IP/hostname tidak valid atau tidak dapat di-resolve.", "danger")
        return redirect(url_for("index"))

    with sqlite3.connect(DB_PATH) as conn:
        baseline = conn.execute("""
            SELECT h.results_json FROM asset_baselines b
            JOIN scan_history h ON h.id = b.scan_id WHERE b.target_ip = ?
        """, (target_ip,)).fetchone()

    cmd = ["nmap", "-sV", "-T4", "-oX", "-", target_ip]
    started = time.monotonic()
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120, shell=False)
    except (FileNotFoundError, subprocess.TimeoutExpired):
        flash("Nmap tidak tersedia atau pemindaian melewati batas waktu.", "danger")
        return redirect(url_for("index"))
    if proc.returncode != 0:
        flash(f"Gagal menjalankan Nmap: {proc.stderr}", "danger")
        return redirect(url_for("index"))

    duration, findings = parse_and_diff(proc.stdout, baseline[0] if baseline else None)
    elapsed = round(time.monotonic() - started, 2)
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.execute(
            "INSERT INTO scan_history (target_ip, scanned_at, duration, results_json) VALUES (?, ?, ?, ?)",
            (target_ip, now_str, str(elapsed), json.dumps(findings))
        )
        if not baseline:
            conn.execute("INSERT OR REPLACE INTO asset_baselines(target_ip, scan_id, updated_at) VALUES (?, ?, ?)",
                         (target_ip, cursor.lastrowid, now_str))
    flash(f"Pemindaian {target_ip} selesai dalam {elapsed} detik.", "success")
    return redirect(url_for("index"))

@app.route("/rebaseline/<int:scan_id>", methods=["POST"])
def rebaseline(scan_id):
    with sqlite3.connect(DB_PATH) as conn:
        row = conn.execute("SELECT target_ip FROM scan_history WHERE id = ?", (scan_id,)).fetchone()
        if not row:
            flash("Pemindaian tidak ditemukan.", "warning")
        else:
            conn.execute("""INSERT INTO asset_baselines(target_ip, scan_id, updated_at)
                VALUES (?, ?, ?) ON CONFLICT(target_ip) DO UPDATE SET
                scan_id=excluded.scan_id, updated_at=excluded.updated_at""",
                (row[0], scan_id, datetime.now().strftime("%Y-%m-%d %H:%M:%S")))
            flash(f"Baseline aset {row[0]} berhasil diperbarui.", "success")
    return redirect(url_for("index"))

@app.route("/export.csv")
def export_csv():
    import csv
    import io
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["scan_id", "target", "scanned_at", "duration_seconds", "port", "service", "product", "risk", "change", "mitigation"])
    with sqlite3.connect(DB_PATH) as conn:
        rows = conn.execute("SELECT id,target_ip,scanned_at,duration,results_json FROM scan_history ORDER BY id DESC").fetchall()
    for scan_id, target, scanned_at, duration, results in rows:
        for item in json.loads(results):
            writer.writerow([scan_id, target, scanned_at, duration, item.get("port"), item.get("service"), item.get("product"), item.get("risk_level"), item.get("diff_status"), item.get("risk_note")])
    return Response(output.getvalue(), mimetype="text/csv", headers={"Content-Disposition": "attachment; filename=audit-report.csv"})

if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=5000, debug=False)
