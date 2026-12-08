import subprocess
import xml.etree.ElementTree as ET
import sqlite3
import json
import ipaddress
import re
import os
import socket
import struct
import fcntl
import time
from datetime import datetime
from flask import Flask, render_template, request, redirect, url_for, flash, Response, jsonify

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY", "dev-only-change-me")
DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "audit.db")
DISCOVERY_PORTS = "21,22,23,53,80,443,445,3306,3389,5432,8000,8080,8443"
DISCOVERY_TIMEOUT = 180

def migrate_authorized_targets(conn):
    """Remove the legacy mandatory approval_ref while preserving registered assets."""
    columns = {row[1]: row for row in conn.execute("PRAGMA table_info(authorized_targets)")}
    if "approval_ref" not in columns:
        return
    conn.execute("ALTER TABLE authorized_targets RENAME TO authorized_targets_legacy")
    conn.execute("""CREATE TABLE authorized_targets (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        asset_name TEXT NOT NULL,
        target_ip TEXT UNIQUE NOT NULL
    )""")
    conn.execute("""INSERT INTO authorized_targets (id, asset_name, target_ip)
        SELECT id, asset_name, target_ip FROM authorized_targets_legacy""")
    conn.execute("DROP TABLE authorized_targets_legacy")

def get_default_subnet():
    """Find an active private IPv4 interface and return its configured subnet."""
    try:
        with open("/proc/net/route", encoding="ascii") as routes:
            default_iface = next(
                (line.split()[0] for line in routes.readlines()[1:]
                 if len(line.split()) > 3 and line.split()[1] == "00000000"
                 and int(line.split()[3], 16) & 1),
                None,
            )
        candidates = socket.if_nameindex()
        if default_iface:
            candidates.sort(key=lambda item: item[1] != default_iface)
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            for _index, interface in candidates:
                request = struct.pack("256s", interface.encode("ascii")[:15])
                address = socket.inet_ntoa(fcntl.ioctl(probe.fileno(), 0x8915, request)[20:24])
                netmask = socket.inet_ntoa(fcntl.ioctl(probe.fileno(), 0x891B, request)[20:24])
                parsed = ipaddress.IPv4Address(address)
                if parsed.is_private and not parsed.is_loopback and not parsed.is_link_local:
                    network = ipaddress.IPv4Network(f"{address}/{netmask}", strict=False)
                    if network.num_addresses <= 4096:
                        return str(network)
        finally:
            probe.close()
    except (OSError, ValueError, StopIteration):
        pass
    return ""

def validate_discovery_subnet(value):
    value = (value or "").strip()
    try:
        network = ipaddress.ip_network(value, strict=True)
    except ValueError as exc:
        raise ValueError("Subnet harus berupa CIDR IPv4 yang valid, misalnya 192.168.1.0/24.") from exc
    if not isinstance(network, ipaddress.IPv4Network):
        raise ValueError("Auto-Discovery hanya menerima subnet IPv4.")
    if not network.is_private or network.is_loopback or network.is_link_local:
        raise ValueError("Auto-Discovery hanya diizinkan untuk subnet IPv4 privat.")
    if network.num_addresses > 4096:
        raise ValueError("Subnet terlalu besar; gunakan subnet dengan maksimal 4096 alamat.")
    return network

def parse_discovered_hosts(xml_output):
    root = ET.fromstring(xml_output)
    hosts = {}
    for host in root.findall("host"):
        status = host.find("status")
        if status is None or status.get("state") != "up":
            continue
        ipv4 = next((item.get("addr") for item in host.findall("address")
                     if item.get("addrtype") == "ipv4"), None)
        if not ipv4:
            continue
        mac = next((item.get("addr", "") for item in host.findall("address")
                    if item.get("addrtype") == "mac"), "")
        mac_entry = next((item for item in host.findall("address")
                          if item.get("addrtype") == "mac"), None)
        hostname = next((item.get("name", "") for item in host.findall("./hostnames/hostname")
                         if item.get("name")), "")
        hosts[ipv4] = {
            "ip": ipv4,
            "mac": mac,
            "vendor": mac_entry.get("vendor", "") if mac_entry is not None else "",
            "hostname": hostname,
            "open_ports": set(),
        }
    return hosts

def is_locally_administered_mac(mac):
    compact = re.sub(r"[^0-9a-fA-F]", "", mac or "")
    if len(compact) < 2:
        return False
    return bool(int(compact[:2], 16) & 0x02)

def is_infrastructure_hostname(hostname):
    return bool(re.search(r"(?i)(server|srv|infra|router|gateway|switch|firewall|\bfw\b|\bdc\b|dns|mail|nas|storage|proxy)", hostname or ""))

def is_default_gateway(ip):
    try:
        with open("/proc/net/route", encoding="ascii") as routes:
            for line in routes.readlines()[1:]:
                fields = line.split()
                if len(fields) > 2 and fields[1] == "00000000" and int(fields[3], 16) & 1:
                    gateway = socket.inet_ntoa(struct.pack("<L", int(fields[2], 16)))
                    if gateway == ip:
                        return True
    except (OSError, ValueError):
        pass
    return False

def init_db():
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS authorized_targets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                asset_name TEXT NOT NULL,
                target_ip TEXT UNIQUE NOT NULL
            )
        """)
        migrate_authorized_targets(conn)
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
                           baselines=baselines, summary=get_dashboard_summary(),
                           default_subnet=get_default_subnet())

@app.route("/api/summary")
def api_summary():
    return jsonify(get_dashboard_summary())

@app.route("/add_target", methods=["POST"])
def add_target():
    name = request.form.get("asset_name", "").strip()
    ip = request.form.get("target_ip", "").strip()
    if not name or not ip:
        flash("Nama aset dan IP/host wajib diisi.", "danger")
        return redirect(url_for("index"))
    if len(name) > 120:
        flash("Nama aset maksimal 120 karakter.", "danger")
        return redirect(url_for("index"))
    if not valid_target(ip):
        flash("IP/hostname tidak valid. Masukkan alamat IP atau hostname tanpa protokol/path.", "danger")
        return redirect(url_for("index"))

    try:
        with sqlite3.connect(DB_PATH) as conn:
            conn.execute(
                "INSERT INTO authorized_targets (asset_name, target_ip) VALUES (?, ?)",
                (name, ip)
            )
        flash(f"Aset '{name}' berhasil ditambahkan ke whitelist.", "success")
    except sqlite3.IntegrityError:
        flash("IP/Host tersebut sudah terdaftar di whitelist.", "warning")
    return redirect(url_for("index"))

@app.route("/auto_discover", methods=["POST"])
def auto_discover():
    wants_json = request.accept_mimetypes.best == "application/json"
    subnet_value = request.form.get("subnet", "").strip() or get_default_subnet()
    try:
        network = validate_discovery_subnet(subnet_value)
    except ValueError as exc:
        if wants_json:
            return jsonify({"error": str(exc)}), 400
        flash(str(exc), "danger")
        return redirect(url_for("index"))

    try:
        discovery = subprocess.run(
            ["nmap", "-sn", "-PR", str(network), "-oX", "-"],
            capture_output=True, text=True, timeout=DISCOVERY_TIMEOUT, shell=False,
        )
    except FileNotFoundError:
        error = "Nmap tidak tersedia pada server aplikasi."
        if wants_json:
            return jsonify({"error": error}), 503
        flash(error, "danger")
        return redirect(url_for("index"))
    except subprocess.TimeoutExpired:
        error = "Host discovery melewati batas waktu."
        if wants_json:
            return jsonify({"error": error}), 504
        flash(error, "danger")
        return redirect(url_for("index"))
    if discovery.returncode != 0:
        error = "Nmap host discovery gagal. Jalankan aplikasi dengan izin jaringan yang sesuai."
        if wants_json:
            return jsonify({"error": error}), 502
        flash(error, "danger")
        return redirect(url_for("index"))

    try:
        hosts = parse_discovered_hosts(discovery.stdout)
    except ET.ParseError:
        error = "Output XML dari Nmap tidak valid."
        if wants_json:
            return jsonify({"error": error}), 502
        flash(error, "danger")
        return redirect(url_for("index"))

    if hosts:
        try:
            quick_scan = subprocess.run(
                ["nmap", "-Pn", "-n", "-T4", "-p", DISCOVERY_PORTS,
                 "-oX", "-", *hosts.keys()],
                capture_output=True, text=True, timeout=DISCOVERY_TIMEOUT, shell=False,
            )
        except (FileNotFoundError, subprocess.TimeoutExpired):
            error = "Quick port scan Nmap tidak tersedia atau melewati batas waktu."
            if wants_json:
                return jsonify({"error": error}), 503
            flash(error, "danger")
            return redirect(url_for("index"))
        if quick_scan.returncode != 0:
            error = "Quick port scan Nmap gagal."
            if wants_json:
                return jsonify({"error": error}), 502
            flash(error, "danger")
            return redirect(url_for("index"))
        try:
            scan_root = ET.fromstring(quick_scan.stdout)
        except ET.ParseError:
            error = "Output quick-scan Nmap tidak valid."
            if wants_json:
                return jsonify({"error": error}), 502
            flash(error, "danger")
            return redirect(url_for("index"))
        for host in scan_root.findall("host"):
            address = next((item.get("addr") for item in host.findall("address")
                            if item.get("addrtype") == "ipv4"), None)
            if address not in hosts:
                continue
            hosts[address]["open_ports"] = {
                port.get("portid") for port in host.findall("./ports/port")
                if (port.find("state") is not None
                    and port.find("state").get("state") == "open"
                    and port.get("protocol") == "tcp")
            }

    critical = []
    ignored = 0
    for host in hosts.values():
        ip = ipaddress.IPv4Address(host["ip"])
        gateway = ip.is_private and (str(ip).endswith(".1") or is_default_gateway(str(ip)))
        if is_locally_administered_mac(host["mac"]):
            ignored += 1
            continue
        mobile_vendor = bool(re.search(
            r"(?i)(apple|samsung|xiaomi|oppo|vivo|realme)", host["vendor"]
        ))
        important = gateway or bool(host["open_ports"]) or is_infrastructure_hostname(host["hostname"])
        if not important or (mobile_vendor and not host["open_ports"] and not gateway):
            ignored += 1
            continue
        if gateway:
            vendor = host["vendor"].strip()
            name = f"Gateway - {vendor} ({host['ip']})" if vendor else f"Network Gateway / Router ({host['ip']})"
        else:
            node = host["hostname"] or host["ip"]
            name = f"Server/Node - {node} ({host['ip']})" if host["hostname"] else f"Server/Node - {host['ip']}"
        critical.append((host["ip"], name))

    with sqlite3.connect(DB_PATH) as conn:
        existing = {row[0] for row in conn.execute("SELECT target_ip FROM authorized_targets")}
        added = 0
        duplicates = 0
        for target_ip, asset_name in critical:
            if target_ip in existing:
                duplicates += 1
                continue
            conn.execute(
                "INSERT INTO authorized_targets (asset_name, target_ip) VALUES (?, ?)",
                (asset_name[:120], target_ip),
            )
            existing.add(target_ip)
            added += 1

    result = {
        "active": len(hosts), "added": added, "already_registered": duplicates,
        "ignored": ignored, "subnet": str(network),
    }
    result["message"] = (
        f"Ditemukan {result['active']} perangkat aktif: {added} aset penting ditambahkan, "
        f"{duplicates} sudah terdaftar, {ignored} perangkat diabaikan."
    )
    if wants_json:
        return jsonify(result)
    flash(result["message"], "success")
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
