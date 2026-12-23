"""Build a compact, SQLite-grounded security snapshot for the AI assistant."""
import json
import sqlite3


def build_security_snapshot(db_path, active_subnet):
    """Return structured live security data limited to the active subnet."""
    with sqlite3.connect(db_path) as conn:
        conn.row_factory = sqlite3.Row
        assets = conn.execute("""
            SELECT a.asset_name, a.target_ip, a.vendor, a.subnet,
                   b.scan_id AS baseline_scan_id,
                   latest.scanned_at AS latest_scanned_at,
                   latest.results_json AS latest_results,
                   baseline.results_json AS baseline_results
            FROM authorized_targets a
            LEFT JOIN asset_baselines b ON b.target_ip=a.target_ip
            LEFT JOIN scan_history latest ON latest.id=(
                SELECT h.id FROM scan_history h
                WHERE h.target_ip=a.target_ip AND h.subnet=a.subnet
                ORDER BY h.id DESC LIMIT 1
            )
            LEFT JOIN scan_history baseline ON baseline.id=b.scan_id
            WHERE a.subnet=? ORDER BY a.target_ip
        """, (active_subnet,)).fetchall()

        active_assets = []
        drift_count = 0
        high_risk_count = 0
        for row in assets:
            latest = json.loads(row["latest_results"] or "[]")
            baseline = json.loads(row["baseline_results"] or "[]")
            current_open = {p.get("port"): p for p in latest
                            if p.get("diff_status") != "CLOSED_PORT" and p.get("port")}
            baseline_open = {p.get("port"): p for p in baseline
                             if p.get("diff_status") != "CLOSED_PORT" and p.get("port")}
            gained = sorted(set(current_open) - set(baseline_open))
            closed = sorted(set(baseline_open) - set(current_open))
            modified = sorted(port for port in set(current_open) & set(baseline_open)
                              if current_open[port].get("service") != baseline_open[port].get("service")
                              or current_open[port].get("product") != baseline_open[port].get("product"))
            has_baseline = row["baseline_scan_id"] is not None
            drift = has_baseline and bool(gained or closed or modified)
            drift_count += int(drift)
            high = [p for p in current_open.values() if p.get("risk_level") == "High"]
            high_risk_count += len(high)
            active_assets.append({
                "name": row["asset_name"], "ip": row["target_ip"],
                "vendor_mac": row["vendor"] or "unknown", "subnet": row["subnet"] or "",
                "baseline": "Terkunci" if has_baseline else "Belum Terkunci",
                "last_scan": row["latest_scanned_at"],
                "open_ports": [
                    {"port": p.get("port"), "protocol": p.get("port", "").split("/")[-1],
                     "service": p.get("service"), "version": p.get("product"),
                     "risk": p.get("risk_level"), "change": p.get("diff_status")}
                    for p in current_open.values()
                ],
                "high_risk_ports": [p.get("port") for p in high],
                "drift": {"detected": bool(drift), "new_ports": gained,
                          "closed_ports": closed, "modified_ports": modified},
            })

        target_ips = [asset["ip"] for asset in active_assets]
        alert_query = "SELECT timestamp,subnet,source_ip,source_mac,target_ip,target_port,threat_type,severity,description FROM security_alerts"
        conditions, params = [], []
        if active_subnet:
            conditions.append("subnet=?")
            params.append(active_subnet)
        if target_ips:
            conditions.append("target_ip IN (" + ",".join("?" for _ in target_ips) + ")")
            params.extend(target_ips)
        if conditions:
            alert_query += " WHERE " + " OR ".join(f"({condition})" for condition in conditions)
        alert_query += " ORDER BY id DESC LIMIT 10"
        recent_alerts = [dict(row) for row in conn.execute(alert_query, params).fetchall()]
        # Support deployments that store the UI's intrusion log in its own table.
        # Older installations use security_alerts, so merge both sources and retain
        # the common alert shape consumed by Gemini and the local answerer.
        tables = {row[0] for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        if "intrusion_logs" in tables:
            columns = {row[1] for row in conn.execute("PRAGMA table_info(intrusion_logs)")}
            aliases = {
                "alert_type": ("alert_type", "threat_type"),
                "severity": ("severity",), "src_ip": ("src_ip", "source_ip"),
                "src_mac": ("src_mac", "source_mac"), "dst_ip": ("dst_ip", "target_ip"),
                "dst_port": ("dst_port", "target_port"), "description": ("description",),
                "timestamp": ("timestamp", "created_at"),
            }
            select_parts = []
            for output_name, candidates in aliases.items():
                actual = next((name for name in candidates if name in columns), None)
                select_parts.append(f'"{actual}" AS "{output_name}"' if actual else f"'' AS \"{output_name}\"")
            if "id" in columns:
                order = '"id" DESC'
            elif "timestamp" in columns:
                order = '"timestamp" DESC'
            else:
                order = "rowid DESC"
            intrusion_rows = conn.execute(
                "SELECT " + ",".join(select_parts) + f" FROM intrusion_logs ORDER BY {order} LIMIT 10"
            ).fetchall()
            for row in intrusion_rows:
                item = dict(row)
                item.update({
                    "threat_type": item.pop("alert_type", ""),
                    "source_ip": item.pop("src_ip", ""), "source_mac": item.pop("src_mac", ""),
                    "target_ip": item.pop("dst_ip", ""), "target_port": item.pop("dst_port", ""),
                })
                recent_alerts.append(item)
            recent_alerts.sort(key=lambda item: str(item.get("timestamp") or ""), reverse=True)
            recent_alerts = recent_alerts[:10]
        if conditions:
            threat_query = ("SELECT COUNT(*) FROM security_alerts WHERE timestamp >= datetime('now','-24 hours') "
                            "AND (" + " OR ".join(f"({condition})" for condition in conditions) + ")")
            active_threat_count = conn.execute(threat_query, params).fetchone()[0]
        else:
            active_threat_count = 0

    return {
        "subnet": active_subnet or "unavailable",
        "assets": active_assets,
        "statistics": {"total_assets": len(active_assets), "drift_assets": drift_count,
                       "high_risk_ports": high_risk_count,
                       "active_threats_last_24h": active_threat_count},
        "recent_ids_alerts": recent_alerts,
    }


def snapshot_as_text(snapshot):
    return json.dumps(snapshot, ensure_ascii=False, separators=(",", ":"))
