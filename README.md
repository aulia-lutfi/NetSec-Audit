# NetSec Audit

A Flask dashboard for tracking authorized network assessments, Nmap scan results, risk levels, and changes against saved baselines.

## Requirements

- Python 3.10 or newer
- Nmap installed and available on `PATH`
- Flask and Scapy (listed in `requirements.txt`)

## Run locally

```bash
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -r requirements.txt
export FLASK_SECRET_KEY="replace-with-a-long-random-value"
python app.py
```

The app creates `audit.db` locally on first run. The database and environment files are excluded from Git.

The asset manager can discover hosts on an explicitly selected private IPv4 subnet (up to 4096 addresses), check the configured infrastructure ports, and add likely servers and gateways automatically. It also supports manual registration by asset name and IP/hostname.

The dashboard also supports sequential scans for all assets on the active subnet, baseline approval, asset renaming, and an optional background scan schedule. Telegram and Gemini credentials are loaded from the server-side `.env`; keep it out of Git and restrict its file permissions. SQLite resets do not remove these provider credentials. The scheduler uses a lightweight daemon thread and SQLite schedule claim, so multiple Flask workers do not claim the same scheduled run.

The floating **Tanya AI Security** assistant builds each answer from a live SQLite snapshot for the active subnet. It uses Gemini when `GEMINI_API_KEY` is set in `.env`, then tries local Ollama and finally a deterministic rule-based answer. Copy `.env.example` to `.env` to configure provider settings; the sample contains no credentials. The Gemini request uses Google's Interactions REST API. When using Gemini, the current security snapshot and conversation are sent to Google's API; without Gemini, they stay local with Ollama or the local fallback.

The real-time IDS sensor passively watches the server's default network interface for TCP SYN port scans, connection bursts to sensitive ports, and gateway ARP replies with a changed MAC. Packet capture commonly requires elevated capture privileges (for example, run the service with suitable packet-capture capabilities); without them, Flask remains available and the dashboard reports the sensor as inactive. Alerts are stored in `security_alerts`, deduplicated for five minutes per source IP and threat type, and sent to Telegram when its bot token and chat ID are configured. The dashboard refreshes its intrusion log every five seconds.

For a SPAN/mirror feed, connect the switch mirror destination to a server interface and select that interface in **Otomatisasi & Alert → Konfigurasi Sensor IDS**. Capture uses promiscuous mode. The switch must be configured to mirror the traffic you want to inspect; promiscuous mode alone cannot make a switch send unrelated unicast traffic to the sensor. Trusted IPs can be entered as a comma-separated whitelist. Interface or whitelist changes restart the capture thread automatically. Enterprise alerts include the primary target and destination port summary, plus copyable iptables and MikroTik address-list commands; these commands are suggestions and are never executed by the application.

Only scan systems and networks for which you have explicit authorization. The asset list starts empty; add authorized assets manually or discover them on your private subnet.
