# NetSec Audit

A Flask dashboard for tracking authorized network assessments, Nmap scan results, risk levels, and changes against saved baselines.

## Requirements

- Python 3.10 or newer
- Nmap installed and available on `PATH`
- Flask (listed in `requirements.txt`)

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

Only scan systems and networks for which you have explicit authorization. The asset list starts empty; add authorized assets manually or discover them on your private subnet.
