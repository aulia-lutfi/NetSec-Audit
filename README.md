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

Only scan systems for which you have explicit authorization. The sample target list is intended for local or approved testing.
