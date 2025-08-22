# Network Security Scanner

A lightweight web-based network scanner built with **Flask**, **Nmap** (via `python-nmap`), **SQLite** for storing history, and optional **Scapy** utilities.

## Features
- Single host or subnet scan (top ports or custom ports)
- Stores scan history in `scanner.db` (SQLite)
- Simple dashboard UI
- Sample scan results included in `sample_data/`

## Quick Start
```bash
python -m venv venv
# Windows: venv\Scripts\activate
# Linux/Mac: source venv/bin/activate
pip install -r requirements.txt

# Make sure Nmap is installed on your OS and in PATH.
# Windows: https://nmap.org/
# Linux:   sudo apt-get install nmap
# macOS:   brew install nmap

python app.py
# Visit http://127.0.0.1:5000
```

## Notes
- First run creates `scanner.db` with tables automatically.
- If `python-nmap` can't find nmap, install it system-wide.
- Scapy utilities are optional and in `scapy_utils.py`.
