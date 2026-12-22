# Sentinova ThreatLens

Paras Choudhary | Internmo | PROJ-SENT-260702

ThreatLens combines sample indicators from six feeds, scores them with rules,
matches training events and maintains an alert list and an incident timeline.
It uses FastAPI, SQLite and a browser dashboard.

## Run locally on Windows

Extract the ZIP and open the folder containing run.py in VS Code. Use Python
3.12 or 3.13 with pip, venv and SQLite FTS5. Run these lines one at a time.

```text
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe run.py
```

Open http://127.0.0.1:8000 in a browser on the same computer. On the first
launch the terminal prints the initial password for admin. Save it privately.
Leave the terminal running while using the dashboard. Press Ctrl+C to stop it.

## Check the project

In the same environment, run python learn.py 1 through python learn.py 6,
changing only the last number. The exercises use temporary data. The first
local launch loads the supplied synthetic feeds into a fresh database. Open
Intelligence to inspect 192.0.2.42, record a sample event for LAB-01 and
follow the match in Alerts. Open an incident to keep a timeline of the review.

This package omits the local database, accounts and keys. A clean installation
starts with sample data. Optional PDFs or screenshots document a separate run.
See AI_ASSISTANCE.md for the contribution disclosure.
