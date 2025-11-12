# Windows IDS - Process & File Monitor

A lightweight Windows-friendly Python app with a Tkinter interface that:

- Monitors new processes in real time (one notification per new PID)
- Watches your Documents folder (or a folder you choose) for suspicious new files (like .exe) and shows a red popup once per file
- Logs all events to `logs/events.log`

## Features

- **New process alerts**: Notifies once for each new PID (e.g., "New process started: chrome.exe (PID 1234)").
- **Suspicious file alerts**: Detects newly created files with risky extensions (e.g., `.exe`, `.bat`, `.ps1`, `.dll`, `.js`, etc.) in the selected folder and subfolders. Red popup and log entry created once per file path.
- **GUI**: Start/Stop monitoring, view live event feed, change the watched folder (defaults to your `Documents/`).
- **Logging**: Rolling log file at `logs/events.log` with timestamps.

## Requirements

- Windows 10/11
- Python 3.10+

## Setup

```powershell
# From the project directory
python -m venv .venv
. .venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## Run

```powershell
python main.py
```

- By default, it monitors your `Documents/` folder.
- Use the text field in the GUI to change the watched folder, then press "Start Monitoring".

## Notes

- Process alerts are once per PID. If you close an app and reopen, the new PID will alert again.
- Suspicious file alerts are once per file path during the app's lifetime.
- Log file rotates at ~1 MB with up to 3 backups.

## Troubleshooting

- If popups don’t show, check they’re not behind other windows; they auto-close after ~4s.
- If `watchdog` fails, ensure you’re running with sufficient permissions.
- To watch another folder (e.g., desktop), paste its path into the GUI field and press Start.
