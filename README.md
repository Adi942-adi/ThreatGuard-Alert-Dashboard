# Threat Guard (Windows)

A background program that shows a popup when something suspicious appears on your laptop.
It is a learning project that works **alongside** Windows Security (Defender), not instead of it.

## Setup
1. Install Python 3 from https://www.python.org/downloads/ (tick "Add python.exe to PATH").
2. Extract this zip to a permanent folder, for example `C:\ThreatGuard`.
3. Double-click `install.bat`. A test popup should appear.
4. Double-click `start.bat`. It now runs hidden.
5. Optional: `autostart_on.bat` starts it at every sign-in. `stop.bat` stops it.

## What it detects
| Alert | Level |
|---|---|
| File or running program matching `bad_hashes.txt` | HIGH |
| Disguised file such as `invoice.pdf.exe` | HIGH |
| New auto-start entry (registry Run keys, Startup folders) | HIGH |
| Program running from Downloads, Desktop, Documents or Temp | MEDIUM |
| New program accepting network connections | MEDIUM |
| New program or script file | LOW |

## Web Alert Dashboard
**New in this version:** A local web dashboard at `http://127.0.0.1:5000` shows all alerts with search, filter, and detail pages.

- **Dashboard**: `http://127.0.0.1:5000/` - List of all alerts with severity counts, search, and filtering
- **Detail page**: `http://127.0.0.1:5000/alert/<id>` - Full details for a specific alert
- **Auto-refresh**: The dashboard updates automatically every 5 seconds (toggleable)
- **Real-time**: New alerts appear instantly via Server-Sent Events (SSE)
- **Click notification**: Clicking a Windows toast notification opens the alert detail page in your browser

### Safety
- Listens only on `127.0.0.1` (localhost) - not accessible from network
- Validates Host header to reject unexpected requests
- All values are HTML-escaped to prevent XSS
- View-only - no delete or modify actions

## Try it
Wait 30 seconds after the first start (it learns what is already there). Then create a text file
in Downloads and rename it to `test.pdf.exe` (turn on View > File name extensions first).
Do not open it. A popup should appear within 15 seconds.

Click the notification to open the alert detail page in your browser.

## When you get an alert
Ask whether you installed or downloaded it. If not, do not open it, and run a full scan in
Windows Security. All alerts are saved in `alerts.log` and the SQLite database `alerts.db`.

## Limits
- It knows only the hashes you add. Real antivirus knows far more.
- It only looks at the top level of watched folders, every 15 seconds.
- It warns only; it never deletes or blocks.
- Installers often run from Temp, so expect some false alarms.
- No popup? Check that Windows notifications are on and Do Not Disturb is off.
- Delete `state.json` to make it learn your system again.
- Delete `alerts.db` to clear alert history.

## Ideas for later
System tray icon, VirusTotal hash lookup, packaging as .exe with PyInstaller.