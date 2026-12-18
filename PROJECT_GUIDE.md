# AI-Powered SIEM Project Guide

This guide explains the project's goal, pages, main components, and how data moves through the system.

## 1. Main topic

**SIEM** means **Security Information and Event Management**. A SIEM collects security events from systems, stores them, looks for suspicious patterns, and helps an analyst investigate the resulting alerts.

This project is a local demonstration of that workflow:

1. Generate or submit security logs.
2. Validate and enrich the log data.
3. Check logs against detection rules.
4. Save matching alerts and notify the dashboard.
5. Let an analyst review alerts, create cases, and ask an AI assistant for guidance.

The project is designed for learning and demonstration. Its simulator generates sample events; it is not connected to real company infrastructure by default.

## 2. How the pieces fit together

```text
React dashboard or simulator_daemon.py
                 |
                 | HTTP requests (and WebSocket for alert notifications)
                 v
             FastAPI backend
                 |
       validate and enrich log
                 |
      optional async log queue
                 |
                 v
             SQLite database
                 |
       active detection rules
                 |
      create and save alerts
          /             \
         v               v
 React alert views   analyst case workflow
```

The frontend reads the backend URL from `frontend/.env.local` (`VITE_API_BASE_URL`). The current local setup uses port `8001`; if you change the backend port, update this setting and restart Vite.

## 3. Application pages

The left navigation is defined in `frontend/src/components/Sidebar.jsx`. `App.jsx` selects which page to render.

| Page | What it does |
|---|---|
| **Dashboard** | Shows event, alert, case, and critical-alert counters plus event charts. Dashboard statistics refresh periodically. |
| **Alerts** | Lists and filters generated alerts. Opening one shows its detection rule and explanation, severity and status, detection time, and correlated logs with structured network/request and raw-payload evidence. Analysts can ask AI for a playbook, assign the alert to an incident case, or mark it false positive. |
| **Logs** | Browses persisted security events with search, event-type and severity filters, pagination, original payload evidence, and linked alert details. |
| **Threat Intelligence** | Shows summaries of external source IPs, event counts, risk scores, and targeted ports. The dashboard does not display country labels or maps. |
| **UEBA** | Displays user-risk profiles and assets linked to alerts. Its scores are rule-based demonstration calculations, not a trained machine-learning model. |
| **Log Management** | Provides buttons for sample attack scenarios, such as brute force and SQL injection. Clicking a scenario sends generated log records to the backend. The confirmed reset action is in the sidebar and deletes stored logs, alerts, and cases while preserving detection rules. |
| **Reports** | Builds a report from alert and dashboard data and can export it as a PDF. PDF generation loads a library from a CDN, so it needs internet access. |
| **Automation** | Displays example response playbooks and switches. These switches update the demo UI; they do not run firewall, Slack, or AWS actions. |
| **Integrations** | Displays example integration cards and switches. These are demo controls that gate some frontend features; they do not establish external vendor connections. |
| **Settings** | Loads detection rules from the backend and can update their active state. Notification settings, retention choices, and the save confirmation are frontend demo state, not persisted backend configuration. |

### Shared interface components

- **Sidebar** changes the active page and provides the demo logout button.
- **Header** contains the search field, Ask AI button, recent-alert notifications, and help panel.
- **AI Chat drawer** sends questions to the backend and stores chat sessions in browser local storage.
- **Alert details page** replaces the alert list with a full-width incident view showing associated security logs, status actions, and case assignment; its Ask AI action requests a playbook and displays remediation suggestions.
- **API client** in `frontend/src/services/api.js` centralizes HTTP calls to the backend.

## 4. How log processing works

Logs are structured records containing fields such as event type, severity, message, timestamp, IP addresses, ports, and optionally a user ID and user-agent string.

The frontend simulator and the root-level `simulator_daemon.py` submit batches to:

```text
POST /api/v1/logs/ingest
```

The backend validates and sanitizes log text, then processes the batch either directly or through the asynchronous queue. It looks up public IPs in the local GeoLite2 City database when that file is installed. Private and loopback IPs are labeled as local rather than geolocated.

The correlation engine checks each stored log against active detection rules. The default rules cover failed logins, SQL injection, XSS, scanning, malware, and policy violations. Signature matches can create alerts immediately. Failed-login events also use short time-window checks for repeated attempts, different usernames from one IP, and multiple IPs targeting one username.

Alerts are saved with a link to the rule and triggering log(s). Correlation alerts retain the events used to reach a threshold; signature alerts retain their matching event. New alerts can also be sent to connected clients over the `/ws/alerts` WebSocket. The frontend polls dashboard statistics and alert lists as well, so its views refresh even when no WebSocket event is being handled.

## 5. Backend and database components

- **`backend/app/main.py`** creates the FastAPI application, configures CORS, initializes the database and rule cache at startup, starts the log queue worker, and registers the API routes.
- **`backend/app/core/config.py`** reads settings from the root `.env`, including the database URL, Gemini settings, and GeoLite2 file path.
- **`backend/app/core/database.py`** configures SQLAlchemy with SQLite, creates missing tables, adds missing GeoIP columns to an existing SQLite database, and seeds default detection rules.
- **`backend/app/models/models.py`** defines the database entities:
  - `SecurityLog`: received events and parsed/enriched fields.
  - `DetectionRule`: a rule pattern, severity, and active state.
  - `Alert`: a detection result linked to a rule and its triggering log(s).
  - `IncidentCase`: an investigation ticket that can be associated with alerts.
- **`backend/app/models/schemas.py`** defines and validates the data exchanged through the API.
- **`backend/app/services/queue_service.py`** processes asynchronously submitted logs in batches.
- **`backend/app/services/correlation_engine.py`** applies the active rules and creates alerts.
- **`backend/app/services/parser_service.py`** performs GeoLite2 lookups and categorizes user-agent strings.
- **`backend/app/services/gemini_service.py`** handles AI chat and alert playbooks. It uses Gemini when configured; optional OpenRouter or Mistral providers can also be configured. Without an active provider, the service uses its local demo response.

The SQLite database is normally `backend/siem_database.db`. The relative database path is resolved from the backend folder, so starting the API from that folder uses the expected file.

## 6. API route groups

The API is versioned under `/api/v1`:

| Route | Purpose |
|---|---|
| `/api/v1/health` | Checks that the API and database are responding. |
| `/api/v1/logs/ingest` | Accepts batches of security logs. |
| `/api/v1/logs/stats` | Returns dashboard metrics, charts, and map data. |
| `/api/v1/logs/map` | Returns the Leaflet/Folium map page used inside the dashboard. |
| `/api/v1/alerts` | Lists alerts, updates their status, analyzes an alert, and serves AI chat. |
| `/api/v1/alerts/{alert_id}` | Returns an alert with the logs associated with its detection. |
| `/api/v1/rules` | Lists and manages detection rules. |
| `/api/v1/cases` | Creates, lists, updates, links, and deletes case tickets. |
| `/ws/alerts` | Pushes new-alert notifications to connected frontend clients. |

The backend may use the optional local GeoLite2 `.mmdb` file to enrich external IPs, but the dashboard does not display geographic locations or maps.

## 7. Ways to generate sample logs

There are two convenient demo options:

1. **Log Management page:** choose a sample attack template in the frontend. The page submits a small batch to the log-ingestion API.
2. **Simulator:** run `simulator_daemon.py` from the `AI-Powered-SIEM` folder. Without `--scenario`, Laptop 2 presents a menu to select a synthetic event scenario. Selected scenarios run once and then exit. Use `--scenario random` for the continuous stream. Startup backfill is disabled, so it no longer inserts a burst of 500 historical events.

You can select a scenario non-interactively with `--scenario <name>`, for example `--scenario dictionary-attack`. The `random` option preserves the mixed event stream. These modes only generate and submit synthetic log records; they do not execute attacks or connect to target services.

Any selected scenario is sent once, one log at a time, then the simulator exits. Log submissions are 0.5 seconds apart by default; change this with `--event-interval`. `SSH Brute Force` emits eight synthetic failed-login records followed by one success record. Change the number of failures with `--attempts`, for example `--attempts 5` or `--attempts 10`. No login service is contacted. The explicit `random` option remains a continuous mixed stream.

The backend also contains `backend/app/services/simulator_service.py`, another simulator implementation. The normal FastAPI startup does not launch that module; use the frontend simulator or root-level daemon for the documented demo workflow.

Before resetting stored data, stop any running simulator. Otherwise, new events can be ingested immediately after the reset.

## 8. Start the project locally

Use separate terminals. Activate the virtual environment from the `project-1` folder before starting Python processes.

**Backend terminal:**

```powershell
cd "C:\Users\danis\Desktop\KLE\7 sem\SDP\project-1"
.\venv\Scripts\Activate.ps1
cd .\AI-Powered-SIEM\backend
python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8001
```

**Frontend terminal:**

```powershell
cd "C:\Users\danis\Desktop\KLE\7 sem\SDP\project-1\AI-Powered-SIEM\frontend"
npm run dev
```

Open the URL Vite prints. The current `.env.local` should point the frontend to `http://127.0.0.1:8001`.

**Optional simulator terminal:**

```powershell
cd "C:\Users\danis\Desktop\KLE\7 sem\SDP\project-1"
.\venv\Scripts\Activate.ps1
cd .\AI-Powered-SIEM
python simulator_daemon.py --url http://127.0.0.1:8001 --attack-ratio 0.1 --interval 5
```

The demo login is `admin` / `password123`. It is implemented in the frontend and is not production authentication.

## 9. Build the Windows desktop application

The desktop application opens the React interface in its own window and starts a bundled FastAPI backend. Laptop 1 runs this application; Laptop 2 can continue sending simulator events to Laptop 1 on port `8001`. If port `8001` is already occupied, close the other backend before launching the app, or set `SIEM_PORT` to an available port before starting it and use that port in Laptop 2's simulator URL.

On the Windows build machine, install the desktop build dependency and create the installer:

```powershell
cd "C:\Users\danis\Desktop\KLE\7 sem\SDP\project-1"
.\AI-Powered-SIEM\venv\Scripts\Activate.ps1
python -m pip install -r .\AI-Powered-SIEM\backend\requirements-desktop.txt
cd .\AI-Powered-SIEM\frontend
npm install
npm run desktop:package
```

The installer is written to `frontend\release\AI-Powered-SIEM-Setup-1.0.0.exe`. Install and launch it on Laptop 1; the backend and local database start with the app. If Windows Firewall prompts, allow access on **Private networks only**. The demo API has no backend authentication, so do not expose it to public networks.

The installer does not include `.env` or API keys. To enable hosted AI providers in the installed app, copy the project `.env` file to `%APPDATA%\AI-Powered-SIEM\.env`, then restart the desktop app. The backend log records whether this settings file was found. Development runs load the project-root `.env` as usual.

On Laptop 2, run the simulator script against Laptop 1's current private IP:

```powershell
py .\simulator_daemon.py --url http://<LAPTOP1-IP>:8001 --interval 5 --duration 10
```

The command above prompts you to choose a synthetic scenario. To skip the menu, pass a scenario identifier such as `--scenario dictionary-attack`.

## 10. Important demo limitations

- The login is a frontend-only demo check; it does not authenticate users against the backend.
- Simulated events and sample threat content are for demonstration, not proof of real attacks.
- UEBA uses basic rule-based calculations rather than a trained behavior model.
- Automation, external integrations, many notification settings, and some sample feeds are UI demonstrations, not live integrations.
- Keep API keys in the local root `.env` file. Do not commit that file or paste secrets into chat.
