# 🛡️ AI-Powered SIEM Platform

A next-generation, premium Security Information and Event Management (SIEM) system built using **FastAPI** (Backend) and **React** (Frontend). This project features centralized logging, real-time threat detection, an automated event correlation engine, incident ticket escalation, and a security analyst chat assistant powered by **Google Gemini AI**.

For a guided explanation of the pages, components, and event-processing flow, see [PROJECT_GUIDE.md](PROJECT_GUIDE.md).

---

## 📷 Visual Demonstration

### 🖥️ Platform Showcase
![SIEM Dashboard Overview](frontend/assets/Image1.png)

![Security Alerts Triage](frontend/assets/Image2.png)

### 🎥 Video Walkthrough
Watch the platform in action, featuring live threat simulation, real-time alert triage, and the AI Security Analyst assistant:

[Watch the video walkthrough](frontend/assets/AI%20SIEM%20Tool.mp4)

---

## 🌟 Key Features

*   **⚡ High-Performance API Gateway**: Powered by FastAPI, offering standard RESTful endpoints for log ingestion, alert triage, incident case ticket management, and detection rule orchestration.
*   **📡 Real-Time WebSockets**: Instantly stream correlated threat alerts to security analysts as soon as they are triggered.
*   **🧠 Gemini AI Security Analyst**:
    *   **Automated Incident Playbooks**: Generate localized investigation steps, mitigation strategies, and summaries for critical alerts.
    *   **Interactive Chat Assistant**: Query the AI analyst directly from the dashboard to answer complex threat triage questions.
    *   Uses the Gemini API when `GEMINI_API_KEY` is configured; otherwise the local demo responder is used.
*   **📊 Premium Interactive Dashboard**:
    *   **Glassmorphism Theme**: A sleek, dark-mode visual aesthetic built with harmonic HSL colors and Outfit/Inter typography.
    *   **Events Over Time Chart**: Line graphs visualizing historical trends of raw security events vs. correlated high-priority alerts.
    *   **Geographical Threat Map**: Folium/Leaflet map with OpenStreetMap tiles and GeoLite2 IP location data. OpenStreetMap tiles do not require an API key.
    *   **Active KPI Counters**: Track total ingested events, alerts, and cases with dynamic risk metrics.
*   **🧩 Automated Correlation Engine**: Regex-based log parser executing rule matches (e.g. Auth Brute Force, SQL Injections, XSS Script Injections, Port Scanning) to automatically generate alerts.
*   **🗄️ Persistent SQLite Database**: Stores detection rules, security logs, alerts, and incident cases in `backend/siem_database.db`.
*   **🤖 Integrated Simulator Daemon**: Simulates realistic enterprise environments, generating benign diurnal traffic patterns interweaved with SQL Injection, brute-force, or malware contact attacks.

---

## 📁 Project Structure

```bash
AI-Powered-SIEM/
├── backend/
│   ├── app/
│   │   ├── api/v1/endpoints/  # APIs for logs, alerts, cases, and rules
│   │   ├── core/              # Config, DB connections, and logging
│   │   ├── models/            # SQLAlchemy schemas & Pydantic models
│   │   └── services/          # AI Analyst, Correlation Engine, WebSockets
│   ├── requirements.txt       # Python backend dependencies
│   └── Dockerfile             # Multi-stage production container setup
│
├── frontend/
│   ├── src/
│   │   ├── components/        # React components (Map, Charts, Playbooks, Chat)
│   │   ├── services/          # API & WebSocket service configurations
│   │   ├── App.jsx            # Main app shell & global state orchestrator
│   │   └── index.css          # Central HSL variable styling system
│   ├── vite.config.js         # Frontend asset bundler
│   └── package.json           # Frontend packages & dev scripts
│
├── simulator_daemon.py        # Log generator script mimicking live attacks
├── docker-compose.yml         # Container orchestration profile
├── README.md                  # System documentation (This file)
└── siem_database.db           # Local database (when running SQLite)
```

---

## 🚀 Getting Started

### 1️⃣ Clone the Repository
```bash
git clone https://github.com/<your-github-username>/<your-repository>.git
cd <your-repository>
```

### 2️⃣ Configure Environment Variables (`.env`)
Copy `.env.example` to `.env` in the project root, then set your Gemini API key:
```env
APP_NAME="AI-Powered SIEM"
APP_ENV=development
DEBUG=True
GEMINI_API_KEY="YOUR_GEMINI_API_KEY"
GEMINI_MODEL_NAME="gemini-3.5-flash-lite"
DATABASE_URL="sqlite:///./siem_database.db"
ALLOWED_ORIGINS="http://localhost:5173,http://127.0.0.1:5173"
GEOIP_DB_PATH="backend/data/GeoLite2-City.mmdb"
```

Create a Gemini API key in [Google AI Studio](https://aistudio.google.com/apikey). Keep the key in your local `.env` file; do not commit it or paste it into chat.

The desktop installer does not bundle `.env` or API keys. After installing, copy your `.env` to `%APPDATA%\AI-Powered-SIEM\.env`, then restart the app. The packaged backend checks this per-user file; development runs continue to load the project-root `.env`.

For real IP geolocation, register/download the **GeoLite2 City** database from [MaxMind](https://www.maxmind.com/en/geolite2/signup), then place `GeoLite2-City.mmdb` in `backend/data/`. The project reads it locally; source IPs are not sent to a GeoIP web service. Without the database, external IPs display as `Unknown`. Private and loopback addresses are labeled as local. OpenStreetMap tiles are used for the basemap; the browser needs internet access to load them.

---

### 3️⃣ Backend Setup (FastAPI)

1. Create and activate a Python virtual environment:
   ```bash
   python -m venv venv
   # Windows:
   venv\Scripts\activate
   # Linux/macOS:
   source venv/bin/activate
   ```

2. Install python dependencies:
   ```bash
   pip install -r backend/requirements.txt
   ```

3. Run the development API server:
   ```bash
   cd backend
   uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
   ```
   The backend API will start at: `http://127.0.0.1:8000`
   * Swagger Documentation: `http://127.0.0.1:8000/docs`
   * ReDoc Documentation: `http://127.0.0.1:8000/redoc`

If Windows reports `WinError 10013` or the port is already in use, start the backend on port `8001` instead:
```bash
uvicorn app.main:app --reload --host 127.0.0.1 --port 8001
```
Then create `frontend/.env.local` with `VITE_API_BASE_URL=http://127.0.0.1:8001` before starting Vite. Restart Vite after changing this setting.

The SQLite database path is resolved relative to `backend/`, so the default file is `backend/siem_database.db`. Existing tables are retained; missing GeoIP coordinate columns are added on startup.

---

### 4️⃣ Frontend Setup (Vite + React)

1. Open a new terminal window in the `frontend` folder:
   ```bash
   cd frontend
   ```

2. Install the locked node dependencies:
   ```bash
   npm ci
   ```

3. Start the Vite React development server:
   ```bash
   npm run dev
   ```
   The web portal will open at: `http://127.0.0.1:5173`

---

### 5️⃣ Launch the Simulator Daemon

To feed synthetic log data into the platform, run the simulator from the root project directory. It prompts you to choose a scenario:
```bash
python simulator_daemon.py --interval 5
```
*   `--scenario <name>`: Select a scenario directly, such as `dictionary-attack`; use `--scenario random` for a mixed event stream.
*   `--attempts <count>`: Number of synthetic failed-login records before the success record for `ssh-brute-force` (default: 8).
*   `--event-interval <seconds>`: Delay between individual log submissions for a selected scenario (default: 0.5).
*   `--interval`: Delay between scenarios in continuous `random` mode. The daemon does not backfill hundreds of events on startup.
*   Selected scenarios submit one sequence and then stop. They submit synthetic log records only; they do not run attacks or connect to target services. `--scenario random` keeps running until stopped or its duration expires.

---

## 🐳 Docker Deployment

To spin up the entire application stack in containerized mode (Frontend + Backend):
```bash
docker-compose up --build
```
Set `GEMINI_API_KEY` in the root `.env` before starting Docker. For GeoIP enrichment, put the MaxMind database at `backend/data/GeoLite2-City.mmdb`.
*   **Frontend Web App**: `http://localhost:80`
*   **Backend REST Gateway**: `http://localhost:8000`

## 🧪 Tests

Run backend tests from the `backend` directory:
```bash
python -m pytest
```

Run frontend checks from the `frontend` directory:
```bash
npm run lint
npm run build
```

---

## 👨‍💻 Author

**Jitendra Kumar**
*   Cybersecurity Specialist & Backend Engineer
*   Passionate about centralizing security architectures with state-of-the-art AI.
