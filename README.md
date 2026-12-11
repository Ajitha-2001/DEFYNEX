# Defynex — AI Security Analyst

Defynex is an AI-powered security analyst platform. It ingests Windows Event Log and Sysmon telemetry, correlates events into severity-ranked alerts, maps detections to MITRE ATT&CK, analyses indicators of compromise (IOCs), and generates AI-assisted investigation summaries and incident reports.

Live site: https://defynexai.cv
API: https://api.defynexai.cv
Repository: https://github.com/Ajitha-2001/DEFYNEX

## Features

- **Log ingestion and detection** — Parses Sysmon / Windows Event Log JSONL into correlated, severity-ranked alerts.
- **AI investigation assistant** — Natural-language incident summaries built from the actual alert timeline, with root-cause analysis and recommended actions.
- **MITRE ATT&CK mapping** — Automatically tags detected techniques and tactics for each alert.
- **IOC / URL / hash analyser** — Typosquat detection, local threat-intel lookups, VirusTotal enrichment for hashes (when configured), and risk scoring.
- **AI chat** — Ask questions about a specific incident or about security concepts in general.
- **Incident reports** — Generate a structured report (executive summary, root cause, affected systems, IOCs, recommendations) in one click.
- **Dashboard** — Security overview, alert list, and investigation view.

## Tech stack

| Layer | Technology |
| --- | --- |
| Backend | Python 3.11, FastAPI, SQLAlchemy, SQLite |
| Frontend | React 18, Tailwind CSS (static HTML, no build step) |
| AI | Groq or Coarena (free tier) — Coarena takes priority if both keys are set |
| Threat intel | Local threat-intel table, VirusTotal (optional) |
| Deployment | Docker / Docker Compose, Netlify (frontend), Railway (backend, planned) |

## Project structure

```
DEFYNEX-main/
├── frontend/                 # Static site (no build step)
│   ├── index.html            # Modern landing page (hero, About, Features, How it works) + the full app below: dashboard, alerts, IOC analyser, AI chat
│   ├── dashboard.html        # Redirect to /#dashboard (kept so old links/bookmarks still work)
│   └── _headers              # Netlify security headers incl. CSP
├── backend/
│   ├── app/
│   │   ├── main.py           # FastAPI app, CORS, /api/health
│   │   ├── log_parser.py     # Sysmon / Windows Event Log detection rules
│   │   ├── mitre.py          # MITRE ATT&CK mapping
│   │   ├── ioc.py            # IOC / URL / hash analysis
│   │   ├── ai_assistant.py   # Groq / Coarena investigation and chat
│   │   └── routers/          # alerts, IOC, chat/report endpoints
│   ├── sample_logs/          # Sample dataset (evaluation only, see below)
│   └── seed_data.py          # Loads the sample dataset manually
├── docker-compose.yml
└── .env.example
```

## Quick start (local)

### Backend

```bash
cd backend
python -m venv venv
# Windows
venv\Scripts\activate
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```

API docs: http://localhost:8000/docs
Health check: http://localhost:8000/api/health

### Frontend

```bash
cd frontend
python -m http.server 3000
```

Open http://localhost:3000 — it opens a modern landing page (hero, About, Features, How it works) with the live app (Security Overview / Alerts / IOC Analyzer / AI Chat) in the dashboard section below; `dashboard.html` redirects to `/#dashboard`.

The app uses `http://localhost:8000` when opened on localhost, and `https://api.defynexai.cv` in production.

## Docker

```bash
docker compose up --build
```

The backend is available at http://localhost:8000 and the frontend at http://localhost:3000. The SQLite database is stored on the `defynex_data` volume.

## Configuration

Copy `.env.example` to `.env` and set the keys you need. All keys are optional — without them, Defynex falls back to deterministic template responses for AI features and to local intel only for IOC lookups.

| Variable | Purpose |
| --- | --- |
| `GROQ_API_KEY` | Groq-powered AI investigation and chat |
| `COARENA_API_KEY` | Coarena-powered AI investigation and chat (free tier) |
| `DEFYNEX_MODEL` | Model id for the active provider (default: `claude-fable-5` for Coarena, `llama-3.3-70b-versatile` for Groq) |
| `VT_API_KEY` | VirusTotal enrichment for file-hash lookups |
| `DEFYNEX_DB_PATH` | SQLite database location (production: `/app/data/Defynex.db`) |
| `DEFYNEX_AI_RATE_LIMIT_PER_HOUR` | AI calls per IP per hour, shared across chat/investigate/report (default: `20`) |
| `DEFYNEX_INGEST_RATE_LIMIT_PER_HOUR` | Log uploads per IP per hour (default: `10`) |

Do not commit a real `.env` file. Only `.env.example` is tracked.

## API endpoints

| Method | Endpoint | Description |
| --- | --- | --- |
| GET | `/api/health` | Health check |
| GET | `/api/alerts` | List alerts |
| GET | `/api/alerts/summary` | Dashboard summary |
| GET | `/api/alerts/{id}` | Alert details |
| PATCH | `/api/alerts/{id}/status` | Update alert status |
| POST | `/api/alerts/ingest-logs` | Upload a Sysmon / Windows Event Log JSONL file |
| POST | `/api/alerts/{id}/investigate` | AI investigation for an alert |
| POST | `/api/alerts/{id}/report` | Generate an incident report |
| POST | `/api/ioc/analyze` | Analyse an IP, URL, or hash |
| POST | `/api/chat` | Chat with the AI assistant |

## Sample dataset (for evaluation)

`backend/sample_logs/` contains one sample Windows Event Log / Sysmon dataset (encoded PowerShell execution, Defender tampering, credential dumping, command-and-control traffic, brute-force logons, and normal baseline activity).

It is **only loaded manually**, for evaluation:

```bash
cd backend
python seed_data.py
```

It is not loaded automatically, and it is not loaded in production. To try the full investigation workflow without production log data, load it once, then upload or investigate the resulting alerts from the dashboard. To start clean, delete the SQLite database file and restart the backend.

## Deployment notes

- **Frontend:** Netlify, publish directory `frontend`, no build command. Custom domain `defynexai.cv` (apex A record) and `www.defynexai.cv` (CNAME to the Netlify site). The previous domain `ajitha0x.cv` is kept as a secondary domain / redirect.
- **Backend:** Deploy the `backend/` directory as a Docker service. Set `DEFYNEX_DB_PATH=/app/data/Defynex.db` and attach a persistent volume at `/app/data`, otherwise SQLite data is lost on restart.
- **CORS:** The backend allows `https://defynexai.cv`, `https://www.defynexai.cv`, `https://ajitha0x.cv`, `https://www.ajitha0x.cv`, and `http://localhost:3000` for local development.

## Security notes

This is a public portfolio demo, not a hardened production SOC. It is
deliberately *not* claimed to be unhackable. What is in place:

- **Security headers** — the frontend (Netlify `_headers`) and the API
  (`backend/app/main.py` middleware) both send HSTS, `X-Content-Type-Options:
  nosniff`, `X-Frame-Options: DENY`, Referrer-Policy and Permissions-Policy.
  The frontend also has a CSP; the JSON-only API does not need one.
- **Rate limiting** — 20 AI calls per IP per hour shared across chat /
  investigate / report, and 10 log uploads per IP per hour (HTTP 429 with
  `Retry-After` when exceeded). This protects the Coarena $5/day free
  allowance from one visitor flooding the chat.
- **Input limits** — chat/investigate messages are capped at 2000 chars,
  IOC input at 200 chars, log uploads at 1 MB and 500 events. Oversized or
  non-JSONL uploads are rejected with 400/413. All queries use SQLAlchemy
  ORM (no raw SQL string building), and there is no `eval`, shell call or
  subprocess in the code.
- **No authentication by default** — the dashboard is public, by design, so
  the owner is never locked out. Anyone can read alerts and use the AI chat,
  within the rate limits above. Do not send real sensitive incident data
  through it, and set spending limits on the AI provider accounts.
- **No optional login token is wired in.** A `DEFYNEX_DASHBOARD_TOKEN`
  was deliberately *not* added: a token the browser app needs would have
  to be shipped in the public frontend, where anyone could read it, so it
  would provide no real security. Proper access control needs a real login
  flow (server-side session), which is the next step if this stops being a
  public demo.
- API keys must only be set as environment variables on the backend host, never in the frontend or in the repository.

## Developed by

**Ajitha Kularathne** — Security Engineer, AI Security Researcher, SOC Analyst

> Every alert explained. Every incident investigated.
