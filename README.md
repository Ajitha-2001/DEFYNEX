# Defynex — AI Security Analyst

Defynex ingests Windows Event Log and Sysmon telemetry, correlates events into severity-ranked incidents, maps every step to MITRE ATT&CK, analyses indicators of compromise and writes AI-assisted investigations and incident reports.

Live site: https://defynexai.cv · API: https://api.defynexai.cv · Repository: https://github.com/Ajitha-2001/DEFYNEX

## What's new in v2

- **Redesigned, animated frontend.** An animated attack-chain hero, a sidebar console with an animated severity donut, staggered timelines, typed AI summaries, a risk gauge for IOCs, drag-and-drop uploads, toasts and skeleton loading. Works on phones; respects `prefers-reduced-motion`.
- **No build step and no third-party JavaScript.** Plain HTML, CSS and JS (`frontend/assets`). React, Babel and the Tailwind runtime CDN are gone, so the CSP can block all inline and eval'd script.
- **Real access control.** Analyst sign-in, server-side sessions, CSRF protection. Overview, alerts, log upload and the IOC analyzer work without signing in; each visitor only sees their own uploads (plus shared demo alerts, which are read-only). Signing up (verified email, disposable mail blocked, or Google) unlocks the AI features: chat, AI-written summaries and reports. Set `DEFYNEX_ALLOW_REGISTER=false` to close sign-up. Rate limits apply per IP and per user. See [SECURITY.md](SECURITY.md) for the full review.
- **New analysis tools.** *Email analyzer* (headers, SPF/DKIM/DMARC, look-alike senders, link and attachment checks), *Command decoder* (peels Base64 / PowerShell `-EncodedCommand` / hex layers and maps behaviour to MITRE ATT&CK; never executes anything) and an *AI phishing explainer* (plain-language verdict and next steps; needs an account). The first two work without signing in.
- **Better analysis.** Search and filters, cached AI summaries, Markdown report download, IPv6 and stronger URL heuristics, JSON-array uploads.

## Project structure

```
DEFYNEX/
├── frontend/
│   ├── index.html          # Landing page + console
│   ├── assets/app.css      # Styles (no framework)
│   ├── assets/app.js       # Console logic (vanilla JS, textContent only)
│   ├── assets/favicon.svg
│   ├── dashboard.html      # Redirects old links to /#console
│   ├── _headers            # Netlify security headers + strict CSP
│   ├── nginx.conf          # Same headers for Docker
│   └── Dockerfile
├── backend/
│   ├── app/
│   │   ├── main.py         # App, CORS, security middleware, error handling
│   │   ├── config.py       # All settings from environment variables
│   │   ├── auth.py         # Password hashing, sessions, CSRF
│   │   ├── rate_limit.py   # Proxy-aware, bounded per-IP limits
│   │   ├── log_parser.py   # Detection rules + input sanitising
│   │   ├── ai_assistant.py # Groq / Coarena with injection fencing
│   │   ├── ioc.py          # IP / URL / hash analysis
│   │   ├── mitre.py
│   │   └── routers/        # auth, alerts, ioc, chat/report
│   ├── sample_logs/
│   └── seed_data.py
├── docker-compose.yml
├── .env.example
└── SECURITY.md
```

## Run locally

### 1. Backend

```bash
cd backend
python -m venv venv && source venv/bin/activate     # Windows: venv\Scripts\activate
pip install -r requirements.txt
python -m app.auth hash-password                    # copy the printed scrypt:... value

export DEFYNEX_ENV=development
export DEFYNEX_COOKIE_SECURE=false                  # plain http on localhost only
export DEFYNEX_ADMIN_USERNAME=admin
export DEFYNEX_ADMIN_PASSWORD_HASH='scrypt:...'
uvicorn app.main:app --reload --port 8000
```

API docs (development only): http://localhost:8000/docs

Optional: `python seed_data.py` loads the bundled sample incident into your local database.

### 2. Frontend

```bash
cd frontend
python -m http.server 3000
```

Open http://localhost:3000 and sign in. On localhost the frontend calls `http://localhost:8000`; in production it calls `https://api.<your domain>`. To point it elsewhere, set `<meta name="defynex-api" content="https://…">` in `index.html` and add that host to `connect-src` in `_headers`.

## Docker

```bash
cp .env.example .env      # fill in DEFYNEX_ADMIN_PASSWORD_HASH etc.
docker compose up --build
```

For plain-http local Docker, also set `DEFYNEX_ENV=development` and `DEFYNEX_COOKIE_SECURE=false` in `.env`.

## Configuration

See `.env.example` for every option. The important ones:

| Variable | Purpose |
| --- | --- |
| `DEFYNEX_ADMIN_USERNAME` / `DEFYNEX_ADMIN_PASSWORD_HASH` | Analyst account. Generate the hash with `python -m app.auth hash-password`. |
| `DEFYNEX_PUBLIC_READ` | `true` lets visitors view alerts read-only. Default `false`. |
| `DEFYNEX_ALLOWED_ORIGINS` | Frontend origins allowed to call the API. |
| `DEFYNEX_TRUSTED_PROXY_HOPS` | Proxies in front of the API (Railway = 1). Needed for correct per-IP limits. |
| `DEFYNEX_COOKIE_SECURE` | Keep `true` in production (HTTPS). |
| `GROQ_API_KEY` / `COARENA_API_KEY` / `DEFYNEX_MODEL` | AI provider. Without a key, rule-based analysis is used. |
| `VT_API_KEY` | VirusTotal enrichment for hashes. |
| `DEFYNEX_DB_PATH` | SQLite location; put it on a persistent volume. |

## API

| Method | Endpoint | Access |
| --- | --- | --- |
| GET | `/api/health` | public |
| GET | `/api/auth/session` | public |
| POST | `/api/auth/login` · `/api/auth/logout` | public · signed in |
| GET | `/api/alerts?severity=&status=&q=&limit=&offset=` | reader |
| GET | `/api/alerts/summary` | reader |
| GET | `/api/alerts/{id}` | reader |
| PATCH | `/api/alerts/{id}/status` | signed in + CSRF |
| POST | `/api/alerts/ingest-logs` | signed in + CSRF |
| POST | `/api/alerts/{id}/investigate?refresh=` | signed in + CSRF |
| POST | `/api/alerts/{id}/report` | signed in + CSRF |
| POST | `/api/ioc/analyze` | signed in + CSRF |
| POST | `/api/chat` | signed in + CSRF |

"Reader" means signed in, or anyone when `DEFYNEX_PUBLIC_READ=true`.

## Deployment notes

- **Frontend:** Netlify, publish directory `frontend`, no build command. `_headers` applies the CSP.
- **Backend:** deploy `backend/` as a Docker service with a persistent volume at `/app/data`. Set the env vars above, including `DEFYNEX_TRUSTED_PROXY_HOPS=1`.
- The frontend (`defynexai.cv`) and API (`api.defynexai.cv`) must share the same registrable domain so the `SameSite=Strict` session cookie is sent.

## Developed by

**Ajitha Kularathne** — Security Engineer, AI Security Researcher, SOC Analyst
