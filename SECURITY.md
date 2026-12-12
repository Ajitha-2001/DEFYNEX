# Security review — Defynex v2.0

This file records what was found in the v1 code and what was changed. Severity is for a public internet deployment.

## Findings and fixes

| # | Severity | Finding in v1 | Fix in v2 |
|---|---|---|---|
| 1 | **Critical** | No authentication. Anyone on the internet could read every alert, upload logs, change alert status and spend the AI / VirusTotal quota. | Analyst sign-in (`app/auth.py`): scrypt-hashed password from env, server-side sessions stored as SHA-256 token hashes, `HttpOnly` + `Secure` + `SameSite=Strict` `__Host-` cookie, 8 h expiry, logout revokes the session. Every data endpoint requires sign-in; optional `DEFYNEX_PUBLIC_READ=true` opens read-only views only. |
| 2 | **High** | Rate limits were bypassable: the client IP came from the *first* `X-Forwarded-For` value, which the client sets. A random header per request reset every limit. | `X-Forwarded-For` is ignored unless `DEFYNEX_TRUSTED_PROXY_HOPS` is set, and then the address added by the trusted proxy (counted from the right) is used. |
| 3 | **High** | Frontend CSP allowed `'unsafe-inline'` and `'unsafe-eval'` because the page compiled JSX in the browser with Babel and loaded Tailwind's runtime CDN. Any HTML injection would have become script execution. CDN scripts also had no Subresource Integrity. | Frontend rewritten as plain JS and CSS served from the same origin. CSP is now `script-src 'self'` with no inline or eval, `default-src 'none'`, `require-trusted-types-for 'script'`, `base-uri 'none'`, `frame-ancestors 'none'`. No third-party JavaScript at all. |
| 4 | **High** | No CSRF protection on state-changing calls (status change, upload, AI calls). | Per-session CSRF token checked with `hmac.compare_digest` on every unsafe method, plus a server-side `Origin` allow-list check and `SameSite=Strict` cookies. |
| 5 | **Medium** | Prompt injection: uploaded log text went straight into the AI prompt, so a crafted log line could instruct the model. | Log data is wrapped in `<untrusted_log_data>` fences (closing tag neutralised), and the system prompt tells the model to treat it as data and flag injection attempts. AI output is rendered with `textContent` only. |
| 6 | **Medium** | Hash value was put into the VirusTotal URL without validation (`../` path tricks). IP check accepted `999.1.1.1`. | Hashes must match strict MD5/SHA-1/SHA-256 hex. IPs parsed with `ipaddress` (IPv4 + IPv6, loopback/reserved handled). URLs parsed with `urlsplit`; new checks for user-info `@` tricks, punycode, raw-IP links and shorteners. |
| 7 | **Medium** | Untrusted log fields were stored unbounded; a non-string `host` (list/object) crashed ingestion with a 500. | Every field is coerced to a bounded printable string before storage. JSON arrays and JSON Lines both accepted; non-UTF-8 rejected. |
| 8 | **Medium** | The rate-limit table grew forever (memory exhaustion with many source IPs). | Periodic sweep plus a hard cap on tracked keys; thread-safe. |
| 9 | **Medium** | `python-multipart 0.0.9` and the Starlette pulled in by `fastapi 0.115.0` have published denial-of-service CVEs in multipart parsing. | Dependencies bumped (`fastapi 0.115.6`, `python-multipart 0.0.20`, `httpx 0.28.1`, …). |
| 10 | Low | `/docs` and `/openapi.json` exposed in production. | Disabled unless `DEFYNEX_ENV=development` or `DEFYNEX_ENABLE_DOCS=true`. |
| 11 | Low | CORS allowed all methods and headers. | Methods `GET POST PATCH OPTIONS`, headers `Content-Type X-CSRF-Token`, origins from env. |
| 12 | Low | Fallback AI messages told visitors which env vars and providers were configured. Errors could leak internals. | Neutral fallback text; validation errors never echo input; unhandled errors return a generic 500 and are logged server-side. |
| 13 | Low | Containers ran as root; frontend used `python -m http.server` (no security headers). | Backend runs as uid 10001 with a read-only filesystem except the data volume, `no-new-privileges`, all capabilities dropped. Frontend served by nginx with the same headers as Netlify. Ports bound to 127.0.0.1 in compose. |
| 14 | Low | AI investigation re-ran (and cost money) every time an alert was opened. | Summary cached per alert; "Re-run analysis" refreshes on demand. |
| 15 | Info | Detection bugs: `ransom … or encrypted and files` precedence; certutil download lines classified as plain PowerShell. | Precedence fixed; specific rules run before generic ones; new `file_download` severity/title. |

## Response headers

API: HSTS, `nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, COOP, CORP `same-site`, `Content-Security-Policy: default-src 'none'`, `Cache-Control: no-store`, no `Server` header.

Frontend (`frontend/_headers` for Netlify, `frontend/nginx.conf` for Docker): HSTS preload, strict CSP (above), COOP, CORP, Permissions-Policy, `X-Frame-Options: DENY`.

## What is still on you

- Set `DEFYNEX_ADMIN_PASSWORD_HASH` (12+ character password) before deploying; without it nobody can sign in.
- Keep the API on HTTPS so the `Secure` cookie works, and set `DEFYNEX_TRUSTED_PROXY_HOPS=1` on Railway/Render.
- Rate limits are per process. Run one worker, or move counters to Redis before scaling out.
- There is one analyst account. Multi-user roles, MFA and audit logging are the next steps for a team deployment.
- Coarena stores prompts and responses; do not send regulated data through a free AI tier.

## Follow-up hardening

| Area | Change |
|---|---|
| Access model | No login needed for overview, alerts, log upload, investigate (rule-based summary) and the IOC analyzer. Anonymous visitors get a random HttpOnly cookie so their uploads are private to them; shared demo alerts are read-only. Anonymous writes must send `X-Defynex: 1` (plus Origin allow-list and SameSite=Strict), and have smaller per-IP limits. AI chat, AI summaries and reports require an account. |
| Sign-up | Email sign-up needs a 6-digit code (10 min expiry, 5 attempts, hashed at rest, 60 s resend cooldown, per-IP and per-address limits); disposable domains are blocked. Google sign-in uses a server-side OAuth code flow with a state cookie and checks `aud`, `iss`, `exp` and `email_verified`. |
| Data isolation | Alerts and chat messages carry an `owner`. Members only read and change their own; other users' alerts return 404. The admin sees all; ownerless (demo/legacy) alerts are visible to the admin and, with `PUBLIC_READ`, to anonymous readers. |
| Rate limits | AI, ingest and IOC limits apply per IP **and** per signed-in user; logins are also limited per username. |
| Origins | Default CORS origins match `.env.example`; the unused `ajitha0x.cv` entries were removed. |
| Dependencies | Upgraded to current releases (clears all `pip-audit` findings); CI runs tests and `pip-audit`. |
| AI provider | No guessed default model for Coarena; set `DEFYNEX_MODEL` explicitly. |
