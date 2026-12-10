# Anti-Ransomware API

FastAPI exposes the existing watchdog and LangGraph workflow to the Next.js console. It persists monitor alerts and workflow state in SQLite; it does not create sample incidents.

## Run locally

From `backend/`:

```powershell
pip install -r requirements.txt
uvicorn app.main:app --host 0.0.0.0 --port 8000
```

The monitor only starts for configured `WATCHED_PATHS` that already exist as directories. Set that value to a local test directory to enable monitoring. This service watches files on its own host; it cannot monitor files on a dashboard user's computer.

## API

| Method | Path | Purpose |
|---|---|---|
| GET | `/health` | API, watcher, LLM configuration, and dry-run status |
| GET | `/incidents?status={status}` | Persisted incident summaries; `status` is optional |
| GET | `/incidents/{id}` | Incident alert, triage, investigation, proposed actions, audit, and report |
| GET | `/overview` | Counts and severity totals computed from persisted incidents |
| GET | `/validations` | Incidents whose actual workflow status is `awaiting_approval` |
| GET | `/reports` | Reports that have actually been generated |
| GET | `/reports/{id}` | A generated report; 404 if unavailable |
| GET | `/stream` | SSE `incident` summaries, with 15-second keepalive comments |
| POST | `/incidents/{id}/approve` | Returns 501: human approval/resume is not implemented; no action is taken |

Errors use FastAPI's `{"detail": "..."}` response shape. Invalid status or identifiers return 422; missing incidents/reports return 404. Incident identifiers are treated as opaque strings and constrained to alphanumerics, `-`, and `_`.

The frontend's existing API contract is preserved: it calls `/health`, `/incidents`, `/incidents/{id}`, `/incidents/{id}/approve`, and `/stream`. The dedicated overview, validation, and report read endpoints are also available. Full configured watched-root paths are redacted from responses; process command-line arguments are omitted and executable paths are reduced to their basename.

## Safety and current workflow limits

- `DRY_RUN` defaults to `true`. The existing response node proposes actions; this API does not expose a simulation trigger or an action executor.
- The current LangGraph has no approval interrupt/checkpointer or approval-decision node. The approval endpoint therefore returns 501 rather than recording a misleading decision or executing a proposed action.
- When the configured canary directory is inside an existing watched root, startup deploys the existing benign canary files before starting the watcher. No ransomware simulation is started.
- Interrupted in-progress workflows are marked failed on restart because the current graph has no checkpoint/resume support.
- If an LLM provider/model is unconfigured, monitoring and API reads remain available; affected workflow execution is stored with a failed status and a safe error summary.
- SQLite is the implemented incident persistence mechanism. The default local database path is `./data/antiransom.db`; it must be placed on persistent storage in production.

## Render deployment

Create a separate Render Web Service using the Dockerfile and set the service root directory to `backend`. The container starts `uvicorn app.main:app`, binds to `0.0.0.0`, and uses Render's `PORT`.

Set these environment variables in Render (never commit their values):

- `APP_ENV=prod`
- `CORS_ORIGINS=https://antiransomware.onrender.com`
- `DATABASE_URL=sqlite+aiosqlite:////var/data/antiransom.db` (attach a persistent disk mounted at `/var/data`)
- `DRY_RUN=true`
- `WATCHED_PATHS` to an existing directory mounted or available on the backend host, only if host-side monitoring is intended
- Provider/model settings as applicable: `TRIAGE_LLM_PROVIDER`, `TRIAGE_LLM_MODEL`, `GOOGLE_API_KEY`, `INVESTIGATOR_LLM_PROVIDER`, `INVESTIGATOR_LLM_MODEL`, `ANTHROPIC_API_KEY`, `REPORTER_LLM_PROVIDER`, `REPORTER_LLM_MODEL`, `GROQ_API_KEY`

The Render frontend service must set `API_BASE_URL` to the backend's public origin, without a trailing slash. The Next.js rewrite proxies `/api/*` to that service. Configure `CORS_ORIGINS` to the exact frontend origin; do not use `*` in production.

Do not treat a Render deployment as a host-based endpoint agent: it cannot observe or protect users' local files, and ephemeral container storage is not a suitable source of durable incidents.