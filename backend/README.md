# Anti-Ransomware API

FastAPI exposes the existing watchdog and LangGraph workflow to the Next.js console. It persists monitor alerts and workflow state in SQLite; it does not create sample incidents.

## Run locally

From `backend/`:

Linux/macOS (Bash):

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
cp .env.example .env
python -m uvicorn app.main:app --host 0.0.0.0 --port 8000
```

Windows (PowerShell):

```powershell
py -m venv .venv
.\\.venv\\Scripts\\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
Copy-Item .env.example .env
python -m uvicorn app.main:app --host 0.0.0.0 --port 8000
```

The monitor only starts for configured `WATCHED_PATHS` that already exist as directories. Set that value to a local test directory to enable monitoring. This service watches files on its own host; it cannot monitor files on a dashboard user's computer.

Copy `.env.example` to `.env` for local configuration. Use comma-separated paths in `WATCHED_PATHS`; on Windows, quote paths if they contain spaces. Never commit `.env` or API keys.

Tests:

```bash
python -m pytest -q
```

Docker:

```bash
docker build -t antiransomware-backend .
docker run --rm -p 8000:10000 --env-file .env -e PORT=10000 antiransomware-backend
curl http://127.0.0.1:8000/health
```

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

## Noyau Integration

The backend can run as an independent Noyau agent. It reuses the existing monitor, LangGraph workflow, SQLite incident store, and response safety controls.

Mandatory endpoints:

| Endpoint | Purpose |
|---|---|
| `GET /health` | Standard `{status,data,error}` uptime envelope |
| `POST /tenant/activate` | Authenticates and registers a tenant, validates mounted watch directories, and starts a tenant-specific watcher |
| `POST /tenant/deactivate` | Stops the tenant watcher, purges tenant incidents, and removes tenant credentials |
| `GET /tenant/{tenant_id}/status` | Returns `running`, `stopped`, `error`, or `inactive` after credential authorization |
| `GET /config-schema` | JSON Schema for supported, non-executable tenant monitoring settings |

Tenant activation requires `Authorization: Bearer <tenant_api_key>` and `X-Tenant-Id: <company_id>`. Tenant credentials are Fernet-encrypted in SQLite using `TENANT_CREDENTIALS_KEY`; set a stable key in production. Incidents use `tenant_id` filtering, and tenant-authenticated incident/report/stream routes do not return another tenant's data.

When a tenant-mounted directory produces a confirmed ransomware investigation result, the backend posts to `POST /webhooks/agent-events` using that tenant's key and company ID. `NOYAU_URL` configures the Noyau origin. Delivery is single-attempt per pipeline completion, times out, and never changes or restarts the detection workflow on failure.

### Supported tenant configuration

```json
{
  "config": {
    "watched_paths": ["/var/data/tenant-company-1"],
    "window_seconds": 5,
    "dedup_cooldown_seconds": 60,
    "min_files_modified": 20,
    "entropy_threshold": 7.5,
    "entropy_sample_bytes": 65536,
    "min_rename_count": 10,
    "write_rate_threshold": 30
  }
}
```

Every `watched_paths` entry must exist inside the agent container or a mounted volume. Render and Docker cannot access a user's workstation. Tenant directories must be disjoint: overlapping directories are rejected between active tenants.

Start Noyau locally, then start this agent:

```bash
# Noyau
cd "Noyau__Conduite projet version 1"
python -m pip install -r requirements.txt
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000

# Anti-Ransomware agent
cd ../backend
python -m pip install -r requirements.txt
NOYAU_URL=http://127.0.0.1:8000 \
TENANT_CREDENTIALS_KEY='generate-a-fernet-key' \
python -m uvicorn app.main:app --host 127.0.0.1 --port 9000
```

For PowerShell, set environment variables with `$env:NOYAU_URL`, `$env:TENANT_CREDENTIALS_KEY`, and use `python -m uvicorn app.main:app --host 127.0.0.1 --port 9000`.

Before submission, set the deployed public agent URL in [agent.manifest.json](agent.manifest.json); do not leave it empty in production. Submission remains a manual Noyau platform action. The manifest sets `produces` and `consumes` to empty arrays.