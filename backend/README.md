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

## Tenant routing and persistence

- Set `MONITOR_TENANT_ID` to the tenant ID used by the dashboard when more than one tenant is active. The monitor assigns new alerts only to that active tenant; an inactive or missing configured tenant remains `unassigned` rather than leaking data across tenants.
- Relative SQLite `DATABASE_URL` paths resolve from the backend directory, regardless of the directory used to launch Uvicorn. Docker Compose keeps `/app/data` on its named volume.
- Existing incidents retain their stored tenant IDs. They are not automatically transferred when dashboard tenant configuration changes.

## Safety and current workflow limits

- `DRY_RUN` defaults to `true`. The existing response node proposes actions; this API does not expose a simulation trigger or an action executor.
- The current LangGraph has no approval interrupt/checkpointer or approval-decision node. The approval endpoint therefore returns 501 rather than recording a misleading decision or executing a proposed action.
- When the configured canary directory is inside an existing watched root, startup deploys the existing benign canary files before starting the watcher. No ransomware simulation is started.
- Interrupted in-progress workflows are marked failed on restart because the current graph has no checkpoint/resume support.
- If an LLM provider/model is unconfigured, monitoring and API reads remain available; affected workflow execution is stored with a failed status and a safe error summary.
- SQLite is the implemented incident persistence mechanism. The default local database path is `./data/antiransom.db`; it must be placed on persistent storage in production.

## Noyau integration

The repository root exposes `agent.manifest.json`, `main.py`, a Dockerfile, and Python requirements. Submit the agent with `POST /agents/submit`; the teacher certifies it through `/admin`, then the noyau activates tenants through `POST /tenant/activate`.

Responses use `{ "status": "ok|error", "data": {...}|null, "error": "message"|null }`. SSE at `/stream` is the only non-envelope response. Tenant routes require `Authorization: Bearer <tenant_api_key>` and `X-Tenant-Id`. The `/health` and `/config-schema` routes are public.

When webhook delivery is enabled, set `CORE_BASE_URL` and `AGENT_SECRET_KEY` in the backend process environment. The encryption secret is required at settings initialization if `CORE_BASE_URL` is configured; generate a strong random value and keep it stable across restarts. Re-activate existing tenants after configuring it so their API keys are encrypted for outbound delivery.

## Environment and Docker

Copy `backend/.env.example` to `backend/.env` for local development. Important names: `APP_ENV`, `PORT`, `CORS_ORIGINS`, `DATABASE_URL`, `DRY_RUN`, `WATCHED_PATHS`, `CANARY_DIR`, `CORE_BASE_URL`, `AGENT_SECRET_KEY`, and the existing LLM/ClamAV settings.

Bash/Linux:

```bash
cd backend
python -m pip install -r requirements.txt
python -m uvicorn app.main:app --host 0.0.0.0 --port 8080
python scripts/verify_contract.py --base-url http://127.0.0.1:8080
```

PowerShell/Windows:

```powershell
Set-Location backend
py -3.12 -m pip install -r requirements.txt
py -3.12 -m uvicorn app.main:app --host 0.0.0.0 --port 8080
py -3.12 scripts\verify_contract.py --base-url http://127.0.0.1:8080
```

Docker:

```bash
docker compose up --build
docker compose down
```