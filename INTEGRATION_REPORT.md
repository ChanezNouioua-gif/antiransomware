# Anti-Ransomware / Noyau Integration Report

## Implementation status

- Added standard `/health` envelope for the Noyau.
- Added tenant activation, deactivation, status, and JSON Schema endpoints.
- Added encrypted tenant API-key persistence.
- Added tenant-scoped incident storage and API filtering.
- Added disjoint per-tenant filesystem watcher startup.
- Added one-attempt ransomware detection webhook delivery to the Noyau.
- Added an independent agent manifest template.
- Preserved the existing frontend and standalone local API behavior.

## Files added

- `backend/app/api/tenant_store.py`
- `backend/app/api/tenant_manager.py`
- `backend/app/api/noyau.py`
- `backend/tests/test_noyau_integration.py`
- `backend/agent.manifest.json`
- `backend/.env.example`
- `backend/.dockerignore`
- `frontend/.dockerignore`

## Files modified

- `backend/app/config.py`
- `backend/app/main.py`
- `backend/app/api/routes.py`
- `backend/app/api/store.py`
- `backend/app/api/events.py`
- `backend/app/agents/state.py`
- `backend/README.md`
- `backend/Dockerfile`
- `frontend/src/lib/types.ts`
- `frontend/src/lib/mock/store.ts`
- Git ignore and frontend Docker/configuration files.

## Existing functionality reused

- Watchdog monitoring and window aggregation.
- ClamAV and integrity investigation utilities.
- LangGraph triage, investigator, response, and reporter nodes.
- SQLite incident persistence.
- Existing SSE incident broker.
- Existing Next.js dashboard.
- DRY_RUN response safety behavior.

## Known limitations

- The manifest public `base_url` must be filled manually before Noyau submission.
- A Docker or Render container cannot inspect a tenant user's personal workstation; tenant directories must be mounted into the container.
- Active tenants require disjoint watched directories; overlapping directories are rejected.
- Human approval/resume remains unimplemented.
- Actual Noyau subscription and catalog activation require the professor's running platform and manual company/manifest actions.
- The Noyau core and example implementation were not modified.

## Test results

- Backend suite: `92 passed`.
- Frontend TypeScript check: passed.
- Frontend production build: passed.
- Local Noyau health: passed.
- Local agent mandatory endpoint flow: passed.
- Local manifest submission: `in_review`.
- Local agent certification and publication: passed.
- Local company subscription and activation: `status=active`.
- Controlled webhook delivery to `/webhooks/agent-events`: HTTP 200 and event ID returned.
- Local subscription cancellation and agent deactivation: passed.

## Manual actions

1. Generate `TENANT_CREDENTIALS_KEY` and configure it consistently across backend restarts.
2. Mount tenant directories or persistent volumes.
3. Deploy the backend and set `NOYAU_URL` to the Noyau public or local origin.
4. Replace manifest placeholders and set the deployed public backend URL.
5. Submit the manifest through the Noyau interface and publish it through the professor workflow.
6. Create a test company, subscribe, activate, generate a controlled event, verify the webhook, and deactivate.
