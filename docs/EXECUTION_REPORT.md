# Execution report

## Outbound network calls

| Destination | Purpose | Trigger |
|---|---|---|
| Configured noyau `CORE_BASE_URL` | POST sanitized incident events to `/webhooks/agent-events` | Incident workflow persistence/finalization |
| Google Gemini, Groq, and Anthropic endpoints through their official SDK integrations | Agent LLM analysis | Triage, investigator, and reporter nodes |
| Optional ClamAV service/socket or host | Malware signature scanning | Monitor/detection analysis |

The agent has no other application-initiated outbound network calls. Notification and exchange collaboration are not implemented.
