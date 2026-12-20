# IRIS External Monitoring + Incident Intelligence MVP

This build extends the URL-monitoring stack with an incident decision and investigation workflow.

## Stack
- Node.js + Express: dashboard API and Alertmanager webhook receiver
- Blackbox Exporter: external HTTP/HTTPS probes
- Prometheus: scrape, metrics and alert rules
- Alertmanager: alert delivery to IRIS webhook
- PostgreSQL: sites, incidents, alert events and audit trail
- Redis + BullMQ: asynchronous investigation jobs
- LangGraph JS: ordered investigation graph
- Local Markdown runbooks: transparent keyword-based retrieval (RAG starter)

## Start
Requires Docker Desktop and Docker Compose.

```bash
docker compose down
docker compose up --build -d
docker compose ps
```

Open:
- IRIS: http://localhost:3000
- Prometheus targets: http://localhost:9090/targets
- Prometheus alerts: http://localhost:9090/alerts
- Prometheus graph: http://localhost:9090/graph
- Prometheus -> Alertmanager registration: http://localhost:9090/api/v1/alertmanagers
- Alertmanager: http://localhost:9093
- Blackbox Exporter: http://localhost:9115
- IRIS health: http://localhost:3000/api/health
- Incidents API: http://localhost:3000/api/incidents
- Metrics API: http://localhost:3000/api/metrics

## Workflow
1. Add a public website in the IRIS dashboard.
2. Prometheus discovers the target through file-based service discovery.
3. Blackbox Exporter probes it; Prometheus stores probe metrics and evaluates alert rules.
4. Prometheus forwards firing/resolved alerts to Alertmanager.
5. Alertmanager posts the alert group to `/api/webhooks/alertmanager`.
6. JEV's deterministic event policy decides CREATE_OR_UPDATE_INCIDENT, RESOLVE_INCIDENT, MONITOR or IGNORE.
7. PostgreSQL stores incidents, alert events and audit records. Duplicate alerts for an open site incident update the same incident.
8. BullMQ queues the investigation in Redis.
9. LangGraph runs evidence collection -> runbook retrieval -> analysis -> recovery recommendations -> JEV action validation.
10. Results are saved to the incident and shown in the dashboard.

## What the analysis can and cannot conclude
The current external-only source provides probe success, HTTP status, response duration and certificate-related metrics. It cannot see private application logs, database state, CPU/RAM, traces or deployment history unless those sources are separately integrated. The Analyze Agent explicitly records these missing evidence sources and avoids claiming an unverified internal root cause.

The runbook retrieval is a lightweight local keyword-based RAG starter, not a vector database. The LangGraph pipeline works without an LLM key using evidence-based deterministic analysis. To enable optional LLM-assisted analysis, set `OPENAI_API_KEY` in your shell/environment before `docker compose up --build -d`. You can also set `OPENAI_MODEL` and `OPENAI_BASE_URL`. If no key is configured or the LLM call fails, deterministic analysis is retained.

JEV's action validator currently allows diagnostic and verification recommendations only. It does not execute restarts, rollbacks, scaling or configuration changes. Production-changing actions require a separately designed approval and execution integration.

## Demo test
Add `https://httpbin.org/status/500`. Wait for `WebsiteHttpError` to fire, then inspect Prometheus Alerts, Alertmanager, `/api/incidents`, and the dashboard. The incident should progress from QUEUED/RUNNING to COMPLETED. The `/api/demo-alert` endpoint remains a clearly marked presentation-only simulation.

## Important security and maturity notes
This is a local demonstration MVP, not production-ready. Before public deployment, add authentication/authorization, robust SSRF protections and URL allowlists, tenant isolation, secret management, request rate limits, database migrations/backups, webhook authentication, structured observability, and hardened network policies. Do not expose Postgres or Redis publicly. The included database password is for local development only.

## JEV context-aware action decisions

JEV is a deterministic, independent policy module invoked after recovery recommendations. It evaluates each proposed action against incident context (severity, priority, target, HTTP status, probe status), target validity, action type and risk. It returns `ALLOW`, `BLOCK`, or `REQUIRE_APPROVAL`, with a reason, checks and policy ID. Unknown or mismatched actions fail closed. JEV does not execute actions; this MVP records and displays decisions only. Because this deployment uses public URL monitoring, operational actions such as restarting an origin service are proposals for operator review and are not connected to an execution adapter.

