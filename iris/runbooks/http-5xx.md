# HTTP 5xx response runbook

A 5xx response confirms the origin or an upstream component returned a server error. It does not by itself identify the failing internal component.

1. Check origin application logs for exceptions around the alert timestamp.
2. Compare the failure with recent deployments and configuration changes.
3. Check upstream dependencies and gateway/load-balancer health.
4. Re-run an external HTTP probe after any approved fix.
5. Do not restart or roll back production automatically without an approved change procedure.
