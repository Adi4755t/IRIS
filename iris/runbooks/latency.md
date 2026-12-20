# Slow website response runbook

External latency indicates that the measured request exceeded the configured threshold. It does not prove which internal dependency is slow.

1. Compare DNS, connection, TLS, TTFB and total request timing when available.
2. Inspect recent deployments and traffic changes.
3. Review origin CPU, memory, database and upstream dependency telemetry if connected.
4. Re-test from more than one location before declaring recovery.
