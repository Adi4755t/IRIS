# Website availability runbook

A failed external probe can be caused by DNS, TLS, network routing, connection refusal, timeout, or an unavailable origin.

1. Check DNS resolution from an independent network.
2. Inspect certificate validity and TLS handshake.
3. Check origin reachability and load-balancer health.
4. Compare failures across regions or probe locations if available.
5. Re-run the external probe and confirm sustained recovery.
