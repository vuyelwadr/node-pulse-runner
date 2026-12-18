# node-pulse-runner

Generic scheduled HTTP liveness probe and two-tier recovery runner.

## Overview

- Probes JSON `/health` endpoints defined at runtime via `TARGETS_JSON`.
- Validates HTTP `200`, an optional JSON boolean status field (`ok_field`), and an optional ISO-8601 timestamp freshness window (`ts_field`, `max_age_sec`).
- On probe failure:
  1. **Tier 1 (Service Recovery):** Executes a secret-configured remote service restart command over SSH and re-checks the endpoint.
  2. **Tier 2 (Host Recovery):** If SSH is unreachable, invokes a secret-configured host recovery script (`HOST_RECOVERY_SCRIPT_B64`).
- Keeps logs sanitized to opaque target IDs, HTTP status codes, and generic states.

## Runtime Configuration (Environment / Secrets)

- `TARGETS_JSON`: JSON array of target objects (`id`, `url`, `ok_field`, `ts_field`, `max_age_sec`, `retries`, `retry_delay_sec`, `ssh_host`, `ssh_user`, `ssh_key_env`, `restart_cmd`, `post_restart_wait_sec`, `host_id`).
- `NODE_*_SSH_KEY`: Private SSH keys referenced by `ssh_key_env`.
- `HOST_RECOVERY_SCRIPT_B64`: Optional base64-encoded shell hook for host-level recovery.
- `ALERT_WEBHOOK_URL`: Optional webhook endpoint for generic down notifications.

## Testing

```bash
pytest -v tests/test_probe.py
```
