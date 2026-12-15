# REST API

Catherium 0.5 offers a small JSON API under `/api/v1` for scripts,
dashboards and home automation (for example Home Assistant's RESTful
sensors). It reads the same data as the web UI and can start saved jobs.

## Tokens

Create a token under *Account › API tokens* (this asks you to confirm
it's you). The token is shown **once**; Catherium stores only its SHA-256.

| Scope | Allows |
|---|---|
| `read` | every `GET` endpoint |
| `run` | `read`, plus starting saved jobs that install updates |
| `run-all` | `read`, plus starting every saved job, including commands, transfers and reboots |

A token acts as the user who created it (the audit log shows
`user (API: token name)`). Tokens can expire after 30, 90 or 365 days or
never; revoke them on the same page. Disabling or resetting the user
invalidates all their tokens.

Send the token in the `Authorization` header:

```bash
TOKEN=cat_0123…_abc…
curl -s -H "Authorization: Bearer $TOKEN" https://catherium.example.internal:8443/api/v1/systems
```

Cookies are ignored on `/api`, so a browser session cannot call it (no
CSRF). Limits: 600 requests per minute per token; after 20 failed
authentications from one address within 15 minutes, further requests from
it get `429`.

## Errors

Errors use HTTP status codes and a JSON body `{"error": "…"}`:
`401` (missing, wrong or expired token), `403` (scope too small), `404`,
`409` (the job could not start, e.g. Catherium is sealed or the job is
already running), `429`. Times are RFC 3339 in UTC; missing times are `null`.

## Endpoints

### `GET /api/v1/status`

```json
{"version": "v0.5.0", "sealed": false, "user": "admin",
 "token": {"name": "Home Assistant", "scope": "read", "expires": "2027-12-15T10:00:00Z"}}
```

### `GET /api/v1/systems`

All systems with their state, the latest metrics and the update summary.

```json
{"systems": [{
  "id": "837f5cd1…", "name": "srv-a", "address": "192.0.2.10", "tags": ["lab"], "enabled": true,
  "status": "ok", "status_text": "Online", "last_seen": "2026-12-15T15:36:05Z",
  "os": "Ubuntu 24.04.5 LTS", "kernel": "6.8.0-50-generic",
  "metrics": {"time": "…", "cpu_percent": 3.1, "mem_used": 812345344, "mem_total": 4102029312,
              "disk_used": 9876543210, "disk_total": 31234567890,
              "load1": 0.08, "load5": 0.12, "load15": 0.1, "uptime_seconds": 123456},
  "updates": {"checked": "…", "manager": "apt", "total": 4, "security": 1, "reboot_required": false}
}]}
```

`status` is one of `ok`, `down` (unreachable), `stale` (no recent data),
`new` (waiting for the first poll), `hostkey` (host key not confirmed yet),
`changed` (host key changed), `sealed` and `disabled`; `status_text` is the
label the dashboard shows.

### `GET /api/v1/systems/{id}`

One system as above, with the list of pending packages in
`updates.packages`, and its open alerts:
`{"system": {…}, "alerts": […]}`.

### `GET /api/v1/alerts`

Open alerts; `?state=all` returns the latest 200 alerts including resolved
ones.

```json
{"alerts": [{"id": 12, "system_id": "…", "system": "nas", "event": "resource.disk",
  "severity": "warning", "state": "open", "summary": "Disk /share 87 % full",
  "started": "…", "resolved": null}]}
```

### `GET /api/v1/jobs`

Saved jobs with their schedule and last run. `needs_run_all_scope` marks
jobs that a `run` token may not start.

### `POST /api/v1/jobs/{id}/run`

Starts a saved job (scope `run` or `run-all`). Answers `202 Accepted` with
`{"run_id": 42}` and a `Location` header pointing to the run.

```bash
curl -s -X POST -H "Authorization: Bearer $TOKEN" https://catherium.example.internal:8443/api/v1/jobs/<id>/run
```

### `GET /api/v1/runs/{id}`

Status of a run and the result per system:

```json
{"id": 42, "job_id": "…", "name": "Nightly updates", "kind": "update", "trigger": "api",
 "actor": "admin (API: cron)", "status": "ok", "running": false,
 "started": "…", "finished": "…", "counts": {"ok": 3},
 "results": [{"system_id": "…", "name": "srv-a", "status": "ok", "exit_code": 0,
              "started": "…", "finished": "…", "output": "…"}]}
```

Poll it until `running` is `false`.

## Home Assistant example

```yaml
rest:
  - resource: https://catherium.example.internal:8443/api/v1/alerts
    headers:
      Authorization: !secret catherium_token
    scan_interval: 60
    sensor:
      - name: Catherium open alerts
        value_template: "{{ value_json.alerts | length }}"
```

(`catherium_token` in `secrets.yaml` is `Bearer cat_…`.) If Catherium uses
a certificate from your own CA, add its root to Home Assistant or set
`verify_ssl: false` only inside a trusted network.
