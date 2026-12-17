# ting-server

> **Work in progress:** This project is under active early development.

Lightweight Go HTTP-to-FCM relay for self-hosted homelab alerting. Accepts simple static-token webhooks (Gatus, `curl`, cron scripts) and forwards `data`-only, high-priority pushes to Google Firebase Cloud Messaging (FCM) HTTP v1 using your own Firebase Service Account.

Pair with [ting-app](https://github.com/dragosmiron/ting-app) on Android under a **Bring-Your-Own-Firebase (BYOF)** setup: zero central server, ~0% battery overhead, and reliable Doze-mode delivery without battery optimization exemptions.

## How It Works

1. Homelab tools `POST /notify` with a static `TING_SECRET` and JSON Alert payload.
2. `ting-server` signs RS256 OAuth2 JWTs using your Firebase Service Account JSON and caches the access token.
3. `ting-server` publishes a `data`-only FCM HTTP v1 message with `android.priority: "high"` to your configured FCM `Topic` (`alerts` by default).

## Quick Start (Docker Compose)

1. In Firebase Console (**Project Settings → Service accounts**), click **Generate new private key** and save it as `service-account.json` next to `docker-compose.yml`.
2. Start `ting-server`:
   ```bash
   export TING_SECRET="change-me-to-a-long-random-secret"
   docker compose up -d
   ```
3. Verify health:
   ```bash
   curl http://localhost:8080/healthz
   ```

## Configuration

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `TING_SECRET` | Yes | — | Static secret token checked on `POST /notify` (`Bearer` header or `?token=`). |
| `FIREBASE_CREDENTIALS_FILE` | Yes | — | Path to your Firebase Service Account JSON file. |
| `FCM_TOPIC` | No | `alerts` | Single FCM `Topic` to publish Alerts to. |
| `PORT` | No | `8080` | HTTP listen port. |

## HTTP API

### `GET /healthz`
Unauthenticated health check. Returns `200 OK` (`ok`).

### `POST /notify`
Authenticated via `Authorization: Bearer <TING_SECRET>` or `?token=<TING_SECRET>`. Rejects invalid tokens with `401` and malformed JSON or unknown fields/priorities with `400`.

```json
{
  "title": "Gatus: API Gateway",
  "body": "Health check failed (502)",
  "priority": "high",
  "source": "gatus",
  "url": "https://gatus.example.com"
}
```

- `priority`: `low`, `normal` (default if omitted), or `high`. Selects the Android `NotificationChannel` in `ting-app` (FCM transport priority is always `"high"` so Android wakes reliably in Doze mode).
- `source`: Optional caller tag used to filter Alerts in `ting-app`.
- `url`: Optional link shown in `ting-app`'s Detail screen.
- **4 KB FCM limit:** Oversized `body` values are UTF-8 safely truncated with `…` so the serialized `data` map fits within 4,096 bytes.

## Caller Examples

### `curl`
```bash
curl -X POST http://localhost:8080/notify \
  -H "Authorization: Bearer $TING_SECRET" \
  -H "Content-Type: application/json" \
  -d '{"title":"Backup","body":"Nightly sync completed","priority":"low","source":"cron"}'
```

### Gatus (`alerting.custom`)
```yaml
alerting:
  custom:
    url: "http://ting-server:8080/notify"
    method: "POST"
    headers:
      Authorization: "Bearer ${TING_SECRET}"
      Content-Type: "application/json"
    body: |
      {
        "title": "Gatus: [ENDPOINT_NAME] ([ALERT_TRIGGERED_OR_RESOLVED])",
        "body": "[ALERT_DESCRIPTION]",
        "priority": "high",
        "source": "gatus"
      }
```

## Development

```bash
go vet ./...
go test -v -race ./...
```

Cross-compile for ARM64 (`neo2`, Raspberry Pi):
```bash
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o ting-server .
```
