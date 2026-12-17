# ting-server Design Notes

## Goal
A minimal, fast HTTP-to-FCM relay so homelab tools (Gatus on `neo2`, Apprise, `curl`, cron scripts) can push notifications using a simple static secret token, while `ting-server` handles Google's FCM HTTP v1 OAuth2 JWT signing.

## Tech Stack & Packaging
- **Language:** Go
- **Why Go:**
  - Single static binary (~10–15 MB) with zero runtime dependencies and <10 MB RAM.
  - Effortless cross-compilation from macOS to `linux/amd64` and `linux/arm64` (`neo2`, Raspberry Pi, ARM VPSs) via `GOOS=linux GOARCH=arm64 go build`.
  - Tiny Docker image (~15–20 MB `FROM scratch` or `alpine`) for Docker Compose users.
- **Networking:** No public domain, TLS cert, or open incoming ports required when callers (Gatus, Apprise, etc.) are on the same LAN/Docker network. Only outbound HTTPS to `fcm.googleapis.com` is needed.

## FCM HTTP v1 Requirements
- Google shut down the static-key Legacy FCM API in June 2024; FCM HTTP v1 (`POST https://fcm.googleapis.com/v1/projects/<project_id>/messages:send`) requires OAuth2 Bearer tokens signed with the user's Firebase Service Account JSON.
- `ting-server` caches/refreshes the OAuth2 token from `service-account.json` and sends **`data`-only** payloads with `android.priority: "high"` (grants Doze exemption on Android without disabling battery optimization).
- **4 KB limit:** Validate/truncate oversized `body` fields cleanly before sending to FCM.

## Planned HTTP API
- `GET /healthz` — returns `200 OK` for Gatus/healthchecks.
- `POST /notify` — authenticated via `Authorization: Bearer <TING_SECRET>` (or `?token=<TING_SECRET>`):
  ```json
  {
    "title": "Gatus: API Gateway",
    "body": "Health check failed (502)",
    "priority": "high",
    "source": "gatus",
    "url": "https://gatus.example.com"
  }
  ```

### Example Caller Integrations
- **Gatus (`alerting.custom`):**
  ```yaml
  alerting:
    custom:
      url: "http://ting-server:8080/notify"
      method: "POST"
      headers:
        Authorization: "Bearer <TING_SECRET>"
        Content-Type: "application/json"
      body: |
        {
          "title": "Gatus: [ENDPOINT_NAME] ([ALERT_TRIGGERED_OR_RESOLVED])",
          "body": "[ALERT_DESCRIPTION]",
          "source": "gatus",
          "priority": "high"
        }
  ```
- **Apprise:** `json://ting-server:8080/notify?+Authorization=Bearer%20<TING_SECRET>`
- **`curl`:**
  ```bash
  curl -X POST http://localhost:8080/notify \
    -H "Authorization: Bearer <TING_SECRET>" \
    -H "Content-Type: application/json" \
    -d '{"title":"Backup","body":"Completed successfully","source":"cron"}'
  ```

## Open Questions to Iterate On
- [ ] Config via env vars (`TING_SECRET`, `FIREBASE_CREDENTIALS_FILE`, `FCM_TOPIC` / `FCM_TOKEN`, `PORT`) + optional YAML for multiple topics/targets.
- [ ] Support targeting both FCM `topic` and `token` per request (e.g., `?topic=...`).
- [ ] Direct Apprise `json://` payload field mapping (`title`, `message` vs `body`, `type`).
- [ ] GitHub Actions workflow to release `linux/amd64` + `linux/arm64` binaries and multi-arch Docker images.
