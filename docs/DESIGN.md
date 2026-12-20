# ting-server Design Notes

## Goal
A minimal, fast HTTP-to-FCM relay so homelab tools (Gatus on `neo2`, Apprise, `curl`, cron scripts, Gotify clients) can push notifications with their own Token, while `ting-server` handles Google's FCM HTTP v1 OAuth2 JWT signing. Each Token is a named credential (Label + secret) linked to one or more server-registered Sources; an Alert's Source must be one of them, and the Token's Label is stamped on every Alert it sends. See `docs/adr/0005-source-registry-and-per-caller-tokens.md` at the workspace root.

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
- **4 KB limit:** Validate/truncate oversized `body` fields cleanly before sending; the stamped `label` counts against the budget.

## Configuration
- `TING_CONFIG` (required) points at a mounted read-only JSON file: `default_topic` (the required FCM Topic used when a route names no destination), a non-empty `topics` allowlist that must include `default_topic`, `sources` (registered Source names), and `tokens` (`label`, `token`, `sources`; many-to-many with Sources). Unknown fields are ignored. Invalid config stops startup; changes apply on restart.
- `FIREBASE_CREDENTIALS_FILE` (required) and `PORT` (default `8080`) stay environment variables. The old `FCM_TOPIC` env var is no longer read: a leftover value is ignored without a startup error, and Topic policy comes only from the JSON `default_topic`/`topics`.
- `TING_SECRET` is removed. Token secrets are any non-empty unique string; `openssl rand -hex 32` is the recommended generator.
- **Token lifecycle:** rotate one caller by adding a new Token entry (same `label` allowed), switching the caller, deleting the old entry, and restarting `ting-server`; revoke by deleting the entry or unlinking its Sources and restarting. Other callers are unaffected.

## HTTP API
- `GET /healthz` — returns `200 OK` for Gatus/healthchecks; unauthenticated.
- `POST /notify` — authenticated via `Authorization: Bearer <token>` or `?token=<token>`:
  ```json
  {
    "title": "Gatus: API Gateway",
    "body": "Health check failed (502)",
    "priority": "high",
    "source": "gatus/api",
    "url": "https://gatus.example.com"
  }
  ```
  `source` comes from `?source=` > `X-Source` > body, percent-decoded once (values are unescaped explicitly; malformed `%`-encoding in `source`/`topic` → `400`), falling back to the Token's only linked Source. It must be a registered Source linked to the presenting Token: missing/malformed → `400`; unregistered or unlinked → `403`; unknown/missing/revoked Token → `401`.
- `POST /gotify/message` — Gotify-shaped payload; `X-Gotify-Key`, `Bearer`, or `?token=` auth; Source from `?source=`/`X-Source` or the Token's only linked Source; destination Topic from `?topic=`/`X-Topic` (query wins) or `default_topic`, bounded by the `topics` allowlist (`403 topic not allowed`, `400 invalid topic`).

### Example Caller Integrations
- **Gatus (`alerting.custom`):**
  ```yaml
  alerting:
    custom:
      url: "http://ting-server:8080/notify"
      method: "POST"
      headers:
        Authorization: "Bearer <TOKEN>"
        Content-Type: "application/json"
      body: |
        {
          "title": "Gatus: [ENDPOINT_NAME] ([ALERT_TRIGGERED_OR_RESOLVED])",
          "body": "[ALERT_DESCRIPTION]",
          "source": "gatus/api",
          "priority": "high"
        }
  ```
- **Apprise:** `json://ting-server:8080/notify?+Authorization=Bearer%20<TOKEN>`
- **`curl`:**
  ```bash
  curl -X POST http://localhost:8080/notify \
    -H "Authorization: Bearer <TOKEN>" \
    -H "Content-Type: application/json" \
    -d '{"title":"Backup","body":"Completed successfully","source":"cron"}'
  ```

## Open Questions to Iterate On
- [ ] Config via env vars (`TING_CONFIG`, `FIREBASE_CREDENTIALS_FILE`, `PORT`) + optional YAML for multiple topics/targets.
- [ ] Support targeting both FCM `topic` and `token` per request (e.g., `?topic=...`).
- [ ] Direct Apprise `json://` payload field mapping (`title`, `message` vs `body`, `type`).
- [ ] GitHub Actions workflow to release `linux/amd64` + `linux/arm64` binaries and multi-arch Docker images.
