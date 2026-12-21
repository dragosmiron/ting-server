# ting-server Design Notes

## Goal
A minimal, fast HTTP-to-FCM relay so homelab tools (Gatus on `neo2`, Apprise, `curl`, cron scripts, Gotify/ntfy clients) can push Alerts with their own Token, while `ting-server` handles Google's FCM HTTP v1 OAuth2 JWT signing. Each Token is a named credential (Label + secret) linked to one or more server-registered Sources; an Alert's Source must be one of them, and the Token's Label is stamped on every Alert it sends. See `docs/adr/0005-source-registry-and-per-caller-tokens.md` in the parent workspace.

## Tech Stack & Packaging
- **Language:** Go
- **Why Go:**
  - Single static binary (~10–15 MB) with zero runtime dependencies and <10 MB RAM.
  - Effortless cross-compilation from macOS to `linux/amd64` and `linux/arm64` (`neo2`, Raspberry Pi, ARM VPSs) via `GOOS=linux GOARCH=arm64 go build`.
  - Tiny Docker image (~15–20 MB `FROM scratch` or `alpine`) for Docker Compose users.
- **Networking:** No public domain, TLS cert, or open incoming ports required when callers (Gatus, Apprise, etc.) are on the same LAN/Docker network. Only outbound HTTPS to `fcm.googleapis.com` is needed.

## FCM HTTP v1 Requirements
- Google shut down the static-key Legacy FCM API in June 2024; FCM HTTP v1 (`POST https://fcm.googleapis.com/v1/projects/<project_id>/messages:send`) requires OAuth2 Bearer tokens signed with the user's Firebase Service Account JSON.
- `ting-server` caches/refreshes the OAuth2 token from `service-account.json` and sends **`data`-only** payloads with `android.priority: "high"` for shade-posting Priorities (`low`, `normal`, `high`, `urgent`) so Android grants a Doze exemption without disabling battery optimization. Silent `info` Priority Alerts (including heartbeats) use `android.priority: "normal"`.
- **4 KB limit:** Validate/truncate oversized `body` fields cleanly before sending; the stamped `label` counts against the budget.

## Configuration & HTTP API
Canonical configuration (`TING_CONFIG`, `FIREBASE_CREDENTIALS_FILE`, `PORT`, `TING_SERVER_ID`), Token lifecycle, HTTP routes (`GET /healthz`, `POST /notify`, `POST /gotify/message`, `POST`/`PUT /ntfy`, `POST`/`PUT /ntfy/{topic}`, `POST /trigger/{id}`), caller examples, and Heartbeat & Watchdog live in [README.md](../README.md).

## Open Questions to Iterate On
- [x] Config via env vars (`TING_CONFIG`, `FIREBASE_CREDENTIALS_FILE`, `PORT`) and JSON Topic/Source/Token policy.
- [x] Per-request Topic override (`?topic=` / body `topic` / `X-Topic` / `/ntfy/{topic}`) bounded by the `topics` allowlist.
- [ ] Optional YAML config for multiple Topics/targets.
- [ ] Direct Apprise `json://` payload field mapping (`title`, `message` vs `body`, `type`).
- [ ] GitHub Actions workflow to release `linux/amd64` + `linux/arm64` binaries and multi-arch Docker images.
