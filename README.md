![ting server](.github/banner.png)

# ting-server


Lightweight Go HTTP-to-FCM relay for self-hosted homelab alerting. Accepts webhooks from Gatus, `curl`, cron scripts, and Gotify/ntfy clients, authenticates each caller with its own Token, and forwards `data`-only, high-priority pushes to Google Firebase Cloud Messaging (FCM) HTTP v1 using your own Firebase Service Account.

Pair with [ting-app](https://github.com/dragosmiron/ting-app) on Android under a **Bring-Your-Own-Firebase (BYOF)** setup—you create your own free Firebase project and plug your keys into both the server (`service-account.json`) and the app (`google-services.json`): zero central server, ~0% battery overhead, and reliable Doze-mode delivery without battery optimization exemptions.

## How It Works

1. Homelab tools `POST /notify` with their own Token and a JSON Alert payload whose `source` is a registered Source linked to that Token.
2. `ting-server` signs RS256 OAuth2 JWTs using your Firebase Service Account JSON and caches the access token.
3. `ting-server` publishes a `data`-only FCM HTTP v1 payload with `android.priority: "high"` (or `"normal"` for silent `info` Alerts) to the resolved FCM Topic — the request's `topic` override when it is in the configured `topics` allowlist, otherwise `default_topic` — stamped with the Token's `label`, `"schema_version": "1"`, and the server's `server_id`.

## Quick Start (Docker Compose)

1. In Firebase Console (**Project Settings → Service accounts**), click **Generate new private key** and save it as `service-account.json` next to `docker-compose.yml`.
2. Create `ting-config.json` next to `docker-compose.yml`. Generate a Token with `openssl rand -hex 32` for each caller:

   ```json
   {
     "default_topic": "alerts",
     "topics": ["alerts", "test"],
     "sources": [{ "name": "gatus/api" }, { "name": "gatus/db" }, { "name": "cron" }],
     "tokens": [
       { "label": "neo2", "token": "<openssl rand -hex 32>", "sources": ["gatus/api", "gatus/db"] },
       { "label": "backup", "token": "<openssl rand -hex 32>", "sources": ["cron"] }
     ]
   }
   ```

3. Start `ting-server`:
   ```bash
   docker compose up -d
   ```
4. Verify health:
   ```bash
   curl http://localhost:8080/healthz
   ```

## Quick Start (bare binary + systemd)

For a VM, LXC, or bare-metal host without Docker (the release assets are statically linked Linux binaries):

1. Download the latest release for your architecture (`amd64`/`arm64`) and `SHA256SUMS` from [GitHub Releases](https://github.com/dragosmiron/ting-server/releases), verify the checksum, install the binary, and create the config directory:

   ```bash
   sha256sum -c SHA256SUMS --ignore-missing
   install -m 0755 ting-server-linux-amd64 /usr/local/bin/ting-server
   mkdir -p /etc/ting-server
   ```

2. Put your Firebase `service-account.json` in `/etc/ting-server/`, and create `/etc/ting-server/ting-config.json` (same schema as the Docker quick start above, including the required `default_topic` and `topics` allowlist). Lock both files down:

   ```bash
   chmod 600 /etc/ting-server/service-account.json /etc/ting-server/ting-config.json
   ```

3. Create the environment file `/etc/ting-server/ting-server.env`:

   ```ini
   TING_CONFIG=/etc/ting-server/ting-config.json
   FIREBASE_CREDENTIALS_FILE=/etc/ting-server/service-account.json
   PORT=8080
   ```

4. Create `/etc/systemd/system/ting-server.service`:

   ```ini
   [Unit]
   Description=Ting HTTP-to-FCM Relay
   After=network-online.target
   Wants=network-online.target
   ConditionPathExists=/etc/ting-server/service-account.json

   [Service]
   Type=simple
   EnvironmentFile=/etc/ting-server/ting-server.env
   ExecStart=/usr/local/bin/ting-server
   Restart=on-failure
   RestartSec=5

   [Install]
   WantedBy=multi-user.target
   ```

5. Enable and start:

   ```bash
   systemctl daemon-reload
   systemctl enable --now ting-server
   systemctl status ting-server
   curl http://localhost:8080/healthz
   ```

   Logs go to journald: `journalctl -u ting-server -f`.

6. **Upgrade:** download the new binary, replace `/usr/local/bin/ting-server`, and `systemctl restart ting-server`. Check the installed version with `ting-server --version`. Keep a backup of the old binary and `/etc/ting-server/` until the new version is verified.

> Troubleshooting: if every send returns `502` and the journal shows `dial tcp: lookup oauth2.googleapis.com ... network is unreachable`, the host has no working route/DNS to the internet — fix its networking/DHCP first; the service itself is fine.

## Configuration

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `TING_CONFIG` | Yes | — | Path to the mounted JSON file holding the Topic policy, Source registry and Tokens (see below). |
| `FIREBASE_CREDENTIALS_FILE` | Yes | — | Path to your Firebase Service Account JSON file. |
| `PORT` | No | `8080` | HTTP listen port. |
| `TING_SERVER_ID` | No | `ting-server` | Identifier sent in the `server_id` field of every FCM payload (heartbeats, Alerts, and clear payloads) so `ting-app` can track multiple servers separately and attribute schema mismatches. Must match `^[A-Za-z0-9_.-]{1,32}$` after trimming; blank/unset uses the default, and an invalid or oversized value fails startup. |

`TING_SECRET` is removed and has no compatibility fallback. `FCM_TOPIC` is no longer read: a leftover value is ignored without a startup error, and the default Topic plus the allowed-topic list live in `TING_CONFIG` as `default_topic` and `topics`.

### `TING_CONFIG` schema

- **`default_topic`** (required): the FCM Topic used when a push route names no destination. Must match `^[a-zA-Z0-9-_.~%]{1,64}$` and be one of the `topics` entries.
- **`topics`** (required): a non-empty array of the FCM Topic names the server may publish to; it must include `default_topic`. Each entry matches `^[a-zA-Z0-9-_.~%]{1,64}$` and is unique. `ting_heartbeat` is reserved for server heartbeats and rejected. Any requested destination outside this allowlist is rejected with `403 topic not allowed` before contacting FCM.
- **`sources`**: array of `{ "name": "…" }`. Names match `^[A-Za-z0-9_./-]{1,48}$`, case-sensitive and unique. A Source may exist before any Token links to it.
- **`tokens`**: array of `{ "label", "token", "sources" }`. `label` matches `^[A-Za-z0-9_.-]{1,32}$` and may repeat (two Tokens with the same label are handy during a rotation overlap); `token` is any non-empty secret string and must be unique; `sources` names one or more registered Sources; repeated names are ignored. Tokens and Sources are many-to-many.
- **`triggers`** (optional): array of server-registered Triggers invoked via `POST /trigger/{id}`:
  - Required: `id` (`^[A-Za-z0-9_.-]{1,32}$`, excluding `.` and `..`, unique across `triggers`) and non-empty `title`.
  - Optional: `body`, `priority` (defaults to `normal`; `info|low|normal|high|urgent`), `source` (must exist in `sources`; logs a warning if linked to zero Tokens), `topic` (defaults to `default_topic`; must be in `topics`), `url`, `image`, and `dedupe_key`.
  - Static `clear` is forbidden on Trigger entries in `TING_CONFIG`; clearing is request-time only.
  - `{{var}}` placeholders are allowed in `title`, `body`, `url`, `image`, and `dedupe_key` (`[A-Za-z_][A-Za-z0-9_]*`, optional whitespace inside braces).
- Unknown JSON fields are ignored.

Startup refuses to run if any of the following fail:
- `TING_SERVER_ID` is set to a value that does not match `^[A-Za-z0-9_.-]{1,32}$`.
- The config file is missing or unreadable, or the JSON is invalid.
- `default_topic` or `topics` is missing, empty, invalid, duplicated, reserves `ting_heartbeat`, or `default_topic` is not in `topics`.
- `sources` has an invalid or duplicate Source name.
- `tokens` is empty, or an entry has an invalid Label, a missing or duplicate secret, no linked Sources, or an unknown Source.
- `triggers` has an invalid or duplicate `id` (including `.` and `..`), a missing `title`, a `clear` field, an invalid `priority`, an unknown `topic`, an unknown declared `source`, or malformed `{{var}}` syntax.

### Token lifecycle

- **Rotate a caller:** add a new Token entry (same `label` is fine), switch that caller to it, delete the old entry, restart `ting-server`. Other callers are untouched.
- **Revoke a caller:** delete its Token entry (or unlink it from its Sources) and restart `ting-server`.

## HTTP API

Error responses on all routes return `Content-Type: application/json` with `{"error":"<message>"}`.

### `GET /healthz`
Unauthenticated health check. Returns `200 OK` (`ok`).

### `POST /notify`
Authenticated via `Authorization: Bearer <token>` or `?token=<token>` using any configured Token. Missing, unknown, or revoked Tokens get `401`. Malformed JSON, unknown fields, or an unknown priority get `400`.

```json
{
  "title": "Gatus: API Gateway",
  "body": "Health check failed (502)",
  "priority": "high",
  "source": "gatus/api",
  "url": "https://gatus.example.com"
}
```

- `source`: required unless the Token links exactly one Source, which is then used. Precedence: `?source=` overrides `X-Source`, which overrides the body `source`. Header and body values are percent-decoded once (`gatus%2Fapi` → `gatus/api`). Missing or malformed → `400`; unregistered or not linked to the presenting Token → `403`.
- `priority`: `info`, `low`, `normal` (default if omitted), `high`, or `urgent`. Selects the Android `NotificationChannel` in `ting-app` (`info` is stored but never posted to the shade and uses FCM transport priority `"normal"`; `low`, `normal`, `high`, and `urgent` use `"high"` so Android wakes reliably in Doze mode).
- `url`: Optional link shown in `ting-app`'s Detail screen.
- `image`: Optional preview image URL. Must use `https://` (`ting-app` blocks cleartext `http://` traffic, so serve LAN snapshots behind a reverse proxy, Cloudflare Tunnel, or Tailscale HTTPS).
- `topic`: optional FCM destination override from the JSON body `topic` or the `?topic=` query parameter (query wins over the body). It must be a valid Topic name and be present in the configured `topics` allowlist: malformed encoding/charset → `400 invalid topic`; valid but not allowlisted → `403 topic not allowed`; omitted → `default_topic`.
- `dedupe_key`: optional **Dedupe Key** forwarded in `data["dedupe_key"]`. In `ting-app`, it updates an existing Alert in place instead of creating a duplicate.
- `clear`: optional boolean. When `true`, requires a non-empty, non-whitespace `dedupe_key` (`400 missing dedupe_key` otherwise) and sends `data["clear"] = "true"` so `ting-app` dismisses the matching Alert's notification and marks it read.
- **FCM payload metadata:** every outbound FCM `data` map — heartbeats, Alerts across all routes (`/notify`, `/gotify/message`, `/ntfy`, `/trigger/{id}`), and `clear: true` payloads — carries `"schema_version": "1"` (the FCM wire-format Schema Version) and `"server_id"` (from `TING_SERVER_ID`, defaulting to `"ting-server"`). `ting-app` uses these to detect a server/app wire-format mismatch on whichever payload arrives first and attribute it to the right server instance.
- **4 KB FCM limit:** Oversized `body` values are UTF-8 safely truncated with `…` so the serialized `data` map (including the Token's `label`, `schema_version`, and `server_id`) fits within 4,096 bytes. If non-body fields leave no room for `…` on a non-empty `body`, the request is rejected with `400` instead of dropping the body.
- **Status codes:**
  - `200` — sent
  - `400` — invalid JSON/priority/topic, missing/malformed Source, bad `%`-encoding, missing `dedupe_key` when `clear: true`, or payload leaves no room for a non-empty truncated `body`
  - `401` — missing/unknown/revoked Token
  - `403` — unregistered/unlinked Source or Topic not in the allowlist
  - `502` — upstream FCM failure

### `POST /gotify/message`
Gotify-compatible route. Authenticates via `X-Gotify-Key`, `Authorization: Bearer`, or `?token=`. Negative `priority` values are rejected with `400 invalid priority` (`0` → `info`, `1–3` → `low`, `4–6` or omitted → `normal`, `7–8` → `high`, `9+` → `urgent`). The Source comes from `?source=` or `X-Source`, falling back to the Token's only linked Source — Gotify clients cannot set a Source, so a single-Source Token works unchanged, while a multi-Source Token must name one (there is no implicit `gotify` Source). The destination Topic comes from `?topic=` or the `X-Topic` header (query wins over the header), falling back to `default_topic`; it must be in the `topics` allowlist or the request is rejected with `403 topic not allowed` (`400 invalid topic` for malformed encoding).

### `POST`/`PUT /ntfy` and `POST`/`PUT /ntfy/{topic}`
ntfy-compatible route.
- **Auth:** `Authorization: Bearer`, `?auth=`, or `?token=`.
- **Input:** accepts official ntfy JSON (`Content-Type: application/json`: `topic`, `title`, `message`, `priority`, `click`, `attach`; unknown fields ignored) or a raw text body with `Title`, `Priority`, `Click`, `Attach` (or `X-`-prefixed) headers. RFC 2047-encoded header values are decoded.
- **Priority mapping:** `min` → `info`, `1`/`2`/`low` → `low`, `3`/`default` (or omitted) → `normal`, `4`/`high` → `high`, `5`/`urgent`/`max` → `urgent`. Any other value (including `"info"` and `"normal"`) is rejected with `400 invalid priority`.
- **Topic:** `{topic}`, otherwise JSON `topic`, otherwise `default_topic`. Must be in `topics` (`403 topic not allowed`, or `400 invalid topic` for a malformed name).
- **Source:** `?source=` or `X-Source`, falling back to the Token's only linked Source (there is no implicit `ntfy` Source).
- **Response:** `200 OK` with minimal ntfy-shaped JSON (`id`, `event`).

### `POST /trigger/{id}`

Server-registered Trigger route. Authenticates via `Authorization: Bearer <token>` or `?token=<token>`. The Trigger's `title`, `body`, `priority`, `source`, `topic`, `url`, `image`, and `dedupe_key` are locked server-side from `TING_CONFIG`.

- **Request body:** `{"vars": {...}, "clear": false}` (empty body is allowed when no placeholders are required; unknown top-level fields return `400`).
- **Variables:** `vars` values may be strings, numbers, or booleans (`null` returns `400 invalid vars`). Missing placeholders return `400 missing variables: ...`.
- **Clearing:** `clear: true` requires a Trigger with a non-empty `dedupe_key` (`400 missing dedupe_key` or `400 empty dedupe_key` otherwise) and sends `data["clear"] = "true"`.
- **Response:** `200 OK` with `{"status":"sent"}`; unknown Trigger ID returns `404 trigger not found`.

```sh
curl -X POST https://ting.example.com/trigger/backup.failed \
  -H "Authorization: Bearer <token>" \
  -H "Content-Type: application/json" \
  -d '{"vars":{"job":"db","reason":"boom"},"clear":false}'
```

## Caller Examples

### `curl`
```bash
curl -X POST http://localhost:8080/notify \
  -H "Authorization: Bearer $TING_TOKEN" \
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
      Authorization: "Bearer ${TING_TOKEN}"
      Content-Type: "application/json"
    body: |
      {
        "title": "Gatus: [ENDPOINT_NAME] ([ALERT_TRIGGERED_OR_RESOLVED])",
        "body": "[ALERT_DESCRIPTION]",
        "priority": "high",
        "source": "gatus/api"
      }
```

## Heartbeat & Watchdog

`ting-server` automatically sends a silent heartbeat to the dedicated hidden topic `ting_heartbeat` on startup and every **12 hours** using `priority: "info"` and `android.priority: "normal"`. Because `info` Alerts do not display a notification, `normal` FCM priority avoids consuming Android's high-priority budget and prevents FCM deprioritization of real Alerts. `ting-app` subscribes to `ting_heartbeat` automatically regardless of which user Topics are configured.

Each heartbeat payload carries `schema_version: "1"` and a dedicated **`server_id`** field (configured via the optional `TING_SERVER_ID` environment variable, defaulting to `"ting-server"`) and omits `label`, keeping `label` strictly reserved for caller Token Labels:

```json
{
  "title": "Heartbeat",
  "body": "Ting server heartbeat",
  "priority": "info",
  "source": "ting-server/heartbeat",
  "server_id": "neo2",
  "url": "",
  "heartbeat": "true",
  "schema_version": "1"
}
```

### Multiple servers

When running multiple `ting-server` instances pointing at the same Firebase project/topics, set a distinct `TING_SERVER_ID` on each instance (for example, `neo2` and `nas`). `ting-app` tracks heartbeats **per `server_id`**, so one server staying online does not mask another server going down.

- Incoming heartbeats are never stored in the Inbox or included in exports.
- `ting-app` checks every known server every 6 hours via `WorkManager` (requiring network connectivity) and posts a local `IMPORTANCE_HIGH` warning on the **System Health** channel if any server has not reported for **36 hours** (with a 24-hour per-server cooldown).
- Each server's current state appears in **Settings → Setup & Health Checklist**, with a **Forget** action to remove decommissioned servers.
- **Note:** Force-stopping `ting-app` in Android Settings stops both push delivery and local watchdog checks until the app is reopened.

## Development

```bash
go vet ./...
go test -v -race ./...
```

Cross-compile for ARM64 (`neo2`, Raspberry Pi):
```bash
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o ting-server .
```
