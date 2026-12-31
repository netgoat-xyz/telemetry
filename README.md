<p align="center">
  <img src="./assets/netgoat-banner.png" alt="NetGoat" width="100%" />
</p>

<p align="center">
  <strong>The Open Home For You’re Sites | In Open Source We Trust</strong>
</p>

<p align="center">
  <a href="#features">Features</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#getting-started">Getting Started</a> ·
  <a href="#docker">Docker</a> ·
  <a href="#documentation">Documentation</a> ·
  <a href="#roadmap">Roadmap</a> ·
  <a href="#contributing">Contributing</a>
</p>

<p align="center">
  <a href="https://github.com/netgoat-xyz/netgoat">
    <img src="https://img.shields.io/github/stars/netgoat-xyz/netgoat?style=flat-square&color=292D32" />
  </a>
  <a href="https://github.com/netgoat-xyz/netgoat/blob/main/LICENSE">
    <img src="https://img.shields.io/github/license/netgoat-xyz/netgoat?style=flat-square&color=292D32" />
  </a>
</p>

# NetGoat telemetry server

The NetGoat Telemetry Server receives runtime and application snapshots from
NetGoat agents and serves an authenticated browser dashboard. It keeps a
bounded, in-memory view of agents and recent events, so it runs without a
database and restarts with a clean state.

The repository also contains an independent software-error monitor in
[`software-errors/`](software-errors/).

## Features

- **Database-free by design.** The latest snapshot per agent and the newest
  5,000 events live in process memory only; there is no database to provision
  or migrate.
- **Fail-closed ingestion.** Agents authenticate with a shared
  `TELEMETRY_INGEST_KEY` sent in `X-Telemetry-Key`. When the key is unset, every
  ingest request returns `503` instead of accepting anonymous data.
- **Bounded memory.** At most 10,000 agent IDs and 5,000 events are retained;
  payloads are limited to 128 KiB and validated before they change state.
- **Authenticated dashboard.** A single embedded HTML page signs in against the
  admin JWT API to show agents, stats, and recent events.
- **Brute-force protection.** Login attempts are throttled per source address
  (five failures in 15 minutes trigger a 15-minute lockout).
- **Startup exposure checks.** Weak, default, placeholder, or ephemeral
  credentials are refused before the socket is bound when listening on a
  non-loopback address.
- **CAS-aware UI.** `CAS_ENABLED` (or `TELEMETRY_CAS_ENABLED`) marks the
  dashboard as CAS-connected and is reported by `/api/health`.
- **Interactive REPL.** When run interactively, the process accepts `agents`,
  `stats`, and `clear` commands on stdin.
- **Bundled error monitor.** An independent software-error monitor lives in
  [`software-errors/`](software-errors/).

## Stack

| Layer | Choice |
| --- | --- |
| Language | Go 1.27 (stdlib only for the server) |
| Dashboard | Embedded HTML/CSS/JS served from `static/` |
| Sessions | HMAC-signed JWT, 24 hours |
| Error monitor | Node.js 26, no dependencies |
| Container | distroless static Debian 13 (Go) and distroless Node 26, both non-root |

Both processes are single-binary, dependency-free, and keep all state in
memory. Nothing is persisted, so a restart clears history by design.

## Prerequisites

- Go 1.27 or newer
- Node.js 26 or newer (only for the software-error monitor and the simulator
  tests)
- No database required

## Architecture

### Data flow

```text
NetGoat agents ──POST /api/telemetry (X-Telemetry-Key)──▶ telemetry-server
                                                              │
                                              in-memory agent map + event ring
                                                              │
Operators ──POST /api/login → bearer JWT → GET /api/*─────────┘

apps ──POST /api/errors──▶ software-errors (separate process, port 9092)
```

The service is a single-package Go binary (`main.go`) with an embedded static
dashboard (`static/index.html`). Restarting the process clears agents and
events; the REPL `clear` command clears them while running.

### HTTP surface

All responses pass through security headers (`X-Content-Type-Options: nosniff`,
`X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`), and JSON API
responses add `Cache-Control: no-store`.

**Public**

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/health`, `/api/health` | Liveness with uptime and `cas_enabled` flag |
| `GET` | `/`, `/static/index.html` | Embedded dashboard HTML |
| `POST` | `/api/login` | Admin sign-in; returns a bearer token |

**Admin (bearer JWT)**

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/api/stats` | Agent count, event totals, errors, uptime |
| `GET` | `/api/agents` | Sorted agent snapshots with status |
| `GET` | `/api/agents/{id}` | One agent plus up to 1,000 recent events (`404` if unknown) |
| `GET` | `/api/events?limit=N` | Newest events; `limit` is 1–1000 (default 200) |

**Ingest (`X-Telemetry-Key`)**

| Method | Path |
| --- | --- |
| `POST` | `/api/telemetry` (canonical), `/api` (legacy), `/` (older clients) |

### Ingestion and retention

The ingest key is compared in constant time. A missing server key returns
`503`; a wrong key returns `401`. Request bodies are limited to 128 KiB
(`413`), malformed or trailing JSON returns `400`, and payload validation
failures return `422`.

Snapshots are keyed by `instance_id`. The agent stays `online` until it sends a
shutdown event or has not reported for 5 minutes. Successfully ingested
payloads return `204` and increment `total_events`. A new agent beyond the
10,000-ID cap returns `429`.

Payload fields include `instance_id`, `hostname`, `go_version`, `os`, `arch`,
`kernel`, `cpu_model`, `cpu_cores`, `ram_total_mb`, `disk_total_mb`,
`disk_free_mb`, `uptime`, `event_type`, `timestamp`, and optional `app`
statistics (routes, users, requests, blocked, proxy errors, latencies, recent
errors). String fields are bounded to 512 bytes, `instance_id` to 160 bytes,
metric maps to 128 entries, and recent errors to 32 entries.

### Dashboard, sessions, and REPL

The dashboard (`static/index.html`) signs in through `/api/login` and calls the
admin endpoints with the bearer token. Tokens are HS256 JWTs signed with
`TELEMETRY_JWT_SECRET` and are valid for 24 hours. `POST /api/login` accepts a
JSON body up to 4 KiB.

When run interactively, stdin commands are:

| Command | Effect |
| --- | --- |
| `agents` | List known agents |
| `stats` | Print server totals |
| `clear` | Clear agents and events from memory |

## Getting Started

### Requirements

- Go 1.27 or newer
- No database required

### Run locally

```bash
cp .env.example .env
# edit .env with real values
set -a; . ./.env; set +a
go run .
```

The server listens on `127.0.0.1:9091` by default. Open
<http://127.0.0.1:9091> and sign in with the configured administrator
credentials. If no credentials are configured, the local-development fallback
is `admin` / `admin`; the server logs a warning, and that fallback is tolerated
only on a loopback listen address.

CAS is optional here too. Leave `CAS_ENABLED` (or `TELEMETRY_CAS_ENABLED`)
unset to run the dashboard as a standalone telemetry viewer; set it to `true`
when the dashboard should advertise a central administrative service
integration.

A positional port argument stays loopback-only:

```bash
go run . 9191
```

To listen on all interfaces use `TELEMETRY_ADDR=0.0.0.0:9091` only with strong
administrator, JWT, and ingestion secrets, and terminate TLS at a trusted
reverse proxy.

### Configuration

| Variable | Default | Purpose |
| --- | --- | --- |
| `TELEMETRY_ADDR` | `127.0.0.1:9091` | HTTP listen address (positional port argument also accepted) |
| `TELEMETRY_ADMIN_USERNAME` | `admin` | Dashboard administrator; non-empty, no control characters or whitespace |
| `TELEMETRY_ADMIN_PASSWORD` | `admin` | Dashboard password; no control characters; default/weak values refused on non-loopback binds |
| `TELEMETRY_JWT_SECRET` | random per process | HMAC key for 24-hour sessions; 32–4096 bytes, no control characters, not a placeholder, at least 4 distinct bytes |
| `TELEMETRY_INGEST_KEY` | empty | Shared key for `X-Telemetry-Key`; unset makes ingestion fail closed with `503`; max 4096 bytes, no whitespace/control characters |
| `TELEMETRY_CAS_ENABLED` / `CAS_ENABLED` | `false` | Marks the dashboard as CAS-aware (Compose defaults this to `true`) |
| `TELEMETRY_ALLOW_INSECURE` | `false` | Set to `true` to downgrade non-loopback exposure checks to warnings |
| `NO_COLOR` | unset | Disable ANSI colours in logs when set |

Startup validation runs before the socket is bound and exits with status 2 on
failure:

- `TELEMETRY_JWT_SECRET` must be 32–4096 bytes, contain no control characters,
  have at least four distinct bytes, and not look like a placeholder. When
  unset, a random per-process secret is generated, so sessions reset on restart
  and non-loopback binds are refused unless `TELEMETRY_ALLOW_INSECURE=true`.
- `TELEMETRY_ADMIN_USERNAME` must be non-empty with no control characters; the
  username rejects whitespace. `TELEMETRY_ADMIN_PASSWORD` must contain no
  control characters.
- `TELEMETRY_INGEST_KEY`, when set, must contain no control characters or
  whitespace, must not be a placeholder, and must not exceed 4096 bytes.
- When listening on a non-loopback address, `TELEMETRY_ALLOW_INSECURE=true` or
  all of the administrator password, ingestion key, and persistent JWT secret
  must be non-default and non-placeholder.

CAS is optional. Leave `CAS_ENABLED` (or `TELEMETRY_CAS_ENABLED`) unset to run
the dashboard as a standalone telemetry viewer; set it to `true` when the
dashboard should advertise a central administrative service integration.

### Agent ingestion

Set the same shared key on the server and each agent, then send it in
`X-Telemetry-Key`:

```bash
export TELEMETRY_INGEST_KEY='replace-with-a-long-random-value'
curl --fail-with-body \
  -H 'Content-Type: application/json' \
  -H "X-Telemetry-Key: $TELEMETRY_INGEST_KEY" \
  --data '{"instance_id":"agent-1","event_type":"heartbeat"}' \
  http://127.0.0.1:9091/api/telemetry
```

Leaving `TELEMETRY_INGEST_KEY` unset fails closed with
`503 {"error":"telemetry ingestion is not configured"}` and logs a warning.
A wrong key returns `401`.

NetGoat currently posts telemetry to the legacy-compatible `POST /api`
endpoint. `POST /api/telemetry` is the canonical endpoint; `POST /` remains
available for older clients. All three accept the same JSON payload.

NetGoat agents only send telemetry when both `telemetry.enabled` and
`cas.enabled` are true. Agents post to `${TELEMETRY_ENDPOINT}/api` every
`telemetry.interval_seconds` (default 300 seconds), and `cas-bootstrap` posts a
startup event for each bundled service after enrollment. Each agent persists a
random `instance_id` in `.telemetry-id` unless `NETGOAT_INSTANCE_ID` is set;
duplicate IDs overwrite one another in the dashboard.

## Docker

The image is a static Go binary on distroless static Debian 13 running as
`nonroot` on port `9091`, with a `/health` healthcheck. In Compose the service
runs read-only with a 16 MiB `/tmp` tmpfs, a 128 MiB memory limit, and
`GOMEMLIMIT=128MiB`, and is bound to `127.0.0.1` by default via `${BIND_ADDR}`.

```bash
# telemetry server
docker build -t netgoat-telemetry .
docker run --rm -p 9091:9091 \
  -e TELEMETRY_ADMIN_PASSWORD="$(openssl rand -hex 16)" \
  -e TELEMETRY_JWT_SECRET="$(openssl rand -hex 32)" \
  -e TELEMETRY_INGEST_KEY="$(openssl rand -hex 32)" \
  netgoat-telemetry

# software error monitor
docker build -t netgoat-software-errors ./software-errors
docker run --rm -p 9092:9092 \
  -e ERROR_MONITOR_INGEST_KEY="$(openssl rand -hex 32)" \
  -e ERROR_MONITOR_ADMIN_KEY="$(openssl rand -hex 32)" \
  netgoat-software-errors
```

Published images: `ghcr.io/netgoat-xyz/telemetry`. The Go server runs on
distroless static as `nonroot` with a bundled busybox for the `/health`
healthcheck. The error monitor has its own Dockerfile under `software-errors/`
and is documented in [its README](software-errors/README.md).

The error monitor fails closed when its ingest or administrator keys are unset,
but it still has no username/password login flow. Keep it on loopback or behind
an authenticated TLS reverse proxy before exposing port `9092`.

## Deployment

Both services are stateless and safe to restart. Terminate TLS at a reverse
proxy, keep the listeners on the agent network, and set every secret from the
environment. Because the event ring and agent map are in memory, horizontal
scaling gives each replica a partial view — run one replica unless agents are
pinned to a replica.

## Security

- Admin sign-in is rate limited per source address: 5 failures trigger a
  15-minute lockout, with a bounded tracking map.
- Dashboard sessions are HMAC-signed and expire after 24 hours.
- Ingestion payloads are size-limited and validated before touching state, and
  ingestion fails closed when no key is configured.
- The dashboard escapes stored telemetry so agent-supplied strings cannot
  inject script.
- Report vulnerabilities per [SECURITY.md](SECURITY.md); do not open a public issue.

## Verification

```bash
go vet ./...
go test ./...
go test -race ./...
node --test scripts/dashboard.test.mjs
node --test software-errors/server.test.mjs
```

`go test` covers the ingestion contract, auth, retention bounds and the
dashboard embedding. The Node suites cover the dashboard rendering and the
software-error monitor.

## Documentation

- [Telemetry server service guide](../../apps/docs/content/docs/services/telemetry-server.mdx)
- [Distributed agents guide](../../apps/docs/content/docs/deployment/distributed.mdx)
- [Software-error monitor](software-errors/README.md)
- [Environment template](.env.example) and [Dockerfile](Dockerfile)
- [Dashboard source](static/index.html)

## Roadmap

- Keep the default deployment database-free while exploring optional
  export/persistence sinks for operators who need history across restarts.
- Improve dashboard filtering and event inspection for larger agent fleets.
- Tighten the integration between the dashboard, CAS connection state, and the
  bundled `software-errors` monitor.

## Contributing

Work on a branch, keep pull requests focused, and make sure `go vet`,
`go test ./...`, and the dashboard and software-error checks pass before
requesting review. Never commit `.env` files, real ingest keys, or production
telemetry captures.

See [CONTRIBUTING.md](CONTRIBUTING.md) for repository conventions.

## License

[GNU Affero General Public License v3.0](LICENSE).
