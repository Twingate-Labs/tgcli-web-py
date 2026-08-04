# tgcli-web-py

Web UI for the [Twingate CLI](https://github.com/Twingate-Solutions/Twingate-CLI). Browse, export, and import Twingate tenant configurations through a local web interface.

## Quick Start

### Docker (recommended)

```bash
docker run -p 8080:8080 \
  -e TWINGATE_API_KEY=tgp_xxxxxxxxxxxxxxxxxxxx \
  -e TWINGATE_TENANT=acme \
  ghcr.io/twingate-solutions/tgcli-web
```

Or build locally:

```bash
git clone https://github.com/Twingate-Solutions/tgcli-web-py.git
cd tgcli-web-py
docker compose up
```

### pip

```bash
pip install git+https://github.com/Twingate-Solutions/tgcli-web-py.git
tgcli-web serve
```

Opens at [http://127.0.0.1:8080](http://127.0.0.1:8080).

### Environment Variables

| Variable | Required | Description |
|---|---|---|
| `TWINGATE_API_KEY` | No | API key — auto-creates a session on startup |
| `TWINGATE_TENANT` | No | Tenant name (e.g., `acme` for `acme.twingate.com`) |
| `TWINGATE_HOSTNAME` | No | Custom hostname (default: `twingate.com`) |

## Features

- **Browse** — view all 15 entity types in auto-generated data grids with search and column sorting
- **Per-entity export** — download any entity type as CSV or JSON
- **Full tenant export** — one-click export of the entire tenant to a ZIP archive
- **Import with diff review** — upload an export ZIP, compare against the target tenant, review changes before applying
- **Session management** — save and switch between multiple Twingate tenants
- **Rate limit controls** — configurable reads/min, writes/min, and retry settings per session
- **Three themes** — dark, light, and accessible (WCAG AAA)
- **Auto-discovery** — automatically discovers new entity types from the upstream CLI's query modules at startup

## Supported Entities

All entities are browsable and exportable. Entities with a Create mutation are also importable.

| Entity | Browse | Import | Notes |
|---|---|---|---|
| Remote Networks | Yes | Yes | |
| Connectors | Yes | Yes | |
| Groups | Yes | Yes | |
| Resources | Yes | Yes | Includes typed SSH/K8s/WebApp resources |
| Service Accounts | Yes | Yes | |
| Users | Yes | Yes | |
| Certificate Authorities | Yes | Yes | SSH and X509 CAs |
| Gateways | Yes | Yes | |
| Webhooks | Yes | Yes | |
| DNS Security | Yes | No | Singleton (per-profile view) |
| Access Requests | Yes | No | Workflow entity |
| DLP Policies | Yes | No | Read-only API |
| Devices | Yes | No | Self-registered |
| Security Policies | Yes | No | Read-only API |
| Serial Numbers | Yes | No | Managed via device trust |

## Requirements

- Python 3.9+
- [tgcli](https://github.com/Twingate-Solutions/Twingate-CLI) (installed automatically as a dependency)
- A Twingate API key ([generate one](https://docs.twingate.com/docs/api-overview))

## Usage

```bash
# Start the web UI
tgcli-web serve

# Custom port and host
tgcli-web serve --port 3000 --host 0.0.0.0

# Check version
tgcli-web --version
```

On first visit, enter your Twingate tenant name and API key. The session is saved to your OS keychain for future use.

## Development

```bash
git clone git@github.com:Twingate-Solutions/tgcli-web-py.git
cd tgcli-web-py
pip install -e .
tgcli-web serve
```

## Rate Limiting

Configure via the Settings panel in the web UI, or via the API:

```bash
# Set reads to 1500/min and writes to 50/min for a session
curl -X POST http://localhost:8080/api/config \
  -H "Content-Type: application/json" \
  -d '{"session":"MySession","reads_per_min":1500,"writes_per_min":50}'
```

| Setting | Default | Description |
|---|---|---|
| `reads_per_min` | 60 | Client-side pacing for browse/export (API read queries) |
| `writes_per_min` | 20 | Client-side pacing for import (create/update mutations) |
| `max_retries` | 3 | Retries on HTTP 429 (rate limited) responses |
| `throttle_wait` | 60 | Default wait (seconds) when API omits `Retry-After` header |

The CLI's built-in 429 retry handles server-side throttling automatically. Client-side pacing prevents hitting the limit in the first place.

## How it works

At startup, `_auto_discover_entities()` scans every `tgcli.queries.*` module for `LIST_*` constants and builds the entity registry automatically. Modules with a `CREATE_*` constant are marked importable. To add a new entity to the web UI, just add a query module to the CLI — no web UI code changes needed.

This package imports directly from `tgcli`'s Python modules (`TwingateClient`, `SessionManager`, GraphQL queries). It does not shell out to the CLI.

## Architecture

```
tgcli (upstream)          tgcli-web-py (this repo)
├── client/               ├── app.py      ← FastAPI + embedded HTML/CSS/JS
│   ├── client.py  ←────────── imports TwingateClient
│   ├── session.py ←────────── imports SessionManager
│   └── exceptions.py      ├── cli.py      ← Typer CLI (tgcli-web serve)
├── queries/               └── __init__.py
│   ├── resources.py ←──────── imports LIST_*, CREATE_* queries
│   ├── users.py
│   └── ...
```
