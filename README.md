# tgcli-web-py

Web UI for the [Twingate CLI](https://github.com/Twingate-Labs/Twingate-CLI). Browse, export, and import Twingate tenant configurations through a local web interface.

---

## Quick Start

### Option 1: Docker (recommended — no setup required)

**Prerequisites:** [Docker](https://docs.docker.com/get-docker/) installed and running.

```bash
# Pull and run (replace with your API key and tenant name)
docker run -p 8080:8080 \
  -e TWINGATE_API_KEY=tgp_xxxxxxxxxxxxxxxxxxxx \
  -e TWINGATE_TENANT=acme \
  ghcr.io/twingate-labs/tgcli-web
```

Open [http://localhost:8080](http://localhost:8080) — you're already logged in and ready to browse.

Your **tenant name** is the subdomain of your Twingate URL (e.g., for `acme.twingate.com`, use `acme`).

#### Docker Compose

Create a `.env` file with your credentials:

```bash
TWINGATE_API_KEY=tgp_xxxxxxxxxxxxxxxxxxxx
TWINGATE_TENANT=acme
```

Then run:

```bash
docker compose up -d
```

This uses the included `docker-compose.yml` which handles port mapping, env vars, and persistent storage automatically.

```yaml
# docker-compose.yml (included in repo)
services:
  tgcli-web:
    build: .
    ports:
      - "8080:8080"
    environment:
      - TWINGATE_API_KEY=${TWINGATE_API_KEY}
      - TWINGATE_TENANT=${TWINGATE_TENANT}
      - TWINGATE_HOSTNAME=${TWINGATE_HOSTNAME:-twingate.com}
    volumes:
      - tgcli-data:/root/.local/share/python_keyring

volumes:
  tgcli-data:
```

> **Tip:** Sessions persist across restarts via the `tgcli-data` volume. To start fresh, run `docker compose down -v`.

#### Kubernetes

Create the namespace and secret with your credentials:

```bash
kubectl create namespace tgcli-web
kubectl -n tgcli-web create secret generic tgcli-web-secret \
  --from-literal=TWINGATE_API_KEY=tgp_xxxxxxxxxxxxxxxxxxxx \
  --from-literal=TWINGATE_TENANT=acme
```

Apply the manifests:

```bash
kubectl apply -k k8s/
```

Access the UI via port-forward:

```bash
kubectl -n tgcli-web port-forward svc/tgcli-web 8080:80
```

Open [http://localhost:8080](http://localhost:8080).

To update after a new image is pushed:

```bash
kubectl -n tgcli-web rollout restart deployment/tgcli-web
```

---

### Option 2: pip install (requires Python 3.9+)

```bash
pip install git+https://github.com/Twingate-Labs/tgcli-web-py.git
```

This automatically installs the Twingate CLI as a dependency — no separate install needed.

```bash
tgcli-web serve
```

Open [http://localhost:8080](http://localhost:8080), enter your tenant name and API key, and start browsing.

> **Custom port/host:**
> ```bash
> tgcli-web serve --port 3000 --host 0.0.0.0
> ```

> **Linux headless / CI environments** may need a keyring backend:
> ```bash
> pip install keyrings.alt
> export PYTHON_KEYRING_BACKEND=keyrings.alt.file.PlaintextKeyring
> ```

---

## Updating

From the web UI: **Settings → Check for Updates → Update Now → Restart Server**

Or from the terminal:

```bash
pip install --upgrade git+https://github.com/Twingate-Labs/tgcli-web-py.git
```

---

## Environment Variables

| Variable | Required | Default | Description |
|---|---|---|---|
| `TWINGATE_API_KEY` | No | — | API key. If set with `TWINGATE_TENANT`, auto-creates a session on startup. |
| `TWINGATE_TENANT` | No | — | Tenant subdomain (e.g., `acme` for `acme.twingate.com`). |
| `TWINGATE_HOSTNAME` | No | `twingate.com` | Custom hostname for staging or dev environments. |

---

## Features

- **Browse** — view all entity types in auto-generated data grids with search, filter, and column sorting
- **Fetch All** — bulk-fetch all entities with parallel requests, progress tracking, and 429 rate limit handling
- **Export** — full tenant export to ZIP with entity selection and cache awareness
- **Import** — upload a ZIP, diff review against target tenant, selective import with conflict resolution
- **Health Dashboard** — tenant overview with 7 categories (Network, Team, Devices, Policies, PAM, Access, Internet Security)
- **Performance** — concurrent offset-based pagination (4x faster than sequential), configurable reads/min and max concurrent
- **Sessions** — save and switch between multiple Twingate tenants
- **Self-updating** — check for updates and restart from the Settings panel
- **Three themes** — dark, light, and accessible (WCAG AAA)
- **Auto-discovery** — new entity types added to the CLI automatically appear in the web UI

## Supported Entities

| Entity | Browse | Export | Import |
|---|---|---|---|
| Remote Networks | ✓ | ✓ | ✓ |
| Connectors | ✓ | ✓ | ✓ |
| Groups | ✓ | ✓ | ✓ |
| Resources | ✓ | ✓ | ✓ |
| Service Accounts | ✓ | ✓ | ✓ |
| Service Account Keys | ✓ | ✓ | — |
| Users | ✓ | ✓ | ✓ |
| Certificate Authorities | ✓ | ✓ | — |
| Gateways | ✓ | ✓ | ✓ |
| Webhooks | ✓ | ✓ | ✓ |
| DNS Security | ✓ | ✓ | — |
| Access Requests | ✓ | ✓ | — |
| Devices | ✓ | ✓ | — |
| Security Policies | ✓ | ✓ | — |
| Serial Numbers | ✓ | ✓ | — |

## Requirements

- **Docker** (recommended) — or Python 3.9+ for pip install
- A Twingate API key ([generate one](https://docs.twingate.com/docs/api-overview))

## Architecture

```
tgcli (upstream CLI)         tgcli-web-py (this repo)
├── client/                  ├── app.py      ← FastAPI + embedded HTML/CSS/JS
│   ├── client.py  ←──────────── TwingateClient (parallel fetch, 429 retry)
│   ├── session.py ←──────────── SessionManager (keychain storage)
│   └── exceptions.py       ├── cli.py      ← Typer CLI (tgcli-web serve)
├── queries/                 └── __init__.py
│   ├── resources.py ←────────── LIST_*, CREATE_*, HEALTH_* constants
│   ├── users.py
│   └── ... (16 modules)
```

The web UI imports directly from the CLI's Python modules. It does not shell out to the CLI binary. All API logic — queries, pagination, rate limiting, retry — lives in the CLI.
