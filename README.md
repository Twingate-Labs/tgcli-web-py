# tgcli-web-py

Web UI for the [Twingate CLI](https://github.com/Twingate-Solutions/Twingate-CLI). Browse, export, and import Twingate tenant configurations through a local web interface.

## Quick Start

```bash
pip install tgcli-web-py
tgcli-web serve
```

Opens at [http://127.0.0.1:8080](http://127.0.0.1:8080).

## Features

- **Browse** — view all entity types (resources, users, groups, connectors, devices, etc.) in auto-generated tables with search and filter
- **Per-entity export** — download any entity type as CSV or JSON
- **Full tenant export** — one-click export of the entire tenant to a ZIP archive
- **Import with diff review** — upload an export ZIP, compare against the target tenant, review changes before applying
- **Session management** — save and switch between multiple Twingate tenants
- **Three themes** — dark, light, and accessible (WCAG AAA)
- **Zero config scaling** — automatically discovers new entity types as the upstream CLI adds them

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

## How it works

This package imports directly from `tgcli`'s Python modules (`TwingateClient`, `SessionManager`, GraphQL queries). It does not shell out to the CLI. When the upstream CLI adds new entity types or queries, this web UI picks them up automatically via the entity registry.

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
