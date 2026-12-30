# Twingate web console (`tgcli-web-py`)

A small web page, run on your own machine, for the [Twingate CLI](https://github.com/Twingate-Labs/Twingate-CLI):
browse a tenant, back it up, restore it, and copy one tenant into another.

> ⚠️ **Community tool: provided as-is, with no support or warranty.** This is not a supported Twingate
> product and is not official Twingate documentation. It can change things in a live tenant. Read the
> preview before you apply it, use a read-only API key unless you need to change something, and try it
> on a non-production tenant first.

## What it does

| Tab | What happens | Changes the tenant? |
|---|---|---|
| **Browse** | Lists one type of object at a time, with a filter box | No |
| **Back up** | The same backup as `tgcli backup`, downloaded as a .zip | No |
| **Restore** | Puts a tenant back the way its own backup had it | Only after you confirm a preview |
| **Import** | Copies another tenant's backup (or CSV/JSON files) into this one | Only after you confirm a preview |

The console has no logic of its own for any of this: it calls the CLI's code. So the rules are the CLI's
rules (see the CLI README for `backup`, `restore` and `import`), with these limits:

- Restore and import **never delete or remove** anything (the CLI's `--prune` and `--sync` are not offered).
- Restore does not change device trust or user roles (the CLI's `--include` is not offered).
- Before a restore changes anything, it saves a snapshot of the tenant, which you can download.
- What you confirm is what is applied. The plan is worked out again when you apply it: if the tenant has
  changed so that different things would be written, nothing is changed and you preview again.
- Certificate authorities are not created on import (the CLI's `--ca-files` is not offered).

To edit single objects, use the Admin Console or the CLI.

## Run it

### Docker

```bash
export TWINGATE_TENANT=acme          # for acme.twingate.com
read -rs TWINGATE_API_KEY && export TWINGATE_API_KEY   # paste the key; it is not shown or saved in history

docker run --rm -p 127.0.0.1:8080:8080 \
  -e TWINGATE_TENANT -e TWINGATE_API_KEY \
  -v tgcli-web-data:/data \
  ghcr.io/twingate-labs/tgcli-web
```

The console prints a link like `http://localhost:8080/#token=...`. Open it.

Keep `127.0.0.1:` in `-p`. Without it, other machines on your network can reach the console.

Or with Compose, after exporting the same two variables: `docker compose up`.

### pip (Python 3.10 or later)

```bash
pip install git+https://github.com/Twingate-Labs/tgcli-web-py.git
tgcli-web serve
```

Open the link it prints, then enter your tenant name and API key.

## Security

- The console holds API keys **in memory only**. Restarting it forgets them.
- Every request needs the login token, which is new at each start unless you set `TGCLI_WEB_TOKEN`
  (16 characters or more). Anyone with that token can use the connected tenants.
- It listens on `127.0.0.1` and only answers to the host names `localhost`, `127.0.0.1` and `::1`.
- It speaks plain HTTP. Do not expose it to a network unless something else encrypts the traffic
  (Twingate does, for example).
- Backups and snapshots hold user emails and device details. They stay in the data folder
  (`~/.tgcli-web`, or `/data` in Docker) until you delete them.

## Settings

| Variable | Default | What it does |
|---|---|---|
| `TWINGATE_TENANT`, `TWINGATE_API_KEY` | | Connect to this tenant at startup |
| `TGCLI_WEB_TOKEN` | random | The login token |
| `TGCLI_WEB_DATA` | `~/.tgcli-web` | Where backups and snapshots are kept |
| `TGCLI_WEB_ALLOWED_HOSTS` | | Extra host names the console may be reached by, comma separated |
| `TWINGATE_HOSTNAME` | `twingate.com` | Only for Twingate's own staging environments |

## Kubernetes

```bash
kubectl create namespace tgcli-web
kubectl -n tgcli-web create secret generic tgcli-web-secret \
  --from-literal=TWINGATE_TENANT=acme \
  --from-literal=TWINGATE_API_KEY="$TWINGATE_API_KEY" \
  --from-literal=TGCLI_WEB_TOKEN="$(openssl rand -hex 24)"
kubectl apply -k k8s/
kubectl -n tgcli-web port-forward svc/tgcli-web 8080:80
```

The Service is annotated for the Twingate Kubernetes Operator with the alias `twingate-web-cli.int`, which the
Deployment allows as a host name. Give that Resource to as few people as possible. The data folder in these
manifests is temporary: download backups and snapshots before the pod restarts.

## Coming from version 0.1

Version 0.2 is a rewrite. It no longer edits single objects, offers webhooks, updates itself, or saves
sessions in a keychain, and it does not read the old export .zip files: make a new backup.

## Development

```bash
python3 -m venv .venv && .venv/bin/pip install -e '.[test]'
.venv/bin/python -m pytest
```

The CLI is pinned to a release in `pyproject.toml`. To move to a newer one, change the tag and run the tests:
`tests/test_security.py` checks the one place that relies on the CLI's internals (`DirectClient`).

## License

Apache 2.0. See [LICENSE](LICENSE).
