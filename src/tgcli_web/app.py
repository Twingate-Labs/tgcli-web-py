"""Twingate Web UI (tgcli-web-py).

Single-file FastAPI app with embedded HTML/CSS/JS. Reuses the tgcli
package's TwingateClient, SessionManager, and GraphQL queries directly.

Launch via:
    tgcli-web serve          # installed entry point
    python -m tgcli_web      # module
"""

from __future__ import annotations

import asyncio
import io
import json
import logging
import uuid
import zipfile
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, AsyncGenerator

from fastapi import FastAPI, File, Query, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, Response, StreamingResponse

from tgcli import VERSION
from tgcli.client.client import TwingateClient
from tgcli.client.exceptions import TwingateAPIError, TwingateAuthError, TwingateThrottleError
from tgcli.client.session import SessionManager
from tgcli.queries import access_requests as ar_q
from tgcli.queries import accounts as acc_q
from tgcli.queries import cas as cas_q
from tgcli.queries import connectors as conn_q
from tgcli.queries import devices as dev_q
from tgcli.queries import dnssec as dns_q
from tgcli.queries import gateways as gw_q
from tgcli.queries import groups as grp_q
from tgcli.queries import mappings as map_q
from tgcli.queries import networks as net_q
from tgcli.queries import policies as pol_q
from tgcli.queries import resources as res_q
from tgcli.queries import users as usr_q
from tgcli.queries import keys as key_q
from tgcli.queries import webhooks as wh_q

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Entity registry — auto-discovered from tgcli.queries.* modules
# ---------------------------------------------------------------------------

@dataclass
class EntityDef:
    key: str
    label: str
    query: str
    data_key: str
    paginated: bool = True
    importable: bool = False
    import_order: int = 99
    reason: str = ""
    singleton: bool = False


# Override config: keys that need special handling beyond auto-detection.
# Anything not listed here gets sensible defaults from the query module.
_ENTITY_OVERRIDES: dict[str, dict] = {
    # Keys derived from LIST_* constant names: LIST_NETWORKS → "networks"
    "networks":          {"label": "Remote Networks",          "import_order": 1},
    "connectors":        {"import_order": 2},
    "groups":            {"import_order": 3},
    "resources":         {"import_order": 4},
    "accounts":          {"label": "Service Accounts",         "import_order": 5},
    "users":             {"import_order": 6},
    "policies":          {"label": "Security Policies",        "reason": "Read-only API"},
    "devices":           {"reason": "Devices self-register"},
    "serial_numbers":    {"label": "Serial Numbers",           "reason": "Managed via device trust"},
    "cas":               {"label": "Certificate Authorities", "reason": "Requires key material not in export"},
    "access_requests":   {"label": "Access Requests"},
    "webhooks":          {"import_order": 7},
    "gateways":          {"import_order": 9},
}

# Modules that are sub-entities or helpers — skip during auto-discovery
_SKIP_MODULES = {"keys", "mappings", "dnssec"}

# Sub-entity LIST constants to skip (they query nested edges, not top-level)
_SKIP_CONSTANTS = {"LIST_GROUP_USERS", "LIST_GROUP_RESOURCES", "LIST_USER_RN_MAPPINGS", "LIST_ACCOUNT_KEYS"}


def _auto_discover_entities() -> list[EntityDef]:
    """Scan tgcli.queries.* for LIST_* constants and build EntityDef entries."""
    import importlib
    import pkgutil
    import re

    import tgcli.queries as qpkg

    entries: list[EntityDef] = []
    seen_data_keys: set[str] = set()

    for _, mod_name, _ in sorted(pkgutil.iter_modules(qpkg.__path__)):
        if mod_name.startswith("_") or mod_name in _SKIP_MODULES:
            continue

        mod = importlib.import_module(f"tgcli.queries.{mod_name}")
        attrs = {a: getattr(mod, a) for a in dir(mod)
                 if not a.startswith("_") and isinstance(getattr(mod, a), str)}

        has_create = any(a.startswith("CREATE_") for a in attrs)
        list_queries = [(a, v) for a, v in attrs.items()
                        if a.startswith("LIST_") and a not in _SKIP_CONSTANTS]

        for attr_name, query in list_queries:
            match = re.search(r'(?:query|mutation)\s+\w+[^{]*\{[^}]*?(\w+)\s*\(', query)
            if not match:
                match = re.search(r'\{\s*(\w+)\s*[\({]', query)
            if not match:
                continue

            data_key = match.group(1)
            if data_key in seen_data_keys:
                continue
            seen_data_keys.add(data_key)

            paginated = "pageInfo" in query and "edges" in query

            entity_key = attr_name[5:].lower()

            overrides = _ENTITY_OVERRIDES.get(entity_key, {})
            label = overrides.get("label", entity_key.replace("_", " ").title())
            import_order = overrides.get("import_order", 99)
            reason = overrides.get("reason", "")
            importable = has_create and not reason

            entries.append(EntityDef(
                key=entity_key,
                label=label,
                query=query,
                data_key=data_key,
                paginated=paginated,
                importable=importable,
                import_order=import_order,
                reason=reason,
            ))

        # Handle singleton entities (SHOW_* with no LIST_*)
        if not list_queries:
            show_queries = [(a, v) for a, v in attrs.items() if a.startswith("SHOW_")]
            if show_queries:
                attr_name, query = show_queries[0]
                match = re.search(r'(?:query|mutation)\s+\w+[^{]*\{[^}]*?(\w+)\s*\(', query)
                if match:
                    data_key = match.group(1)
                    if data_key not in seen_data_keys:
                        seen_data_keys.add(data_key)
                        entity_key = attr_name[5:].lower()
                        overrides = _ENTITY_OVERRIDES.get(entity_key, {})
                        label = overrides.get("label", entity_key.replace("_", " ").title())
                        reason = overrides.get("reason", "")
                        entries.append(EntityDef(
                            key=entity_key,
                            label=label,
                            query=query,
                            data_key=data_key,
                            paginated=False,
                            singleton=True,
                            reason=reason,
                        ))

    entries.append(EntityDef(
        key="dns_security", label="DNS Security", query=dns_q.SHOW_DNS_PROFILE,
        data_key="dnsFilteringProfile", paginated=False, singleton=True,
        importable=True, import_order=8,
    ))

    entries.sort(key=lambda e: (not e.importable, e.import_order, e.label))

    # Insert Service Account Keys right after Service Accounts
    sa_idx = next((i for i, e in enumerate(entries) if e.key == "accounts"), len(entries))
    entries.insert(sa_idx + 1, EntityDef(
        key="service_account_keys", label="Service Account Keys",
        query=key_q.LIST_KEYS, data_key="serviceAccounts",
        paginated=True, reason="Managed per service account",
    ))
    return entries


EXPORT_REGISTRY: list[EntityDef] = _auto_discover_entities()
ENTITY_MAP = {e.key: e for e in EXPORT_REGISTRY}
logger.info("Auto-discovered %d entities from tgcli.queries: %s",
            len(EXPORT_REGISTRY), [e.key for e in EXPORT_REGISTRY])

BROWSE_HINTS: dict[str, list[str]] = {
    "resources": ["id", "name", "isActive", "address.value", "remoteNetwork.name", "alias", "routingMode"],
    "connectors": ["id", "name", "state", "hostname", "publicIP", "remoteNetwork.name"],
    "groups": ["id", "name", "type", "isActive", "users", "resources"],
    "users": ["id", "email", "firstName", "lastName", "role", "state"],
    "devices": ["id", "name", "osName", "user.email", "activeState", "isTrusted", "serialNumber"],
    "networks": ["id", "name", "isActive", "connectors", "resources"],
    "accounts": ["id", "name", "keys", "resources"],
    "policies": ["id", "name", "policyType"],
    "service_account_keys": ["id", "name", "serviceAccountName", "status", "createdAt", "expiresAt", "revokedAt"],
    "serial_numbers": ["id", "serialNumber", "matchedDevices"],
    "cas": ["id", "name", "fingerprint"],
    "gateways": ["id", "address", "remoteNetwork.name"],
    "webhooks": ["id", "name", "url"],
    "access_requests": ["id", "status", "user.email", "resource.name"],
}


# ---------------------------------------------------------------------------
# In-memory state
# ---------------------------------------------------------------------------

_exports: dict[str, bytes] = {}
_uploads: dict[str, dict] = {}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_client(session: str) -> TwingateClient:
    hostname = SessionManager.get_hostname(session)
    if hostname != "twingate.com":
        import keyring
        tenant = keyring.get_password("tgcli", f"{session}:tenant") or ""
        return TwingateClient(session, url=f"https://{tenant}.{hostname}/api/graphql/")
    return TwingateClient(session)


def _get_tenant(session: str) -> str:
    try:
        import keyring
        return keyring.get_password("tgcli", f"{session}:tenant") or "unknown"
    except Exception:
        return "unknown"


def _get_hostname(session: str) -> str:
    try:
        return SessionManager.get_hostname(session)
    except Exception:
        return "twingate.com"


def _nodes(pages: list[list[dict]]) -> list[dict]:
    return [edge["node"] for page in pages for edge in page]


def _paginate(client: TwingateClient, session: str, query: str, data_key: str) -> list[dict]:
    """Parallel paginate using session config."""
    cfg = _request_config.get(session, {})
    return client.paginate_parallel(
        query, data_key,
        reads_per_min=cfg.get("reads_per_min", 60),
        max_concurrent=cfg.get("max_concurrent", 10),
        page_size=cfg.get("page_size", 50),
    )


def _sse(data: dict) -> str:
    return f"data: {json.dumps(data)}\n\n"


_SKIP_KEYS = {"createdAt", "updatedAt", "__typename"}


def _flatten_node(node: dict) -> dict:
    """Flatten a GraphQL node into a single-level dict for table display."""
    flat: dict[str, Any] = {}
    for key, val in node.items():
        if key in _SKIP_KEYS:
            continue
        if val is None:
            flat[key] = None
        elif isinstance(val, dict):
            if "edges" in val:
                flat[key] = len(val["edges"])
            elif "name" in val:
                flat[f"{key}.name"] = val["name"]
            elif "email" in val:
                flat[f"{key}.email"] = val["email"]
            elif "value" in val:
                flat[f"{key}.value"] = val["value"]
        elif isinstance(val, list):
            if not val:
                flat[key] = 0
            elif isinstance(val[0], dict):
                flat[key] = len(val)
            else:
                flat[key] = ", ".join(str(v) for v in val)
        else:
            flat[key] = val
    return flat


def _camel_to_title(s: str) -> str:
    """Convert camelCase or dot.path key to a display label."""
    if "." in s:
        s = s.split(".")[0]
    out: list[str] = []
    for i, c in enumerate(s):
        if c.isupper() and i > 0:
            if s[i - 1].islower() or (i + 1 < len(s) and s[i + 1].islower()):
                out.append(" ")
        out.append(c)
    return " ".join(w[0].upper() + w[1:] for w in "".join(out).split() if w)


def _auto_columns(rows: list[dict], entity_key: str) -> list[dict]:
    """Build column definitions from data, optionally ordered by BROWSE_HINTS."""
    if not rows:
        return []
    all_keys: set[str] = set()
    for row in rows[:10]:
        all_keys.update(row.keys())

    hints = BROWSE_HINTS.get(entity_key)
    if hints:
        ordered = [k for k in hints if k in all_keys]
        for k in rows[0].keys():
            if k not in ordered:
                ordered.append(k)
    else:
        ordered = list(rows[0].keys())

    return [{"key": k, "label": _camel_to_title(k)} for k in ordered]


def _match_key_for(entity_key: str, nodes: list[dict], cross_tenant: bool = False) -> str:
    """Return the field used to match source/target entities.

    Same-tenant: match by 'id' (detects renames).
    Cross-tenant: match by 'name'/'email'/'address' (IDs differ across tenants).
    """
    if entity_key == "serial_numbers":
        return "serialNumber"
    if nodes and "email" in nodes[0]:
        return "email"
    if cross_tenant:
        if entity_key == "gateways":
            return "address"
        return "name"
    return "id"


def _display_key_for(entity_key: str, node: dict) -> str:
    """Return the human-readable label for a node (for diff display)."""
    if entity_key == "users":
        return node.get("email", "")
    if entity_key == "gateways":
        return node.get("address", "")
    return node.get("name", node.get("id", ""))


def _phase_actions(data: dict, entity_key: str) -> tuple:
    """Extract skip/rename/update/delete id sets and source→target id map from stored diff/actions."""
    actions = data.get("_actions", {}).get(entity_key, {})
    skip_ids = {sid for sid, act in actions.items() if act == "skip"}
    rename_ids = {sid for sid, act in actions.items() if act == "add_as_new"}
    update_ids = {sid for sid, act in actions.items() if act == "update"}
    delete_ids = {sid for sid, act in actions.items() if act == "delete"}
    diff_ents = data.get("_diff", {}).get("entities", {}).get(entity_key, {})
    id_map: dict[str, str] = {}
    for item in diff_ents.get("unchanged", []):
        sid = item.get("source_id")
        if sid:
            skip_ids.add(sid)
            id_map[sid] = item.get("target_id", "")
    for item in diff_ents.get("changed", []):
        sid = item.get("source_id")
        if sid:
            id_map[sid] = item.get("target_id", "")
    return skip_ids, rename_ids, update_ids, delete_ids, id_map


# ---------------------------------------------------------------------------
# FastAPI app
# ---------------------------------------------------------------------------

app = FastAPI(title="Twingate Export/Import", docs_url=None, redoc_url=None)


@app.on_event("startup")
async def _auto_configure():
    """Auto-create a session from env vars (for Docker / headless deployments)."""
    import os
    api_key = os.environ.get("TWINGATE_API_KEY")
    tenant = os.environ.get("TWINGATE_TENANT")
    hostname = os.environ.get("TWINGATE_HOSTNAME", "twingate.com")
    if api_key and tenant:
        try:
            SessionManager.store("default", tenant, api_key, hostname=hostname)
            logger.info("Auto-configured session 'default' for tenant '%s'", tenant)
        except Exception as exc:
            logger.warning("Failed to auto-configure session: %s", exc)


@app.get("/", response_class=HTMLResponse)
async def index():
    return HTMLResponse(HTML_CONTENT)


@app.get("/healthz")
async def healthz():
    return {"status": "ok"}


@app.get("/api/capabilities")
async def capabilities():
    exportable, importable, reference, browsable = [], [], [], []
    for e in EXPORT_REGISTRY:
        entry = {"key": e.key, "label": e.label}
        exportable.append(entry)
        if e.paginated or e.singleton:
            browsable.append({**entry, "singleton": e.singleton})
        if e.importable:
            importable.append(entry)
        else:
            reference.append({**entry, "reason": e.reason})
    return {"exportable": exportable, "importable": importable, "reference_only": reference, "browsable": browsable}


@app.get("/api/sessions")
async def list_sessions():
    return [{"name": s, "tenant": _get_tenant(s), "hostname": _get_hostname(s)} for s in SessionManager.list_sessions()]


@app.post("/api/sessions/create")
async def create_session(body: dict):
    name = body.get("name", "").strip()
    tenant = body.get("tenant", "").strip()
    token = body.get("token", "").strip()
    hostname = body.get("hostname", "twingate.com").strip() or "twingate.com"
    if not name or not tenant or not token:
        return JSONResponse({"error": "Session name, tenant, and API key required"}, status_code=400)
    if name in SessionManager.list_sessions():
        return JSONResponse({"error": f"Session '{name}' already exists"}, status_code=400)
    client = TwingateClient("", token=token, url=f"https://{tenant}.{hostname}/api/graphql/")
    try:
        await asyncio.to_thread(client.execute, pol_q.LIST_POLICIES, {"cursor": "0"})
    except (TwingateAuthError, TwingateAPIError, Exception) as exc:
        return JSONResponse({"error": f"Credentials invalid: {exc}"}, status_code=401)
    await asyncio.to_thread(SessionManager.store, name, tenant, token, hostname == "stg.opstg.com", hostname)
    return {"ok": True, "name": name, "tenant": tenant, "hostname": hostname}


@app.delete("/api/sessions/{name}")
async def delete_session(name: str):
    await asyncio.to_thread(SessionManager.delete, name)
    return {"ok": True}


@app.post("/api/test-session")
async def test_session(body: dict):
    session = body.get("session", "").strip()
    if not session:
        return JSONResponse({"error": "Session name required"}, status_code=400)
    client = _make_client(session)
    try:
        await asyncio.to_thread(client.execute, pol_q.LIST_POLICIES, {"cursor": "0"})
    except (TwingateAuthError, TwingateAPIError, Exception) as exc:
        return JSONResponse({"error": str(exc)}, status_code=401)
    return {"ok": True, "tenant": _get_tenant(session)}


@app.get("/api/browse/{entity_key}")
async def browse_entity(entity_key: str, session: str = Query(...)):
    entity = ENTITY_MAP.get(entity_key)
    if not entity:
        return JSONResponse({"error": f"Unknown entity: {entity_key}"}, status_code=404)
    if not entity.paginated and not entity.singleton:
        return JSONResponse({"error": f"{entity.label} is not browsable"}, status_code=400)
    client = _make_client(session)
    try:
        if entity.singleton:
            if entity.key == "dns_security":
                try:
                    from tgcli.queries import dnssec as dns_q_mod
                    list_result = await asyncio.to_thread(client.execute, dns_q_mod.LIST_DNS_PROFILES, None)
                    profiles = list_result.get("data", {}).get("dnsFilteringProfiles", [])
                    raw = []
                    for prof in profiles:
                        detail = await asyncio.to_thread(client.execute, entity.query, {"id": prof["id"]})
                        node = detail.get("data", {}).get(entity.data_key, {})
                        if node:
                            raw.append(node)
                    if len(raw) > 1:
                        entity = EntityDef(entity.key, entity.label, entity.query, entity.data_key,
                                           paginated=False, singleton=False)
                except Exception as exc:
                    return JSONResponse({"error": str(exc)}, status_code=500)
            else:
                result = await asyncio.to_thread(client.execute, entity.query, None)
                node = result.get("data", {}).get(entity.data_key, {})
                raw = [node] if node else []
        else:
            raw = await asyncio.to_thread(
                _paginate, client, session, entity.query, entity.data_key)
    except (TwingateAuthError, TwingateAPIError, Exception) as exc:
        return JSONResponse({"error": str(exc)}, status_code=500)
    if entity.singleton:
        rows = [{k: v for k, v in raw[0].items() if k not in _SKIP_KEYS}] if raw else []
        columns = [{"key": k, "label": _camel_to_title(k)} for k in rows[0]] if rows else []
    elif entity_key == "service_account_keys":
        flat_keys = []
        for sa in raw:
            sa_name = sa.get("name", "")
            sa_id = sa.get("id", "")
            for edge in (sa.get("keys") or {}).get("edges", []):
                key = edge.get("node") or {}
                key["serviceAccountName"] = sa_name
                key["serviceAccountId"] = sa_id
                flat_keys.append(key)
        rows = [_flatten_node(n) for n in flat_keys]
        columns = _auto_columns(rows, entity_key)
    else:
        rows = [_flatten_node(n) for n in raw]
        columns = _auto_columns(rows, entity_key)
    return {"entity": entity_key, "label": entity.label, "columns": columns,
            "rows": rows, "count": len(rows), "singleton": entity.singleton}


@app.get("/api/browse/{entity_key}/stream")
async def browse_entity_stream(
    entity_key: str, session: str = Query(...),
    resume_cursor: str = Query(""), resume_page: int = Query(0),
    resume_items: int = Query(0), total: int = Query(0),
    reads_per_min: int = Query(0), max_retries: int = Query(0),
    max_concurrent: int = Query(0), page_size: int = Query(0),
):
    entity = ENTITY_MAP.get(entity_key)
    if not entity or not entity.paginated:
        return JSONResponse({"error": f"Not streamable: {entity_key}"}, status_code=400)
    if reads_per_min > 0:
        _request_config.setdefault(session, {})["reads_per_min"] = reads_per_min
    if max_retries > 0:
        _request_config.setdefault(session, {})["max_retries"] = max_retries
    if max_concurrent > 0:
        _request_config.setdefault(session, {})["max_concurrent"] = max_concurrent
    if page_size > 0:
        _request_config.setdefault(session, {})["page_size"] = page_size
    return StreamingResponse(
        _browse_stream(entity, session, resume_cursor, resume_page, resume_items, total),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


async def _browse_stream(
    entity: EntityDef, session: str,
    resume_cursor: str = "", resume_page: int = 0,
    resume_items: int = 0, known_total: int = 0,
) -> AsyncGenerator[str, None]:
    client = _make_client(session)
    cfg = _request_config.get(session, {})
    reads_per_min = cfg.get("reads_per_min", 60)
    page_size = cfg.get("page_size", 50)
    max_concurrent = cfg.get("max_concurrent", 10)

    queue: asyncio.Queue = asyncio.Queue()
    _DONE = object()

    def _on_progress(items: int, total: int, batch: int, batch_size: int = 1, total_batches: int = 0, requests: int = 0) -> None:
        queue.put_nowait({"type": "progress", "batch": batch, "batch_size": batch_size,
                          "total_batches": total_batches, "requests": requests,
                          "items": items, "total": total, "has_more": items < total})

    def _on_throttle(failed: int, retry_after: int, items_so_far: int = 0, total: int = 0) -> None:
        queue.put_nowait({"type": "throttled", "retry_after": retry_after, "failed": failed,
                          "items": items_so_far, "total": total})

    async def _run() -> list[dict]:
        try:
            result = await asyncio.to_thread(
                client.paginate_parallel,
                entity.query, entity.data_key,
                reads_per_min=reads_per_min,
                max_concurrent=max_concurrent,
                page_size=page_size,
                on_progress=_on_progress,
                on_throttle=_on_throttle,
            )
            queue.put_nowait(_DONE)
            return result
        except Exception as exc:
            queue.put_nowait({"type": "error", "message": str(exc)})
            queue.put_nowait(_DONE)
            return []

    yield _sse({"type": "start", "entity": entity.key, "label": entity.label, "total": known_total or None})

    task = asyncio.create_task(_run())

    while True:
        evt = await queue.get()
        if evt is _DONE:
            break
        yield _sse(evt)

    all_nodes = await task

    if not all_nodes and not task.exception():
        pass

    if entity.key == "service_account_keys":
        flat_keys = []
        for sa in all_nodes:
            sa_name = sa.get("name", "")
            sa_id = sa.get("id", "")
            for edge in (sa.get("keys") or {}).get("edges", []):
                key = edge.get("node") or {}
                key["serviceAccountName"] = sa_name
                key["serviceAccountId"] = sa_id
                flat_keys.append(key)
        all_nodes = flat_keys

    rows = [_flatten_node(n) for n in all_nodes]
    columns = _auto_columns(rows, entity.key)
    yield _sse({"type": "complete", "entity": entity.key, "label": entity.label,
                "columns": columns, "rows": rows, "count": len(rows)})


@app.get("/api/export/stream")
async def export_stream(session: str = Query(...)):
    return StreamingResponse(
        _export_gen(session), media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@app.get("/api/export/download/{export_id}")
async def export_download(export_id: str):
    data = _exports.pop(export_id, None)
    if not data:
        return JSONResponse({"error": "Export not found or already downloaded"}, status_code=404)
    return Response(content=data, media_type="application/zip",
                    headers={"Content-Disposition": f'attachment; filename="twingate_export_{export_id[:8]}.zip"'})


@app.post("/api/import/upload")
async def import_upload(file: UploadFile = File(...)):
    content = await file.read()
    try:
        with zipfile.ZipFile(io.BytesIO(content)) as zf:
            names = [n for n in zf.namelist() if not n.startswith("__MACOSX") and not n.startswith(".")]
            manifest_name = None
            prefix = ""
            for n in names:
                if n.endswith("manifest.json"):
                    manifest_name = n
                    prefix = n.replace("manifest.json", "")
                    break
            if not manifest_name:
                return JSONResponse({"error": "Invalid export — missing manifest.json"}, status_code=400)
            parsed: dict[str, Any] = {"manifest": json.loads(zf.read(manifest_name))}
            for name in names:
                if name == manifest_name or name.endswith("/"):
                    continue
                key = name
                if prefix:
                    key = name[len(prefix):]
                key = key.replace(".json", "")
                try:
                    parsed[key] = json.loads(zf.read(name))
                except (json.JSONDecodeError, KeyError):
                    pass
    except zipfile.BadZipFile:
        return JSONResponse({"error": "Invalid ZIP file"}, status_code=400)
    except json.JSONDecodeError as exc:
        return JSONResponse({"error": f"Bad JSON in archive: {exc}"}, status_code=400)

    fid = uuid.uuid4().hex
    _uploads[fid] = parsed
    importable, reference = [], []
    for e in EXPORT_REGISTRY:
        if e.key not in parsed:
            continue
        count = len(parsed[e.key]) if isinstance(parsed[e.key], list) else 1
        entry = {"key": e.key, "label": e.label, "count": count}
        (importable if e.importable else reference).append({**entry, **({"reason": e.reason} if not e.importable else {})})
    return {"file_id": fid, "manifest": parsed["manifest"],
            "preview": {"importable": importable, "reference_only": reference}}


@app.post("/api/import/diff")
async def import_diff(body: dict):
    file_id = body.get("file_id", "")
    session = body.get("session", "")
    data = _uploads.get(file_id)
    if not data:
        return JSONResponse({"error": "Upload not found"}, status_code=404)
    if "_diff" in data:
        return data["_diff"]
    client = _make_client(session)
    source_tenant = data.get("manifest", {}).get("tenant", "")
    target_tenant = _get_tenant(session)
    cross_tenant = source_tenant != target_tenant
    result: dict[str, Any] = {}
    for entity in EXPORT_REGISTRY:
        if not entity.importable or entity.key not in data:
            continue
        source_nodes = data[entity.key]
        if not isinstance(source_nodes, list) or not source_nodes:
            continue
        target_nodes: list[dict] = []
        if entity.singleton and entity.key == "dns_security":
            try:
                list_result = await asyncio.to_thread(client.execute, dns_q.LIST_DNS_PROFILES, None)
                for prof in list_result.get("data", {}).get("dnsFilteringProfiles", []):
                    detail = await asyncio.to_thread(client.execute, entity.query, {"id": prof["id"]})
                    node = detail.get("data", {}).get(entity.data_key, {})
                    if node:
                        target_nodes.append(node)
            except Exception:
                pass
        else:
            try:
                target_nodes = await asyncio.to_thread(
                    _paginate, client, session, entity.query, entity.data_key)
            except Exception:
                pass
        match_key = _match_key_for(entity.key, source_nodes, cross_tenant)
        target_map = {n.get(match_key): n for n in target_nodes if n.get(match_key)}
        new_items, unchanged, changed, removed = [], [], [], []
        source_keys: set[str] = set()
        for sn in source_nodes:
            mk = sn.get(match_key)
            if not mk:
                continue
            if entity.key == "groups" and sn.get("type") in ("SYSTEM", "SYNCED"):
                continue
            if entity.key == "users" and sn.get("state") == "DISABLED":
                continue
            source_keys.add(mk)
            display = _display_key_for(entity.key, sn)
            if mk not in target_map:
                new_items.append({"match": display, "source_id": sn.get("id")})
            else:
                tn = target_map[mk]
                sf, tf = _flatten_node(sn), _flatten_node(tn)
                diffs = []
                for k in sf:
                    if k == "id":
                        continue
                    if isinstance(sf[k], (int, float)) and not isinstance(sf[k], bool):
                        continue
                    if sf.get(k) != tf.get(k):
                        diffs.append({"field": k, "source": sf[k], "target": tf[k]})
                if diffs:
                    changed.append({"match": display, "source_id": sn.get("id"),
                                    "target_id": tn.get("id"), "diffs": diffs, "action": "update"})
                else:
                    unchanged.append({"match": display, "source_id": sn.get("id"), "target_id": tn.get("id")})
        for tk, tn in target_map.items():
            if tk not in source_keys:
                if entity.key == "groups" and tn.get("type") in ("SYSTEM", "SYNCED"):
                    continue
                removed.append({"match": _display_key_for(entity.key, tn), "target_id": tn.get("id")})
        if new_items or unchanged or changed or removed:
            result[entity.key] = {"label": entity.label, "new": new_items,
                                  "unchanged": unchanged, "changed": changed, "removed": removed}
    total = lambda cat: sum(len(v.get(cat, [])) for v in result.values())
    diff_result = {"entities": result, "summary": {"new": total("new"),
                   "unchanged": total("unchanged"), "changed": total("changed"),
                   "removed": total("removed")}}
    _uploads[file_id]["_diff"] = diff_result
    return diff_result


@app.get("/api/import-diff-stream")
async def import_diff_stream(file_id: str = Query(...), session: str = Query(...)):
    return StreamingResponse(
        _diff_stream_gen(file_id, session), media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


async def _diff_stream_gen(file_id: str, session: str) -> AsyncGenerator[str, None]:
    data = _uploads.get(file_id)
    if not data:
        yield _sse({"type": "error", "message": "Upload not found"})
        return

    client = _make_client(session)
    source_tenant = data.get("manifest", {}).get("tenant", "")
    target_tenant = _get_tenant(session)
    cross_tenant = source_tenant != target_tenant
    result: dict[str, Any] = {}
    importable_entities = [e for e in EXPORT_REGISTRY if e.importable and e.key in data]

    yield _sse({"type": "start", "total_entities": len(importable_entities),
                "cross_tenant": cross_tenant})

    cfg = _request_config.get(session, {})
    rpm = cfg.get("reads_per_min", 60)
    mc = cfg.get("max_concurrent", 10)
    ps = cfg.get("page_size", 50)

    for entity in importable_entities:
        source_nodes = data[entity.key]
        if not isinstance(source_nodes, list) or not source_nodes:
            continue

        yield _sse({"type": "entity_start", "key": entity.key, "label": entity.label,
                    "source_count": len(source_nodes)})

        # Fetch target data with rich progress (matches Fetch All pattern)
        target_nodes: list[dict] = []
        if entity.paginated:
            queue: asyncio.Queue = asyncio.Queue()
            _DONE = object()

            def _on_progress(items, total, batch, batch_size=1, total_batches=0, requests=0):
                queue.put_nowait({"type": "entity_progress", "key": entity.key,
                    "label": entity.label, "phase": "fetching",
                    "items": items, "total": total, "batch": batch,
                    "batch_size": batch_size, "total_batches": total_batches, "requests": requests})

            def _on_throttle(failed, retry_after, items_so_far=0, total_count=0):
                queue.put_nowait({"type": "entity_throttled", "key": entity.key,
                    "failed": failed, "retry_after": retry_after,
                    "items": items_so_far, "total": total_count})

            async def _run_fetch():
                try:
                    nodes = await asyncio.to_thread(
                        client.paginate_parallel, entity.query, entity.data_key,
                        reads_per_min=rpm, max_concurrent=mc, page_size=ps,
                        on_progress=_on_progress, on_throttle=_on_throttle)
                    queue.put_nowait(_DONE)
                    return nodes
                except Exception:
                    queue.put_nowait(_DONE)
                    return []

            task = asyncio.create_task(_run_fetch())
            while True:
                evt = await queue.get()
                if evt is _DONE:
                    break
                yield _sse(evt)
            target_nodes = await task
        elif entity.singleton and entity.key == "dns_security":
            try:
                list_result = await asyncio.to_thread(client.execute, dns_q.LIST_DNS_PROFILES, None)
                profiles = list_result.get("data", {}).get("dnsFilteringProfiles", [])
                for prof in profiles:
                    detail = await asyncio.to_thread(client.execute, entity.query, {"id": prof["id"]})
                    node = detail.get("data", {}).get(entity.data_key, {})
                    if node:
                        target_nodes.append(node)
            except Exception:
                pass
        else:
            try:
                target_nodes = await asyncio.to_thread(
                    _paginate, client, session, entity.query, entity.data_key)
            except Exception:
                target_nodes = []

        # Compare source vs target with per-item progress
        match_key = _match_key_for(entity.key, source_nodes, cross_tenant)
        target_map = {n.get(match_key): n for n in target_nodes if n.get(match_key)}
        new_items, unchanged, changed, removed = [], [], [], []
        source_keys: set[str] = set()
        n_source = len(source_nodes)

        for idx, sn in enumerate(source_nodes):
            if n_source > 100 and idx > 0 and idx % 50 == 0:
                pct = round(idx / n_source * 100)
                yield _sse({"type": "entity_progress", "key": entity.key,
                            "label": entity.label, "phase": "comparing",
                            "items": idx, "total": n_source})
            mk = sn.get(match_key)
            if not mk:
                continue
            if entity.key == "groups" and sn.get("type") in ("SYSTEM", "SYNCED"):
                continue
            if entity.key == "users" and sn.get("state") == "DISABLED":
                continue
            source_keys.add(mk)
            display = _display_key_for(entity.key, sn)
            if mk not in target_map:
                new_items.append({"match": display, "source_id": sn.get("id")})
            else:
                tn = target_map[mk]
                sf, tf = _flatten_node(sn), _flatten_node(tn)
                diffs = []
                for k in sf:
                    if k == "id":
                        continue
                    if isinstance(sf[k], (int, float)) and not isinstance(sf[k], bool):
                        continue
                    if sf.get(k) != tf.get(k):
                        diffs.append({"field": k, "source": sf[k], "target": tf[k]})
                if diffs:
                    changed.append({"match": display, "source_id": sn.get("id"),
                                    "target_id": tn.get("id"), "diffs": diffs, "action": "update"})
                else:
                    unchanged.append({"match": display, "source_id": sn.get("id"), "target_id": tn.get("id")})

        for tk, tn in target_map.items():
            if tk not in source_keys:
                if entity.key == "groups" and tn.get("type") in ("SYSTEM", "SYNCED"):
                    continue
                removed.append({"match": _display_key_for(entity.key, tn), "target_id": tn.get("id")})

        if new_items or unchanged or changed or removed:
            result[entity.key] = {"label": entity.label, "new": new_items,
                                  "unchanged": unchanged, "changed": changed, "removed": removed}

        yield _sse({"type": "entity_done", "key": entity.key, "label": entity.label,
                    "new": len(new_items), "unchanged": len(unchanged), "changed": len(changed),
                    "removed": len(removed)})

    total_fn = lambda cat: sum(len(v.get(cat, [])) for v in result.values())
    diff_result = {"entities": result, "summary": {"new": total_fn("new"),
                   "unchanged": total_fn("unchanged"), "changed": total_fn("changed"),
                   "removed": total_fn("removed")}}
    _uploads[file_id]["_diff"] = diff_result
    yield _sse({"type": "complete", "summary": diff_result["summary"]})


@app.post("/api/import/actions")
async def set_import_actions(body: dict):
    file_id = body.get("file_id", "")
    actions = body.get("actions", {})
    if file_id not in _uploads:
        return JSONResponse({"error": "Upload not found"}, status_code=404)
    _uploads[file_id]["_actions"] = actions
    return {"ok": True}


@app.get("/api/health")
async def health(session: str = Query(...)):
    client = _make_client(session)
    try:
        await asyncio.to_thread(client.execute, pol_q.LIST_POLICIES, {"cursor": "0"})
        return {"ok": True}
    except Exception:
        return JSONResponse({"ok": False}, status_code=401)


@app.get("/api/health-dashboard")
async def health_dashboard(session: str = Query(...)):
    client = _make_client(session)
    r: dict[str, Any] = {}

    async def fetch_light(query_str: str) -> dict:
        return await asyncio.to_thread(client.execute_once, query_str)

    try:
        # Use CLI's lightweight HEALTH_* query constants
        r_nets, r_conns, r_res, r_users, r_groups, r_accts, r_devs, r_sers, r_pols, r_cas, r_gws, r_ars = await asyncio.gather(
            fetch_light(net_q.HEALTH_NETWORKS),
            fetch_light(conn_q.HEALTH_CONNECTORS),
            fetch_light(res_q.HEALTH_RESOURCES),
            fetch_light(usr_q.HEALTH_USERS),
            fetch_light(grp_q.HEALTH_GROUPS),
            fetch_light(acc_q.HEALTH_ACCOUNTS),
            fetch_light(dev_q.HEALTH_DEVICES),
            fetch_light(dev_q.HEALTH_SERIAL_NUMBERS),
            fetch_light(pol_q.HEALTH_POLICIES),
            fetch_light(cas_q.HEALTH_CAS),
            fetch_light(gw_q.HEALTH_GATEWAYS),
            fetch_light(ar_q.HEALTH_ACCESS_REQUESTS),
        )
        nets = [e["node"] for e in r_nets["data"]["remoteNetworks"].get("edges", [])]
        conns = [e["node"] for e in r_conns["data"]["connectors"].get("edges", [])]
        resources = []
        users = [e["node"] for e in r_users["data"]["users"].get("edges", [])]
        groups = [e["node"] for e in r_groups["data"]["groups"].get("edges", [])]
        accts = [e["node"] for e in r_accts["data"]["serviceAccounts"].get("edges", [])]
        devices = [e["node"] for e in r_devs["data"]["devices"].get("edges", [])]
        serials = [e["node"] for e in r_sers["data"]["serialNumbers"].get("edges", [])]
        policies = []
        cas = [e["node"] for e in r_cas["data"]["certificateAuthorities"].get("edges", [])]
        gateways = [e["node"] for e in r_gws["data"]["gateways"].get("edges", [])]
        access_reqs = [e["node"] for e in r_ars["data"]["accessRequests"].get("edges", [])]
        # Get totalCounts from responses
        res_total = r_res["data"]["resources"].get("totalCount", 0)
        pol_total = r_pols["data"]["securityPolicies"].get("totalCount", 0)
    except Exception as exc:
        return JSONResponse({"error": str(exc)}, status_code=500)

    alive_nets: set[str] = set()
    for c in conns:
        if c.get("state") == "ALIVE":
            rn = (c.get("remoteNetwork") or {}).get("id")
            if rn:
                alive_nets.add(rn)

    online_nets = sum(1 for n in nets if any(
        c.get("state") == "ALIVE" for c in conns
        if (c.get("remoteNetwork") or {}).get("id") == n.get("id")))
    r["networks"] = {"total": len(nets), "online": online_nets}

    alive_c = sum(1 for c in conns if c.get("state") == "ALIVE")
    r["connectors"] = {"total": len(conns), "online": alive_c}

    r["resources"] = {"total": res_total, "reachable": 0}

    synced_group_ids = {g["id"] for g in groups if g.get("type") == "SYNCED"}
    synced_users = set()
    for g in groups:
        if g.get("type") == "SYNCED":
            for ue in (g.get("users") or {}).get("edges", []):
                synced_users.add(ue.get("node", {}).get("id"))
    r["users"] = {"total": len(users), "synced": len(synced_users), "manual": len(users) - len(synced_users)}

    by_type: dict[str, int] = {}
    for g in groups:
        t = g.get("type", "MANUAL")
        by_type[t] = by_type.get(t, 0) + 1
    r["groups"] = {"total": len(groups), "synced": by_type.get("SYNCED", 0), "manual": by_type.get("MANUAL", 0)}

    total_keys = 0; active_keys = 0; active_accts = 0
    for a in accts:
        keys = (a.get("keys") or {}).get("edges", [])
        total_keys += len(keys)
        acct_active = False
        for ke in keys:
            if ke.get("node", {}).get("status") == "ACTIVE":
                active_keys += 1; acct_active = True
        if acct_active:
            active_accts += 1
    r["service_accounts"] = {"total": len(accts), "active": active_accts, "keys": total_keys, "active_keys": active_keys}

    os_counts: dict[str, int] = {}
    for d in devices:
        os_name = (d.get("osName") or "Other").strip()
        for label in ("macOS", "Windows", "iOS", "Android", "Linux"):
            if label.lower() in os_name.lower():
                os_name = label; break
        else:
            os_name = "Other"
        os_counts[os_name] = os_counts.get(os_name, 0) + 1
    r["devices"] = {"total": len(devices), **os_counts}

    matched = sum(1 for s in serials if len(s.get("matchedDevices") or []) > 0)
    r["serial_numbers"] = {"total": len(serials), "matched": matched, "unmatched": len(serials) - matched}

    r["security_policies"] = {"total": pol_total}

    # PAM: Certificate Authorities (union type — SSH CAs and X509 CAs both have id)
    ssh_cas = sum(1 for c in cas if c.get("fingerprint") is not None) if any("fingerprint" in c for c in cas) else len(cas) // 2
    x509_cas = len(cas) - ssh_cas
    r["certificate_authorities"] = {"total": len(cas), "ssh": ssh_cas, "x509": x509_cas}

    # PAM: Gateways
    gw_with_ssh = sum(1 for g in gateways if g.get("sshCA"))
    gw_with_x509 = sum(1 for g in gateways if g.get("x509CA"))
    r["gateways"] = {"total": len(gateways), "ssh_enabled": gw_with_ssh, "tls_enabled": gw_with_x509}

    # Access Requests
    by_status: dict[str, int] = {}
    for ar in access_reqs:
        st = ar.get("status", "UNKNOWN")
        by_status[st] = by_status.get(st, 0) + 1
    r["access_requests"] = {"total": len(access_reqs), **by_status}

    # Internet Security: DNS filtering profiles
    try:
        dns_result = await asyncio.to_thread(client.execute, dns_q.LIST_DNS_PROFILES)
        dns_profiles = dns_result.get("data", {}).get("dnsFilteringProfiles", [])
    except Exception:
        dns_profiles = []
    r["dns_profiles"] = {"total": len(dns_profiles)}

    return r


@app.get("/api/search")
async def global_search(q: str = Query(...), session: str = Query(...)):
    client = _make_client(session)
    term = q.lower()
    results: list[dict] = []
    for entity in EXPORT_REGISTRY:
        if not entity.paginated:
            continue
        try:
            nodes = await asyncio.to_thread(
                _paginate, client, session, entity.query, entity.data_key)
            flat = [_flatten_node(n) for n in nodes]
            matches = [r for r in flat if any(term in str(v).lower() for v in r.values() if v is not None)]
            if matches:
                cols = _auto_columns(matches, entity.key)
                results.append({"entity": entity.key, "label": entity.label,
                                "columns": cols, "matches": matches, "count": len(matches)})
        except Exception:
            continue
    return {"query": q, "results": results, "total": sum(r["count"] for r in results)}


@app.get("/api/relationships/user-network")
async def rel_user_network(session: str = Query(...)):
    client = _make_client(session)
    try:
        users = await asyncio.to_thread(
            _paginate, client, session, map_q.LIST_USER_RN_MAPPINGS, "users")
    except (TwingateAuthError, TwingateAPIError, Exception) as exc:
        return JSONResponse({"error": str(exc)}, status_code=500)
    rows: list[dict] = []
    for u in users:
        networks: set[str] = set()
        resources: set[str] = set()
        for ge in (u.get("groups") or {}).get("edges", []):
            for re in (ge.get("node", {}).get("resources") or {}).get("edges", []):
                rn = re.get("node", {})
                resources.add(rn.get("name", ""))
                nn = (rn.get("remoteNetwork") or {}).get("name")
                if nn:
                    networks.add(nn)
        rows.append({"email": u.get("email", ""), "user": f"{u.get('firstName','')} {u.get('lastName','')}".strip(),
                      "networks": len(networks), "resources": len(resources),
                      "network_list": sorted(networks), "resource_list": sorted(resources)})
    columns = [{"key": "email", "label": "Email"}, {"key": "user", "label": "Name"},
               {"key": "networks", "label": "Networks"}, {"key": "resources", "label": "Resources"}]
    return {"entity": "_rel_user_network", "label": "User → Network", "columns": columns,
            "rows": rows, "count": len(rows), "view": "relationship"}


@app.get("/api/relationships/user-resource")
async def rel_user_resource(session: str = Query(...), email: str = Query("")):
    client = _make_client(session)
    try:
        users = await asyncio.to_thread(
            _paginate, client, session, map_q.LIST_USER_RN_MAPPINGS, "users")
    except (TwingateAuthError, TwingateAPIError, Exception) as exc:
        return JSONResponse({"error": str(exc)}, status_code=500)
    rows: list[dict] = []
    for u in users:
        if email and u.get("email", "").lower() != email.lower():
            continue
        user_display = f"{u.get('firstName', '')} {u.get('lastName', '')}".strip()
        for ge in (u.get("groups") or {}).get("edges", []):
            grp = ge.get("node", {})
            for re in (grp.get("resources") or {}).get("edges", []):
                rn = re.get("node", {})
                rows.append({
                    "user": user_display, "email": u.get("email", ""),
                    "group": grp.get("name", ""), "resource": rn.get("name", ""),
                    "network": (rn.get("remoteNetwork") or {}).get("name", ""),
                })
    columns = [{"key": "email", "label": "User"}, {"key": "group", "label": "Via Group"},
               {"key": "resource", "label": "Resource"}, {"key": "network", "label": "Network"}]
    return {"entity": "_rel_user_resource", "label": "User → Resource", "columns": columns,
            "rows": rows, "count": len(rows), "view": "relationship"}


@app.get("/api/relationships/resource-connectivity")
async def rel_resource_connectivity(session: str = Query(...)):
    client = _make_client(session)
    try:
        connectors = await asyncio.to_thread(
            _paginate, client, session, conn_q.LIST_CONNECTORS, "connectors")
        resources = await asyncio.to_thread(
            _paginate, client, session, res_q.LIST_RESOURCES, "resources")
    except (TwingateAuthError, TwingateAPIError, Exception) as exc:
        return JSONResponse({"error": str(exc)}, status_code=500)
    net_alive: dict[str, list[str]] = {}
    for c in connectors:
        rn_id = (c.get("remoteNetwork") or {}).get("id")
        if rn_id and c.get("state") == "ALIVE":
            net_alive.setdefault(rn_id, []).append(c.get("name", ""))
    rows: list[dict] = []
    for r in resources:
        rn = r.get("remoteNetwork") or {}
        rn_id = rn.get("id", "")
        alive = net_alive.get(rn_id, [])
        rows.append({"name": r.get("name", ""), "active": r.get("isActive", False),
                      "address": (r.get("address") or {}).get("value", ""),
                      "network": rn.get("name", ""), "alive_connectors": len(alive),
                      "reachable": len(alive) > 0})
    columns = [{"key": "name", "label": "Resource"}, {"key": "active", "label": "Active"},
               {"key": "address", "label": "Address"}, {"key": "network", "label": "Network"},
               {"key": "alive_connectors", "label": "Live Connectors"}, {"key": "reachable", "label": "Reachable"}]
    return {"entity": "_rel_connectivity", "label": "Resource Connectivity", "columns": columns,
            "rows": rows, "count": len(rows), "view": "relationship"}


@app.post("/api/update")
async def run_update():
    import subprocess
    try:
        result = await asyncio.to_thread(
            subprocess.run, [
                "pip", "install", "--upgrade",
                "git+https://github.com/Twingate-Solutions/tgcli-web-py.git",
                "git+https://github.com/Twingate-Labs/Twingate-CLI.git@feature/web-ui-support",
            ], capture_output=True, text=True, timeout=120)
        return {"ok": result.returncode == 0, "output": result.stdout[-500:] if result.stdout else "",
                "error": result.stderr[-500:] if result.stderr else ""}
    except Exception as exc:
        return JSONResponse({"error": str(exc)}, status_code=500)


@app.get("/api/versions")
async def get_versions():
    import importlib.metadata
    versions = {}
    for pkg in ("tgcli", "tgcli-web-py"):
        try:
            versions[pkg] = importlib.metadata.version(pkg)
        except Exception:
            versions[pkg] = "unknown"
    return versions


@app.get("/api/cli-info")
async def cli_info():
    import importlib.metadata, subprocess
    info: dict[str, Any] = {}
    try:
        info["version"] = importlib.metadata.version("tgcli")
    except Exception:
        info["version"] = "unknown"
    try:
        dist = importlib.metadata.distribution("tgcli")
        direct_url = dist.read_text("direct_url.json")
        if direct_url:
            import json as _json
            du = _json.loads(direct_url)
            info["source"] = du.get("url", "").replace("file://", "")
            info["editable"] = du.get("dir_info", {}).get("editable", False)
        else:
            info["source"] = str(dist._path) if hasattr(dist, '_path') else "unknown"
            info["editable"] = False
    except Exception:
        info["source"] = "unknown"
        info["editable"] = False
    if info.get("editable") and info.get("source"):
        try:
            src = info["source"]
            branch = await asyncio.to_thread(
                subprocess.run, ["git", "-C", src, "branch", "--show-current"],
                capture_output=True, text=True, timeout=5)
            info["branch"] = branch.stdout.strip()
            branches = await asyncio.to_thread(
                subprocess.run, ["git", "-C", src, "branch", "-a", "--format=%(refname:short)"],
                capture_output=True, text=True, timeout=5)
            info["branches"] = [b.strip() for b in branches.stdout.strip().split("\n") if b.strip()]
        except Exception:
            info["branch"] = "unknown"
            info["branches"] = []
    return info


@app.post("/api/cli/switch-branch")
async def cli_switch_branch(body: dict):
    import subprocess
    branch = body.get("branch", "").strip()
    if not branch:
        return JSONResponse({"error": "Branch name required"}, status_code=400)
    info = await cli_info()
    if not info.get("editable") or not info.get("source"):
        return JSONResponse({"error": "CLI is not an editable install"}, status_code=400)
    try:
        result = await asyncio.to_thread(
            subprocess.run, ["git", "-C", info["source"], "checkout", branch],
            capture_output=True, text=True, timeout=15)
        if result.returncode != 0:
            return JSONResponse({"error": result.stderr.strip()}, status_code=400)
        return {"ok": True, "branch": branch, "message": "Restart server to apply changes"}
    except Exception as exc:
        return JSONResponse({"error": str(exc)}, status_code=500)


@app.post("/api/cli/pull")
async def cli_pull():
    import subprocess
    info = await cli_info()
    if not info.get("editable") or not info.get("source"):
        return JSONResponse({"error": "CLI is not an editable install"}, status_code=400)
    try:
        result = await asyncio.to_thread(
            subprocess.run, ["git", "-C", info["source"], "pull"],
            capture_output=True, text=True, timeout=30)
        return {"ok": result.returncode == 0, "output": result.stdout[-500:], "error": result.stderr[-500:]}
    except Exception as exc:
        return JSONResponse({"error": str(exc)}, status_code=500)


@app.get("/api/webui-info")
async def webui_info():
    import importlib.metadata, subprocess, pathlib
    info: dict[str, Any] = {"version": "unknown", "editable": False, "source": "", "branch": "", "branches": []}
    try:
        info["version"] = importlib.metadata.version("tgcli-web-py")
    except Exception:
        pass
    try:
        import importlib.util
        spec = importlib.util.find_spec("tgcli_web")
        if spec and spec.origin:
            src = str(pathlib.Path(spec.origin).parent.parent.parent)
            info["source"] = src
            info["editable"] = "site-packages" not in src
            if info["editable"]:
                try:
                    info["branch"] = (await asyncio.to_thread(
                        subprocess.run, ["git", "-C", src, "rev-parse", "--abbrev-ref", "HEAD"],
                        capture_output=True, text=True, timeout=5)).stdout.strip()
                    info["branches"] = [b.strip() for b in (await asyncio.to_thread(
                        subprocess.run, ["git", "-C", src, "branch", "--format=%(refname:short)"],
                        capture_output=True, text=True, timeout=5)).stdout.strip().split("\n") if b.strip()]
                except Exception:
                    pass
    except Exception:
        pass
    return info


@app.post("/api/webui/switch-branch")
async def webui_switch_branch(body: dict):
    import subprocess
    branch = body.get("branch", "").strip()
    if not branch:
        return JSONResponse({"error": "Branch name required"}, status_code=400)
    info = await webui_info()
    if not info.get("editable") or not info.get("source"):
        return JSONResponse({"error": "Web UI is not an editable install"}, status_code=400)
    try:
        result = await asyncio.to_thread(
            subprocess.run, ["git", "-C", info["source"], "checkout", branch],
            capture_output=True, text=True, timeout=15)
        if result.returncode != 0:
            return JSONResponse({"error": result.stderr.strip()}, status_code=400)
        return {"ok": True, "branch": branch, "message": "Restart server to apply changes"}
    except Exception as exc:
        return JSONResponse({"error": str(exc)}, status_code=500)


@app.post("/api/webui/pull")
async def webui_pull():
    import subprocess
    info = await webui_info()
    if not info.get("editable") or not info.get("source"):
        return JSONResponse({"error": "Web UI is not an editable install"}, status_code=400)
    try:
        result = await asyncio.to_thread(
            subprocess.run, ["git", "-C", info["source"], "pull"],
            capture_output=True, text=True, timeout=30)
        return {"ok": result.returncode == 0, "output": result.stdout[-500:], "error": result.stderr[-500:]}
    except Exception as exc:
        return JSONResponse({"error": str(exc)}, status_code=500)


@app.post("/api/restart")
async def restart_server():
    import sys, os, subprocess
    script = os.path.join(os.path.dirname(sys.executable), "tgcli-web")

    async def _do_restart():
        await asyncio.sleep(0.5)
        subprocess.Popen(
            [script, "serve", "--port", str(_server_port), "--host", str(_server_host)],
            start_new_session=True,
        )
        os._exit(0)

    asyncio.create_task(_do_restart())
    return {"ok": True, "message": "Restarting..."}


_request_config: dict[str, dict[str, int]] = {}


@app.get("/api/config")
async def get_config(session: str = Query("")):
    defaults = {"max_retries": 3, "throttle_wait": 60, "timeout": 30, "reads_per_min": 60, "writes_per_min": 20, "page_size": 50, "max_concurrent": 10}
    return {**defaults, **_request_config.get(session, {})}


@app.post("/api/config")
async def set_config(body: dict):
    session = body.get("session", "")
    cfg = {}
    for key in ("max_retries", "throttle_wait", "timeout", "reads_per_min", "writes_per_min", "page_size", "max_concurrent"):
        if key in body and isinstance(body[key], int):
            cfg[key] = body[key]
    _request_config[session] = cfg
    return {"ok": True, **cfg}


@app.get("/api/test-performance")
async def test_performance(
    session: str = Query(...),
    reads_per_min: int = Query(60),
    max_concurrent: int = Query(10),
    page_size: int = Query(50),
):
    return StreamingResponse(
        _perf_test_gen(session, reads_per_min, max_concurrent, page_size),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


async def _perf_test_gen(
    session: str, reads_per_min: int, max_concurrent: int, page_size: int,
) -> AsyncGenerator[str, None]:
    import time as _time
    client = _make_client(session)
    throttle_count = [0]

    yield _sse({"type": "start", "config": {
        "reads_per_min": reads_per_min, "max_concurrent": max_concurrent, "page_size": page_size}})

    # Test 1: Single request latency
    try:
        t0 = _time.time()
        await asyncio.to_thread(client.execute_once,
            '{ securityPolicies(first: 1) { totalCount } }')
        latency = round((_time.time() - t0) * 1000)
        yield _sse({"type": "test", "name": "single_request_latency",
                    "status": "pass", "latency_ms": latency})
    except Exception as exc:
        yield _sse({"type": "test", "name": "single_request_latency",
                    "status": "fail", "error": str(exc)})
        yield _sse({"type": "complete", "status": "fail", "error": "Cannot reach API"})
        return

    # Test 2: Sequential throughput (5 requests)
    try:
        t0 = _time.time()
        for _ in range(5):
            await asyncio.to_thread(client.execute_once,
                '{ securityPolicies(first: 1) { totalCount } }')
        seq_time = _time.time() - t0
        seq_rate = round(5 / seq_time * 60)
        yield _sse({"type": "test", "name": "sequential_throughput",
                    "status": "pass", "requests": 5, "time_s": round(seq_time, 2),
                    "rate_per_min": seq_rate})
    except Exception as exc:
        yield _sse({"type": "test", "name": "sequential_throughput",
                    "status": "fail", "error": str(exc)})

    # Test 3: Find largest entity for parallel test
    largest_entity = None
    largest_count = 0
    for entity in EXPORT_REGISTRY:
        if not entity.paginated:
            continue
        try:
            r = await asyncio.to_thread(client.execute_once,
                f'{{ {entity.data_key}(first: 1) {{ totalCount }} }}')
            count = r.get("data", {}).get(entity.data_key, {}).get("totalCount", 0)
            if count > largest_count:
                largest_count = count
                largest_entity = entity
        except Exception:
            continue

    if not largest_entity or largest_count <= page_size:
        yield _sse({"type": "test", "name": "parallel_fetch",
                    "status": "skip", "reason": "No multi-page entity found"})
        yield _sse({"type": "complete", "status": "pass", "latency_ms": latency,
                    "sequential_rate": seq_rate})
        return

    yield _sse({"type": "test", "name": "parallel_fetch", "status": "running",
                "entity": largest_entity.key, "total": largest_count,
                "pages": (largest_count + page_size - 1) // page_size})

    # Test 4: Parallel fetch using CLI's paginate_parallel
    def _on_progress(items: int, total: int, batch: int) -> None:
        pass

    def _on_throttle(failed: int, retry_after: int) -> None:
        throttle_count[0] += failed

    try:
        t0 = _time.time()
        nodes = await asyncio.to_thread(
            client.paginate_parallel,
            largest_entity.query, largest_entity.data_key,
            reads_per_min=reads_per_min,
            max_concurrent=max_concurrent,
            page_size=page_size,
            on_progress=_on_progress,
            on_throttle=_on_throttle,
        )
        par_time = _time.time() - t0
        pages = (largest_count + page_size - 1) // page_size
        pages_per_sec = round(pages / par_time, 1) if par_time > 0 else 0

        status = "pass" if throttle_count[0] == 0 else "warn"
        yield _sse({"type": "test", "name": "parallel_fetch", "status": status,
                    "entity": largest_entity.key,
                    "items": len(nodes), "expected": largest_count,
                    "time_s": round(par_time, 2), "pages": pages,
                    "pages_per_sec": pages_per_sec,
                    "throttle_429s": throttle_count[0],
                    "match": len(nodes) == largest_count})
    except Exception as exc:
        yield _sse({"type": "test", "name": "parallel_fetch",
                    "status": "fail", "error": str(exc)})

    yield _sse({"type": "complete", "status": "pass" if throttle_count[0] == 0 else "warn",
                "latency_ms": latency, "sequential_rate": seq_rate,
                "parallel_time_s": round(par_time, 2) if 'par_time' in dir() else None,
                "throttle_429s": throttle_count[0]})


@app.get("/api/fetch-all/stream")
async def fetch_all_stream(session: str = Query(...), entities: str = Query("")):
    entity_filter = set(entities.split(",")) if entities else set()
    return StreamingResponse(
        _fetch_all_gen(session, entity_filter), media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


async def _fetch_all_gen(session: str, entity_filter: set = None) -> AsyncGenerator[str, None]:
    client = _make_client(session)
    cfg = _request_config.get(session, {})
    rpm = cfg.get("reads_per_min", 60)
    mc = cfg.get("max_concurrent", 10)
    ps = cfg.get("page_size", 50)

    entities = [e for e in EXPORT_REGISTRY if e.paginated]
    if entity_filter:
        entities = [e for e in entities if e.key in entity_filter]
    yield _sse({"type": "start", "entities": [{"key": e.key, "label": e.label} for e in entities],
                "total_entities": len(entities)})

    total_entities = len(entities) + len([e for e in EXPORT_REGISTRY if e.singleton and (not entity_filter or e.key in entity_filter)])
    completed = 0
    for entity in entities:
        yield _sse({"type": "entity_start", "key": entity.key, "label": entity.label})
        try:
            queue: asyncio.Queue = asyncio.Queue()
            _DONE = object()

            def _on_progress(items, total, batch, batch_size=1, total_batches=0, requests=0):
                queue.put_nowait({"type": "entity_progress", "key": entity.key,
                                  "items": items, "total": total, "batch": batch,
                                  "batch_size": batch_size, "total_batches": total_batches, "requests": requests})

            def _on_throttle(failed, retry_after, items_so_far=0, total_count=0):
                queue.put_nowait({"type": "entity_throttled", "key": entity.key,
                                  "failed": failed, "retry_after": retry_after,
                                  "items": items_so_far, "total": total_count})

            async def _run_fetch():
                try:
                    result = await asyncio.to_thread(
                        client.paginate_parallel, entity.query, entity.data_key,
                        reads_per_min=rpm, max_concurrent=mc, page_size=ps,
                        on_progress=_on_progress, on_throttle=_on_throttle)
                    queue.put_nowait(_DONE)
                    return result
                except Exception as exc:
                    queue.put_nowait({"type": "entity_error", "key": entity.key, "error": str(exc)})
                    queue.put_nowait(_DONE)
                    return []

            task = asyncio.create_task(_run_fetch())
            while True:
                evt = await queue.get()
                if evt is _DONE:
                    break
                yield _sse(evt)

            nodes = await task
            if entity.key == "service_account_keys":
                flat_keys = []
                for sa in nodes:
                    sa_name = sa.get("name", "")
                    sa_id = sa.get("id", "")
                    for edge in (sa.get("keys") or {}).get("edges", []):
                        key = edge.get("node") or {}
                        key["serviceAccountName"] = sa_name
                        key["serviceAccountId"] = sa_id
                        flat_keys.append(key)
                nodes = flat_keys
            rows = [_flatten_node(n) for n in nodes]
            columns = _auto_columns(rows, entity.key)
            completed += 1
            yield _sse({"type": "entity_complete", "key": entity.key, "label": entity.label,
                        "count": len(rows), "columns": columns, "rows": rows,
                        "completed": completed, "total_entities": total_entities})
        except Exception as exc:
            completed += 1
            yield _sse({"type": "entity_error", "key": entity.key, "label": entity.label,
                        "error": str(exc), "completed": completed, "total_entities": total_entities})

    # Also fetch singletons
    singletons = [e for e in EXPORT_REGISTRY if e.singleton]
    if entity_filter:
        singletons = [e for e in singletons if e.key in entity_filter]
    for entity in singletons:
        if True:
            yield _sse({"type": "entity_start", "key": entity.key, "label": entity.label})
            try:
                if entity.key == "dns_security":
                    from tgcli.queries import dnssec as dns_q_mod
                    list_result = await asyncio.to_thread(client.execute, dns_q_mod.LIST_DNS_PROFILES, None)
                    profiles = list_result.get("data", {}).get("dnsFilteringProfiles", [])
                    raw = []
                    for prof in profiles:
                        detail = await asyncio.to_thread(client.execute, entity.query, {"id": prof["id"]})
                        node = detail.get("data", {}).get(entity.data_key, {})
                        if node:
                            raw.append(node)
                else:
                    result = await asyncio.to_thread(client.execute, entity.query, None)
                    raw = [result.get("data", {}).get(entity.data_key, {})]
                rows = [{k: v for k, v in r.items() if k not in {"createdAt", "updatedAt", "__typename"}} for r in raw]
                columns = [{"key": k, "label": _camel_to_title(k)} for k in rows[0]] if rows else []
                yield _sse({"type": "entity_complete", "key": entity.key, "label": entity.label,
                            "count": len(rows), "columns": columns, "rows": rows,
                            "completed": completed + 1, "total_entities": len(entities) + len(singletons)})
            except Exception as exc:
                yield _sse({"type": "entity_error", "key": entity.key, "error": str(exc)})

    yield _sse({"type": "all_complete"})


@app.get("/api/import/stream")
async def import_stream(file_id: str = Query(...), session: str = Query(...)):
    if file_id not in _uploads:
        async def err():
            yield _sse({"type": "error", "message": "Upload not found"})
        return StreamingResponse(err(), media_type="text/event-stream")
    return StreamingResponse(
        _import_gen(file_id, session), media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


# ---------------------------------------------------------------------------
# Export generator
# ---------------------------------------------------------------------------

async def _export_gen(session: str) -> AsyncGenerator[str, None]:
    client = _make_client(session)
    tenant = _get_tenant(session)
    export_data: dict[str, Any] = {}
    entity_status: dict[str, dict] = {}

    yield _sse({"type": "start", "tenant": tenant})

    for entity in EXPORT_REGISTRY:
        yield _sse({"type": "progress", "entity": entity.key, "label": entity.label, "status": "exporting"})
        try:
            if entity.paginated:
                nodes = await asyncio.to_thread(
                    _paginate, client, session, entity.query, entity.data_key)
            elif entity.singleton and entity.key == "dns_security":
                list_result = await asyncio.to_thread(client.execute, dns_q.LIST_DNS_PROFILES, None)
                profiles = list_result.get("data", {}).get("dnsFilteringProfiles", [])
                nodes = []
                for prof in profiles:
                    detail = await asyncio.to_thread(client.execute, entity.query, {"id": prof["id"]})
                    node = detail.get("data", {}).get(entity.data_key, {})
                    if node:
                        nodes.append(node)
            else:
                result = await asyncio.to_thread(client.execute, entity.query, None)
                nodes = result.get("data", {}).get(entity.data_key, {})

            if entity.key == "service_account_keys" and isinstance(nodes, list):
                flat_keys = []
                for sa in nodes:
                    sa_name = sa.get("name", "")
                    sa_id = sa.get("id", "")
                    for edge in (sa.get("keys") or {}).get("edges", []):
                        key = edge.get("node") or {}
                        key["serviceAccountName"] = sa_name
                        key["serviceAccountId"] = sa_id
                        flat_keys.append(key)
                nodes = flat_keys
            export_data[entity.key] = nodes
            count = len(nodes) if isinstance(nodes, list) else 1
            entity_status[entity.key] = {"count": count, "status": "ok"}
            yield _sse({"type": "progress", "entity": entity.key, "status": "done", "count": count})
        except Exception as exc:
            logger.exception("Export error: %s", entity.key)
            export_data[entity.key] = []
            entity_status[entity.key] = {"count": 0, "status": "error", "error": str(exc)}
            yield _sse({"type": "progress", "entity": entity.key, "status": "error", "message": str(exc)})

    manifest = {
        "version": "1.0", "tgcli_version": VERSION, "tenant": tenant,
        "hostname": _get_hostname(session),
        "exported_at": datetime.now(timezone.utc).isoformat(), "entities": entity_status,
    }
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("manifest.json", json.dumps(manifest, indent=2))
        for key, data in export_data.items():
            zf.writestr(f"{key}.json", json.dumps(data, indent=2, default=str))

    eid = uuid.uuid4().hex
    _exports[eid] = buf.getvalue()
    total = sum(s["count"] for s in entity_status.values())
    yield _sse({"type": "complete", "export_id": eid, "total_entities": total,
                "size_bytes": len(_exports[eid]), "tenant": tenant})


# ---------------------------------------------------------------------------
# Import generator
# ---------------------------------------------------------------------------

async def _import_gen(file_id: str, session: str) -> AsyncGenerator[str, None]:
    data = _uploads.get(file_id)
    if not data:
        yield _sse({"type": "error", "message": "Upload not found"})
        return

    import time as _time

    client = _make_client(session)
    tenant = _get_tenant(session)
    source_tenant = data.get("manifest", {}).get("tenant", "unknown")

    writes_per_min = _request_config.get(session, {}).get("writes_per_min", 20)
    write_min_interval = 60.0 / writes_per_min if writes_per_min > 0 else 3.0
    _last_write = [0.0]

    async def _pace_write():
        now = _time.time()
        if _last_write[0] > 0 and (now - _last_write[0]) < write_min_interval:
            await asyncio.sleep(write_min_interval - (now - _last_write[0]))
        _last_write[0] = _time.time()

    async def _exec(query, variables):
        await _pace_write()
        return await asyncio.to_thread(client.execute, query, variables)

    def _source_by_id(entity_list: list[dict]) -> dict[str, dict]:
        return {e.get("id", ""): e for e in entity_list if e.get("id")}

    id_map: dict[str, dict[str, str]] = {
        "networks": {}, "connectors": {}, "groups": {},
        "resources": {}, "accounts": {}, "users": {}, "policies": {},
        "webhooks": {}, "gateways": {}, "dns_security": {},
    }
    summary: dict[str, dict[str, int]] = {}
    delete_queue: list[tuple[str, str, str, str]] = []

    yield _sse({"type": "start", "tenant": tenant, "source": source_tenant})

    # ── Phase 0: Policy mapping ───────────────────────────────────────
    yield _sse({"type": "phase", "phase": "policies", "label": "Mapping Security Policies", "status": "started"})
    default_policy_id = None
    try:
        target_pols = await asyncio.to_thread(
            _paginate, client, session, pol_q.LIST_POLICIES, "securityPolicies")
        pol_by_name = {p["name"]: p["id"] for p in target_pols}
        default_policy_id = target_pols[0]["id"] if target_pols else None
        for sp in data.get("security_policies", []):
            if sp["name"] in pol_by_name:
                id_map["policies"][sp["id"]] = pol_by_name[sp["name"]]
        yield _sse({"type": "phase", "phase": "policies", "status": "done",
                     "mapped": len(id_map["policies"]), "total": len(data.get("security_policies", []))})
    except Exception as exc:
        yield _sse({"type": "phase", "phase": "policies", "status": "error", "op": "create", "message": str(exc)})

    def _pol(old_id):
        if old_id and old_id in id_map["policies"]:
            return id_map["policies"][old_id]
        return default_policy_id

    # ── Phase 1: Remote Networks ──────────────────────────────────────
    networks = data.get("networks", [])
    yield _sse({"type": "phase", "phase": "networks", "label": "Remote Networks", "status": "started", "total": len(networks)})
    cr = up = sk = er = 0
    try:
        existing = {n["name"]: n["id"] for n in await asyncio.to_thread(
            _paginate, client, session, net_q.LIST_NETWORKS, "remoteNetworks")}
    except Exception:
        existing = {}

    act_skip, act_new, act_update, act_delete, act_map = _phase_actions(data, "networks")
    src_by_id = _source_by_id(networks)
    for sid in act_delete:
        delete_queue.append(("networks", sid, act_map.get(sid, sid), ""))
    for sid in act_update:
        tid = act_map.get(sid)
        src = src_by_id.get(sid)
        if tid and src:
            try:
                res = await _exec(net_q.UPDATE_NETWORK, {
                    "rnID": tid, "name": src["name"],
                    "location": src.get("location", "OTHER"),
                    "isActive": src.get("isActive", True)})
                if res["data"]["remoteNetworkUpdate"].get("ok"):
                    id_map["networks"][sid] = tid
                    up += 1
                    yield _sse({"type": "item", "phase": "networks", "name": src["name"], "status": "updated", "op": "update"})
                else:
                    er += 1
                    yield _sse({"type": "item", "phase": "networks", "name": src["name"], "status": "error", "op": "create", "message": res["data"]["remoteNetworkUpdate"].get("error", "")})
            except Exception as exc:
                er += 1
                yield _sse({"type": "item", "phase": "networks", "name": src["name"], "status": "error", "op": "create", "message": str(exc)})
    for i, net in enumerate(networks):
        name = net["name"]
        sid = net.get("id", "")
        if sid in act_skip or sid in act_update:
            tid = act_map.get(sid) or existing.get(name)
            if tid:
                id_map["networks"][sid] = tid
            if sid not in act_update:
                sk += 1
                yield _sse({"type": "item", "phase": "networks", "name": name, "index": i+1, "total": len(networks), "status": "skipped", "op": "skip", "reason": "Diff review"})
            continue
        if sid in act_new:
            name = "CLI_" + name
        elif name in existing:
            id_map["networks"][sid] = existing[name]
            sk += 1
            yield _sse({"type": "item", "phase": "networks", "name": name, "index": i+1, "total": len(networks), "status": "skipped", "op": "skip", "reason": "Already exists"})
            continue
        try:
            res = await _exec(net_q.CREATE_NETWORK,
                {"name": name, "location": net.get("location", "OTHER"), "isactive": True})
            nid = res["data"]["remoteNetworkCreate"]["entity"]["id"]
            id_map["networks"][sid] = nid
            existing[name] = nid
            cr += 1
            yield _sse({"type": "item", "phase": "networks", "name": name, "index": i+1, "total": len(networks), "status": "created", "op": "create"})
        except Exception as exc:
            er += 1
            yield _sse({"type": "item", "phase": "networks", "name": name, "index": i+1, "total": len(networks), "status": "error", "op": "create", "message": str(exc)})
    summary["networks"] = {"created": cr, "updated": up, "skipped": sk, "errors": er}
    yield _sse({"type": "phase", "phase": "networks", "status": "done", **summary["networks"]})

    # ── Phase 2: Connectors ───────────────────────────────────────────
    connectors = data.get("connectors", [])
    yield _sse({"type": "phase", "phase": "connectors", "label": "Connectors", "status": "started", "total": len(connectors)})
    cr = up = sk = er = 0
    act_skip, act_new, act_update, act_delete, act_map = _phase_actions(data, "connectors")
    src_by_id = _source_by_id(connectors)
    for sid in act_delete:
        delete_queue.append(("connectors", sid, act_map.get(sid, sid), ""))
    for sid in act_update:
        tid = act_map.get(sid)
        src = src_by_id.get(sid)
        if tid and src:
            try:
                res = await _exec(conn_q.UPDATE_CONNECTOR, {
                    "id": tid, "name": src["name"],
                    "hasStatusNotificationsEnabled": src.get("hasStatusNotificationsEnabled", False)})
                if res["data"]["connectorUpdate"].get("ok"):
                    id_map["connectors"][sid] = tid
                    up += 1
                    yield _sse({"type": "item", "phase": "connectors", "name": src["name"], "status": "updated", "op": "update"})
                else:
                    er += 1
                    logger.error("Connector update failed: %s — %s", src["name"], res["data"]["connectorUpdate"].get("error", ""))
                    yield _sse({"type": "item", "phase": "connectors", "name": src["name"], "status": "error", "op": "update", "message": res["data"]["connectorUpdate"].get("error", "Unknown error")})
            except Exception as exc:
                er += 1
                yield _sse({"type": "item", "phase": "connectors", "name": src["name"], "status": "error", "op": "update", "message": str(exc)})
    for i, conn in enumerate(connectors):
        name = conn["name"]
        sid = conn.get("id", "")
        if sid in act_skip or sid in act_update:
            tid = act_map.get(sid)
            if tid:
                id_map["connectors"][sid] = tid
            if sid not in act_update:
                sk += 1
                yield _sse({"type": "item", "phase": "connectors", "name": name, "index": i+1, "total": len(connectors), "status": "skipped", "op": "skip", "reason": "Diff review"})
            continue
        if sid in act_new:
            name = "CLI_" + name
        old_nid = (conn.get("remoteNetwork") or {}).get("id")
        new_nid = id_map["networks"].get(old_nid) if old_nid else None
        if not new_nid:
            sk += 1
            yield _sse({"type": "item", "phase": "connectors", "name": name, "index": i+1, "total": len(connectors), "status": "skipped", "op": "skip", "reason": "Network not mapped"})
            continue
        try:
            res = await _exec(conn_q.CREATE_CONNECTOR,
                {"connName": name, "remoteNetworkID": new_nid,
                 "statNotifications": conn.get("hasStatusNotificationsEnabled", False)})
            nid = res["data"]["connectorCreate"]["entity"]["id"]
            id_map["connectors"][sid] = nid
            cr += 1
            yield _sse({"type": "item", "phase": "connectors", "name": name, "index": i+1, "total": len(connectors), "status": "created", "op": "create"})
        except Exception as exc:
            er += 1
            yield _sse({"type": "item", "phase": "connectors", "name": name, "index": i+1, "total": len(connectors), "status": "error", "op": "create", "message": str(exc)})
    summary["connectors"] = {"created": cr, "updated": up, "skipped": sk, "errors": er}
    yield _sse({"type": "phase", "phase": "connectors", "status": "done", **summary["connectors"]})

    # ── Phase 3: Groups ───────────────────────────────────────────────
    groups = data.get("groups", [])
    yield _sse({"type": "phase", "phase": "groups", "label": "Groups", "status": "started", "total": len(groups)})
    cr = up = sk = er = 0
    try:
        existing_grps = {g["name"]: g["id"] for g in await asyncio.to_thread(
            _paginate, client, session, grp_q.LIST_GROUPS, "groups")}
    except Exception:
        existing_grps = {}

    for grp in groups:
        if grp.get("type") in ("SYSTEM", "SYNCED") and grp["name"] in existing_grps:
            id_map["groups"][grp["id"]] = existing_grps[grp["name"]]

    act_skip, act_new, act_update, act_delete, act_map = _phase_actions(data, "groups")
    src_by_id = _source_by_id(groups)
    for sid in act_delete:
        delete_queue.append(("groups", sid, act_map.get(sid, sid), ""))
    for sid in act_update:
        tid = act_map.get(sid)
        src = src_by_id.get(sid)
        if tid and src:
            try:
                vars_upd: dict[str, Any] = {"groupID": tid, "name": src["name"],
                    "isActive": src.get("isActive", True)}
                sp_id = _pol((src.get("securityPolicy") or {}).get("id"))
                if sp_id:
                    vars_upd["securityPolicyId"] = sp_id
                res = await _exec(grp_q.UPDATE_GROUP, vars_upd)
                if res["data"]["groupUpdate"].get("ok"):
                    id_map["groups"][sid] = tid
                    existing_grps[src["name"]] = tid
                    up += 1
                    yield _sse({"type": "item", "phase": "groups", "name": src["name"], "status": "updated", "op": "update"})
                else:
                    er += 1
                    logger.error("Group update failed: %s — %s", src["name"], res["data"]["groupUpdate"].get("error", ""))
                    yield _sse({"type": "item", "phase": "groups", "name": src["name"], "status": "error", "op": "update", "message": res["data"]["groupUpdate"].get("error", "Unknown error")})
            except Exception as exc:
                er += 1
                yield _sse({"type": "item", "phase": "groups", "name": src["name"], "status": "error", "op": "update", "message": str(exc)})
    for i, grp in enumerate(groups):
        name, gtype = grp["name"], grp.get("type", "MANUAL")
        sid = grp.get("id", "")
        if gtype in ("SYSTEM", "SYNCED"):
            continue
        if sid in act_skip or sid in act_update:
            tid = act_map.get(sid) or existing_grps.get(name)
            if tid:
                id_map["groups"][sid] = tid
            if sid not in act_update:
                sk += 1
                yield _sse({"type": "item", "phase": "groups", "name": name, "index": i+1, "total": len(groups), "status": "skipped", "op": "skip", "reason": "Diff review"})
            continue
        if sid in act_new:
            name = "CLI_" + name
        elif name in existing_grps:
            id_map["groups"][sid] = existing_grps[name]
            sk += 1
            yield _sse({"type": "item", "phase": "groups", "name": name, "index": i+1, "total": len(groups), "status": "skipped", "op": "skip", "reason": "Already exists"})
            continue
        try:
            res = await _exec(grp_q.CREATE_GROUP, {"groupName": name})
            cr_result = res["data"]["groupCreate"]
            if cr_result.get("ok"):
                nid = cr_result["entity"]["id"]
                id_map["groups"][grp["id"]] = nid
                existing_grps[name] = nid
                cr += 1
                yield _sse({"type": "item", "phase": "groups", "name": name, "index": i+1, "total": len(groups), "status": "created", "op": "create"})
            else:
                er += 1
                yield _sse({"type": "item", "phase": "groups", "name": name, "index": i+1, "total": len(groups), "status": "error", "op": "create", "message": cr_result.get("error", "")})
        except Exception as exc:
            er += 1
            yield _sse({"type": "item", "phase": "groups", "name": name, "index": i+1, "total": len(groups), "status": "error", "op": "create", "message": str(exc)})
    summary["groups"] = {"created": cr, "updated": up, "skipped": sk, "errors": er}
    yield _sse({"type": "phase", "phase": "groups", "status": "done", **summary["groups"]})

    # ── Phase 4: Resources ────────────────────────────────────────────
    resources = data.get("resources", [])
    yield _sse({"type": "phase", "phase": "resources", "label": "Resources", "status": "started", "total": len(resources)})
    cr = up = sk = er = 0
    exported_group_ids = {g["id"] for g in groups}

    def _map_access_ids(r: dict) -> list[str]:
        gids = []
        for edge in (r.get("access") or {}).get("edges", []):
            oid = (edge.get("node") or {}).get("id")
            if oid:
                mapped = id_map["groups"].get(oid) or id_map["accounts"].get(oid)
                if mapped:
                    gids.append(mapped)
        return gids

    act_skip, act_new, act_update, act_delete, act_map = _phase_actions(data, "resources")
    src_by_id = _source_by_id(resources)
    for sid in act_delete:
        delete_queue.append(("resources", sid, act_map.get(sid, sid), ""))
    if not default_policy_id:
        yield _sse({"type": "phase", "phase": "resources", "status": "error", "op": "create", "message": "No security policies in target tenant"})
    else:
        for sid in act_update:
            tid = act_map.get(sid)
            src = src_by_id.get(sid)
            if tid and src:
                try:
                    pid = _pol((src.get("securityPolicy") or {}).get("id"))
                    protocols = src.get("protocols") or {"allowIcmp": True, "tcp": {"policy": "ALLOW_ALL", "ports": []}, "udp": {"policy": "ALLOW_ALL", "ports": []}}
                    upd_vars: dict[str, Any] = {
                        "itemid": tid, "name": src["name"],
                        "address": (src.get("address") or {}).get("value", src["name"]),
                        "isVisible": src.get("isVisible", True),
                        "protocols": protocols, "securityPolicyId": pid,
                        "isActive": src.get("isActive", True),
                    }
                    if src.get("alias"):
                        upd_vars["alias"] = src["alias"]
                    if src.get("routingMode"):
                        upd_vars["routingMode"] = src["routingMode"]
                    if src.get("tags"):
                        upd_vars["tags"] = src["tags"]
                    if src.get("isBrowserShortcutEnabled") is not None:
                        upd_vars["isBrowserShortcutEnabled"] = src["isBrowserShortcutEnabled"]
                    res = await _exec(res_q.UPDATE_RESOURCE, upd_vars)
                    if res["data"]["resourceUpdate"].get("ok"):
                        id_map["resources"][sid] = tid
                        gids = _map_access_ids(src)
                        if gids:
                            access = [{"principalId": g} for g in gids]
                            await _exec(res_q.RESOURCE_ACCESS_SET, {"itemid": tid, "accessids": access})
                        up += 1
                        yield _sse({"type": "item", "phase": "resources", "name": src["name"], "status": "updated", "op": "update"})
                    else:
                        er += 1
                        yield _sse({"type": "item", "phase": "resources", "name": src["name"], "status": "error", "op": "create", "message": res["data"]["resourceUpdate"].get("error", "")})
                except Exception as exc:
                    er += 1
                    yield _sse({"type": "item", "phase": "resources", "name": src["name"], "status": "error", "op": "create", "message": str(exc)})

        for i, r in enumerate(resources):
            name = r["name"]
            sid = r.get("id", "")
            if sid in act_skip or sid in act_update:
                tid = act_map.get(sid)
                if tid:
                    id_map["resources"][sid] = tid
                if sid not in act_update:
                    sk += 1
                    yield _sse({"type": "item", "phase": "resources", "name": name, "index": i+1, "total": len(resources), "status": "skipped", "op": "skip", "reason": "Diff review"})
                continue
            if sid in act_new:
                name = "CLI_" + name
            new_nid = id_map["networks"].get((r.get("remoteNetwork") or {}).get("id"))
            if not new_nid:
                er += 1
                yield _sse({"type": "item", "phase": "resources", "name": name, "index": i+1, "total": len(resources), "status": "error", "op": "create", "message": "Network not mapped"})
                continue

            gids = _map_access_ids(r)
            pid = _pol((r.get("securityPolicy") or {}).get("id"))
            protocols = r.get("protocols") or {"allowIcmp": True, "tcp": {"policy": "ALLOW_ALL", "ports": []}, "udp": {"policy": "ALLOW_ALL", "ports": []}}

            variables: dict[str, Any] = {
                "name": name, "address": (r.get("address") or {}).get("value", name),
                "remoteNetworkId": new_nid, "groupIds": gids or None,
                "protocols": protocols, "securityPolicyId": pid,
                "isVisible": r.get("isVisible", True),
            }
            if r.get("alias"):
                variables["alias"] = r["alias"]
            if r.get("routingMode"):
                variables["routingMode"] = r["routingMode"]
            if r.get("tags"):
                variables["tags"] = r["tags"]

            try:
                res = await _exec(res_q.CREATE_RESOURCE, variables)
                cr_result = res["data"]["resourceCreate"]
                if cr_result.get("ok"):
                    id_map["resources"][r["id"]] = cr_result["entity"]["id"]
                    cr += 1
                    yield _sse({"type": "item", "phase": "resources", "name": name, "index": i+1, "total": len(resources), "status": "created", "op": "create"})
                else:
                    er += 1
                    yield _sse({"type": "item", "phase": "resources", "name": name, "index": i+1, "total": len(resources), "status": "error", "op": "create", "message": cr_result.get("error", "")})
            except Exception as exc:
                er += 1
                yield _sse({"type": "item", "phase": "resources", "name": name, "index": i+1, "total": len(resources), "status": "error", "op": "create", "message": str(exc)})

    summary["resources"] = {"created": cr, "updated": up, "skipped": sk, "errors": er}
    yield _sse({"type": "phase", "phase": "resources", "status": "done", **summary["resources"]})

    # ── Phase 5: Service Accounts ─────────────────────────────────────
    accounts = data.get("accounts", [])
    yield _sse({"type": "phase", "phase": "accounts", "label": "Service Accounts", "status": "started", "total": len(accounts)})
    cr = up = sk = er = 0
    act_skip, act_new, act_update, act_delete, act_map = _phase_actions(data, "accounts")
    src_by_id = _source_by_id(accounts)
    for sid in act_delete:
        delete_queue.append(("accounts", sid, act_map.get(sid, sid), ""))
    for sid in act_update:
        tid = act_map.get(sid)
        src = src_by_id.get(sid)
        if tid and src:
            rids = [id_map["resources"][e["node"]["id"]]
                    for e in (src.get("resources") or {}).get("edges", [])
                    if e["node"]["id"] in id_map["resources"]]
            try:
                res = await _exec(acc_q.UPDATE_ACCOUNT, {"id": tid, "name": src["name"], "resourceIds": rids})
                if res["data"]["serviceAccountUpdate"].get("ok"):
                    id_map["accounts"][sid] = tid
                    up += 1
                    yield _sse({"type": "item", "phase": "accounts", "name": src["name"], "status": "updated", "op": "update"})
                else:
                    er += 1
                    logger.error("Account update failed: %s — %s", src["name"], res["data"]["serviceAccountUpdate"].get("error", ""))
                    yield _sse({"type": "item", "phase": "accounts", "name": src["name"], "status": "error", "op": "update", "message": res["data"]["serviceAccountUpdate"].get("error", "Unknown error")})
            except Exception as exc:
                er += 1
                yield _sse({"type": "item", "phase": "accounts", "name": src["name"], "status": "error", "op": "update", "message": str(exc)})
    for i, acct in enumerate(accounts):
        name = acct["name"]
        sid = acct.get("id", "")
        if sid in act_skip or sid in act_update:
            tid = act_map.get(sid)
            if tid:
                id_map["accounts"][sid] = tid
            if sid not in act_update:
                sk += 1
                yield _sse({"type": "item", "phase": "accounts", "name": name, "index": i+1, "total": len(accounts), "status": "skipped", "op": "skip", "reason": "Diff review"})
            continue
        if sid in act_new:
            name = "CLI_" + name
        rids = [id_map["resources"][e["node"]["id"]]
                for e in (acct.get("resources") or {}).get("edges", [])
                if e["node"]["id"] in id_map["resources"]]
        try:
            res = await _exec(acc_q.CREATE_ACCOUNT, {"name": name, "resourceIds": rids})
            cr_result = res["data"]["serviceAccountCreate"]
            if cr_result.get("ok"):
                id_map["accounts"][acct["id"]] = cr_result["entity"]["id"]
                cr += 1
                yield _sse({"type": "item", "phase": "accounts", "name": name, "index": i+1, "total": len(accounts), "status": "created", "op": "create"})
            else:
                er += 1
                yield _sse({"type": "item", "phase": "accounts", "name": name, "index": i+1, "total": len(accounts), "status": "error", "op": "create", "message": cr_result.get("error", "")})
        except Exception as exc:
            er += 1
            yield _sse({"type": "item", "phase": "accounts", "name": name, "index": i+1, "total": len(accounts), "status": "error", "op": "create", "message": str(exc)})
    summary["accounts"] = {"created": cr, "updated": up, "skipped": sk, "errors": er}
    yield _sse({"type": "phase", "phase": "accounts", "status": "done", **summary["accounts"]})

    # ── Phase 6: Users ────────────────────────────────────────────────
    users = data.get("users", [])
    yield _sse({"type": "phase", "phase": "users", "label": "Users", "status": "started", "total": len(users)})
    cr = up = sk = er = 0
    try:
        existing_users = {u["email"]: u["id"] for u in await asyncio.to_thread(
            _paginate, client, session, usr_q.LIST_USERS, "users")}
    except Exception:
        existing_users = {}

    act_skip, _, act_update, act_delete, act_map = _phase_actions(data, "users")
    src_by_id = _source_by_id(users)
    for sid in act_delete:
        delete_queue.append(("users", sid, act_map.get(sid, sid), ""))
    for sid in act_update:
        tid = act_map.get(sid)
        src = src_by_id.get(sid)
        if tid and src:
            display = f"{src.get('firstName', '')} {src.get('lastName', '')}".strip() or src.get("email", "")
            try:
                await _exec(usr_q.UPDATE_USER_NAME, {
                    "userID": tid, "firstName": src.get("firstName", ""), "lastName": src.get("lastName", "")})
                if src.get("role"):
                    await _exec(usr_q.UPDATE_USER_ROLE, {"itemid": tid, "userRole": src["role"]})
                id_map["users"][sid] = tid
                up += 1
                yield _sse({"type": "item", "phase": "users", "name": display, "status": "updated", "op": "update"})
            except Exception as exc:
                er += 1
                yield _sse({"type": "item", "phase": "users", "name": display, "status": "error", "op": "create", "message": str(exc)})
    for i, user in enumerate(users):
        email = user.get("email", "")
        display = f"{user.get('firstName', '')} {user.get('lastName', '')}".strip() or email
        sid = user.get("id", "")
        if sid in act_skip or sid in act_update:
            tid = act_map.get(sid) or existing_users.get(email)
            if tid:
                id_map["users"][sid] = tid
            if sid not in act_update:
                sk += 1
                yield _sse({"type": "item", "phase": "users", "name": display, "index": i+1, "total": len(users), "status": "skipped", "op": "skip", "reason": "Diff review"})
            continue
        if user.get("state") == "DISABLED":
            sk += 1
            yield _sse({"type": "item", "phase": "users", "name": display, "index": i+1, "total": len(users), "status": "skipped", "op": "skip", "reason": "Disabled"})
            continue
        if email in existing_users:
            id_map["users"][user["id"]] = existing_users[email]
            sk += 1
            yield _sse({"type": "item", "phase": "users", "name": display, "index": i+1, "total": len(users), "status": "skipped", "op": "skip", "reason": "Already exists"})
            continue
        try:
            res = await _exec(usr_q.CREATE_USER, {
                "email": email, "firstname": user.get("firstName", ""),
                "lastname": user.get("lastName", ""),
                "userRole": user.get("role", "MEMBER"), "shouldsendinvite": False,
            })
            cr_result = res["data"]["userCreate"]
            if cr_result.get("ok"):
                id_map["users"][user["id"]] = cr_result["entity"]["id"]
                cr += 1
                yield _sse({"type": "item", "phase": "users", "name": display, "index": i+1, "total": len(users), "status": "created", "op": "create"})
            else:
                er += 1
                yield _sse({"type": "item", "phase": "users", "name": display, "index": i+1, "total": len(users), "status": "error", "op": "create", "message": cr_result.get("error", "")})
        except Exception as exc:
            er += 1
            yield _sse({"type": "item", "phase": "users", "name": display, "index": i+1, "total": len(users), "status": "error", "op": "create", "message": str(exc)})
    summary["users"] = {"created": cr, "updated": up, "skipped": sk, "errors": er}
    yield _sse({"type": "phase", "phase": "users", "status": "done", **summary["users"]})

    # ── Phase 7: Group memberships ────────────────────────────────────
    yield _sse({"type": "phase", "phase": "memberships", "label": "Group Memberships", "status": "started"})
    binds = bind_err = 0
    for grp in groups:
        new_gid = id_map["groups"].get(grp["id"])
        if not new_gid or grp.get("type") in ("SYSTEM", "SYNCED"):
            continue
        uids = [id_map["users"][e["node"]["id"]]
                for e in (grp.get("users") or {}).get("edges", [])
                if e["node"]["id"] in id_map["users"]]
        if not uids:
            continue
        for start in range(0, len(uids), 200):
            batch = uids[start:start + 200]
            try:
                await _exec(grp_q.ADD_USERS_TO_GROUP, {"groupID": new_gid, "userIDS": batch})
                binds += len(batch)
            except Exception as exc:
                bind_err += len(batch)
                yield _sse({"type": "item", "phase": "memberships", "name": grp["name"], "status": "error", "op": "create", "message": str(exc)})
    summary["memberships"] = {"created": binds, "errors": bind_err}
    yield _sse({"type": "phase", "phase": "memberships", "status": "done", **summary["memberships"]})

    # ── Phase 8: Webhooks ─────────────────────────────────────────────
    webhooks = data.get("webhooks", [])
    if webhooks:
        yield _sse({"type": "phase", "phase": "webhooks", "label": "Webhooks", "status": "started", "total": len(webhooks)})
        cr = up = sk = er = 0
        try:
            existing_wh = {w["name"]: w for w in await asyncio.to_thread(
                _paginate, client, session, wh_q.LIST_WEBHOOKS, "webhooks")}
        except Exception:
            existing_wh = {}
        act_skip, act_new, act_update, act_delete, act_map = _phase_actions(data, "webhooks")
        src_by_id = _source_by_id(webhooks)
        for sid in act_delete:
            delete_queue.append(("webhooks", sid, act_map.get(sid, sid), ""))
        for sid in act_update:
            tid = act_map.get(sid)
            src = src_by_id.get(sid)
            if tid and src:
                try:
                    res = await _exec(wh_q.UPDATE_WEBHOOK, {"id": tid, "name": src["name"], "url": src.get("url", "")})
                    if res["data"]["webhookUpdate"].get("ok"):
                        id_map["webhooks"][sid] = tid
                        up += 1
                        yield _sse({"type": "item", "phase": "webhooks", "name": src["name"], "status": "updated", "op": "update"})
                    else:
                        er += 1
                        logger.error("Webhook update failed: %s — %s", src["name"], res["data"]["webhookUpdate"].get("error", ""))
                        yield _sse({"type": "item", "phase": "webhooks", "name": src["name"], "status": "error", "op": "update", "message": res["data"]["webhookUpdate"].get("error", "Unknown error")})
                except Exception as exc:
                    er += 1
                    yield _sse({"type": "item", "phase": "webhooks", "name": src["name"], "status": "error", "op": "create", "message": str(exc)})
        for i, wh in enumerate(webhooks):
            name = wh["name"]
            sid = wh.get("id", "")
            if sid in act_skip or sid in act_update:
                tid = act_map.get(sid) or (existing_wh.get(name) or {}).get("id")
                if tid:
                    id_map["webhooks"][sid] = tid
                if sid not in act_update:
                    sk += 1
                continue
            if sid in act_new:
                name = "CLI_" + name
            elif name in existing_wh:
                id_map["webhooks"][sid] = existing_wh[name]["id"]
                sk += 1
                continue
            try:
                res = await _exec(wh_q.CREATE_WEBHOOK, {"name": name, "url": wh.get("url", "")})
                nid = res["data"]["webhookCreate"]["entity"]["id"]
                id_map["webhooks"][sid] = nid
                cr += 1
                yield _sse({"type": "item", "phase": "webhooks", "name": name, "index": i+1, "total": len(webhooks), "status": "created", "op": "create"})
            except Exception as exc:
                er += 1
                yield _sse({"type": "item", "phase": "webhooks", "name": name, "index": i+1, "total": len(webhooks), "status": "error", "op": "create", "message": str(exc)})
        summary["webhooks"] = {"created": cr, "updated": up, "skipped": sk, "errors": er}
        yield _sse({"type": "phase", "phase": "webhooks", "status": "done", **summary["webhooks"]})

    # ── Phase 9: DNS Security Profiles ────────────────────────────────
    dns_profiles = data.get("dns_security", [])
    if dns_profiles and isinstance(dns_profiles, list):
        yield _sse({"type": "phase", "phase": "dns_security", "label": "DNS Security", "status": "started", "total": len(dns_profiles)})
        cr = up = sk = er = 0
        try:
            list_result = await asyncio.to_thread(client.execute, dns_q.LIST_DNS_PROFILES, None)
            target_dns = {p["name"]: p["id"] for p in list_result.get("data", {}).get("dnsFilteringProfiles", [])}
        except Exception:
            target_dns = {}
        act_skip, act_new, act_update, act_delete, act_map = _phase_actions(data, "dns_security")
        src_by_id = _source_by_id(dns_profiles)
        for sid in act_delete:
            delete_queue.append(("dns_security", sid, act_map.get(sid, sid), ""))
        for sid in act_update:
            tid = act_map.get(sid)
            src = src_by_id.get(sid)
            if tid and src:
                try:
                    upd: dict[str, Any] = {"id": tid}
                    for field in ("name", "priority", "fallbackMethod", "allowedDomains", "deniedDomains",
                                  "contentCategoryConfig", "securityCategoryConfig", "privacyCategoryConfig"):
                        if field in src:
                            upd[field] = src[field]
                    grp_edges = (src.get("groups") or {}).get("edges", [])
                    if grp_edges:
                        upd["groups"] = [id_map["groups"].get(e["node"]["id"], e["node"]["id"]) for e in grp_edges]
                    res = await _exec(dns_q.UPDATE_DNS_PROFILE_FULL, upd)
                    if res["data"]["dnsFilteringProfileUpdate"].get("ok"):
                        id_map["dns_security"][sid] = tid
                        up += 1
                        yield _sse({"type": "item", "phase": "dns_security", "name": src.get("name", ""), "status": "updated", "op": "update"})
                    else:
                        er += 1
                        logger.error("DNS profile update failed: %s — %s", src.get("name", ""), res["data"]["dnsFilteringProfileUpdate"].get("error", ""))
                        yield _sse({"type": "item", "phase": "dns_security", "name": src.get("name", ""), "status": "error", "op": "update", "message": res["data"]["dnsFilteringProfileUpdate"].get("error", "Unknown error")})
                except Exception as exc:
                    er += 1
                    yield _sse({"type": "item", "phase": "dns_security", "name": src.get("name", ""), "status": "error", "op": "create", "message": str(exc)})
        for i, dp in enumerate(dns_profiles):
            name = dp.get("name", "")
            sid = dp.get("id", "")
            if sid in act_skip or sid in act_update:
                tid = act_map.get(sid) or target_dns.get(name)
                if tid:
                    id_map["dns_security"][sid] = tid
                if sid not in act_update:
                    sk += 1
                continue
            if name in target_dns:
                id_map["dns_security"][sid] = target_dns[name]
                sk += 1
                continue
            try:
                res = await _exec(dns_q.CREATE_DNS_PROFILE, {"name": name})
                if res["data"]["dnsFilteringProfileCreate"].get("ok"):
                    nid = res["data"]["dnsFilteringProfileCreate"]["entity"]["id"]
                    id_map["dns_security"][sid] = nid
                    upd: dict[str, Any] = {"id": nid}
                    for field in ("priority", "fallbackMethod", "allowedDomains", "deniedDomains",
                                  "contentCategoryConfig", "securityCategoryConfig", "privacyCategoryConfig"):
                        if field in dp:
                            upd[field] = dp[field]
                    grp_edges = (dp.get("groups") or {}).get("edges", [])
                    if grp_edges:
                        upd["groups"] = [id_map["groups"].get(e["node"]["id"], e["node"]["id"]) for e in grp_edges]
                    if len(upd) > 1:
                        await _exec(dns_q.UPDATE_DNS_PROFILE_FULL, upd)
                    cr += 1
                    yield _sse({"type": "item", "phase": "dns_security", "name": name, "index": i+1, "total": len(dns_profiles), "status": "created", "op": "create"})
                else:
                    er += 1
                    logger.error("DNS profile create failed: %s — %s", name, res["data"]["dnsFilteringProfileCreate"].get("error", ""))
                    yield _sse({"type": "item", "phase": "dns_security", "name": name, "index": i+1, "total": len(dns_profiles), "status": "error", "op": "create", "message": res["data"]["dnsFilteringProfileCreate"].get("error", "Unknown error")})
            except Exception as exc:
                er += 1
                yield _sse({"type": "item", "phase": "dns_security", "name": name, "index": i+1, "total": len(dns_profiles), "status": "error", "op": "create", "message": str(exc)})
        summary["dns_security"] = {"created": cr, "updated": up, "skipped": sk, "errors": er}
        yield _sse({"type": "phase", "phase": "dns_security", "status": "done", **summary["dns_security"]})

    # ── Phase 10: Gateways ────────────────────────────────────────────
    gateways = data.get("gateways", [])
    if gateways:
        yield _sse({"type": "phase", "phase": "gateways", "label": "Gateways", "status": "started", "total": len(gateways)})
        cr = up = sk = er = 0
        try:
            existing_gw = {g["address"]: g for g in await asyncio.to_thread(
                _paginate, client, session, gw_q.LIST_GATEWAYS, "gateways")}
        except Exception:
            existing_gw = {}
        try:
            target_cas = await asyncio.to_thread(
                _paginate, client, session, cas_q.LIST_CAS, "certificateAuthorities")
            ca_by_name = {c.get("name"): c.get("id") for c in target_cas if c.get("name")}
        except Exception:
            ca_by_name = {}
        source_cas = data.get("cas", [])
        source_ca_name = {c.get("id"): c.get("name") for c in source_cas}

        def _map_ca(ca_ref):
            if not ca_ref or not ca_ref.get("id"):
                return None
            ca_name = ca_ref.get("name") or source_ca_name.get(ca_ref["id"])
            return ca_by_name.get(ca_name) if ca_name else None

        act_skip, act_new, act_update, act_delete, act_map = _phase_actions(data, "gateways")
        src_by_id = _source_by_id(gateways)
        for sid in act_delete:
            delete_queue.append(("gateways", sid, act_map.get(sid, sid), ""))
        for sid in act_update:
            tid = act_map.get(sid)
            src = src_by_id.get(sid)
            if tid and src:
                try:
                    new_nid = id_map["networks"].get((src.get("remoteNetwork") or {}).get("id"))
                    upd_vars: dict[str, Any] = {"id": tid, "address": src.get("address", "")}
                    if new_nid:
                        upd_vars["remoteNetworkId"] = new_nid
                    ssh_ca = _map_ca(src.get("sshCA"))
                    if ssh_ca:
                        upd_vars["sshCAId"] = ssh_ca
                    x509_ca = _map_ca(src.get("x509CA"))
                    if x509_ca:
                        upd_vars["x509CAId"] = x509_ca
                    res = await _exec(gw_q.UPDATE_GATEWAY, upd_vars)
                    if res["data"]["gatewayUpdate"].get("ok"):
                        id_map["gateways"][sid] = tid
                        up += 1
                        yield _sse({"type": "item", "phase": "gateways", "name": src.get("address", ""), "status": "updated", "op": "update"})
                    else:
                        er += 1
                        logger.error("Gateway update failed: %s — %s", src.get("address", ""), res["data"]["gatewayUpdate"].get("error", ""))
                        yield _sse({"type": "item", "phase": "gateways", "name": src.get("address", ""), "status": "error", "op": "update", "message": res["data"]["gatewayUpdate"].get("error", "Unknown error")})
                except Exception as exc:
                    er += 1
                    yield _sse({"type": "item", "phase": "gateways", "name": src.get("address", ""), "status": "error", "op": "create", "message": str(exc)})
        for i, gw in enumerate(gateways):
            address = gw.get("address", "")
            sid = gw.get("id", "")
            if sid in act_skip or sid in act_update:
                tid = act_map.get(sid) or (existing_gw.get(address) or {}).get("id")
                if tid:
                    id_map["gateways"][sid] = tid
                if sid not in act_update:
                    sk += 1
                continue
            new_nid = id_map["networks"].get((gw.get("remoteNetwork") or {}).get("id"))
            if not new_nid:
                sk += 1
                yield _sse({"type": "item", "phase": "gateways", "name": address, "index": i+1, "total": len(gateways), "status": "skipped", "op": "skip", "reason": "Network not mapped"})
                continue
            if address in existing_gw:
                id_map["gateways"][sid] = existing_gw[address]["id"]
                sk += 1
                continue
            try:
                x509_ca = _map_ca(gw.get("x509CA"))
                if not x509_ca:
                    sk += 1
                    yield _sse({"type": "item", "phase": "gateways", "name": address, "index": i+1, "total": len(gateways), "status": "skipped", "op": "skip", "reason": "x509 CA not mapped"})
                    continue
                gw_vars: dict[str, Any] = {"address": address, "remoteNetworkId": new_nid, "x509CAId": x509_ca}
                ssh_ca = _map_ca(gw.get("sshCA"))
                if ssh_ca:
                    gw_vars["sshCAId"] = ssh_ca
                res = await _exec(gw_q.CREATE_GATEWAY, gw_vars)
                if res["data"]["gatewayCreate"].get("ok"):
                    nid = res["data"]["gatewayCreate"]["entity"]["id"]
                    id_map["gateways"][sid] = nid
                    cr += 1
                    yield _sse({"type": "item", "phase": "gateways", "name": address, "index": i+1, "total": len(gateways), "status": "created", "op": "create"})
                else:
                    er += 1
                    logger.error("Gateway create failed: %s — %s", address, res["data"]["gatewayCreate"].get("error", ""))
                    yield _sse({"type": "item", "phase": "gateways", "name": address, "index": i+1, "total": len(gateways), "status": "error", "op": "create", "message": res["data"]["gatewayCreate"].get("error", "Unknown error")})
            except Exception as exc:
                er += 1
                yield _sse({"type": "item", "phase": "gateways", "name": address, "index": i+1, "total": len(gateways), "status": "error", "op": "create", "message": str(exc)})
        summary["gateways"] = {"created": cr, "updated": up, "skipped": sk, "errors": er}
        yield _sse({"type": "phase", "phase": "gateways", "status": "done", **summary["gateways"]})

    # ── Phase 11: Serial Numbers ──────────────────────────────────────
    serial_numbers = data.get("serial_numbers", [])
    if serial_numbers:
        yield _sse({"type": "phase", "phase": "serial_numbers", "label": "Serial Numbers", "status": "started"})
        try:
            existing_sn = {s.get("serialNumber") for s in await asyncio.to_thread(
                _paginate, client, session, dev_q.LIST_SERIAL_NUMBERS, "serialNumbers")}
        except Exception:
            existing_sn = set()
        source_sn = {s.get("serialNumber") for s in serial_numbers if s.get("serialNumber")}
        to_add = list(source_sn - existing_sn)
        sn_cr = sn_er = 0
        if to_add:
            for start in range(0, len(to_add), 50):
                batch = to_add[start:start + 50]
                try:
                    await _exec(dev_q.ADD_SERIAL_NUMBERS, {"serialnums": batch})
                    sn_cr += len(batch)
                except Exception as exc:
                    sn_er += len(batch)
                    yield _sse({"type": "item", "phase": "serial_numbers", "name": f"batch {start//50+1}", "status": "error", "op": "create", "message": str(exc)})
        summary["serial_numbers"] = {"created": sn_cr, "skipped": len(existing_sn & source_sn), "errors": sn_er}
        yield _sse({"type": "phase", "phase": "serial_numbers", "status": "done", **summary["serial_numbers"]})

    # ── Delete sweep (reverse dependency order) ───────────────────────
    if delete_queue:
        yield _sse({"type": "phase", "phase": "deletes", "label": "Deleting Removed Entities", "status": "started", "total": len(delete_queue)})
        del_ok = del_er = 0
        delete_mutations = {
            "gateways": (gw_q.DELETE_GATEWAY, "gatewayDelete", "id"),
            "dns_security": (dns_q.DELETE_DNS_PROFILE, "dnsFilteringProfileDelete", "id"),
            "webhooks": (wh_q.DELETE_WEBHOOK, "webhookDelete", "id"),
            "users": (usr_q.DELETE_USER, "userDelete", "itemid"),
            "accounts": (acc_q.DELETE_ACCOUNT, "serviceAccountDelete", "id"),
            "resources": (res_q.DELETE_RESOURCE, "resourceDelete", "id"),
            "groups": (grp_q.DELETE_GROUP, "groupDelete", "groupId"),
            "connectors": (conn_q.DELETE_CONNECTOR, "connectorDelete", "id"),
            "networks": (net_q.DELETE_NETWORK, "remoteNetworkDelete", "id"),
        }
        phase_order = ["gateways", "dns_security", "webhooks", "users", "accounts",
                        "resources", "groups", "connectors", "networks"]
        ordered = sorted(delete_queue, key=lambda x: phase_order.index(x[0]) if x[0] in phase_order else 99)
        for entity_key, _sid, target_id, _name in ordered:
            mut_info = delete_mutations.get(entity_key)
            if not mut_info or not target_id:
                continue
            query, _op, var_name = mut_info
            try:
                res = await _exec(query, {var_name: target_id})
                del_ok += 1
                yield _sse({"type": "item", "phase": "deletes", "name": f"{entity_key}: {target_id[:8]}...", "status": "deleted", "op": "delete"})
            except Exception as exc:
                del_er += 1
                yield _sse({"type": "item", "phase": "deletes", "name": f"{entity_key}: {target_id[:8]}...", "status": "error", "op": "delete", "message": str(exc)})
        summary["deletes"] = {"deleted": del_ok, "errors": del_er}
        yield _sse({"type": "phase", "phase": "deletes", "status": "done", **summary["deletes"]})

    _uploads.pop(file_id, None)
    yield _sse({"type": "complete", "summary": summary})


# ---------------------------------------------------------------------------
# Embedded frontend
# ---------------------------------------------------------------------------

HTML_CONTENT = """\
<title>Twingate Console</title>
<link rel="icon" href="data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'><rect fill='%2310b981' rx='6' width='32' height='32'/><text x='16' y='22' text-anchor='middle' fill='%23080c15' font-family='monospace' font-weight='bold' font-size='13'>TG</text></svg>">
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>
/* ── Reset + Variables ─────────────────────────────────────── */
*, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
:root {
  --bg: #080c15; --surface: #0e1525; --elevated: #162036; --input: #0a1020;
  --border: #1a2a45; --border2: #253a5c;
  --text: #b8c5da; --bright: #e8edf5; --dim: #6b7fa0;
  --accent: #10b981; --accent2: #34d399; --accent-bg: rgba(16,185,129,.08);
  --err: #f43f5e; --err-bg: rgba(244,63,94,.08);
  --warn: #f59e0b; --warn-bg: rgba(245,158,11,.08);
  --info: #3b82f6;
  --sans: -apple-system, BlinkMacSystemFont, 'Segoe UI', system-ui, sans-serif;
  --mono: 'SF Mono', 'Cascadia Code', 'Fira Code', Menlo, Monaco, 'Courier New', monospace;
  --r: 8px; --sp-1: 4px; --sp-2: 8px; --sp-3: 12px; --sp-4: 16px; --sp-5: 24px; --sp-6: 32px;
  --fs-xs: 10px; --fs-sm: 12px; --fs-md: 13px; --fs-lg: 16px; --fs-xl: 20px;
  --shadow: 0 2px 12px rgba(0,0,0,.25);
}
[data-theme="light"] {
  --bg: #f4f5f7; --surface: #fff; --elevated: #f0f1f3; --input: #fff;
  --border: #d4d8e0; --border2: #b0b8c8;
  --text: #3a4252; --bright: #1a1e2a; --dim: #6b7280;
  --accent-bg: rgba(16,185,129,.06); --err-bg: rgba(244,63,94,.06);
  --warn-bg: rgba(245,158,11,.06);
  --shadow: 0 2px 12px rgba(0,0,0,.08);
}
[data-theme="accessible"] {
  --bg: #000; --surface: #111; --elevated: #222; --input: #111;
  --border: #555; --border2: #777;
  --text: #eee; --bright: #fff; --dim: #bbb;
  --accent: #2ee8a5; --accent2: #5ff5c0; --accent-bg: rgba(46,232,165,.1);
  --err: #ff6b81; --err-bg: rgba(255,107,129,.1);
  --warn: #ffd166; --warn-bg: rgba(255,209,102,.1);
  --shadow: 0 2px 12px rgba(0,0,0,.5);
}

/* ── Base ──────────────────────────────────────────────────── */
body {
  font-family: var(--sans); background: var(--bg); color: var(--text);
  min-height: 100vh; line-height: 1.5; font-size: 13px;
  background-image: radial-gradient(rgba(128,128,128,.03) 1px, transparent 1px);
  background-size: 20px 20px;
}

/* ── Header ───────────────────────────────────────────────── */
header { border-bottom: 1px solid var(--border); padding: 12px 0; background: var(--surface); }
.hdr { max-width: 960px; margin: 0 auto; padding: 0 var(--sp-5); display: flex; justify-content: space-between; align-items: center; gap: var(--sp-3); flex-wrap: wrap; }
.logo { display: flex; align-items: center; gap: var(--sp-3); }
.logo-mark { background: var(--accent); color: #000; font-family: var(--mono); font-weight: 800; font-size: 12px; padding: 4px 8px; border-radius: 4px; letter-spacing: .05em; }
.logo-text { font-size: 12px; font-weight: 600; letter-spacing: .14em; text-transform: uppercase; color: var(--dim); }
.hdr-right { display: flex; align-items: center; gap: var(--sp-3); }
.hdr-status { display: flex; align-items: center; gap: var(--sp-2); font-family: var(--mono); font-size: 12px; color: var(--dim); }
.dot { width: 8px; height: 8px; border-radius: 50%; background: var(--dim); transition: background .3s, box-shadow .3s; }
.dot.on { background: var(--accent); box-shadow: 0 0 8px var(--accent); }
.dot.warn { background: var(--warn); box-shadow: 0 0 8px var(--warn); }
.hdr-btn { background: none; border: 1px solid var(--border); color: var(--dim); min-width: 40px; height: 40px; border-radius: 6px; cursor: pointer; font-size: 20px; display: flex; align-items: center; justify-content: center; transition: border-color .2s, color .2s; position: relative; padding: 0 6px; }
.hdr-btn:hover { border-color: var(--border2); color: var(--text); }
.hdr-btn:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
.notif-badge { position: absolute; top: -4px; right: -4px; background: var(--err); color: #fff; font-size: 9px; font-weight: 700; min-width: 16px; height: 16px; border-radius: 8px; display: flex; align-items: center; justify-content: center; }

/* ── Main + Panel ─────────────────────────────────────────── */
main { max-width: 960px; margin: 0 auto; padding: var(--sp-5); }
.panel { background: var(--surface); border: 1px solid var(--border); border-radius: var(--r); padding: var(--sp-5); margin-bottom: var(--sp-4); box-shadow: var(--shadow); }

/* ── Connection ───────────────────────────────────────────── */
.conn-label { font-size: 11px; text-transform: uppercase; letter-spacing: .1em; color: var(--dim); margin-bottom: var(--sp-2); }
.sess-pills { display: flex; flex-wrap: wrap; gap: var(--sp-2); margin-bottom: var(--sp-4); }
.sess-pill { background: var(--elevated); border: 1px solid var(--border); color: var(--text); padding: 6px 12px; border-radius: 16px; font-size: 12px; cursor: pointer; font-family: var(--sans); display: flex; align-items: center; gap: 6px; transition: border-color .2s, background .2s; }
.sess-pill:hover { border-color: var(--accent); background: var(--accent-bg); }
.sess-pill .tenant { font-family: var(--mono); font-size: 11px; color: var(--dim); }
.sess-pill .x { color: var(--dim); font-size: 14px; margin-left: 2px; cursor: pointer; line-height: 1; }
.sess-pill .x:hover { color: var(--err); }
.sess-pill:hover { transform: scale(1.03); box-shadow: 0 0 12px rgba(16,185,129,.12); }
.sess-pill.loading { pointer-events: none; opacity: .7; }
.sess-pill.loading::after { content: ''; display: inline-block; width: 10px; height: 10px; border: 2px solid var(--accent); border-top-color: transparent; border-radius: 50%; animation: spin .6s linear infinite; margin-left: 6px; }
.sess-pills.disabled .sess-pill { pointer-events: none; opacity: .5; }
@keyframes spin { to { transform: rotate(360deg); } }
.connect-loading .btn-p { pointer-events: none; opacity: .6; }
.connect-loading .btn-p::after { content: ' ...'; }
.conn-sep { text-align: center; color: var(--dim); font-size: 11px; margin: var(--sp-3) 0; text-transform: uppercase; letter-spacing: .1em; }
.conn-form { display: flex; gap: var(--sp-2); align-items: center; flex-wrap: wrap; }
.conn-form input, .conn-form select { flex: 1; min-width: 140px; background: var(--input); border: 1px solid var(--border); color: var(--text); padding: 8px 12px; border-radius: var(--r); font-family: var(--mono); font-size: var(--fs-md); transition: border-color .2s; }
.conn-form select { padding-right: 36px; appearance: none; -webkit-appearance: none; background-image: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='12' height='8'%3E%3Cpath d='M1 1l5 5 5-5' stroke='%236b7fa0' fill='none' stroke-width='1.5'/%3E%3C/svg%3E"); background-repeat: no-repeat; background-position: right 12px center; }
.conn-form input:focus { border-color: var(--accent); outline: 2px solid transparent; }
.conn-form input:focus-visible { outline: 2px solid var(--accent); outline-offset: 1px; }

/* ── Buttons ──────────────────────────────────────────────── */
.btn { border: none; padding: 10px 20px; border-radius: 6px; font-size: 13px; font-weight: 700; letter-spacing: .06em; text-transform: uppercase; cursor: pointer; font-family: var(--sans); transition: background .2s, box-shadow .2s, border-color .2s; }
.btn:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
.btn-p { background: var(--accent); color: #000; }
.btn-p:hover:not(:disabled) { background: var(--accent2); box-shadow: 0 0 20px rgba(16,185,129,.2); }
.btn-p:disabled { opacity: .35; cursor: not-allowed; }
.btn-s { background: var(--elevated); color: var(--text); border: 1px solid var(--border); }
.btn-s:hover { border-color: var(--border2); }
.btn-d { background: var(--err); color: #fff; }
.btn-xs { padding: 5px 10px; font-size: var(--fs-sm); border-radius: var(--r); height: 28px; }
.btn-danger-s { background: none; border: 1px solid var(--err); color: var(--err); padding: 5px 12px; border-radius: var(--r); font-size: var(--fs-sm); height: 34px; cursor: pointer; font-family: var(--sans); font-weight: 600; transition: background .2s; }
.btn-danger-s:hover { background: var(--err-bg); }

/* ── Entity Picker ────────────────────────────────────────── */
.entity-picker { display: flex; flex-wrap: wrap; gap: 6px; }
.entity-pill { background: var(--elevated); border: 1px solid var(--border); color: var(--dim); padding: 6px 12px; border-radius: 16px; font-size: 12px; cursor: pointer; font-family: var(--sans); transition: border-color .2s, color .2s, background .2s; }
.entity-pill:hover { border-color: var(--border2); color: var(--text); }
.entity-pill:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
.entity-pill.on { border-color: var(--accent); color: var(--accent); background: var(--accent-bg); }
.entity-pill .badge { font-family: var(--mono); font-size: 10px; margin-left: 4px; opacity: .6; }
.entity-pill.loading { animation: pill-pulse 1.5s ease-in-out infinite; }
@keyframes pill-pulse { 0%, 100% { opacity: 1; } 50% { opacity: .5; } }

/* ── Entity Row (shared checklist styling) ────────────────── */
.entity-row { display: flex; justify-content: space-between; align-items: center; padding: 10px 0; border-bottom: 1px solid rgba(128,128,128,.1); font-family: var(--mono); font-size: 12px; }
.entity-row:last-child { border-bottom: none; }
.entity-row label { display: flex; align-items: center; gap: 8px; cursor: pointer; flex: 1; }
.entity-row .er-status { font-size: 11px; text-align: right; white-space: nowrap; }
.er-fresh { color: var(--accent); font-size: 9px; text-transform: uppercase; letter-spacing: .05em; }
.er-stale { color: var(--warn); font-size: 9px; text-transform: uppercase; letter-spacing: .05em; }
.er-dim { color: var(--dim); }

/* ── Browse Toolbar ───────────────────────────────────────── */
.browse-toolbar { display: flex; justify-content: space-between; align-items: center; margin-bottom: var(--sp-3); padding: 0 2px; gap: var(--sp-2); flex-wrap: wrap; }
.browse-label { font-family: var(--mono); font-size: 13px; color: var(--dim); }
.browse-label .ct { color: var(--accent); }
.browse-right { display: flex; gap: var(--sp-2); align-items: center; }
.search-input { background: var(--input); border: 1px solid var(--border); color: var(--text); padding: 5px 10px; border-radius: 4px; font-family: var(--mono); font-size: 12px; width: 160px; transition: border-color .2s; }
.search-input:focus { border-color: var(--accent); outline: none; }
.search-input:focus-visible { outline: 2px solid var(--accent); outline-offset: 1px; }
.search-input::placeholder { color: var(--dim); }

/* ── Data Table ───────────────────────────────────────────── */
.table-wrap { overflow-x: auto; border: 1px solid var(--border); border-radius: var(--r); }
.data-table { width: 100%; border-collapse: collapse; font-family: var(--mono); font-size: 12px; }
.data-table th { background: var(--elevated); color: var(--dim); font-size: 10px; text-transform: uppercase; letter-spacing: .08em; padding: 8px 10px; text-align: left; white-space: nowrap; border-bottom: 1px solid var(--border); font-weight: 600; position: sticky; top: 0; }
.data-table td { padding: 7px 10px; border-bottom: 1px solid rgba(128,128,128,.1); max-width: 220px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; transition: background .15s; }
.data-table td:hover { background: rgba(16,185,129,.06); }
.data-table tr:nth-child(even) { background: var(--accent-bg); }
.data-table tr:hover { background: rgba(16,185,129,.05); }
.data-table tr.hidden { display: none; }
.v-state { font-size: 10px; padding: 2px 6px; border-radius: 3px; font-weight: 600; letter-spacing: .04em; text-transform: uppercase; display: inline-block; }
.v-state.alive, .v-state.active { color: var(--accent); background: var(--accent-bg); }
.v-state.dead, .v-state.disabled, .v-state.blocked { color: var(--err); background: var(--err-bg); }
.v-state.pending, .v-state.other { color: var(--warn); background: var(--warn-bg); }
.table-status { font-family: var(--mono); font-size: 11px; color: var(--dim); margin-top: var(--sp-2); padding: 0 2px; }

/* ── Health Dashboard ──────────────────────────────────────── */
.health-grid { display: grid; grid-template-columns: 1fr 1fr; gap: var(--sp-3); }
@media (max-width: 640px) { .health-grid { grid-template-columns: 1fr; } }
.health-cat { font-size: var(--fs-sm); text-transform: uppercase; letter-spacing: .1em; color: var(--bright); font-weight: 700; margin-bottom: var(--sp-2); padding-bottom: var(--sp-1); border-bottom: 1px solid var(--border); }
.health-row { display: flex; justify-content: space-between; padding: 3px 0; font-family: var(--mono); font-size: var(--fs-sm); }
.health-row .hr-label { color: var(--text); }
.health-row .hr-stats { display: flex; gap: var(--sp-3); }
.health-row .hr-stat { } .hr-good { color: var(--accent); } .hr-bad { color: var(--err); } .hr-dim { color: var(--dim); }
.health-card { background: var(--elevated); border: 1px solid var(--border); border-radius: var(--r); padding: var(--sp-4); }
.health-card .hc-label { font-size: 10px; text-transform: uppercase; letter-spacing: .1em; color: var(--dim); margin-bottom: var(--sp-2); }
.health-card .hc-stats { display: flex; gap: var(--sp-4); font-family: var(--mono); }
.health-card .hc-stat { text-align: center; }
.health-card .hc-val { font-size: 20px; font-weight: 700; }
.health-card .hc-sub { font-size: 10px; color: var(--dim); text-transform: uppercase; letter-spacing: .06em; margin-top: 2px; }
.hc-val.good { color: var(--accent); } .hc-val.bad { color: var(--err); } .hc-val.neutral { color: var(--dim); }

/* ── Detail Panel ─────────────────────────────────────────── */
.detail-overlay { position: fixed; inset: 0; background: rgba(0,0,0,.3); z-index: 90; opacity: 0; transition: opacity .2s; pointer-events: none; }
.detail-overlay.open { opacity: 1; pointer-events: auto; }
.detail-panel { position: fixed; top: 0; right: -420px; width: 400px; max-width: 90vw; height: 100vh; background: var(--surface); border-left: 1px solid var(--border); box-shadow: -4px 0 24px rgba(0,0,0,.3); z-index: 91; transition: right .25s ease; overflow-y: auto; padding: var(--sp-5); }
.detail-panel.open { right: 0; }
.detail-panel h3 { font-size: 14px; color: var(--bright); margin-bottom: var(--sp-4); display: flex; justify-content: space-between; align-items: center; }
.detail-panel .dp-close { background: none; border: none; color: var(--dim); font-size: 18px; cursor: pointer; padding: 4px; }
.detail-panel .dp-close:hover { color: var(--text); }
.dp-row { padding: var(--sp-2) 0; border-bottom: 1px solid rgba(128,128,128,.1); }
.dp-row:last-child { border-bottom: none; }
.dp-key { font-size: 10px; text-transform: uppercase; letter-spacing: .08em; color: var(--dim); margin-bottom: 2px; display: flex; justify-content: space-between; align-items: center; }
.dp-val { font-family: var(--mono); font-size: 12px; color: var(--bright); word-break: break-word; }
.dp-copy { background: none; border: 1px solid var(--border); color: var(--dim); font-size: 9px; padding: 1px 5px; border-radius: 3px; cursor: pointer; text-transform: uppercase; letter-spacing: .05em; }
.dp-copy:hover { color: var(--accent); border-color: var(--accent); }
.dp-nested { background: var(--elevated); border-radius: 4px; padding: var(--sp-2) var(--sp-3); font-family: var(--mono); font-size: 11px; white-space: pre-wrap; max-height: 200px; overflow-y: auto; }

/* ── Global Search ────────────────────────────────────────── */
.global-search { position: relative; }
.global-search-input { background: var(--input); border: 1px solid var(--border); color: var(--text); padding: 6px 12px; border-radius: 4px; font-family: var(--mono); font-size: 12px; width: 200px; transition: border-color .2s, width .2s; }
.global-search-input:focus { border-color: var(--accent); width: 280px; outline: none; }
.global-search-input:focus-visible { outline: 2px solid var(--accent); outline-offset: 1px; }
.search-results { position: absolute; top: 100%; left: 0; right: 0; background: var(--surface); border: 1px solid var(--border); border-radius: var(--r); margin-top: 4px; max-height: 400px; overflow-y: auto; box-shadow: var(--shadow); z-index: 50; display: none; }
.search-results.open { display: block; }
.sr-group { padding: var(--sp-2) var(--sp-3); }
.sr-group-label { font-size: 10px; text-transform: uppercase; letter-spacing: .1em; color: var(--dim); margin-bottom: var(--sp-1); }
.sr-item { padding: 5px var(--sp-3); font-family: var(--mono); font-size: 12px; cursor: pointer; border-radius: 3px; transition: background .15s; }
.sr-item:hover { background: var(--accent-bg); }

/* ── Read-Only + Settings ─────────────────────────────────── */
.readonly-badge { background: var(--warn-bg); color: var(--warn); font-size: 9px; padding: 2px 6px; border-radius: 3px; text-transform: uppercase; letter-spacing: .06em; font-weight: 600; margin-left: var(--sp-2); }
.settings-grid { display: grid; grid-template-columns: 1fr 1fr; gap: var(--sp-3); }
.settings-field label { font-size: 11px; color: var(--dim); text-transform: uppercase; letter-spacing: .06em; display: block; margin-bottom: var(--sp-1); }
.settings-field input { width: 100%; background: var(--input); border: 1px solid var(--border); color: var(--text); padding: 6px 10px; border-radius: 4px; font-family: var(--mono); font-size: 13px; }

/* ── Sortable Columns ─────────────────────────────────────── */
.data-table th.sortable { cursor: pointer; user-select: none; }
.data-table th.sortable:hover { color: var(--text); }
.data-table th .sort-arrow { font-size: 11px; margin-left: 4px; opacity: .5; display: inline-block; }
.data-table th.sort-asc .sort-arrow, .data-table th.sort-desc .sort-arrow { opacity: 1; color: var(--accent); }

/* ── Bulk Actions Bar ─────────────────────────────────────── */
.bulk-bar { display: flex; justify-content: space-between; align-items: center; gap: var(--sp-3); margin-top: var(--sp-4); padding: var(--sp-4) var(--sp-5); background: var(--surface); border: 1px solid var(--border); border-radius: var(--r); box-shadow: var(--shadow); flex-wrap: wrap; }
.bulk-bar .btn { padding: 12px 24px; }

/* ── Progress Rows ────────────────────────────────────────── */
.erow { display: flex; align-items: center; padding: 10px 12px; border-bottom: 1px solid rgba(128,128,128,.1); font-family: var(--mono); font-size: 13px; }
.erow:last-child { border-bottom: none; }
.eicon { width: 20px; text-align: center; margin-right: 12px; font-size: 14px; }
.eicon.p { color: var(--dim); } .eicon.a { color: var(--info); animation: pulse 1.2s ease-in-out infinite; }
.eicon.d { color: var(--accent); } .eicon.e { color: var(--err); }
.ename { flex: 1; } .ecount { color: var(--dim); min-width: 60px; text-align: right; font-size: 12px; }
.ecount.d { color: var(--accent); } .ecount.e { color: var(--err); }
.edetail { font-size: 11px; color: var(--dim); margin-left: 8px; max-width: 160px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }

/* ── Modal ─────────────────────────────────────────────────── */
.modal { position: fixed; inset: 0; background: rgba(0,0,0,.6); backdrop-filter: blur(4px); display: flex; align-items: center; justify-content: center; z-index: 100; opacity: 0; transition: opacity .2s; pointer-events: none; }
.modal.open { opacity: 1; pointer-events: auto; }
.modal-box { background: var(--surface); border: 1px solid var(--border); border-radius: var(--r); max-width: 640px; width: 90%; max-height: 85vh; box-shadow: var(--shadow); transform: scale(.95); transition: transform .2s; display: flex; flex-direction: column; }
.modal-body { flex: 1; overflow-y: auto; padding: 0 var(--sp-5); }
.modal.open .modal-box { transform: scale(1); }
.modal-box h3 { font-size: 15px; color: var(--bright); padding: var(--sp-5) var(--sp-5) var(--sp-3); margin: 0; }
.modal-body { font-size: 13px; line-height: 1.6; }
.modal-body .w { color: var(--warn); font-weight: 600; margin-top: var(--sp-2); display: block; font-size: 13px; }
.modal-acts { display: flex; justify-content: flex-end; gap: var(--sp-2); padding: var(--sp-3) var(--sp-5) var(--sp-5); border-top: 1px solid var(--border); flex-shrink: 0; }
.actions { text-align: center; padding: var(--sp-4) 0; }

/* ── Diff Review ──────────────────────────────────────────── */
.diff-section { margin-bottom: var(--sp-4); }
.diff-label { font-size: 11px; text-transform: uppercase; letter-spacing: .1em; color: var(--dim); margin-bottom: var(--sp-2); display: flex; align-items: center; gap: var(--sp-2); }
.diff-label .count { font-family: var(--mono); }
.diff-row { padding: var(--sp-2) var(--sp-3); border: 1px solid var(--border); border-radius: 4px; margin-bottom: var(--sp-1); font-family: var(--mono); font-size: 12px; display: flex; justify-content: space-between; align-items: center; gap: var(--sp-2); }
.diff-row.new { border-left: 3px solid var(--accent); }
.diff-row.changed { border-left: 3px solid var(--warn); }
.diff-row.unchanged { border-left: 3px solid var(--dim); opacity: .6; }
.diff-row.removed { border-left: 3px solid var(--err); }
.diff-fields { font-size: 11px; color: var(--dim); margin-top: 2px; }
.diff-fields .old { color: var(--err); text-decoration: line-through; }
.diff-fields .new-val { color: var(--accent); }
.diff-action { font-size: 11px; }
.diff-action select { background: var(--input); border: 1px solid var(--border); color: var(--text); padding: 3px 6px; border-radius: 3px; font-family: var(--mono); font-size: 11px; }

/* ── Import extras ────────────────────────────────────────── */
.drop { border: 2px dashed var(--border); border-radius: var(--r); padding: 48px 24px; text-align: center; cursor: pointer; transition: border-color .3s, background .3s; }
.drop:hover, .drop.over { border-color: var(--accent); background: var(--accent-bg); }
.drop-icon { font-size: 28px; margin-bottom: 10px; color: var(--dim); }
.drop-text { color: var(--dim); font-size: 14px; }
.done-panel { text-align: center; padding: var(--sp-5); }
.done-stats { display: flex; justify-content: center; gap: var(--sp-6); margin-bottom: 20px; font-family: var(--mono); }
.stat-box { text-align: center; }
.stat-val { font-size: 20px; font-weight: 700; color: var(--accent); }
.stat-lbl { font-size: 11px; color: var(--dim); text-transform: uppercase; letter-spacing: .08em; margin-top: var(--sp-1); }
.sum-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(190px, 1fr)); gap: 10px; margin: var(--sp-4) 0; }
.sum-card { background: var(--elevated); border: 1px solid var(--border); border-radius: 6px; padding: 12px; font-family: var(--mono); font-size: 12px; }
.sum-card .sl { color: var(--dim); margin-bottom: 6px; font-size: 10px; text-transform: uppercase; letter-spacing: .08em; }
.sum-card .sr { display: flex; justify-content: space-between; padding: 2px 0; }
.vc { color: var(--accent); } .vs { color: var(--warn); } .ve { color: var(--err); }
.notes { background: var(--warn-bg); border: 1px solid rgba(245,158,11,.25); border-radius: 6px; padding: var(--sp-4); margin-top: var(--sp-4); font-size: 13px; line-height: 1.7; }
.notes h4 { color: var(--warn); font-size: 11px; text-transform: uppercase; letter-spacing: .1em; margin-bottom: var(--sp-2); }
.notes ul { padding-left: 18px; } .notes li { margin-bottom: var(--sp-1); }

/* ── Singleton Card ────────────────────────────────────────── */
.singleton-card { font-family: var(--mono); font-size: 13px; }
.singleton-card .sc-row { padding: var(--sp-2) 0; border-bottom: 1px solid rgba(128,128,128,.1); display: flex; gap: var(--sp-4); }
.singleton-card .sc-row:last-child { border-bottom: none; }
.singleton-card .sc-key { color: var(--dim); min-width: 140px; font-size: 11px; text-transform: uppercase; letter-spacing: .06em; }
.singleton-card .sc-val { color: var(--bright); word-break: break-all; }
.singleton-card .sc-list { display: flex; flex-wrap: wrap; gap: var(--sp-1); }
.singleton-card .sc-tag { background: var(--elevated); border: 1px solid var(--border); padding: 2px 8px; border-radius: 12px; font-size: 11px; }

/* ── Toast ─────────────────────────────────────────────────── */
.toast-container { position: fixed; top: var(--sp-4); right: var(--sp-4); z-index: 200; display: flex; flex-direction: column; gap: var(--sp-2); }
.toast { padding: 10px 16px; border-radius: 6px; font-family: var(--mono); font-size: 12px; max-width: 360px; animation: slideIn .3s ease-out; box-shadow: var(--shadow); }
.toast.error { background: var(--err-bg); border: 1px solid var(--err); color: var(--err); }
.toast.success { background: var(--accent-bg); border: 1px solid var(--accent); color: var(--accent); }
.toast.warn { background: var(--warn-bg); border: 1px solid var(--warn); color: var(--warn); }

/* ── Relationship view separator ──────────────────────────── */
.picker-sep { width: 1px; height: 20px; background: var(--border); margin: 0 2px; align-self: center; }

/* ── Refresh + Timestamp ──────────────────────────────────── */
.refresh-btn { background: none; border: 1px solid var(--border); color: var(--dim); width: 28px; height: 28px; border-radius: var(--r); cursor: pointer; font-size: var(--fs-sm); display: flex; align-items: center; justify-content: center; transition: border-color .2s, color .2s; }
.refresh-btn:hover { border-color: var(--accent); color: var(--accent); }
.refresh-btn:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
.timestamp { font-family: var(--mono); font-size: 10px; color: var(--dim); }

/* ── Copy cell tooltip ────────────────────────────────────── */
.data-table td { cursor: pointer; position: relative; }
.data-table td:active { background: var(--accent-bg); }
.copied-tip { position: absolute; top: -20px; left: 50%; transform: translateX(-50%); background: var(--accent); color: #000; font-size: 9px; padding: 1px 6px; border-radius: 3px; pointer-events: none; animation: fadeOut .8s ease-out forwards; }
@keyframes fadeOut { 0% { opacity: 1; } 100% { opacity: 0; } }

/* ── Help tour ────────────────────────────────────────────── */
.help-tip { position: absolute; background: var(--accent); color: #000; font-size: 11px; padding: 6px 12px; border-radius: 6px; max-width: 220px; line-height: 1.4; z-index: 60; box-shadow: var(--shadow); }
.help-tip::after { content: ''; position: absolute; bottom: -6px; left: 20px; border-left: 6px solid transparent; border-right: 6px solid transparent; border-top: 6px solid var(--accent); }
.help-tip .ht-dismiss { background: rgba(0,0,0,.2); border: none; color: #000; font-size: 10px; padding: 2px 8px; border-radius: 3px; cursor: pointer; margin-top: 4px; float: right; }

/* ── Fetch Banner ──────────────────────────────────────────── */
.fetch-banner { background: var(--accent-bg); border: 1px solid var(--accent); border-radius: var(--r); padding: var(--sp-3) var(--sp-4); margin-bottom: var(--sp-3); font-family: var(--mono); font-size: var(--fs-sm); color: var(--accent); position: sticky; top: 0; z-index: 10; }
.fetch-banner .fb-spinner { width: 14px; height: 14px; border: 2px solid var(--accent); border-top-color: transparent; border-radius: 50%; animation: spin .6s linear infinite; flex-shrink: 0; }
.fb-progress { height: 3px; background: rgba(128,128,128,.15); border-radius: 2px; margin-top: 8px; overflow: hidden; }
.fb-progress-bar { height: 100%; background: var(--accent); border-radius: 2px; transition: width .3s ease; min-width: 0; }
.fb-throttle { background: var(--warn-bg); border: 1px solid rgba(255,170,0,.3); border-radius: 6px; padding: 8px 14px; margin-top: 8px; font-size: 12px; font-family: var(--mono); display: none; }
.fb-throttle .ft-main { color: var(--warn); font-weight: 600; }
.fb-throttle .ft-help { color: var(--dim); font-size: 10px; margin-top: 2px; }

.browse-error { text-align: center; padding: var(--sp-5); color: var(--dim); }
.browse-error .be-msg { margin-bottom: var(--sp-3); font-family: var(--mono); font-size: 12px; color: var(--err); }

/* ── Skeleton ─────────────────────────────────────────────── */
.skeleton { background: linear-gradient(90deg, var(--elevated) 25%, var(--border) 50%, var(--elevated) 75%); background-size: 200% 100%; animation: shimmer 1.5s infinite; border-radius: 4px; }
@keyframes shimmer { 0% { background-position: 200% 0; } 100% { background-position: -200% 0; } }
.skel-row { display: flex; gap: var(--sp-3); padding: 10px 12px; }
.skel-block { height: 14px; border-radius: 4px; }

/* ── Animations ───────────────────────────────────────────── */
@keyframes pulse { 0%, 100% { opacity: 1; } 50% { opacity: .3; } }
@keyframes slideIn { from { opacity: 0; transform: translateX(20px); } to { opacity: 1; transform: translateX(0); } }

/* ── Responsive ───────────────────────────────────────────── */
@media (max-width: 640px) {
  .hdr { flex-direction: column; gap: var(--sp-2); }
  .conn-form { flex-direction: column; }
  .conn-form input { width: 100%; }
  .bulk-bar { flex-direction: column; }
  .browse-toolbar { flex-direction: column; align-items: flex-start; }
  .settings-grid { grid-template-columns: 1fr; }
}
</style>

<header>
  <div class="hdr">
    <div class="logo" onclick="goHome()" style="cursor:pointer" title="Home"><span class="logo-mark">TG</span><span class="logo-text">tgcli-web-py</span></div>
    <div class="hdr-right">
      <div class="global-search" id="global-search" style="display:none">
        <input class="global-search-input" id="gs-input" placeholder="Search all..." aria-label="Search all entities" oninput="debounceGlobalSearch(this.value)">
        <div class="search-results" id="gs-results"></div>
      </div>
      <div class="hdr-status" id="hdr-status" style="display:none">
        <span class="dot on" id="conn-dot"></span>
        <span id="tenant-lbl"></span>
        <span class="readonly-badge" id="ro-badge" style="display:none">Read-only</span>
        <button class="hdr-btn" onclick="disconnect()" title="Switch tenant" aria-label="Switch tenant">&#8596;</button>
      </div>
      <button class="hdr-btn" onclick="openSettings()" title="Settings" aria-label="Settings" style="display:none;font-size:24px" id="settings-btn">&#9881;</button>
      <button class="hdr-btn" onclick="showHelp()" title="Help" aria-label="Help" id="help-btn" style="display:none">?</button>
      <button class="hdr-btn" id="theme-btn" onclick="cycleTheme()" title="Dark" aria-label="Toggle theme">&#9789;</button>
    </div>
  </div>
</header>

<main>
  <!-- Connection -->
  <section class="panel" id="conn-panel">
    <div id="sess-list"></div>
    <div class="conn-sep">connect to a new tenant</div>
    <div class="conn-form" style="flex-wrap:wrap">
      <input id="inp-name" placeholder="Session name" aria-label="Session name" style="flex:1;min-width:180px">
      <input id="inp-tenant" placeholder="Tenant" aria-label="Tenant name" style="flex:1;min-width:120px">
      <input id="inp-key" type="password" placeholder="API key" aria-label="API key" style="flex:2;min-width:180px">
      <input id="inp-host" placeholder="twingate.com" value="twingate.com" aria-label="Hostname" style="flex:1;min-width:140px">
      <button class="btn btn-p" onclick="connDirect()">Connect</button>
    </div>
  </section>

  <!-- Main content (hidden until connected) -->
  <div id="main-content" style="display:none">
    <div class="fetch-banner" id="fetch-banner" style="display:none">
      <div style="display:flex;align-items:center;gap:10px">
        <div class="fb-spinner"></div>
        <span id="fetch-banner-text" style="flex:1">Fetching data...</span>
        <button class="btn btn-s btn-xs" id="fb-pause-btn" onclick="pauseBrowse()" style="display:none">Pause</button>
      </div>
      <div class="fb-progress" id="fb-progress" style="display:none"><div class="fb-progress-bar" id="fb-progress-bar" style="width:0%"></div></div>
      <div id="fb-stats" style="font-family:var(--mono);font-size:10px;color:var(--dim);margin-top:4px;letter-spacing:.02em;display:none"></div>
      <div class="fb-throttle" id="fb-throttle"></div>
    </div>
    <div class="panel" id="health-panel" style="display:none"><div class="health-grid" id="health-grid"></div></div>
    <div class="bulk-bar">
      <button class="btn btn-p" onclick="fetchAllEntities()">Fetch All</button>
      <button class="btn btn-p" onclick="openExportModal()">Export All to ZIP</button>
      <button class="btn btn-s" id="import-btn" onclick="openImportModal()">Import from ZIP</button>
    </div>
    <div class="panel"><div class="entity-picker" id="entity-picker"></div></div>

    <div id="browse-content" style="display:none">
      <div class="browse-toolbar">
        <span class="browse-label" id="browse-label"></span>
        <div class="browse-right">
          <span class="timestamp" id="browse-ts"></span>
          <button class="refresh-btn" onclick="refreshEntity()" title="Refresh">&#8635;</button>
          <input class="search-input" id="search-input" placeholder="Filter..." oninput="filterTable(this.value)" aria-label="Filter table">
          <button class="btn btn-s btn-xs" onclick="dlCSV()">CSV</button>
          <button class="btn btn-s btn-xs" onclick="dlJSON()">JSON</button>
        </div>
      </div>
      <div class="table-wrap"><table class="data-table" id="browse-table"></table></div>
      <div class="table-status" id="browse-status"></div>
    </div>
    <div id="browse-loading" class="panel" style="display:none">
      <div class="skel-row"><div class="skeleton skel-block" style="width:25%"></div><div class="skeleton skel-block" style="width:15%"></div><div class="skeleton skel-block" style="width:30%"></div><div class="skeleton skel-block" style="width:20%"></div></div>
      <div class="skel-row"><div class="skeleton skel-block" style="width:20%"></div><div class="skeleton skel-block" style="width:18%"></div><div class="skeleton skel-block" style="width:28%"></div><div class="skeleton skel-block" style="width:22%"></div></div>
      <div class="skel-row"><div class="skeleton skel-block" style="width:22%"></div><div class="skeleton skel-block" style="width:16%"></div><div class="skeleton skel-block" style="width:32%"></div><div class="skeleton skel-block" style="width:18%"></div></div>
    </div>
    <div id="browse-empty" style="display:none;text-align:center;padding:var(--sp-6);color:var(--dim)"></div>
    <div id="browse-error" class="browse-error panel" style="display:none">
      <div class="be-msg" id="browse-error-msg"></div>
      <button class="btn btn-s" onclick="refreshEntity()">Retry</button>
    </div>

  </div>
</main>

<!-- Detail panel (slide-out) -->
<div class="detail-overlay" id="detail-overlay" onclick="closeDetail()"></div>
<div class="detail-panel" id="detail-panel">
  <h3><span id="detail-title">Detail</span><button class="dp-close" onclick="closeDetail()">&times;</button></h3>
  <div id="detail-body"></div>
</div>

<!-- Toast container -->
<div class="toast-container" id="toast-container"></div>

<!-- Modal (reused for export, import, confirm) -->
<div class="modal" id="modal" role="dialog" aria-modal="true" onclick="closeModal()">
  <div class="modal-box" id="modal-box" onclick="event.stopPropagation()">
    <h3 id="modal-title"></h3>
    <div class="modal-body" id="modal-body"></div>
    <div class="modal-acts" id="modal-acts"></div>
  </div>
</div>

<script>
/* ── State ─────────────────────────────────────────────────── */
const S = {
  session: null, tenant: null, hostname: 'twingate.com', connected: false,
  caps: null, expId: null, impFid: null, impManifest: null, impDiff: null,
  browseEntity: null, browseData: null, browseCache: {}, browseRaw: {},
  heartbeatId: null, sortCol: null, sortAsc: true, readOnly: false, browsePage: 0, pageSize: 50, activeFetches: 0,
  auditLog: [], notifications: []
};

/* ── Init ──────────────────────────────────────────────────── */
document.addEventListener('DOMContentLoaded', () => {
  loadCaps(); loadSessions(); initTheme();
  S.readOnly = localStorage.getItem('tg-readonly') === 'true';
  document.addEventListener('keydown', e => {
    if (e.key === 'Escape') { closeDetail(); closeModal(); }
    if (e.key === '/' && !e.ctrlKey && !e.metaKey && document.activeElement.tagName !== 'INPUT') {
      e.preventDefault(); const si = document.getElementById('search-input'); if (si) si.focus();
    }
    if (e.key >= '1' && e.key <= '9' && document.activeElement.tagName !== 'INPUT' && S.connected) {
      const pills = document.querySelectorAll('.entity-pill');
      const idx = parseInt(e.key) - 1;
      if (pills[idx]) pills[idx].click();
    }
  });
});

function esc(s) { const d = document.createElement('div'); d.textContent = s; return d.innerHTML; }

/* ── Theme ─────────────────────────────────────────────────── */
const THEMES = ['dark', 'light', 'accessible'];
const THEME_ICONS = { dark: '&#9789;', light: '&#9788;', accessible: '&#9683;' };
const THEME_NAMES = { dark: 'Dark', light: 'Light', accessible: 'Contrast' };
function initTheme() {
  const saved = localStorage.getItem('tg-theme');
  if (saved && THEMES.includes(saved)) applyTheme(saved);
  else if (window.matchMedia('(prefers-color-scheme: light)').matches) applyTheme('light');
}
function applyTheme(t) {
  if (t === 'dark') document.documentElement.removeAttribute('data-theme');
  else document.documentElement.setAttribute('data-theme', t);
  const btn = document.getElementById('theme-btn');
  btn.innerHTML = THEME_ICONS[t] || THEME_ICONS.dark;
  btn.title = THEME_NAMES[t] || 'Dark';
  localStorage.setItem('tg-theme', t);
}
function cycleTheme() {
  const cur = localStorage.getItem('tg-theme') || 'dark';
  const next = THEMES[(THEMES.indexOf(cur) + 1) % THEMES.length];
  applyTheme(next);
}

/* ── Toast ─────────────────────────────────────────────────── */
function toast(msg, type = 'error') {
  const c = document.getElementById('toast-container');
  const t = document.createElement('div'); t.className = 'toast ' + type; t.textContent = msg;
  c.appendChild(t); setTimeout(() => t.remove(), 5000);
}

/* ── Capabilities ─────────────────────────────────────────── */
async function loadCaps() {
  try { const r = await fetch('/api/capabilities'); S.caps = await r.json(); } catch (e) { console.error(e); }
}

/* ── Sessions ─────────────────────────────────────────────── */
async function loadSessions() {
  try {
    const r = await fetch('/api/sessions'); const ss = await r.json();
    const el = document.getElementById('sess-list');
    if (!ss.length) { el.innerHTML = '<div class="conn-label">No saved sessions</div>'; return; }
    el.innerHTML = '<div class="conn-label">Saved sessions</div>'
      + '<div class="conn-form">'
      + '<select id="sess-sel" aria-label="Saved sessions"></select>'
      + '<button class="btn btn-p" onclick="connFromDropdown()">Connect</button>'
      + '<button class="btn-danger-s" id="del-sess-btn" onclick="delFromDropdown()" style="display:none">Delete</button>'
      + '</div>';
    const sel = document.getElementById('sess-sel');
    sel.innerHTML = '<option value="">Select a session...</option>';
    ss.forEach(s => {
      const opt = document.createElement('option');
      opt.value = s.name; opt.dataset.tenant = s.tenant; opt.dataset.hostname = s.hostname || 'twingate.com';
      const extra = [];
      if (s.name.toLowerCase() !== s.tenant.toLowerCase()) extra.push(s.tenant);
      if (s.hostname && s.hostname !== 'twingate.com') extra.push(s.hostname);
      opt.textContent = s.name + (extra.length ? ' (' + extra.join(' · ') + ')' : '');
      sel.appendChild(opt);
    });
    sel.addEventListener('change', () => {
      document.getElementById('del-sess-btn').style.display = sel.value ? 'inline-block' : 'none';
    });
  } catch (e) { console.error(e); }
}

function connFromDropdown() {
  const sel = document.getElementById('sess-sel');
  if (!sel.value) return;
  const opt = sel.selectedOptions[0];
  connSession(sel.value, opt.dataset.tenant, opt.dataset.hostname);
}

function delFromDropdown() {
  const sel = document.getElementById('sess-sel');
  if (!sel.value) return;
  delSession(sel.value);
}

async function connSession(name, tenant, hostname) {
  const pill = document.querySelector('.sess-pill[data-name="' + CSS.escape(name) + '"]');
  const container = document.getElementById('sess-pills');
  if (pill) pill.classList.add('loading');
  if (container) container.classList.add('disabled');
  try {
    const r = await fetch('/api/test-session', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ session: name }) });
    const d = await r.json();
    if (!r.ok) { toast(d.error || 'Session invalid'); return; }
    S.session = name; S.tenant = tenant; S.hostname = hostname || 'twingate.com';
    setConnected(true);
  } catch (e) { toast('Connection test failed'); }
  finally { if (pill) pill.classList.remove('loading'); if (container) container.classList.remove('disabled'); }
}

async function connDirect() {
  const n = document.getElementById('inp-name').value.trim();
  const t = document.getElementById('inp-tenant').value.trim();
  const k = document.getElementById('inp-key').value.trim();
  const h = document.getElementById('inp-host').value.trim() || 'twingate.com';
  if (!n || !t || !k) { toast('Enter session name, tenant, and API key'); return; }
  const form = document.querySelector('#conn-panel .conn-form:last-of-type');
  if (form) form.classList.add('connect-loading');
  try {
    const r = await fetch('/api/sessions/create', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ name: n, tenant: t, token: k, hostname: h }) });
    const d = await r.json();
    if (!r.ok) { toast(d.error || 'Connection failed'); return; }
    S.session = d.name; S.tenant = d.tenant; S.hostname = d.hostname || h;
    await loadSessions();
    document.getElementById('inp-name').value = '';
    document.getElementById('inp-tenant').value = '';
    document.getElementById('inp-key').value = '';
    document.getElementById('inp-host').value = 'twingate.com';
    setConnected(true);
    toast('Session "' + d.name + '" saved', 'success');
  } catch (e) { toast(e.message); }
  finally { if (form) form.classList.remove('connect-loading'); }
}

async function delSession(name) {
  openModal('Delete Session', '<p>Delete session <strong>' + esc(name) + '</strong>?</p>', [
    { label: 'Cancel', cls: 'btn-s', action: closeModal },
    { label: 'Delete', cls: 'btn-d', action: async () => {
      closeModal(); await fetch('/api/sessions/' + encodeURIComponent(name), { method: 'DELETE' });
      if (S.session === name) disconnect();
      await loadSessions(); toast('Session deleted', 'success');
    }}
  ]);
}

/* ── Connection State ─────────────────────────────────────── */
function setConnected(c) {
  S.connected = c;
  document.getElementById('hdr-status').style.display = c ? 'flex' : 'none';
  document.getElementById('tenant-lbl').textContent = c ? (S.session + ' • ' + S.tenant + '.' + S.hostname) : '';
  document.getElementById('conn-panel').style.display = c ? 'none' : 'block';
  document.getElementById('main-content').style.display = c ? 'block' : 'none';
  document.getElementById('global-search').style.display = c ? 'block' : 'none';
  document.getElementById('settings-btn').style.display = c ? 'flex' : 'none';
  applyReadOnly();
  if (c) {
    renderPicker();
    if (S.caps && S.caps.browsable && S.caps.browsable.length) loadEntity(S.caps.browsable[0].key);
    S.heartbeatId = setInterval(heartbeat, 60000);
    loadHealthFromCache();
    document.getElementById('help-btn').style.display = 'flex';
    setTimeout(applyDeepLink, 200);
  } else {
    document.getElementById('help-btn').style.display = 'none';
    if (S.heartbeatId) clearInterval(S.heartbeatId);
    document.getElementById('health-panel').style.display = 'none';
  }
}

function disconnect() {
  S.session = null; S.tenant = null; S.hostname = 'twingate.com'; S.browseEntity = null; S.browseData = null; S.browseCache = {};
  document.getElementById('entity-picker').innerHTML = '';
  setConnected(false);
}

function goHome() { window.location.href = '/'; }

async function heartbeat() {
  if (!S.session) return;
  try {
    const r = await fetch('/api/health?session=' + encodeURIComponent(S.session));
    const dot = document.getElementById('conn-dot');
    if (!r.ok) { dot.className = 'dot warn'; toast('Connection lost — session may have expired', 'warn'); }
    else { dot.className = 'dot on'; }
  } catch (e) { document.getElementById('conn-dot').className = 'dot warn'; toast('Connection lost', 'warn'); }
}

/* ── Modal ─────────────────────────────────────────────────── */
function openModal(title, bodyHtml, buttons) {
  document.getElementById('modal-title').textContent = title;
  document.getElementById('modal-body').innerHTML = bodyHtml;
  const acts = document.getElementById('modal-acts');
  acts.innerHTML = '';
  (buttons || []).forEach(b => {
    const btn = document.createElement('button');
    btn.className = 'btn ' + (b.cls || 'btn-s'); btn.textContent = b.label;
    btn.onclick = b.action; acts.appendChild(btn);
  });
  document.getElementById('modal').classList.add('open');
}
function closeModal() { document.getElementById('modal').classList.remove('open'); }

/* ── Browse ────────────────────────────────────────────────── */
const REL_VIEWS = [
  { key: '_rel_user_network', label: 'User → Network', url: '/api/relationships/user-network' },
  { key: '_rel_user_resource', label: 'User → Resource', url: '/api/relationships/user-resource' },
  { key: '_rel_connectivity', label: 'Connectivity', url: '/api/relationships/resource-connectivity' },
];
function renderPicker() {
  if (!S.caps || !S.caps.browsable) return;
  const el = document.getElementById('entity-picker');
  if (el.children.length) return;
  S.caps.browsable.forEach(e => {
    const btn = document.createElement('button');
    btn.className = 'entity-pill'; btn.dataset.key = e.key;
    btn.textContent = e.label; btn.onclick = () => loadEntity(e.key);
    el.appendChild(btn);
  });
  const sep = document.createElement('div'); sep.className = 'picker-sep'; el.appendChild(sep);
  REL_VIEWS.forEach(rv => {
    const btn = document.createElement('button');
    btn.className = 'entity-pill'; btn.dataset.key = rv.key;
    btn.textContent = rv.label; btn.onclick = () => loadRelView(rv);
    el.appendChild(btn);
  });
  restoreBadgesFromCache();
}

function restoreBadgesFromCache() {
  document.querySelectorAll('.entity-pill').forEach(pill => {
    const key = pill.dataset.key;
    if (pill.querySelector('.badge')) return;
    const cached = cacheGet(key);
    if (cached && cached.count && !cached.singleton) {
      const b = document.createElement('span'); b.className = 'badge'; b.textContent = cached.count;
      pill.appendChild(b);
    }
  });
}

async function loadEntity(key) {
  document.querySelectorAll('.entity-pill').forEach(p => p.classList.toggle('on', p.dataset.key === key));
  S.browseEntity = key;
  document.getElementById('search-input').value = '';
  document.getElementById('browse-error').style.display = 'none';
  const cached = S.browseCache[key] || cacheGet(key);
  if (cached) {
    S.browseData = cached; S.browseCache[key] = cached; showBrowseTable(cached); pushUrl();
    return;
  }
  document.getElementById('browse-content').style.display = 'none';
  document.getElementById('browse-empty').style.display = 'none';
  document.getElementById('browse-loading').style.display = 'block';
  const loadStart = Date.now();
  showBanner('Fetching data...');
  document.querySelectorAll('.entity-pill').forEach(p => p.classList.remove('loading'));
  const activePill = document.querySelector('.entity-pill[data-key="' + key + '"]');
  if (activePill) activePill.classList.add('loading');
  const entity = S.caps?.browsable?.find(e => e.key === key);
  const isSingleton = entity?.singleton;

  if (isSingleton) {
    try {
      const r = await fetch('/api/browse/' + key + '?session=' + encodeURIComponent(S.session));
      const d = await r.json();
      if (!r.ok) { showBrowseError(d.error || 'Failed'); return; }
      S.browseData = d; S.browseCache[key] = d; cacheSet(key, d); showBrowseTable(d); pushUrl();
    } catch (e) { showBrowseError(e.message); }
    finally { document.getElementById('browse-loading').style.display = 'none'; hideBanner(); }
    return;
  }

  const cacheTTL = getCacheTTL();
  const rateLimit = parseInt(localStorage.getItem('tg-cache-ttl-reads')) || 60;
  let apiTotal = null;
  let lastCursor = '', lastPage = 0, lastItems = 0;
  S._browseES = null;
  function startStream(resumeCursor, resumePage, resumeItems) {
    let url = '/api/browse/' + key + '/stream?session=' + encodeURIComponent(S.session);
    if (resumeCursor) url += '&resume_cursor=' + encodeURIComponent(resumeCursor) + '&resume_page=' + resumePage + '&resume_items=' + resumeItems;
    if (apiTotal) url += '&total=' + apiTotal;
    // Pass rate config from settings so server uses current values (survives restarts)
    const cfgReads = parseInt(localStorage.getItem('tg-cfg-reads')) || 0;
    const cfgRetries = parseInt(localStorage.getItem('tg-cfg-retries')) || 0;
    if (cfgReads > 0) url += '&reads_per_min=' + cfgReads;
    if (cfgRetries > 0) url += '&max_retries=' + cfgRetries;
    const es = new EventSource(url);
    S._browseES = es;
  es.onmessage = e => {
    const d = JSON.parse(e.data);
    if (d.type === 'start' && d.total) { apiTotal = d.total; }
    if (d.cursor) { lastCursor = d.cursor; lastPage = d.page || lastPage; lastItems = d.items || lastItems; }
    if (d.type === 'throttled') {
      const wait = d.retry_after || 60;
      let remaining = wait;
      const throttleEl = document.getElementById('fb-throttle');
      const banner = document.getElementById('fetch-banner');
      banner.style.borderColor = 'var(--warn)';

      function renderThrottle(secs) {
        throttleEl.style.display = 'block';
        throttleEl.innerHTML = '<div class="ft-main">&#9888; Rate limited — ' + (d.failed||1) + ' request' + ((d.failed||1)>1?'s':'') + ' retrying, waiting ' + secs + 's</div>'
          + '<div class="ft-help">Reduce concurrent requests or reads/min in Settings</div>';
      }
      renderThrottle(wait);
      const timer = setInterval(() => { remaining--; renderThrottle(remaining); if (remaining <= 0) clearInterval(timer); }, 1000);
      return;
    }
    if (d.type === 'retrying') {
      document.getElementById('fb-throttle').style.display = 'none';
      const banner = document.getElementById('fetch-banner');
      banner.style.borderColor = ''; banner.style.background = '';
      return;
    }
    if (d.type === 'pacing' && d.wait > 0.5) {
      updateBanner('<span style="color:var(--dim)">Pacing: waiting ' + d.wait.toFixed(1) + 's to stay within ' + d.rate + ' reads/min</span>');
      return;
    }
    if (d.type === 'progress') {
      const elapsed = Math.round((Date.now() - loadStart) / 1000);
      const total = d.total || apiTotal || 0;
      document.getElementById('fb-throttle').style.display = 'none';
      const banner = document.getElementById('fetch-banner');
      banner.style.borderColor = ''; banner.style.background = '';
      document.getElementById('fb-pause-btn').style.display = 'inline-block';

      let detail = '';
      let pct = 0;
      if (total > 0) {
        pct = Math.round(d.items / total * 100);
        detail = d.items + '/' + total + ' (' + pct + '%)';
      } else {
        detail = d.items + ' items';
      }

      document.getElementById('fetch-banner-text').innerHTML =
        '<strong>' + esc(key) + '</strong> — ' + detail;

      // Progress bar
      const progressEl = document.getElementById('fb-progress');
      const barEl = document.getElementById('fb-progress-bar');
      if (total > 0) {
        progressEl.style.display = 'block';
        barEl.style.width = pct + '%';
      }

      // Operational stats line
      const cfgRate = parseInt(localStorage.getItem('tg-cfg-reads')) || 60;
      const statsEl = document.getElementById('fb-stats');
      const parts = [];
      if (d.total_batches > 1) parts.push('batch ' + d.batch + '/' + d.total_batches);
      if (d.batch_size > 1) parts.push(d.batch_size + ' concurrent');
      if (d.requests) parts.push(d.requests + ' requests');
      parts.push(elapsed + 's elapsed');
      parts.push(cfgRate + ' reads/min');
      statsEl.textContent = parts.join(' · ');
      statsEl.style.display = 'block';
    } else if (d.type === 'complete') {
      es.close(); S._browseES = null;
      document.querySelectorAll('.entity-pill').forEach(p => p.classList.remove('loading'));
      document.getElementById('browse-loading').style.display = 'none';
      const bEl = document.getElementById('fetch-banner');
      bEl.style.borderColor = ''; bEl.style.background = '';
      document.getElementById('fb-progress').style.display = 'none';
      document.getElementById('fb-throttle').style.display = 'none';
      document.getElementById('fb-stats').style.display = 'none';
      document.getElementById('fb-pause-btn').style.display = 'none';
      hideBanner();
      S.browseData = d; S.browseCache[key] = d; S.browseRaw[key] = d.rows;
      cacheSet(key, d); showBrowseTable(d); pushUrl();
    } else if (d.type === 'error') {
      es.close(); S._browseES = null;
      document.querySelectorAll('.entity-pill').forEach(p => p.classList.remove('loading'));
      document.getElementById('browse-loading').style.display = 'none';
      const bEl2 = document.getElementById('fetch-banner');
      bEl2.style.borderColor = ''; bEl2.style.background = '';
      document.getElementById('fb-progress').style.display = 'none';
      document.getElementById('fb-throttle').style.display = 'none';
      document.getElementById('fb-pause-btn').style.display = 'none';
      hideBanner();
      showBrowseError(d.message);
    }
  };
  es.onerror = () => { es.close(); S._browseES = null; document.querySelectorAll('.entity-pill').forEach(p => p.classList.remove('loading')); document.getElementById('browse-loading').style.display = 'none'; hideBanner(); showBrowseError('Connection lost during fetch'); };
  }
  startStream('', 0, 0);
}

function pauseBrowse() {
  if (S._browseES) { S._browseES.close(); S._browseES = null; }
  const banner = document.getElementById('fetch-banner');
  banner.style.borderColor = 'var(--warn)'; banner.style.background = 'var(--warn-bg)';
  updateBanner('<span style="color:var(--warn)">Paused. '
    + '<button class="btn btn-s btn-xs" style="margin-left:6px" onclick="resumeBrowse()">Resume</button> '
    + '<button class="btn btn-s btn-xs" style="margin-left:4px" onclick="openSettings()">Settings</button></span>');
}

function resumeBrowse() {
  if (!S.browseEntity) return;
  const banner = document.getElementById('fetch-banner');
  banner.style.borderColor = ''; banner.style.background = '';
  document.getElementById('browse-loading').style.display = 'block';
  showBanner('Resuming...');
  // The startStream function is scoped inside loadEntity — we need to re-call loadEntity
  // but with resume params. Simplest: clear cache and re-fetch (loses progress)
  // Better: store startStream ref. For now, just re-fetch from scratch.
  delete S.browseCache[S.browseEntity];
  cacheClear(S.browseEntity);
  loadEntity(S.browseEntity);
}

function cleanError(msg) {
  try {
    const m = msg.match(/\{"errors":\[\{"message":"([^"]+)"/);
    if (m) return m[1];
    if (msg.startsWith('HTTP ')) {
      const code = msg.match(/HTTP (\d+)/)?.[1];
      if (code === '401') return 'Authentication failed — check your API key';
      if (code === '400') return 'Request rejected by the API — this feature may require a configuration update';
      if (code === '429') return 'Rate limited — too many requests. Wait and try again';
    }
  } catch(e) {}
  return msg;
}

function showBrowseError(msg) {
  msg = cleanError(msg);
  addNotification(msg);
  document.getElementById('browse-content').style.display = 'none';
  document.getElementById('browse-loading').style.display = 'none';
  document.getElementById('browse-empty').style.display = 'none';
  document.getElementById('browse-error-msg').textContent = msg;
  document.getElementById('browse-error').style.display = 'block';
  toast(msg);
}

function retryBrowse() {
  const banner = document.getElementById('fetch-banner');
  banner.style.borderColor = ''; banner.style.background = '';
  banner.style.display = 'none';
  S.activeFetches = 0;
  if (S.browseEntity) refreshEntity();
}

/* ── localStorage Cache ────────────────────────────────────── */
function getCacheTTL() { const v = parseInt(localStorage.getItem('tg-cache-ttl')); return (v > 0 ? v : 30) * 60 * 1000; }
function cacheKey(entity) { return 'tg-browse-' + S.session + '-' + entity; }
function cacheGet(entity) {
  try {
    const raw = localStorage.getItem(cacheKey(entity));
    if (!raw) return null;
    const cached = JSON.parse(raw);
    cached._age = Date.now() - cached.fetchedAt;
    cached._stale = cached._age > getCacheTTL();
    return cached;
  } catch(e) { return null; }
}
function cacheSet(entity, data) {
  try {
    const entry = { ...data, fetchedAt: Date.now() };
    localStorage.setItem(cacheKey(entity), JSON.stringify(entry));
    const keys = Object.keys(localStorage).filter(k => k.startsWith('tg-browse-'));
    if (keys.length > 20) localStorage.removeItem(keys[0]);
  } catch(e) {}
}
function cacheClear(entity) { localStorage.removeItem(cacheKey(entity)); }
function clearAllCache() {
  Object.keys(localStorage).filter(k => k.startsWith('tg-browse-')).forEach(k => localStorage.removeItem(k));
  S.browseCache = {}; S.browseRaw = {};
  document.querySelectorAll('.entity-pill .badge').forEach(b => { b.textContent = ''; b.style.opacity = '.4'; });
  renderHealthEmpty();
  toast('Cache cleared', 'success');
}
function relativeTime(ms) {
  const sec = Math.round(ms / 1000);
  if (sec < 60) return sec + 's ago';
  const min = Math.round(sec / 60);
  if (min < 60) return min + 'm ago';
  return Math.round(min / 60) + 'h ago';
}

function addNotification(msg) {
  S.notifications.push({ time: new Date().toLocaleTimeString(), msg: msg });
  updateNotifBadge();
}
function updateNotifBadge() {
  const btn = document.getElementById('settings-btn');
  let badge = btn.querySelector('.notif-badge');
  if (S.notifications.length > 0) {
    if (!badge) { badge = document.createElement('span'); badge.className = 'notif-badge'; btn.appendChild(badge); }
    badge.textContent = S.notifications.length;
  } else if (badge) { badge.remove(); }
}

function showBrowseTable(d) {
  document.getElementById('browse-loading').style.display = 'none';
  if (!d.rows.length) {
    document.getElementById('browse-content').style.display = 'none';
    const em = document.getElementById('browse-empty');
    em.textContent = 'No ' + d.label.toLowerCase() + ' found'; em.style.display = 'block'; return;
  }
  document.getElementById('browse-empty').style.display = 'none';
  document.getElementById('browse-content').style.display = 'block';
  document.getElementById('browse-label').innerHTML = esc(d.label) + (d.singleton ? '' : ' &mdash; <span class="ct">' + d.count + '</span>');
  const tbl = document.getElementById('browse-table');

  if (d.singleton && d.rows.length === 1) {
    let h = '<div class="singleton-card">';
    const row = d.rows[0];
    for (const [k, v] of Object.entries(row)) {
      h += '<div class="sc-row"><span class="sc-key">' + esc(k) + '</span><span class="sc-val">';
      if (Array.isArray(v)) {
        h += '<div class="sc-list">' + (v.length ? v.map(item => '<span class="sc-tag">' + esc(String(item)) + '</span>').join('') : '<span style="color:var(--dim)">none</span>') + '</div>';
      } else {
        h += renderCell(v);
      }
      h += '</span></div>';
    }
    h += '</div>';
    tbl.innerHTML = h;
    updateStatusLine(1, 1, d.label);
  } else {
    if (!S.sortCol) { S.sortCol = null; S.sortAsc = true; }
    S.browsePage = 0;
    renderPagedTable(d);
  }

  const age = d.fetchedAt ? Date.now() - d.fetchedAt : 0;
  const tsEl = document.getElementById('browse-ts');
  if (age > getCacheTTL()) {
    tsEl.innerHTML = '<span style="color:var(--warn)">' + relativeTime(age) + ' (stale — click &#8635; to refresh)</span>';
  } else if (age > 0) { tsEl.textContent = 'cached ' + relativeTime(age); }
  else { tsEl.textContent = 'just now'; }
  const pill = document.querySelector('.entity-pill[data-key="' + d.entity + '"]');
  if (pill && !d.singleton) {
    let badge = pill.querySelector('.badge');
    if (!badge) { badge = document.createElement('span'); badge.className = 'badge'; pill.appendChild(badge); }
    badge.textContent = d.count; badge.style.opacity = '1';
  }
  if (d.entity && d.count) {
    updateHealthFromBrowse(d.entity, d.count);
    tryAutoPopulateHealth();
  }
}

function renderPagedTable(d) {
  const tbl = document.getElementById('browse-table');
  const start = S.browsePage * S.pageSize;
  const pageRows = d.rows.slice(start, start + S.pageSize);
  let h = '<thead><tr>';
  d.columns.forEach(c => {
    const arrow = S.sortCol === c.key ? (S.sortAsc ? '&#9650;' : '&#9660;') : '&#8597;';
    h += '<th class="sortable" data-col="' + c.key + '">' + esc(c.label) + '<span class="sort-arrow">' + arrow + '</span></th>';
  });
  h += '</tr></thead><tbody>';
  pageRows.forEach((row, i) => {
    h += '<tr data-idx="' + (start + i) + '" style="cursor:pointer">'; d.columns.forEach(c => { h += '<td>' + renderCell(row[c.key]) + '</td>'; }); h += '</tr>';
  });
  h += '</tbody>'; tbl.innerHTML = h;
  tbl.querySelectorAll('th.sortable').forEach(th => {
    th.addEventListener('click', () => sortTable(th.dataset.col));
    if (th.dataset.col === S.sortCol) th.classList.add(S.sortAsc ? 'sort-asc' : 'sort-desc');
  });
  tbl.querySelectorAll('tbody tr').forEach(tr => tr.addEventListener('click', () => openDetail(parseInt(tr.dataset.idx))));
  const totalPages = Math.ceil(d.rows.length / S.pageSize);
  const end = Math.min(start + S.pageSize, d.rows.length);
  let status = 'Showing ' + (start + 1) + '-' + end + ' of ' + d.rows.length + ' ' + d.label.toLowerCase();
  if (totalPages > 1) {
    status += '  ';
    const el = document.getElementById('browse-status');
    el.innerHTML = esc(status)
      + (S.browsePage > 0 ? '<button class="btn btn-s btn-xs" style="margin-left:8px" onclick="browsePrev()">Prev</button>' : '')
      + (S.browsePage < totalPages - 1 ? '<button class="btn btn-s btn-xs" style="margin-left:4px" onclick="browseNext()">Next</button>' : '');
  } else {
    document.getElementById('browse-status').textContent = status;
  }
}
function browsePrev() { if (S.browsePage > 0) { S.browsePage--; renderPagedTable(S.browseData); } }
function browseNext() { const tp = Math.ceil(S.browseData.rows.length / S.pageSize); if (S.browsePage < tp - 1) { S.browsePage++; renderPagedTable(S.browseData); } }

function renderCell(v) {
  if (v === null || v === undefined) return '<span style="color:var(--dim)">&mdash;</span>';
  if (typeof v === 'boolean') return v ? '<span style="color:var(--accent)">&#10003;</span>' : '<span style="color:var(--dim)">&mdash;</span>';
  if (typeof v === 'number') return '<span style="font-variant-numeric:tabular-nums">' + v + '</span>';
  const s = esc(String(v));
  if (/^(ALIVE|ACTIVE)$/i.test(v)) return '<span class="v-state alive">' + s + '</span>';
  if (/^(DEAD|DISABLED|BLOCKED|REVOKED)/i.test(v)) return '<span class="v-state dead">' + s.replace(/_/g, ' ') + '</span>';
  if (/^(PENDING|PROVISIONED)/i.test(v)) return '<span class="v-state pending">' + s + '</span>';
  return s;
}

function filterTable(term) {
  if (!S.browseData) return;
  const rows = document.querySelectorAll('#browse-table tbody tr');
  const t = term.toLowerCase(); let shown = 0;
  rows.forEach(row => {
    const text = row.textContent.toLowerCase();
    const vis = !t || text.includes(t);
    row.classList.toggle('hidden', !vis);
    if (vis) shown++;
  });
  updateStatusLine(shown, S.browseData.count, S.browseData.label);
  pushUrl();
}

function updateStatusLine(shown, total, label) {
  const el = document.getElementById('browse-status');
  el.textContent = shown === total ? 'Showing ' + total + ' ' + label.toLowerCase()
    : 'Showing ' + shown + ' of ' + total + ' ' + label.toLowerCase();
}

/* ── Fetch Banner Control ──────────────────────────────────── */
function showBanner(text) {
  S.activeFetches++;
  const b = document.getElementById('fetch-banner');
  const t = document.getElementById('fetch-banner-text');
  b.style.display = 'block'; t.textContent = text || 'Fetching...';
}
function updateBanner(text) { document.getElementById('fetch-banner-text').innerHTML = text; }
function hideBanner() {
  S.activeFetches = Math.max(0, S.activeFetches - 1);
  if (S.activeFetches === 0) document.getElementById('fetch-banner').style.display = 'none';
}

/* ── Health ↔ Pill Sync ────────────────────────────────────── */
const HEALTH_TO_ENTITY = {
  networks: 'networks', connectors: 'connectors', resources: 'resources',
  users: 'users', groups: 'groups', service_accounts: 'accounts',
  devices: 'devices', serial_numbers: 'serial_numbers', security_policies: 'policies',
  certificate_authorities: 'cas', gateways: 'gateways', access_requests: 'access_requests',
  webhooks: 'webhooks', dns_profiles: 'dns_security'
};
const ENTITY_TO_HEALTH = Object.fromEntries(Object.entries(HEALTH_TO_ENTITY).map(([k,v]) => [v,k]));

function updatePillsFromHealth(d) {
  for (const [hKey, eKey] of Object.entries(HEALTH_TO_ENTITY)) {
    if (!d[hKey]?.total) continue;
    const pill = document.querySelector('.entity-pill[data-key="' + eKey + '"]');
    if (!pill) continue;
    let badge = pill.querySelector('.badge');
    if (!badge) {
      badge = document.createElement('span'); badge.className = 'badge'; pill.appendChild(badge);
    }
    badge.textContent = d[hKey].total;
    if (!S.browseCache[eKey]) badge.style.opacity = '.4';
  }
}

function updateHealthFromBrowse(entityKey, count) {
  const hKey = ENTITY_TO_HEALTH[entityKey];
  if (!hKey) return;
  const rows = document.querySelectorAll('.health-row');
  for (const row of rows) {
    const label = row.querySelector('.hr-label');
    if (label && label.textContent.toLowerCase().includes(hKey.replace('_', ' ').split('_')[0])) {
      const stats = row.querySelector('.hr-stats');
      if (stats) {
        const first = stats.querySelector('.hr-dim, .hr-good');
        if (first) first.textContent = count;
      }
      break;
    }
  }
}

function tryAutoPopulateHealth() {
  renderHealthEmpty();
}

/* ── Relationship Views ────────────────────────────────────── */
async function loadRelView(rv) {
  document.querySelectorAll('.entity-pill').forEach(p => p.classList.toggle('on', p.dataset.key === rv.key));
  S.browseEntity = rv.key;
  document.getElementById('search-input').value = '';
  const cached = S.browseCache[rv.key] || cacheGet(rv.key);
  if (cached) { S.browseData = cached; S.browseCache[rv.key] = cached; showBrowseTable(cached); return; }
  document.getElementById('browse-content').style.display = 'none'; document.getElementById('browse-loading').style.display = 'block';
  document.getElementById('browse-empty').style.display = 'none';
  try {
    const r = await fetch(rv.url + '?session=' + encodeURIComponent(S.session));
    const d = await r.json();
    if (!r.ok) { toast(d.error || 'Failed'); return; }
    S.browseData = d; S.browseCache[rv.key] = d; cacheSet(rv.key, d); showBrowseTable(d);
  } catch (e) { toast(e.message); }
  finally { document.getElementById('browse-loading').style.display = 'none'; }
}

/* ── Refresh ──────────────────────────────────────────────── */
function refreshEntity() {
  if (!S.browseEntity) return;
  delete S.browseCache[S.browseEntity];
  cacheClear(S.browseEntity);
  const rv = REL_VIEWS.find(r => r.key === S.browseEntity);
  if (rv) loadRelView(rv); else loadEntity(S.browseEntity);
}

/* ── Cell Copy ────────────────────────────────────────────── */
document.addEventListener('DOMContentLoaded', () => {
  document.getElementById('browse-table')?.addEventListener('click', e => {
    const td = e.target.closest('td');
    if (!td) return;
    const text = td.textContent.trim();
    if (!text || text === '—') return;
    navigator.clipboard.writeText(text).then(() => {
      const tip = document.createElement('span'); tip.className = 'copied-tip'; tip.textContent = 'Copied';
      td.appendChild(tip); setTimeout(() => tip.remove(), 800);
    });
  });
});

/* ── Deep Linking ─────────────────────────────────────────── */
function applyDeepLink() {
  const params = new URLSearchParams(window.location.search);
  const entity = params.get('entity');
  const search = params.get('search');
  if (entity && S.connected) {
    const rv = REL_VIEWS.find(r => r.key === entity);
    const p = rv ? loadRelView(rv) : loadEntity(entity);
    if (p && p.then) p.then(() => { if (search) { document.getElementById('search-input').value = search; filterTable(search); } });
  }
}
function pushUrl() {
  if (!S.browseEntity) return;
  const search = document.getElementById('search-input')?.value || '';
  const params = new URLSearchParams();
  params.set('entity', S.browseEntity);
  if (search) params.set('search', search);
  history.replaceState(null, '', '?' + params.toString());
}

/* ── Help Tour ────────────────────────────────────────────── */
function showHelp() {
  openModal('Quick Guide', '<div style="font-size:13px;line-height:1.8">'
    + '<p><strong>Entity Picker</strong> — click any pill to browse. Relationship views are after the separator.</p>'
    + '<p><strong>Search</strong> — filter box searches visible columns. Header search searches ALL entities.</p>'
    + '<p><strong>Click a row</strong> — opens detail panel with all fields and copy buttons.</p>'
    + '<p><strong>Click a cell</strong> — copies the value to clipboard.</p>'
    + '<p><strong>Column headers</strong> — click to sort ascending/descending.</p>'
    + '<p><strong>CSV / JSON</strong> — download the current view.</p>'
    + '<p><strong>Export All</strong> — full tenant snapshot as ZIP.</p>'
    + '<p><strong>Import</strong> — upload export ZIP, review diff, then apply.</p>'
    + '<p><strong>Keyboard</strong> — <code>/</code> search, <code>1-9</code> switch entities, <code>Esc</code> close.</p>'
    + '<p><strong>Settings</strong> — gear icon for request config and read-only mode.</p></div>',
    [{ label: 'Got it', cls: 'btn-p', action: closeModal }]);
}

/* ── Health Dashboard ──────────────────────────────────────── */
function loadHealthFromCache() {
  const cached = cacheGet('_health');
  if (cached) {
    renderHealth(cached);
    updatePillsFromHealth(cached);
    return;
  }
  const built = buildHealthFromBrowseCache();
  if (built && Object.values(built).some(v => v.total > 0)) {
    renderHealth(built);
    updatePillsFromHealth(built);
    return;
  }
  renderHealthEmpty();
}

function renderHealthEmpty() {
  const built = buildHealthFromBrowseCache();
  function s(val, cls) { return '<span class="hr-' + cls + '">' + val + '</span>'; }
  function v(hKey, fields) {
    const d = built?.[hKey];
    if (!d || !d.total) return '<span class="hr-dim">&mdash;</span>';
    let parts = [s(d.total, 'dim') + ' total'];
    fields.forEach(f => {
      const val = d[f];
      if (val !== undefined && val !== null) { parts.push(s(val, val > 0 ? 'good' : 'dim') + ' ' + f); }
      else { parts.push(s('—', 'dim') + ' ' + f); }
    });
    return parts.join(', ');
  }
  const g = document.getElementById('health-grid');
  g.innerHTML =
    '<div class="health-card"><div class="health-cat">Network</div>'
    + '<div class="health-row"><span class="hr-label">Networks</span><span class="hr-stats">' + v('networks', ['online']) + '</span></div>'
    + '<div class="health-row"><span class="hr-label">Connectors</span><span class="hr-stats">' + v('connectors', ['online']) + '</span></div>'
    + '<div class="health-row"><span class="hr-label">Resources</span><span class="hr-stats">' + v('resources', ['reachable']) + '</span></div>'
    + '</div>'
    + '<div class="health-card"><div class="health-cat">Team</div>'
    + '<div class="health-row"><span class="hr-label">Users</span><span class="hr-stats">' + v('users', ['synced', 'manual']) + '</span></div>'
    + '<div class="health-row"><span class="hr-label">Groups</span><span class="hr-stats">' + v('groups', ['synced', 'manual']) + '</span></div>'
    + '<div class="health-row"><span class="hr-label">Svc Accounts</span><span class="hr-stats">' + v('service_accounts', ['active']) + '</span></div>'
    + '</div>'
    + '<div class="health-card"><div class="health-cat">Devices</div>'
    + '<div class="health-row"><span class="hr-label">Devices</span><span class="hr-stats">' + v('devices', []) + '</span></div>'
    + '<div class="health-row"><span class="hr-label">Serials</span><span class="hr-stats">' + v('serial_numbers', ['matched', 'unmatched']) + '</span></div>'
    + '</div>'
    + '<div class="health-card"><div class="health-cat">Policies</div>'
    + '<div class="health-row"><span class="hr-label">Security Policies</span><span class="hr-stats">' + v('security_policies', []) + '</span></div>'
    + '</div>'
    + '<div class="health-card"><div class="health-cat">PAM</div>'
    + '<div class="health-row"><span class="hr-label">Certificate Authorities</span><span class="hr-stats">' + v('certificate_authorities', ['ssh', 'x509']) + '</span></div>'
    + '<div class="health-row"><span class="hr-label">Gateways</span><span class="hr-stats">' + v('gateways', ['ssh_enabled', 'tls_enabled']) + '</span></div>'
    + '</div>'
    + '<div class="health-card"><div class="health-cat">Access</div>'
    + '<div class="health-row"><span class="hr-label">Access Requests</span><span class="hr-stats">' + v('access_requests', ['PENDING', 'APPROVED', 'DENIED']) + '</span></div>'
    + '</div>'
    + '<div class="health-card"><div class="health-cat">Internet Security</div>'
    + '<div class="health-row"><span class="hr-label">DNS Profiles</span><span class="hr-stats">' + v('dns_profiles', []) + '</span></div>'
    + '</div>';
  document.getElementById('health-panel').style.display = 'block';
}

function buildHealthFromBrowseCache() {
  const d = {};
  const map = Object.fromEntries(Object.entries(HEALTH_TO_ENTITY).map(([h,e]) => [e,h]));
  let found = 0;
  for (const [eKey, hKey] of Object.entries(map)) {
    const c = S.browseCache[eKey] || cacheGet(eKey);
    if (c?.rows && c.count !== undefined) {
      const stats = { total: c.count };
      if (eKey === 'groups') {
        stats.synced = c.rows.filter(r => r.type === 'SYNCED').length;
        stats.manual = c.rows.filter(r => r.type === 'MANUAL').length;
      } else if (eKey === 'users') {
        stats.synced = 0; stats.manual = c.count;
      } else if (eKey === 'connectors') {
        stats.online = c.rows.filter(r => r.state === 'ALIVE').length;
      } else if (eKey === 'cas') {
        stats.ssh = c.rows.filter(r => r.fingerprint !== undefined && r.fingerprint !== null).length;
        stats.x509 = c.count - stats.ssh;
      } else if (eKey === 'gateways') {
        stats.ssh_enabled = c.rows.filter(r => r['sshCA.name']).length;
        stats.tls_enabled = c.rows.filter(r => r['x509CA.name']).length;
      } else if (eKey === 'access_requests') {
        c.rows.forEach(r => { const st = r.status || 'UNKNOWN'; stats[st] = (stats[st]||0) + 1; });
      }
      d[hKey] = stats; found++;
    } else if (c?.count !== undefined) {
      d[hKey] = { total: c.count }; found++;
    }
  }
  return found > 0 ? d : null;
}

async function loadHealthDashboard(force) {
  if (!force) {
    const built = buildHealthFromBrowseCache();
    const totalEntities = Object.keys(HEALTH_TO_ENTITY).length;
    const cachedEntities = built ? Object.values(built).filter(v => v.total !== undefined).length : 0;
    if (built && cachedEntities >= totalEntities) {
      renderHealth(built); updatePillsFromHealth(built);
      cacheSet('_health', built);
      toast('Overview built from cached data', 'success');
      return;
    }
  }
  renderHealthEmpty();
  document.getElementById('health-panel').style.display = 'block';
  showBanner('Loading tenant overview...');
  const hStart = Date.now();
  const hTimer = setInterval(() => { updateBanner('Loading tenant overview... ' + Math.round((Date.now()-hStart)/1000) + 's'); }, 1000);
  try {
    const r = await fetch('/api/health-dashboard?session=' + encodeURIComponent(S.session));
    const d = await r.json();
    cacheSet('_health', d);
    renderHealth(d);
    updatePillsFromHealth(d);
    clearInterval(hTimer); hideBanner();
  } catch (e) { console.error('Health dashboard:', e); clearInterval(hTimer); hideBanner(); }
}

function renderHealth(d) {
  function row(label, stats) {
    return '<div class="health-row"><span class="hr-label">' + label + '</span><span class="hr-stats">' + stats + '</span></div>';
  }
  function s(val, cls) { return '<span class="hr-' + cls + '">' + val + '</span>'; }

  const g = document.getElementById('health-grid');
  g.innerHTML =
    '<div class="health-card"><div class="health-cat">Network</div>'
    + row('Networks', s(d.networks?.total||0, 'dim') + ' total, ' + s(d.networks?.online||0, 'good') + ' online')
    + row('Connectors', s(d.connectors?.total||0, 'dim') + ' total, ' + s(d.connectors?.online||0, 'good') + ' online')
    + row('Resources', s(d.resources?.total||0, 'dim') + ' total, ' + s(d.resources?.reachable||0, 'good') + ' reachable')
    + '</div>'
    + '<div class="health-card"><div class="health-cat">Team</div>'
    + row('Users', s(d.users?.total||0, 'dim') + ' total, ' + s(d.users?.synced||0, 'good') + ' synced, ' + s(d.users?.manual||0, 'dim') + ' manual')
    + row('Groups', s(d.groups?.total||0, 'dim') + ' total, ' + s(d.groups?.synced||0, 'good') + ' synced, ' + s(d.groups?.manual||0, 'dim') + ' manual')
    + row('Svc Accounts', s(d.service_accounts?.total||0, 'dim') + ' total, ' + s(d.service_accounts?.active||0, 'good') + ' active, '
      + s(d.service_accounts?.keys||0, 'dim') + ' keys, ' + s(d.service_accounts?.active_keys||0, 'good') + ' active')
    + '</div>'
    + '<div class="health-card"><div class="health-cat">Devices</div>'
    + row('Devices', s(d.devices?.total||0, 'dim') + ' total'
      + (d.devices?.macOS ? ', ' + s(d.devices.macOS, 'dim') + ' macOS' : '')
      + (d.devices?.Windows ? ', ' + s(d.devices.Windows, 'dim') + ' Win' : '')
      + (d.devices?.iOS ? ', ' + s(d.devices.iOS, 'dim') + ' iOS' : '')
      + (d.devices?.Android ? ', ' + s(d.devices.Android, 'dim') + ' Android' : '')
      + (d.devices?.Linux ? ', ' + s(d.devices.Linux, 'dim') + ' Linux' : ''))
    + row('Serials', s(d.serial_numbers?.total||0, 'dim') + ' total, ' + s(d.serial_numbers?.matched||0, 'good') + ' matched, '
      + s(d.serial_numbers?.unmatched||0, d.serial_numbers?.unmatched ? 'bad' : 'dim') + ' unmatched')
    + '</div>'
    + '<div class="health-card"><div class="health-cat">Policies</div>'
    + row('Security Policies', s(d.security_policies?.total||0, 'dim') + ' total')
    + '</div>'
    + '<div class="health-card"><div class="health-cat">PAM</div>'
    + row('Cert Authorities', s(d.certificate_authorities?.total||0, 'dim') + ' total, ' + s(d.certificate_authorities?.ssh||0, 'good') + ' SSH, ' + s(d.certificate_authorities?.x509||0, 'good') + ' X509')
    + row('Gateways', s(d.gateways?.total||0, 'dim') + ' total, ' + s(d.gateways?.ssh_enabled||0, 'good') + ' SSH, ' + s(d.gateways?.tls_enabled||0, 'good') + ' TLS')
    + '</div>'
    + '<div class="health-card"><div class="health-cat">Access</div>'
    + row('Access Requests', s(d.access_requests?.total||0, 'dim') + ' total'
      + (d.access_requests?.PENDING ? ', ' + s(d.access_requests.PENDING, 'bad') + ' pending' : '')
      + (d.access_requests?.APPROVED ? ', ' + s(d.access_requests.APPROVED, 'good') + ' approved' : '')
      + (d.access_requests?.DENIED ? ', ' + s(d.access_requests.DENIED, 'dim') + ' denied' : ''))
    + '</div>'
    + '<div class="health-card"><div class="health-cat">Internet Security</div>'
    + row('DNS Profiles', s(d.dns_profiles?.total||0, 'dim') + ' total')
    + '</div>'
    + '';
  document.getElementById('health-panel').style.display = 'block';
}

/* ── Detail Panel ─────────────────────────────────────────── */
function openDetail(idx) {
  if (!S.browseData || !S.browseData.rows[idx]) return;
  const row = S.browseData.rows[idx];
  const name = row[S.browseData.columns[0]?.key] || 'Detail';
  document.getElementById('detail-title').textContent = esc(String(name));
  let h = '';
  for (const [k, v] of Object.entries(row)) {
    h += '<div class="dp-row"><div class="dp-key"><span>' + esc(k) + '</span>'
      + '<button class="dp-copy" onclick="copyVal(this)" data-val="' + esc(String(v ?? '')) + '">copy</button></div>';
    if (v && typeof v === 'object') {
      h += '<div class="dp-nested">' + esc(JSON.stringify(v, null, 2)) + '</div>';
    } else {
      h += '<div class="dp-val">' + renderCell(v) + '</div>';
    }
    h += '</div>';
  }
  document.getElementById('detail-body').innerHTML = h;
  document.getElementById('detail-overlay').classList.add('open');
  document.getElementById('detail-panel').classList.add('open');
}
function closeDetail() {
  document.getElementById('detail-overlay').classList.remove('open');
  document.getElementById('detail-panel').classList.remove('open');
}
function copyVal(btn) {
  navigator.clipboard.writeText(btn.dataset.val).then(() => toast('Copied', 'success'));
}

/* ── Column Sorting ───────────────────────────────────────── */
function sortTable(col) {
  if (!S.browseData) return;
  if (S.sortCol === col) S.sortAsc = !S.sortAsc;
  else { S.sortCol = col; S.sortAsc = true; }
  S.browseData.rows.sort((a, b) => {
    let va = a[col], vb = b[col];
    if (va === null || va === undefined) va = '';
    if (vb === null || vb === undefined) vb = '';
    if (typeof va === 'number' && typeof vb === 'number') return S.sortAsc ? va - vb : vb - va;
    return S.sortAsc ? String(va).localeCompare(String(vb)) : String(vb).localeCompare(String(va));
  });
  S.browsePage = 0;
  renderPagedTable(S.browseData);
}

/* ── Global Search ────────────────────────────────────────── */
let gsTimeout = null;
function debounceGlobalSearch(val) {
  clearTimeout(gsTimeout);
  if (!val.trim()) { document.getElementById('gs-results').classList.remove('open'); return; }
  gsTimeout = setTimeout(() => runGlobalSearch(val.trim()), 300);
}
async function runGlobalSearch(term) {
  const results = document.getElementById('gs-results');
  const cached = [];
  for (const [key, data] of Object.entries(S.browseCache)) {
    const matches = data.rows.filter(r => Object.values(r).some(v => v !== null && String(v).toLowerCase().includes(term.toLowerCase())));
    if (matches.length) cached.push({ entity: key, label: data.label, matches, count: matches.length });
  }
  if (cached.length) { renderSearchResults(cached, term); return; }
  try {
    const r = await fetch('/api/search?q=' + encodeURIComponent(term) + '&session=' + encodeURIComponent(S.session));
    const d = await r.json();
    if (d.results) renderSearchResults(d.results, term);
  } catch (e) { console.error(e); }
}
function renderSearchResults(groups, term) {
  const el = document.getElementById('gs-results');
  if (!groups.length) { el.classList.remove('open'); return; }
  let h = '';
  groups.forEach(g => {
    h += '<div class="sr-group"><div class="sr-group-label">' + esc(g.label) + ' (' + g.count + ')</div>';
    g.matches.slice(0, 5).forEach(m => {
      const first = Object.values(m).find(v => v !== null && String(v).toLowerCase().includes(term.toLowerCase()));
      h += '<div class="sr-item" onclick="goToSearchResult(\\'' + g.entity + '\\',\\'' + esc(term) + '\\')">' + esc(String(first ?? '')) + '</div>';
    });
    if (g.count > 5) h += '<div class="sr-item" style="color:var(--dim)">+' + (g.count - 5) + ' more</div>';
    h += '</div>';
  });
  el.innerHTML = h; el.classList.add('open');
}
function goToSearchResult(entity, term) {
  document.getElementById('gs-results').classList.remove('open');
  document.getElementById('gs-input').value = '';
  loadEntity(entity).then(() => {
    document.getElementById('search-input').value = term;
    filterTable(term);
  });
}
document.addEventListener('click', e => {
  if (!e.target.closest('.global-search')) document.getElementById('gs-results')?.classList.remove('open');
});

/* ── Read-Only Mode ───────────────────────────────────────── */
function applyReadOnly() {
  const btn = document.getElementById('import-btn');
  const badge = document.getElementById('ro-badge');
  if (btn) { btn.disabled = S.readOnly; btn.title = S.readOnly ? 'Read-only mode active' : ''; }
  if (badge) badge.style.display = S.readOnly ? 'inline-block' : 'none';
}
function toggleReadOnly() {
  S.readOnly = !S.readOnly;
  localStorage.setItem('tg-readonly', S.readOnly);
  applyReadOnly();
}

/* ── Settings Modal ───────────────────────────────────────── */
async function openSettings() {
  const [cfg, ver, cli, webui] = await Promise.all([
    fetch('/api/config?session=' + encodeURIComponent(S.session || '')).then(r => r.json()),
    fetch('/api/versions').then(r => r.json()).catch(() => ({})),
    fetch('/api/cli-info').then(r => r.json()).catch(() => ({})),
    fetch('/api/webui-info').then(r => r.json()).catch(() => ({}))
  ]);
  openModal('Settings', ''
    + '<div style="font-size:11px;color:var(--dim);text-transform:uppercase;letter-spacing:.08em;margin-bottom:var(--sp-2)">API Rate Limits <span style="text-transform:none;letter-spacing:0">(adjust if your account has custom limits)</span></div>'
    + '<div class="settings-grid">'
    + '<div class="settings-field"><label>Reads / min</label><input type="number" id="cfg-reads" value="' + (cfg.reads_per_min||60) + '" min="1" max="10000"><div style="font-size:10px;color:var(--dim);margin-top:2px">Default: 60. Set higher to remove client-side pacing (API latency is typically the bottleneck). 429 retries still apply.</div></div>'
    + '<div class="settings-field"><label>Writes / min</label><input type="number" id="cfg-writes" value="' + (cfg.writes_per_min||20) + '" min="1" max="10000"><div style="font-size:10px;color:var(--dim);margin-top:2px">Default: 20. Applies to import/create operations.</div></div>'
    + '<div class="settings-field"><label>Max concurrent</label><input type="number" id="cfg-concurrent" value="' + (cfg.max_concurrent||10) + '" min="1" max="50"><div style="font-size:10px;color:var(--dim);margin-top:2px">Default: 10. Max parallel API requests per browse. Higher = faster but uses more API quota.</div></div>'
    + '<div class="settings-field"><label>Page size</label><input type="number" id="cfg-pagesize" value="' + (cfg.page_size||50) + '" min="1" max="500"><div style="font-size:10px;color:var(--dim);margin-top:2px">Default: 50. Items per page (API max is typically 50).</div></div>'
    + '</div>'
    + '<div style="margin-top:var(--sp-4);padding-top:var(--sp-3);border-top:1px solid var(--border)">'
    + '<div style="font-size:11px;color:var(--dim);text-transform:uppercase;letter-spacing:.08em;margin-bottom:var(--sp-2)">Retry Settings</div>'
    + '<div class="settings-grid">'
    + '<div class="settings-field"><label>Max retries</label><input type="number" id="cfg-retries" value="' + (cfg.max_retries||3) + '" min="0" max="10"><div style="font-size:10px;color:var(--dim);margin-top:2px">Retries on rate-limited (429) responses</div></div>'
    + '<div class="settings-field"><label>Throttle wait (s)</label><input type="number" id="cfg-throttle" value="' + (cfg.throttle_wait||60) + '" min="1" max="300"><div style="font-size:10px;color:var(--dim);margin-top:2px">Seconds to wait between retries</div></div>'
    + '<div class="settings-field"><label>Timeout (s)</label><input type="number" id="cfg-timeout" value="' + (cfg.timeout||30) + '" min="5" max="120"><div style="font-size:10px;color:var(--dim);margin-top:2px">Max wait per API request</div></div>'
    + '<div class="settings-field"><label>Cache (min)</label><input type="number" id="cfg-cache" value="' + (parseInt(localStorage.getItem('tg-cache-ttl'))||30) + '" min="0" max="1440"><div style="font-size:10px;color:var(--dim);margin-top:2px">Browse data cache duration. 0 = no cache.</div>'
    + '<button class="btn btn-s btn-xs" style="margin-top:6px" onclick="clearAllCache()">Clear All Cache</button></div>'
    + '</div></div>'
    + '<div style="margin-top:var(--sp-4);padding-top:var(--sp-3);border-top:1px solid var(--border)">'
    + '<div style="font-size:11px;color:var(--dim);text-transform:uppercase;letter-spacing:.08em;margin-bottom:var(--sp-2)">Safety</div>'
    + '<label style="cursor:pointer;font-size:13px;color:var(--text);display:flex;align-items:center;gap:var(--sp-2)">'
    + '<input type="checkbox" id="cfg-readonly" ' + (S.readOnly?'checked':'') + ' style="accent-color:var(--accent)"> Read-only mode <span style="font-size:11px;color:var(--dim)">(disables Import and session delete)</span></label></div>'
    + '<div style="margin-top:var(--sp-4);padding-top:var(--sp-3);border-top:1px solid var(--border)">'
    + '<div style="font-size:11px;color:var(--dim);text-transform:uppercase;letter-spacing:.08em;margin-bottom:var(--sp-2)">Performance Test</div>'
    + '<div style="font-size:11px;color:var(--dim);margin-bottom:var(--sp-2)">Tests API connectivity, latency, and parallel fetch with the settings above (saves first).</div>'
    + '<button class="btn btn-p btn-xs" id="perf-test-btn" onclick="runPerfTest()">Run Performance Test</button>'
    + '<div id="perf-test-results" style="margin-top:var(--sp-2);font-family:var(--mono);font-size:11px"></div>'
    + '</div>'
    + (S.notifications.length ? '<div style="margin-top:var(--sp-4);padding-top:var(--sp-3);border-top:1px solid var(--border)">'
    + '<div style="font-size:11px;color:var(--dim);text-transform:uppercase;letter-spacing:.08em;margin-bottom:var(--sp-2)">Recent Errors <button class="btn btn-s btn-xs" onclick="S.notifications=[];updateNotifBadge();openSettings()" style="margin-left:var(--sp-2)">Clear</button></div>'
    + S.notifications.slice(-5).map(n => '<div style="font-family:var(--mono);font-size:11px;padding:var(--sp-1) 0;border-bottom:1px solid rgba(128,128,128,.1)"><span style="color:var(--dim)">' + esc(n.time) + '</span> <span style="color:var(--err)">' + esc(n.msg) + '</span></div>').join('')
    + '</div>' : '')
    + '<div style="margin-top:var(--sp-4);padding-top:var(--sp-3);border-top:1px solid var(--border)">'
    + '<div style="font-size:11px;color:var(--dim);text-transform:uppercase;letter-spacing:.08em;margin-bottom:var(--sp-2)">CLI Dependency</div>'
    + '<div style="font-family:var(--mono);font-size:11px;margin-bottom:var(--sp-2)">'
    + '<div>Package: tgcli <span style="color:var(--accent)">' + esc(cli.version || '?') + '</span></div>'
    + (cli.editable ? '<div>Source: ' + esc((cli.source || '').split('/').slice(-2).join('/')) + ' (editable)</div>' : '')
    + (cli.branch ? '<div>Branch: <strong style="color:var(--bright)">' + esc(cli.branch) + '</strong></div>' : '')
    + '</div>'
    + (cli.editable && cli.branches?.length ? '<div style="display:flex;gap:var(--sp-2);align-items:center;margin-bottom:var(--sp-2)">'
      + '<select id="cli-branch-sel" style="background:var(--input);border:1px solid var(--border);color:var(--text);padding:4px 8px;border-radius:4px;font-family:var(--mono);font-size:11px">'
      + cli.branches.map(b => '<option value="' + esc(b) + '"' + (b === cli.branch ? ' selected' : '') + '>' + esc(b) + '</option>').join('')
      + '</select>'
      + '<button class="btn btn-s btn-xs" onclick="switchCliBranch()">Switch</button>'
      + '<button class="btn btn-s btn-xs" onclick="pullCli()">Pull</button>'
      + '<span id="cli-status" style="font-size:10px;color:var(--dim)"></span>'
      + '</div>' : '')
    + '</div>'
    + '<div style="margin-top:var(--sp-4);padding-top:var(--sp-3);border-top:1px solid var(--border)">'
    + '<div style="font-size:11px;color:var(--dim);text-transform:uppercase;letter-spacing:.08em;margin-bottom:var(--sp-2)">Web UI</div>'
    + '<div style="font-family:var(--mono);font-size:11px;margin-bottom:var(--sp-2)">'
    + '<div>Package: tgcli-web-py <span style="color:var(--accent)">' + esc(webui.version || '?') + '</span></div>'
    + (webui.editable ? '<div>Source: ' + esc((webui.source || '').split('/').slice(-2).join('/')) + ' (editable)</div>' : '')
    + (webui.branch ? '<div>Branch: <strong style="color:var(--bright)">' + esc(webui.branch) + '</strong></div>' : '')
    + '</div>'
    + (webui.editable && webui.branches?.length ? '<div style="display:flex;gap:var(--sp-2);align-items:center;margin-bottom:var(--sp-2)">'
      + '<select id="webui-branch-sel" style="background:var(--input);border:1px solid var(--border);color:var(--text);padding:4px 8px;border-radius:4px;font-family:var(--mono);font-size:11px">'
      + webui.branches.map(b => '<option value="' + esc(b) + '"' + (b === webui.branch ? ' selected' : '') + '>' + esc(b) + '</option>').join('')
      + '</select>'
      + '<button class="btn btn-s btn-xs" onclick="switchWebuiBranch()">Switch</button>'
      + '<button class="btn btn-s btn-xs" onclick="pullWebui()">Pull</button>'
      + '<span id="webui-status" style="font-size:10px;color:var(--dim)"></span>'
      + '</div>' : '')
    + '<button class="btn btn-s btn-xs" onclick="restartServer()" style="margin-top:var(--sp-2)">Restart Server</button>'
    + '</div>'
    + '<div style="margin-top:var(--sp-4);padding-top:var(--sp-3);border-top:1px solid var(--border)">'
    + '<div style="font-size:11px;color:var(--dim);text-transform:uppercase;letter-spacing:.08em;margin-bottom:var(--sp-2)">Versions</div>'
    + '<div style="font-family:var(--mono);font-size:12px;display:flex;gap:var(--sp-4);margin-bottom:var(--sp-3)">'
    + '<span>tgcli: <span style="color:var(--accent)">' + esc(ver.tgcli || '?') + '</span></span>'
    + '<span>tgcli-web-py: <span style="color:var(--accent)">' + esc(ver['tgcli-web-py'] || '?') + '</span></span></div>'
    + '<div style="display:flex;gap:var(--sp-2);align-items:center;flex-wrap:wrap">'
    + '<button class="btn btn-s btn-xs" id="update-check-btn" onclick="checkUpdates()">Check for Updates</button>'
    + '<button class="btn btn-s btn-xs" id="update-run-btn" onclick="runUpdate()" style="display:none">Update Now</button>'
    + '<span id="update-status" style="font-size:11px;color:var(--dim)"></span></div></div>', [
    { label: 'Cancel', cls: 'btn-s', action: closeModal },
    { label: 'Save', cls: 'btn-p', action: saveSettings }
  ]);
}

async function switchCliBranch() {
  const sel = document.getElementById('cli-branch-sel');
  const status = document.getElementById('cli-status');
  if (!sel?.value) return;
  status.textContent = 'Switching...'; status.style.color = 'var(--dim)';
  try {
    const r = await fetch('/api/cli/switch-branch', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ branch: sel.value }) });
    const d = await r.json();
    if (d.ok) { status.textContent = 'Switched! Restart server.'; status.style.color = 'var(--accent)'; }
    else { status.textContent = d.error || 'Failed'; status.style.color = 'var(--err)'; }
  } catch (e) { status.textContent = e.message; status.style.color = 'var(--err)'; }
}

async function pullCli() {
  const status = document.getElementById('cli-status');
  status.textContent = 'Pulling...'; status.style.color = 'var(--dim)';
  try {
    const r = await fetch('/api/cli/pull', { method: 'POST' });
    const d = await r.json();
    if (d.ok) { status.textContent = 'Updated! Restart server.'; status.style.color = 'var(--accent)'; }
    else { status.textContent = d.error || 'Failed'; status.style.color = 'var(--err)'; }
  } catch (e) { status.textContent = e.message; status.style.color = 'var(--err)'; }
}

async function switchWebuiBranch() {
  const sel = document.getElementById('webui-branch-sel');
  const status = document.getElementById('webui-status');
  if (!sel?.value) return;
  status.textContent = 'Switching...'; status.style.color = 'var(--dim)';
  try {
    const r = await fetch('/api/webui/switch-branch', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ branch: sel.value }) });
    const d = await r.json();
    status.textContent = d.ok ? 'Switched! Restart to apply.' : (d.error || 'Failed');
    status.style.color = d.ok ? 'var(--accent)' : 'var(--err)';
  } catch(e) { status.textContent = e.message; status.style.color = 'var(--err)'; }
}

async function pullWebui() {
  const status = document.getElementById('webui-status');
  status.textContent = 'Pulling...'; status.style.color = 'var(--dim)';
  try {
    const r = await fetch('/api/webui/pull', { method: 'POST' });
    const d = await r.json();
    status.textContent = d.ok ? 'Pulled! Restart to apply.' : (d.error || 'Pull failed');
    status.style.color = d.ok ? 'var(--accent)' : 'var(--err)';
  } catch(e) { status.textContent = e.message; status.style.color = 'var(--err)'; }
}

async function restartServer() {
  if (!confirm('Restart the server? The page will reload.')) return;
  try {
    await fetch('/api/restart', { method: 'POST' });
    toast('Restarting — waiting for server...', 'success');
    closeModal();
    showBanner('Restarting server...');
    let attempts = 0;
    const poll = setInterval(async () => {
      attempts++;
      updateBanner('Restarting server... ' + (attempts * 2) + 's');
      try {
        const r = await fetch('/api/capabilities', { signal: AbortSignal.timeout(2000) });
        if (r.ok) { clearInterval(poll); hideBanner(); location.reload(); }
      } catch(e) {}
      if (attempts > 30) { clearInterval(poll); hideBanner(); toast('Server did not restart within 60s. Check terminal.', 'error'); }
    }, 2000);
  } catch(e) { toast('Restart failed: ' + e.message, 'error'); }
}

async function checkUpdates() {
  const status = document.getElementById('update-status');
  status.textContent = 'Checking...'; status.style.color = 'var(--dim)';
  try {
    const ver = await fetch('/api/versions').then(r => r.json());
    const pypi = await Promise.all([
      fetch('https://pypi.org/pypi/tgcli/json').then(r => r.json()).catch(() => null),
      fetch('https://pypi.org/pypi/tgcli-web-py/json').then(r => r.json()).catch(() => null)
    ]);
    const latest1 = pypi[0]?.info?.version || '?';
    const latest2 = pypi[1]?.info?.version || '?';
    const upToDate = ver.tgcli === latest1 && ver['tgcli-web-py'] === latest2;
    if (upToDate) {
      status.textContent = 'All packages up to date'; status.style.color = 'var(--accent)';
    } else {
      status.innerHTML = 'Updates available: tgcli ' + esc(ver.tgcli) + ' → ' + esc(latest1) + ', tgcli-web-py ' + esc(ver['tgcli-web-py']) + ' → ' + esc(latest2);
      status.style.color = 'var(--warn)';
      document.getElementById('update-run-btn').style.display = 'inline-block';
    }
  } catch (e) { status.textContent = 'Failed to check: ' + e.message; status.style.color = 'var(--err)'; }
}

async function runUpdate() {
  const status = document.getElementById('update-status');
  document.getElementById('update-run-btn').disabled = true;
  status.textContent = 'Updating...'; status.style.color = 'var(--dim)';
  try {
    const r = await fetch('/api/update', { method: 'POST' });
    const d = await r.json();
    if (d.ok) {
      status.innerHTML = 'Updated. Restart server to apply: <code style="background:var(--input);padding:2px 6px;border-radius:3px">tgcli-web serve</code>';
      status.style.color = 'var(--accent)';
    } else { status.textContent = d.error || 'Update failed'; status.style.color = 'var(--err)'; }
  } catch (e) { status.textContent = e.message; status.style.color = 'var(--err)'; }
}

async function runPerfTest() {
  const btn = document.getElementById('perf-test-btn');
  const out = document.getElementById('perf-test-results');
  btn.disabled = true; btn.textContent = 'Running...';
  out.innerHTML = '';

  // Save settings first so the test uses current values
  const cfg = {
    session: S.session || '',
    reads_per_min: parseInt(document.getElementById('cfg-reads').value) || 60,
    writes_per_min: parseInt(document.getElementById('cfg-writes').value) || 20,
    max_retries: parseInt(document.getElementById('cfg-retries').value) || 3,
    throttle_wait: parseInt(document.getElementById('cfg-throttle').value) || 60,
    timeout: parseInt(document.getElementById('cfg-timeout').value) || 30,
    max_concurrent: parseInt(document.getElementById('cfg-concurrent').value) || 10,
    page_size: parseInt(document.getElementById('cfg-pagesize').value) || 50
  };
  await fetch('/api/config', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(cfg) });

  const url = '/api/test-performance?session=' + encodeURIComponent(S.session)
    + '&reads_per_min=' + cfg.reads_per_min
    + '&max_concurrent=' + cfg.max_concurrent
    + '&page_size=' + cfg.page_size;

  function status(icon, text) { return '<div style="padding:3px 0">' + icon + ' ' + text + '</div>'; }

  const es = new EventSource(url);
  es.onmessage = function(e) {
    const d = JSON.parse(e.data);
    if (d.type === 'start') {
      out.innerHTML = status('&#9203;', 'Testing with reads=' + d.config.reads_per_min + '/min, concurrent=' + d.config.max_concurrent + ', page_size=' + d.config.page_size);
    } else if (d.type === 'test') {
      let icon = d.status === 'pass' ? '<span style="color:var(--accent)">&#10003;</span>'
        : d.status === 'warn' ? '<span style="color:var(--warn)">&#9888;</span>'
        : d.status === 'fail' ? '<span style="color:var(--err)">&#10007;</span>'
        : d.status === 'running' ? '&#9203;'
        : '<span style="color:var(--dim)">&#8212;</span>';
      let detail = '';
      if (d.name === 'single_request_latency') {
        detail = 'Single request latency: <strong>' + (d.latency_ms || '?') + 'ms</strong>';
        if (d.error) detail = 'Latency test failed: ' + esc(d.error);
      } else if (d.name === 'sequential_throughput') {
        detail = 'Sequential: ' + d.requests + ' requests in ' + d.time_s + 's (<strong>' + d.rate_per_min + ' req/min</strong> max serial)';
      } else if (d.name === 'parallel_fetch') {
        if (d.status === 'running') {
          detail = 'Parallel fetch: ' + d.entity + ' (' + d.total + ' items, ' + d.pages + ' pages)...';
        } else if (d.status === 'skip') {
          detail = 'Parallel test skipped: ' + d.reason;
        } else {
          detail = 'Parallel fetch: <strong>' + d.items + '/' + d.expected + ' items in ' + d.time_s + 's</strong>'
            + ' (' + d.pages_per_sec + ' pages/sec)';
          if (d.throttle_429s > 0) detail += ' <span style="color:var(--warn)">(' + d.throttle_429s + ' 429s)</span>';
          if (d.match === false) detail += ' <span style="color:var(--err)">(count mismatch!)</span>';
        }
      }
      out.innerHTML += status(icon, detail);
    } else if (d.type === 'complete') {
      let summary = d.status === 'pass'
        ? '<span style="color:var(--accent)">All tests passed</span>'
        : '<span style="color:var(--warn)">Completed with ' + (d.throttle_429s||0) + ' rate limit(s)</span>';
      out.innerHTML += '<div style="margin-top:var(--sp-2);padding-top:var(--sp-2);border-top:1px solid var(--border)">' + summary + '</div>';
      es.close();
      btn.disabled = false; btn.textContent = 'Run Performance Test';
    }
  };
  es.onerror = function() {
    out.innerHTML += status('<span style="color:var(--err)">&#10007;</span>', 'Connection lost');
    es.close();
    btn.disabled = false; btn.textContent = 'Run Performance Test';
  };
}

function faSelectAll(val) { document.querySelectorAll('.fa-cb').forEach(c => c.checked = val); }
function faSelectStale() { document.querySelectorAll('.fa-cb').forEach(c => { const r = c.closest('.fetch-all-row'); c.checked = r && r.dataset.stale === 'true'; }); }

function _formatAge(ms) {
  if (!ms || ms < 0) return '';
  const secs = Math.floor(ms / 1000);
  if (secs < 60) return 'just now';
  const mins = Math.floor(secs / 60);
  if (mins < 60) return mins + ' min ago';
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return hrs + 'hr ago';
  return Math.floor(hrs / 24) + 'd ago';
}

function _buildEntityChecklist(title, actionLabel, onAction) {
  const entities = S.caps?.browsable || [];
  let h = '<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:var(--sp-2)">'
    + '<span style="font-size:11px;color:var(--dim)">Select entities to fetch fresh from API</span>'
    + '<span style="font-size:11px">'
    + '<a href="#" onclick="faSelectAll(true);return false" style="color:var(--accent)">All</a>'
    + ' · <a href="#" onclick="faSelectAll(false);return false" style="color:var(--accent)">None</a>'
    + ' · <a href="#" onclick="faSelectStale();return false" style="color:var(--accent)">Stale only</a>'
    + '</span></div>';
  h += '<div style="max-height:400px;overflow-y:auto">';
  entities.forEach(e => {
    const cached = S.browseCache[e.key] || cacheGet(e.key);
    const hasCache = cached && cached.count !== undefined;
    const count = hasCache ? cached.count : null;
    const age = hasCache && cached.fetchedAt ? Date.now() - cached.fetchedAt : null;
    const stale = hasCache ? (cached._stale || (age && age > getCacheTTL())) : true;
    const ageStr = age ? _formatAge(age) : '';

    let cacheInfo = '';
    if (hasCache) {
      cacheInfo = '<span style="color:var(--bright)">' + count + ' items</span>'
        + '<span class="er-dim" style="margin-left:8px">' + ageStr + '</span>';
      if (!stale) {
        cacheInfo += ' <span class="er-fresh">fresh</span>';
      } else {
        cacheInfo += ' <span class="er-stale">stale</span>';
      }
    } else {
      cacheInfo = '<span class="er-dim">not fetched</span>';
    }

    h += '<div class="entity-row fetch-all-row" id="fa-' + e.key + '" data-key="' + e.key + '" data-stale="' + (stale ? 'true' : 'false') + '">'
      + '<label>'
      + '<input type="checkbox" class="fa-cb" data-key="' + e.key + '" ' + (stale ? 'checked' : '') + ' style="accent-color:var(--accent)">'
      + '<span class="fa-icon" style="display:inline-block;width:16px;text-align:center;color:var(--dim)">·</span>'
      + '<span>' + esc(e.label) + '</span>'
      + '</label>'
      + '<span class="er-status fa-count">' + cacheInfo + '</span>'
      + '</div>';
  });
  h += '</div>'
    + '<div style="margin-top:var(--sp-3);display:flex;justify-content:space-between;align-items:center">'
    + '<span id="fa-status" style="font-size:12px;color:var(--dim)"></span>'
    + '<button class="btn btn-s btn-xs" id="fa-pause-btn" onclick="pauseFetchAll()" style="display:none">Pause</button>'
    + '</div>';

  openModal(title, h, [
    { label: 'Cancel', cls: 'btn-s', action: closeModal },
    { label: actionLabel, cls: 'btn-p', action: onAction }
  ]);
}

async function fetchAllEntities() {
  _buildEntityChecklist('Fetch All Entities', 'Fetch Selected', startFetchAll);
}

let _fetchAllES = null;

function pauseFetchAll() {
  if (_fetchAllES) { _fetchAllES.close(); _fetchAllES = null; }
  document.getElementById('fa-status').textContent = 'Paused';
  document.getElementById('fa-pause-btn').style.display = 'none';
  document.querySelectorAll('.fa-cb').forEach(c => c.disabled = false);
}

function startFetchAll() {
  const checked = Array.from(document.querySelectorAll('.fa-cb:checked')).map(c => c.dataset.key);
  if (!checked.length) { toast('Select at least one entity'); return; }

  document.getElementById('fa-pause-btn').style.display = 'inline-block';
  document.getElementById('fa-status').textContent = 'Connecting...';
  document.querySelectorAll('.fa-cb').forEach(c => c.disabled = true);

  const url = '/api/fetch-all/stream?session=' + encodeURIComponent(S.session) + '&entities=' + checked.join(',');
  S._fetchAllStart = Date.now();
  const es = new EventSource(url);
  _fetchAllES = es;

  es.onmessage = function(e) {
    const d = JSON.parse(e.data);

    if (d.type === 'entity_start') {
      const row = document.getElementById('fa-' + d.key);
      if (row) {
        row.querySelector('.fa-icon').innerHTML = '&#8635;';
        row.querySelector('.fa-icon').style.color = 'var(--accent)';
      }
      document.getElementById('fa-status').textContent = 'Fetching ' + d.label + '...';
    }

    if (d.type === 'entity_progress') {
      const row = document.getElementById('fa-' + d.key);
      if (row && d.total > 0) {
        const pct = Math.round(d.items / d.total * 100);
        const batchInfo = d.total_batches > 1 ? ' batch ' + d.batch + '/' + d.total_batches : '';
        row.querySelector('.fa-count').innerHTML = '<span style="color:var(--accent)">' + d.items + '/' + d.total + ' (' + pct + '%)' + batchInfo + '</span>';
      }
      const statusEl = document.getElementById('fa-status');
      if (d.total > 0) {
        const pct2 = Math.round(d.items / d.total * 100);
        const elapsed = S._fetchAllStart ? Math.round((Date.now() - S._fetchAllStart) / 1000) : 0;
        const cfgRate = parseInt(localStorage.getItem('tg-cfg-reads')) || 60;
        const parts = [d.key + ' — ' + d.items + '/' + d.total + ' (' + pct2 + '%)'];
        if (d.total_batches > 1) parts.push('batch ' + d.batch + '/' + d.total_batches);
        if (d.batch_size > 1) parts.push(d.batch_size + ' concurrent');
        if (d.requests) parts.push(d.requests + ' req');
        parts.push(elapsed + 's');
        parts.push(cfgRate + ' reads/min');
        statusEl.textContent = parts.join(' · ');
      }
    }

    if (d.type === 'entity_throttled') {
      const statusEl = document.getElementById('fa-status');
      const existing = statusEl.textContent;
      statusEl.innerHTML = existing + '<br><span style="color:var(--warn)">&#9888; Rate limited — ' + (d.failed||1) + ' retrying, waiting ' + d.retry_after + 's</span>';
    }

    if (d.type === 'entity_complete') {
      const row = document.getElementById('fa-' + d.key);
      if (row) {
        row.querySelector('.fa-icon').innerHTML = '&#10003;';
        row.querySelector('.fa-icon').style.color = 'var(--accent)';
        row.querySelector('.fa-count').innerHTML = '<span style="color:var(--bright)">' + d.count + ' items</span> <span style="color:var(--accent);font-size:9px">just now</span>';
      }
      S.browseCache[d.key] = { rows: d.rows, columns: d.columns, count: d.count };
      cacheSet(d.key, { rows: d.rows, columns: d.columns, count: d.count });
      const pill = document.querySelector('.entity-pill[data-key="' + d.key + '"]');
      if (pill) {
        let badge = pill.querySelector('.badge');
        if (!badge) { badge = document.createElement('span'); badge.className = 'badge'; pill.appendChild(badge); }
        badge.textContent = d.count; badge.style.opacity = '1';
      }
      document.getElementById('fa-status').textContent = d.completed + '/' + d.total_entities + ' entities';
      const built = buildHealthFromBrowseCache();
      if (built) { renderHealth(built); updatePillsFromHealth(built); }
    }

    if (d.type === 'entity_error') {
      const row = document.getElementById('fa-' + d.key);
      if (row) {
        row.querySelector('.fa-icon').innerHTML = '&#10007;';
        row.querySelector('.fa-icon').style.color = 'var(--err)';
        row.querySelector('.fa-count').innerHTML = '<span style="color:var(--err)">' + esc((d.error || 'Error').substring(0, 40)) + '</span>';
      }
    }

    if (d.type === 'all_complete') {
      es.close(); _fetchAllES = null;
      const elapsed = S._fetchAllStart ? Math.round((Date.now() - S._fetchAllStart) / 1000) : 0;
      document.getElementById('fa-status').innerHTML = '<span style="color:var(--accent)">Complete — ' + elapsed + 's</span>';
      document.getElementById('fa-pause-btn').style.display = 'none';
      document.querySelectorAll('.fa-cb').forEach(c => c.disabled = false);
      const acts = document.querySelector('.modal-acts');
      if (acts) acts.innerHTML = '<button class="btn btn-p" onclick="closeModal()">Close</button>';
      const built = buildHealthFromBrowseCache();
      if (built) { renderHealth(built); updatePillsFromHealth(built); cacheSet('_health', built); }
    }
  };

  es.onerror = function() {
    es.close(); _fetchAllES = null;
    document.getElementById('fa-status').textContent = 'Connection lost';
    document.getElementById('fa-pause-btn').style.display = 'none';
    document.querySelectorAll('.fa-cb').forEach(c => c.disabled = false);
  };
}

function saveSettings() {
  const cfg = {
    session: S.session || '',
    reads_per_min: parseInt(document.getElementById('cfg-reads').value) || 60,
    writes_per_min: parseInt(document.getElementById('cfg-writes').value) || 20,
    max_retries: parseInt(document.getElementById('cfg-retries').value) || 3,
    throttle_wait: parseInt(document.getElementById('cfg-throttle').value) || 60,
    timeout: parseInt(document.getElementById('cfg-timeout').value) || 30,
    max_concurrent: parseInt(document.getElementById('cfg-concurrent').value) || 10,
    page_size: parseInt(document.getElementById('cfg-pagesize').value) || 50
  };
  fetch('/api/config', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(cfg) });
  localStorage.setItem('tg-cache-ttl', parseInt(document.getElementById('cfg-cache').value) || 30);
  localStorage.setItem('tg-cfg-reads', cfg.reads_per_min);
  localStorage.setItem('tg-cfg-retries', cfg.max_retries);
  S.readOnly = document.getElementById('cfg-readonly').checked;
  localStorage.setItem('tg-readonly', S.readOnly);
  applyReadOnly();
  closeModal();
  toast('Settings saved', 'success');
}

/* ── Audit Log ────────────────────────────────────────────── */
function logAuditEvent(ev) { S.auditLog.push({ ...ev, timestamp: new Date().toISOString() }); }
function downloadAuditLog() {
  const report = { operation: S.auditLog[0]?.type || 'unknown', session: S.session, tenant: S.tenant, events: S.auditLog };
  const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
  const a = document.createElement('a'); a.href = URL.createObjectURL(blob);
  a.download = S.tenant + '_audit_' + new Date().toISOString().split('T')[0] + '.json'; a.click();
}

/* ── Per-entity export ─────────────────────────────────────── */
function dlCSV() {
  if (!S.browseData) return; const d = S.browseData;
  const hdr = d.columns.map(c => '"' + c.label.replace(/"/g, '""') + '"').join(',');
  const rows = d.rows.map(r => d.columns.map(c => {
    let v = r[c.key]; if (v === null || v === undefined) v = ''; v = String(v);
    if (v.includes(',') || v.includes('"') || v.includes('\\n')) v = '"' + v.replace(/"/g, '""') + '"'; return v;
  }).join(','));
  dlBlob(hdr + '\\n' + rows.join('\\n'), 'text/csv', d.entity + '.csv');
}
function dlJSON() {
  if (!S.browseData) return;
  dlBlob(JSON.stringify(S.browseData.rows, null, 2), 'application/json', S.browseData.entity + '.json');
}
function dlBlob(content, type, suffix) {
  const blob = new Blob([content], { type });
  const a = document.createElement('a'); a.href = URL.createObjectURL(blob);
  a.download = S.tenant + '_' + suffix.replace('.', '_' + new Date().toISOString().split('T')[0] + '.'); a.click();
}

/* ── Full Export (modal) ───────────────────────────────────── */
function openExportModal() {
  _buildEntityChecklist('Export Tenant', 'Start Export', startExportFromChecklist);
}

function startExportFromChecklist() {
  closeModal();
  _openExportProgress();
}

function _openExportProgress() {
  let body = '<div style="font-size:var(--fs-sm);color:var(--dim);margin-bottom:var(--sp-3)">Exporting fresh from API...</div>';
  body += '<div id="exp-list">';
  S.caps.exportable.forEach(e => {
    body += '<div class="erow" data-e="' + e.key + '"><span class="eicon p">&#9675;</span><span class="ename">' + esc(e.label) + '</span><span class="ecount">&mdash;</span></div>';
  });
  body += '</div><div id="exp-done" style="display:none"></div>';
  openModal('Exporting...', body, []);
  doExport();
}

function doExport() {
  document.getElementById('modal-acts').innerHTML = '';
  S.auditLog = [{ type: 'export', tenant: S.tenant }];
  const es = new EventSource('/api/export/stream?session=' + encodeURIComponent(S.session));
  es.onmessage = e => {
    const d = JSON.parse(e.data);
    if (d.type === 'progress') {
      const row = document.querySelector('[data-e="' + d.entity + '"]'); if (!row) return;
      const ic = row.querySelector('.eicon'), ct = row.querySelector('.ecount');
      logAuditEvent(d);
      if (d.status === 'exporting') { ic.className = 'eicon a'; ic.innerHTML = '&#9673;'; ct.textContent = '...'; }
      else if (d.status === 'done') { ic.className = 'eicon d'; ic.innerHTML = '&#10003;'; ct.textContent = d.count; ct.className = 'ecount d'; }
      else if (d.status === 'error') { ic.className = 'eicon e'; ic.innerHTML = '&#10007;'; ct.textContent = 'error'; ct.className = 'ecount e'; }
    } else if (d.type === 'complete') {
      es.close(); S.expId = d.export_id;
      const kb = Math.round(d.size_bytes / 1024);
      document.getElementById('exp-done').style.display = 'block';
      document.getElementById('exp-done').innerHTML =
        '<div class="done-stats"><div class="stat-box"><div class="stat-val">' + d.total_entities + '</div><div class="stat-lbl">Entities</div></div>'
        + '<div class="stat-box"><div class="stat-val">' + kb + ' KB</div><div class="stat-lbl">Archive</div></div></div>';
      const acts = document.getElementById('modal-acts'); acts.innerHTML = '';
      const btn = document.createElement('button'); btn.className = 'btn btn-p'; btn.textContent = 'Download ZIP';
      btn.onclick = () => { window.location.href = '/api/export/download/' + S.expId; closeModal(); };
      acts.appendChild(btn);
      const logBtn = document.createElement('button'); logBtn.className = 'btn btn-s'; logBtn.textContent = 'Audit Log';
      logBtn.onclick = downloadAuditLog; acts.appendChild(logBtn);
    }
  };
  es.onerror = () => { es.close(); toast('Export connection lost'); closeModal(); };
}

/* ── Import (modal) ────────────────────────────────────────── */
function openImportModal() {
  S.impFid = null; S.impManifest = null; S.impDiff = null;
  openModal('Import from ZIP', '<div id="imp-drop" class="drop" onclick="document.getElementById(\\'f-input\\').click()">'
    + '<input type="file" id="f-input" accept=".zip" style="display:none" onchange="onFile(this)">'
    + '<div class="drop-icon">&#8593;</div><div class="drop-text">Drop export ZIP here or click to browse</div></div>'
    + '<div id="imp-step" style="display:none"></div>', []);
  setTimeout(() => {
    const dz = document.getElementById('imp-drop'); if (!dz) return;
    dz.addEventListener('dragover', e => { e.preventDefault(); dz.classList.add('over'); });
    dz.addEventListener('dragleave', () => dz.classList.remove('over'));
    dz.addEventListener('drop', e => { e.preventDefault(); dz.classList.remove('over'); if (e.dataTransfer.files[0]) upFile(e.dataTransfer.files[0]); });
  }, 100);
}

function onFile(inp) { if (inp.files[0]) upFile(inp.files[0]); }

async function upFile(file) {
  const fd = new FormData(); fd.append('file', file);
  try {
    const r = await fetch('/api/import/upload', { method: 'POST', body: fd });
    const d = await r.json();
    if (!r.ok) { toast(d.error || 'Upload failed'); return; }
    S.impFid = d.file_id; S.impManifest = d.manifest;
    document.getElementById('imp-drop').style.display = 'none';
    const step = document.getElementById('imp-step'); step.style.display = 'block';
    step.innerHTML = '<div style="font-family:var(--mono);font-size:12px">'
      + '<div id="diff-progress"></div>'
      + '<div id="diff-status" style="margin-top:var(--sp-2);color:var(--dim);font-size:11px">Connecting...</div></div>';

    S._diffStart = Date.now();
    const es = new EventSource('/api/import-diff-stream?file_id=' + encodeURIComponent(S.impFid) + '&session=' + encodeURIComponent(S.session));
    es.onmessage = function(ev) {
      const d = JSON.parse(ev.data);
      const prog = document.getElementById('diff-progress');
      if (d.type === 'entity_start') {
        const srcInfo = d.source_count ? ' <span style="color:var(--dim);font-size:11px">' + d.source_count + ' items</span>' : '';
        prog.innerHTML += '<div id="diff-' + d.key + '" style="padding:4px 0;border-bottom:1px solid rgba(128,128,128,.1)">'
          + '<span style="color:var(--accent)">&#8635;</span> Fetching ' + esc(d.label) + '...' + srcInfo + '</div>';
        document.getElementById('diff-status').textContent = 'Fetching ' + d.label + '...';
      }
      if (d.type === 'entity_progress') {
        const row = document.getElementById('diff-' + d.key);
        const pct = d.total > 0 ? Math.round(d.items / d.total * 100) : 0;
        const phase = d.phase === 'comparing' ? 'Comparing' : 'Fetching';
        if (row) {
          const batchInfo = d.total_batches > 1 ? ' batch ' + d.batch + '/' + d.total_batches : '';
          row.innerHTML = '<span style="color:var(--accent)">&#8635;</span> ' + phase + ' ' + esc(d.label || d.key) + '... <span style="color:var(--dim);font-family:var(--mono);font-size:11px">' + d.items + '/' + d.total + ' (' + pct + '%)' + batchInfo + '</span>';
        }
        const statusEl = document.getElementById('diff-status');
        const elapsed = S._diffStart ? Math.round((Date.now() - S._diffStart) / 1000) : 0;
        const parts = [phase + ' ' + (d.label || d.key) + ' — ' + d.items + '/' + d.total + ' (' + pct + '%)'];
        if (d.total_batches > 1) parts.push('batch ' + d.batch + '/' + d.total_batches);
        if (d.batch_size > 1) parts.push(d.batch_size + ' concurrent');
        if (d.requests) parts.push(d.requests + ' req');
        if (elapsed > 0) parts.push(elapsed + 's');
        statusEl.textContent = parts.join(' · ');
      }
      if (d.type === 'entity_throttled') {
        const statusEl = document.getElementById('diff-status');
        statusEl.innerHTML = statusEl.textContent + '<br><span style="color:var(--warn)">&#9888; Rate limited — ' + (d.failed||1) + ' retrying, waiting ' + d.retry_after + 's</span>';
      }
      if (d.type === 'entity_done') {
        const row = document.getElementById('diff-' + d.key);
        if (row) {
          const parts = [];
          if (d.new > 0) parts.push('<span style="color:var(--accent)">' + d.new + ' new</span>');
          if (d.changed > 0) parts.push('<span style="color:var(--warn)">' + d.changed + ' changed</span>');
          if (d.removed > 0) parts.push('<span style="color:var(--err)">' + d.removed + ' removed</span>');
          parts.push('<span style="color:var(--dim)">' + d.unchanged + ' unchanged</span>');
          row.innerHTML = '<span style="color:var(--accent)">&#10003;</span> ' + esc(d.label) + ' — ' + parts.join(', ');
        }
      }
      if (d.type === 'complete') {
        es.close();
        document.getElementById('diff-status').textContent = 'Building review...';
        fetch('/api/import/diff', { method: 'POST', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ file_id: S.impFid, session: S.session }) })
          .then(r => r.json()).then(dd => { S.impDiff = dd; showDiffReview(dd); });
      }
      if (d.type === 'error') { es.close(); toast(d.message || 'Diff failed'); }
    };
    es.onerror = function() { es.close(); toast('Diff stream failed'); };
  } catch (e) { toast(e.message); }
}

function showDiffReview(dd) {
  const step = document.getElementById('imp-step');
  const m = S.impManifest;
  const isSame = m.tenant === S.tenant;
  const exportDate = m.exported_at ? new Date(m.exported_at) : null;
  const ago = exportDate ? (() => {
    const mins = Math.round((Date.now() - exportDate.getTime()) / 60000);
    if (mins < 1) return 'just now';
    if (mins < 60) return mins + 'm ago';
    const hrs = Math.round(mins / 60);
    if (hrs < 24) return hrs + 'h ago';
    return Math.round(hrs / 24) + 'd ago';
  })() : '';
  const srcEntities = m.entities ? Object.values(m.entities).reduce((t, e) => t + (e.count || 0), 0) : 0;

  let h = '<div style="display:flex;gap:var(--sp-4);align-items:stretch;margin-bottom:var(--sp-4)">'
    + '<div style="flex:1;background:var(--elevated);border:1px solid var(--border);border-radius:6px;padding:var(--sp-3)">'
    + '<div style="font-size:10px;text-transform:uppercase;letter-spacing:.1em;color:var(--dim);margin-bottom:var(--sp-1)">Source (ZIP)</div>'
    + '<div style="font-size:14px;font-weight:600;color:var(--bright)">' + esc(m.tenant) + (m.hostname ? '<span style="font-weight:400;color:var(--dim);font-size:11px;margin-left:var(--sp-2)">' + esc(m.hostname) + '</span>' : '') + '</div>'
    + '<div style="font-size:11px;color:var(--dim);font-family:var(--mono);margin-top:var(--sp-1)">'
    + (ago ? 'exported ' + ago : '') + (srcEntities ? ' · ' + srcEntities.toLocaleString() + ' entities' : '')
    + '</div></div>'
    + '<div style="display:flex;align-items:center;color:var(--dim);font-size:18px;padding:0 var(--sp-2)">&rarr;</div>'
    + '<div style="flex:1;background:var(--elevated);border:1px solid var(--border);border-radius:6px;padding:var(--sp-3)">'
    + '<div style="font-size:10px;text-transform:uppercase;letter-spacing:.1em;color:var(--dim);margin-bottom:var(--sp-1)">Target (Live)</div>'
    + '<div style="font-size:14px;font-weight:600;color:var(--bright)">' + esc(S.tenant) + '<span style="font-weight:400;color:var(--dim);font-size:11px;margin-left:var(--sp-2)">' + esc(S.hostname) + '</span></div>'
    + '<div style="font-size:11px;color:var(--dim);font-family:var(--mono);margin-top:var(--sp-1)">'
    + (isSame ? '<span style="color:var(--accent)">same tenant</span>' : '<span style="color:var(--warn)">cross-tenant</span>')
    + ' · ' + esc(S.session) + '</div></div></div>';

  const s = dd.summary;
  const total = s.new + s.unchanged + s.changed + (s.removed || 0);
  h += '<div style="display:flex;gap:var(--sp-4);margin-bottom:var(--sp-4);font-family:var(--mono);font-size:12px;align-items:center">'
    + '<span style="color:var(--accent);font-weight:600">' + s.new + ' new</span>'
    + '<span style="color:var(--dim)">' + s.unchanged + ' unchanged</span>'
    + '<span style="color:var(--warn);font-weight:600">' + s.changed + ' changed</span>'
    + (s.removed ? '<span style="color:var(--err);font-weight:600">' + s.removed + ' removed</span>' : '')
    + '<span style="color:var(--dim);font-size:11px;margin-left:auto">' + total + ' total</span></div>';

  for (const [key, ent] of Object.entries(dd.entities)) {
    h += '<div class="diff-section"><div class="diff-label">' + esc(ent.label) + '</div>';
    ent.new.forEach(item => {
      h += '<div class="diff-row new"><span>' + esc(item.match) + '</span><span style="color:var(--accent);font-size:11px">new</span></div>';
    });
    ent.changed.forEach((item, idx) => {
      h += '<div class="diff-row changed"><div><span>' + esc(item.match) + '</span><div class="diff-fields">';
      item.diffs.forEach(df => {
        h += '<span class="old">' + esc(String(df.target ?? '')) + '</span> &rarr; <span class="new-val">' + esc(String(df.source ?? '')) + '</span> (' + esc(df.field) + ') ';
      });
      h += '</div></div><div class="diff-action"><select data-key="' + key + '" data-sid="' + item.source_id + '">'
        + '<option value="update" selected>Update</option><option value="skip">Skip</option><option value="add_as_new">Add as CLI_</option></select></div></div>';
    });
    if (ent.removed && ent.removed.length) {
      ent.removed.forEach(item => {
        h += '<div class="diff-row removed"><div><span>' + esc(item.match) + '</span>'
          + '<span style="color:var(--err);font-size:11px;margin-left:var(--sp-2)">target only</span>'
          + '</div><div class="diff-action"><select data-key="' + key + '" data-sid="' + item.target_id + '">'
          + '<option value="delete" selected>Delete</option><option value="skip">Keep</option></select></div></div>';
      });
    }
    if (ent.unchanged.length) {
      h += '<div class="diff-row unchanged"><span>' + ent.unchanged.length + ' unchanged ' + esc(ent.label.toLowerCase()) + '</span></div>';
    }
    h += '</div>';
  }
  step.innerHTML = h;
  document.getElementById('modal-acts').innerHTML = '';
  const cancel = document.createElement('button'); cancel.className = 'btn btn-s'; cancel.textContent = 'Cancel'; cancel.onclick = closeModal;
  document.getElementById('modal-acts').appendChild(cancel);
  if (s.new + s.changed + (s.removed || 0) > 0) {
    const apply = document.createElement('button'); apply.className = 'btn btn-p'; apply.textContent = 'Apply Import'; apply.onclick = applyImport;
    document.getElementById('modal-acts').appendChild(apply);
  } else {
    const done = document.createElement('span');
    done.style.cssText = 'color:var(--accent);font-size:12px;font-family:var(--mono);margin-left:var(--sp-3)';
    done.textContent = 'All entities match — nothing to import';
    document.getElementById('modal-acts').appendChild(done);
  }
}

async function applyImport() {
  S.auditLog = [{ type: 'import', source: S.impManifest?.tenant, target: S.tenant }];
  S.importErrors = [];
  S._importOps = {};
  const actions = {};
  document.querySelectorAll('.diff-action select').forEach(sel => {
    const key = sel.dataset.key, sid = sel.dataset.sid;
    if (!actions[key]) actions[key] = {};
    actions[key][sid] = sel.value;
  });
  await fetch('/api/import/actions', { method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ file_id: S.impFid, actions }) });

  const step = document.getElementById('imp-step');
  step.innerHTML = '<div id="imp-progress-list"></div>';
  document.getElementById('modal-acts').innerHTML = '';
  let curPhase = null;
  const pl = document.getElementById('imp-progress-list');
  const es = new EventSource('/api/import/stream?file_id=' + S.impFid + '&session=' + encodeURIComponent(S.session));
  es.onmessage = e => {
    const d = JSON.parse(e.data);
    logAuditEvent(d);
    if (d.type === 'phase') {
      if (d.status === 'started') {
        curPhase = d.phase;
        pl.innerHTML += '<div class="erow" data-p="' + d.phase + '"><span class="eicon a">&#9673;</span><span class="ename">'
          + esc(d.label || d.phase) + '</span><span class="ecount">' + (d.total ? '0/' + d.total : '...') + '</span><span class="edetail"></span></div>';
      } else {
        const row = document.querySelector('[data-p="' + d.phase + '"]'); if (!row) return;
        const ic = row.querySelector('.eicon'), ct = row.querySelector('.ecount');
        const hasErr = d.errors > 0;
        ic.className = 'eicon ' + (hasErr ? 'e' : 'd'); ic.innerHTML = hasErr ? '&#10007;' : '&#10003;';
        const parts = [];
        if (d.created) parts.push(d.created + ' created'); if (d.updated) parts.push(d.updated + ' updated');
        if (d.deleted) parts.push(d.deleted + ' deleted'); if (d.skipped) parts.push(d.skipped + ' skipped');
        if (d.errors) parts.push(d.errors + ' errors'); if (d.mapped !== undefined) parts.push(d.mapped + ' mapped');
        ct.textContent = parts.join(', ') || 'done'; ct.className = 'ecount ' + (hasErr ? 'e' : 'd');
        row.querySelector('.edetail').textContent = '';
        if (d.created) { S._importOps[d.phase + '_created'] = true; }
        if (d.deleted) { S._importOps[d.phase + '_deleted'] = true; }
      }
    } else if (d.type === 'item' && curPhase) {
      const row = document.querySelector('[data-p="' + curPhase + '"]'); if (!row) return;
      if (d.total) row.querySelector('.ecount').textContent = d.index + '/' + d.total;
      row.querySelector('.edetail').textContent = d.name || '';
      if (d.status === 'error') {
        S.importErrors.push({ phase: d.phase || curPhase, name: d.name, op: d.op || '', message: d.message || '' });
        let errDiv = row.querySelector('.erow-errors');
        if (!errDiv) {
          errDiv = document.createElement('div');
          errDiv.className = 'erow-errors';
          errDiv.style.cssText = 'font-size:11px;color:var(--err);font-family:var(--mono);padding:2px 0 2px 32px;max-height:60px;overflow:hidden';
          row.after(errDiv);
        }
        const phaseErrors = S.importErrors.filter(e => e.phase === (d.phase || curPhase));
        if (phaseErrors.length <= 3) {
          errDiv.innerHTML += '<div>└ ' + esc(d.name || '') + ': ' + esc((d.message || '').substring(0, 80)) + '</div>';
        } else if (phaseErrors.length === 4) {
          errDiv.innerHTML += '<div style="color:var(--dim)">and more...</div>';
        }
      }
    } else if (d.type === 'complete') {
      es.close(); showImpDone(d);
    } else if (d.type === 'error') {
      es.close(); toast(d.message);
    }
  };
  es.onerror = () => es.close();
}

function showImpDone(d) {
  const step = document.getElementById('imp-step');
  const errors = S.importErrors || [];
  const ops = S._importOps || {};
  const totalErrors = errors.length;

  let h = '<h3 style="margin-bottom:var(--sp-4);color:var(--bright)">Import Complete</h3><div class="sum-grid">';
  for (const [k, s] of Object.entries(d.summary || {})) {
    const lbl = k.replace(/_/g, ' ');
    h += '<div class="sum-card"><div class="sl">' + esc(lbl) + '</div>';
    if (s.created) h += '<div class="sr"><span>Created</span><span class="vc">' + s.created + '</span></div>';
    if (s.updated) h += '<div class="sr"><span>Updated</span><span style="color:var(--warn);font-weight:700">' + s.updated + '</span></div>';
    if (s.deleted) h += '<div class="sr"><span>Deleted</span><span class="ve">' + s.deleted + '</span></div>';
    if (s.skipped) h += '<div class="sr"><span>Skipped</span><span class="vs">' + s.skipped + '</span></div>';
    if (s.errors) h += '<div class="sr"><span>Errors</span><span class="ve">' + s.errors + '</span></div>';
    if (s.mapped !== undefined) h += '<div class="sr"><span>Mapped</span><span class="vc">' + s.mapped + '</span></div>';
    h += '</div>';
  }
  h += '</div>';

  if (totalErrors > 0) {
    h += '<div style="background:var(--err-bg);border:1px solid rgba(244,63,94,.25);border-left:3px solid var(--err);border-radius:6px;padding:var(--sp-4);margin:var(--sp-4) 0">'
      + '<div style="color:var(--err);font-size:11px;text-transform:uppercase;letter-spacing:.1em;font-weight:600;margin-bottom:var(--sp-3)">'
      + '&#9888; ' + totalErrors + ' issue' + (totalErrors > 1 ? 's' : '') + ' during import</div>';
    const shown = errors.slice(0, 10);
    shown.forEach(err => {
      const opLabel = err.op ? '<span style="color:var(--dim)">' + esc(err.op) + '</span> · ' : '';
      const phaseLabel = '<span style="color:var(--dim)">' + esc((err.phase || '').replace(/_/g, ' ')) + '</span>';
      h += '<div style="padding:var(--sp-2) 0;border-bottom:1px solid rgba(244,63,94,.1);font-family:var(--mono);font-size:12px">'
        + '<div style="display:flex;gap:var(--sp-2);align-items:baseline">'
        + '<span style="color:var(--err)">&#10007;</span> ' + phaseLabel + ' · ' + opLabel + '<span style="color:var(--bright)">' + esc(err.name || '') + '</span></div>'
        + '<div style="color:var(--text);font-size:11px;padding-left:18px;margin-top:2px">' + esc(err.message || 'Unknown error') + '</div></div>';
    });
    if (errors.length > 10) {
      h += '<div style="color:var(--dim);font-size:11px;padding-top:var(--sp-2);font-family:var(--mono)">and ' + (errors.length - 10) + ' more — see Audit Log for full details</div>';
    }
    h += '</div>';
  }

  const followUp = [];
  if (ops.connectors_created) followUp.push('Deploy <strong>Connector</strong> software and generate tokens');
  if (ops.accounts_created) followUp.push('Recreate <strong>Service Account Keys</strong>');
  followUp.push('Verify <strong>Security Policy</strong> assignments');
  if (Object.keys(ops).some(k => k.endsWith('_deleted'))) followUp.push('Verify <strong>Deleted</strong> entities are not referenced by external systems');
  if (totalErrors > 0) followUp.push('Review <strong>errors above</strong> and retry failed operations manually');

  h += '<div class="notes"><h4>Manual Follow-up</h4><ul>';
  followUp.forEach(item => { h += '<li>' + item + '</li>'; });
  h += '</ul></div>';

  step.innerHTML = h;
  const acts = document.getElementById('modal-acts'); acts.innerHTML = '';
  const logBtn = document.createElement('button'); logBtn.className = 'btn btn-s'; logBtn.textContent = 'Audit Log';
  logBtn.onclick = downloadAuditLog; acts.appendChild(logBtn);
  const btn = document.createElement('button'); btn.className = 'btn btn-s'; btn.textContent = 'Close';
  btn.onclick = () => { closeModal(); S.browseCache = {}; if (S.browseEntity) loadEntity(S.browseEntity); };
  acts.appendChild(btn);
}
</script>
"""


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

_server_host = "127.0.0.1"
_server_port = 8080


def start_server(host: str = "127.0.0.1", port: int = 8080) -> None:
    global _server_host, _server_port
    _server_host = host
    _server_port = port
    import uvicorn
    print(f"\n  tgcli-web-py")
    print(f"  \u2192 http://{host}:{port}\n")
    uvicorn.run(app, host=host, port=port, log_level="warning")
