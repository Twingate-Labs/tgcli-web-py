"""The HTTP layer: security checks, then a few calls into :mod:`tgcli_web.engine`."""

from __future__ import annotations

import secrets
import shutil
import tempfile
import threading
from dataclasses import dataclass, field
from pathlib import Path

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from tgcli import VERSION as CLI_VERSION
from tgcli.client.exceptions import TwingateError

from tgcli_web import VERSION, engine, security, uploads
from tgcli_web.connections import Connection, Connections
from tgcli_web.jobs import Jobs

STATIC = Path(__file__).parent / "static"
OPEN_PATHS = ("/", "/healthz", "/api/login")
MAX_LOGIN_BYTES = 4096


@dataclass
class Settings:
    token: str
    data_dir: Path
    allowed_hosts: frozenset = field(default_factory=frozenset)  # besides localhost
    hostname: str = "twingate.com"


class Login(BaseModel):
    token: str


class Connect(BaseModel):
    tenant: str
    api_key: str


class Browse(BaseModel):
    connection: str
    entity: str


class Target(BaseModel):
    connection: str


class Confirm(BaseModel):
    confirm: str


@dataclass
class Prepared:
    plan: engine.Plan
    connection: str
    source: Path  # the unpacked upload


def create_app(settings: Settings) -> FastAPI:
    app = FastAPI(title="tgcli-web", docs_url=None, redoc_url=None, openapi_url=None)
    logins = security.Logins(settings.token)
    connections = Connections(settings.hostname)
    jobs = Jobs()
    plans: dict[str, Prepared] = {}
    downloads: dict[str, Path] = {}
    writing = threading.Lock()  # one change to a tenant at a time
    settings.data_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    allowed = security.LOCAL_HOSTS | settings.allowed_hosts
    app.state.connections = connections

    @app.middleware("http")
    async def guard(request: Request, call_next):
        path = request.url.path
        refused = None
        if path != "/healthz":  # probes come by IP address, and this answers nothing
            host = request.headers.get("host", "")
            if security.host_name(host) not in allowed:
                refused = (421, "This host name is not allowed. Set TGCLI_WEB_ALLOWED_HOSTS to add it.")
            elif request.method not in ("GET", "HEAD"):
                origin = request.headers.get("origin")
                if request.headers.get(security.CSRF_HEADER) != "1" or (origin and not security.same_origin(origin, host)):
                    refused = (403, "Cross-site request refused.")
            if refused is None and path not in OPEN_PATHS and not path.startswith("/static/"):
                if not logins.valid(request.cookies.get(security.COOKIE)):
                    refused = (401, "Log in first.")
        if refused is None and request.method == "POST" and (path.endswith("/preview") or path == "/api/login"):
            # The only bodies worth limiting: uploads, and the one request anybody can send without logging in.
            limit = MAX_LOGIN_BYTES if path == "/api/login" else uploads.MAX_UPLOAD_BYTES
            length = request.headers.get("content-length", "")
            if not length.isdigit() or int(length) > limit:
                refused = (413, "That request is too large.")
        response = JSONResponse({"error": refused[1]}, refused[0]) if refused else await call_next(request)
        response.headers.update(security.HEADERS)
        return response

    @app.exception_handler(HTTPException)
    async def http_error(request: Request, exc: HTTPException):
        return JSONResponse({"error": exc.detail}, exc.status_code)

    def connection_for(connection_id: str) -> Connection:
        connection = connections.get(connection_id)
        if connection is None:
            raise HTTPException(404, "That connection is gone. Connect again.")
        return connection

    def offer(path: Path) -> str:
        key = secrets.token_urlsafe(16)
        downloads[key] = path
        return f"/api/downloads/{key}"

    # ------------------------------------------------------------ pages and login

    @app.get("/")
    def index() -> FileResponse:
        return FileResponse(STATIC / "index.html")

    @app.get("/healthz")
    def healthz() -> dict:
        return {"ok": True}

    @app.post("/api/login")
    def login(body: Login):
        session = logins.login(body.token.strip())
        if session is None:
            raise HTTPException(401, "That is not the login token. It is printed where the console was started.")
        response = JSONResponse({"ok": True})
        response.set_cookie(security.COOKIE, session, httponly=True, samesite="strict", path="/")
        return response

    @app.post("/api/logout")
    def logout(request: Request):
        logins.logout(request.cookies.get(security.COOKIE))
        response = JSONResponse({"ok": True})
        response.delete_cookie(security.COOKIE, path="/")
        return response

    @app.get("/api/state")
    def state() -> dict:
        return {
            "version": VERSION, "cliVersion": CLI_VERSION, "hostname": settings.hostname,
            "connections": connections.public(),
            "entities": [{"key": k, "label": v} for k, v in engine.ENTITY_LABELS.items()],
        }

    # ------------------------------------------------------------ connections

    @app.post("/api/connections")
    def connect(body: Connect) -> dict:
        try:
            return connections.add(body.tenant, body.api_key).public()
        except (ValueError, TwingateError) as exc:
            raise HTTPException(400, str(exc)) from exc

    @app.delete("/api/connections/{connection_id}")
    def disconnect(connection_id: str) -> dict:
        connections.remove(connection_id)
        for key in [k for k, v in plans.items() if v.connection == connection_id]:
            prepared = plans.pop(key, None)
            if prepared:
                shutil.rmtree(prepared.source, ignore_errors=True)
        return {"ok": True}

    # ------------------------------------------------------------ reading

    @app.post("/api/browse")
    def browse(body: Browse) -> dict:
        connection = connection_for(body.connection)
        return jobs.start(lambda progress: engine.browse(connection.client, body.entity, progress)).public()

    @app.post("/api/backup")
    def backup(body: Target) -> dict:
        connection = connection_for(body.connection)

        def work(progress):
            result = engine.backup(connection.client, connection.tenant, settings.data_dir, progress)
            return {**result, "zip": offer(result["zip"])}

        return jobs.start(work).public()

    @app.get("/api/downloads/{key}")
    def download(key: str) -> FileResponse:
        path = downloads.get(key)
        if path is None or not path.is_file():
            raise HTTPException(404, "That file is no longer available.")
        return FileResponse(path, filename=path.name)

    @app.get("/api/jobs/{job_id}")
    def job(job_id: str) -> dict:
        found = jobs.get(job_id)
        if found is None:
            raise HTTPException(404, "No such job.")
        return found.public()

    # ------------------------------------------------------------ restore and import

    def preview(mode: str, connection_id: str, upload: UploadFile) -> dict:
        connection = connection_for(connection_id)
        data = upload.file.read(uploads.MAX_UPLOAD_BYTES + 1)
        source = Path(tempfile.mkdtemp(prefix="upload-", dir=settings.data_dir))
        try:
            if len(data) > uploads.MAX_UPLOAD_BYTES:
                raise uploads.UploadError("That upload is too large.")
            uploads.unpack(data, source)
        except uploads.UploadError as exc:
            shutil.rmtree(source, ignore_errors=True)
            raise HTTPException(400, str(exc)) from exc
        planner = engine.plan_restore if mode == "restore" else engine.plan_import
        kept = threading.Event()

        def work(progress):
            plan = planner(connection.client, connection.tenant, source, progress)
            engine.mark_dry_run(plan)
            key = secrets.token_urlsafe(16)
            result = {
                **engine.describe(plan), "plan": key, "tenant": connection.tenant,
                "report": offer(engine.save_report(plan, settings.data_dir)),
            }
            plans[key] = Prepared(plan, connection.id, source)
            kept.set()
            return result

        def tidy():
            if not kept.is_set():
                shutil.rmtree(source, ignore_errors=True)

        return jobs.start(work, tidy).public()

    @app.post("/api/restore/preview")
    def restore_preview(connection: str = Form(...), file: UploadFile = File(...)) -> dict:
        return preview("restore", connection, file)

    @app.post("/api/import/preview")
    def import_preview(connection: str = Form(...), file: UploadFile = File(...)) -> dict:
        return preview("import", connection, file)

    @app.post("/api/plans/{plan_id}/apply")
    def apply(plan_id: str, body: Confirm) -> dict:
        prepared = plans.get(plan_id)
        if prepared is None:
            raise HTTPException(404, "That preview has been used or is gone. Preview again.")
        connection = connection_for(prepared.connection)
        if body.confirm.strip() != connection.tenant:
            raise HTTPException(400, f"Type the tenant name ({connection.tenant}) to confirm.")
        if not writing.acquire(blocking=False):
            raise HTTPException(409, "Another change is being applied. Wait for it to finish.")
        if plans.pop(plan_id, None) is None:  # two clicks: only the first one applies
            writing.release()
            raise HTTPException(404, "That preview has been used or is gone. Preview again.")

        def work(progress):
            plan, extra = engine.apply(
                connection.client, connection.tenant, prepared.plan, prepared.source, settings.data_dir, progress
            )
            result = {**engine.describe(plan), "report": offer(engine.save_report(plan, settings.data_dir))}
            if "snapshot" in extra:
                result["snapshot"] = offer(extra["snapshot"])
            return result

        def tidy():
            shutil.rmtree(prepared.source, ignore_errors=True)
            writing.release()

        return jobs.start(work, tidy).public()

    app.mount("/static", StaticFiles(directory=STATIC), name="static")
    return app
