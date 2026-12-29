"""A small fake tenant that answers the CLI's real queries, so flows run through the CLI's real code."""

from __future__ import annotations

import io
import re
import time
import zipfile

import pytest
from fastapi.testclient import TestClient
from tgcli.queries import backup as q

from tgcli_web.app import Settings, create_app
from tgcli_web.connections import Connection

TOKEN = "test-login-token-0123456789"
CSRF = {"X-Tgcli-Web": "1"}
ENTITY_BY_QUERY = {q.LIST_QUERIES[e.key]: e for e in q.ENTITIES}


def connection_of(nodes):
    return {"edges": [{"node": n} for n in nodes], "pageInfo": {"hasNextPage": False, "endCursor": None}, "totalCount": len(nodes)}


class FakeTenant:
    def __init__(self, tenant):
        self.url = f"https://{tenant}.twingate.com/api/graphql/"
        self.items = {e.key: [] for e in q.ENTITIES}
        self.writes = []

    def execute(self, query, variables=None):
        root = re.search(r"\{\s*(\w+)", query).group(1)
        if query.lstrip().startswith("mutation"):
            self.writes.append((root, variables))
            return {"data": {root: {"ok": True, "error": None, "entity": {"id": f"new-{len(self.writes)}"}}}}
        entity = ENTITY_BY_QUERY.get(query)
        if entity is None:  # a name lookup (import): nothing exists yet
            return {"data": {root: connection_of([])}}
        if not entity.paged:  # DNS profiles come back as a plain list
            return {"data": {root: list(self.items[entity.key])}}
        nodes = []
        for item in self.items[entity.key]:
            node = dict(item)
            for name in entity.nested:
                node[name] = connection_of(node.get(name, []))
            nodes.append(node)
        return {"data": {root: connection_of(nodes)}}


def seeded(tenant="acme"):
    fake = FakeTenant(tenant)
    fake.items["remote_networks"] = [{"id": "n1", "name": "Office", "location": "OTHER", "isActive": True, "networkType": "REGULAR"}]
    fake.items["groups"] = [{"id": "g1", "name": "Engineers", "type": "MANUAL", "isActive": True, "securityPolicy": None}]
    return fake


@pytest.fixture
def app(tmp_path):
    return create_app(Settings(token=TOKEN, data_dir=tmp_path / "data"))


@pytest.fixture
def anonymous(app):
    return TestClient(app, base_url="http://localhost:8080")


@pytest.fixture
def client(anonymous):
    assert anonymous.post("/api/login", json={"token": TOKEN}, headers=CSRF).status_code == 200
    anonymous.headers.update(CSRF)
    return anonymous


@pytest.fixture
def connect(app):
    """Put a fake tenant behind a connection, without a key or the network."""

    def add(fake):
        tenant = fake.url.split("//")[1].split(".")[0]
        app.state.connections._items[f"id-{tenant}"] = Connection(f"id-{tenant}", tenant, fake)
        return f"id-{tenant}"

    return add


def finish(client, response):
    """Wait for a job the way the browser does."""
    assert response.status_code == 200, response.text
    job = response.json()
    for _ in range(500):
        if job["status"] != "running":
            return job
        time.sleep(0.01)
        job = client.get(f"/api/jobs/{job['id']}").json()
    raise AssertionError("job did not finish")


def make_zip(files):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, content in files.items():
            archive.writestr(name, content)
    return buffer.getvalue()


def upload(client, mode, connection, data):
    return client.post(f"/api/{mode}/preview", data={"connection": connection}, files={"file": ("b.zip", data, "application/zip")})
