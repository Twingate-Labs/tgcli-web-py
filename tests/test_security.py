import pytest
import requests
from conftest import CSRF, TOKEN

from tgcli_web.app import Settings, create_app
from tgcli_web.connections import Connections, DirectClient

PROTECTED = [("get", "/api/state"), ("get", "/api/jobs/x"), ("get", "/api/downloads/x"), ("delete", "/api/connections/x")]
CHANGES = ["/api/logout", "/api/connections", "/api/browse", "/api/backup", "/api/restore/preview", "/api/import/preview",
           "/api/plans/x/apply"]


@pytest.mark.parametrize("method,path", PROTECTED + [("post", p) for p in CHANGES])
def test_nothing_works_without_logging_in(anonymous, method, path):
    assert anonymous.request(method, path, headers=CSRF, content=b"").status_code == 401


def test_wrong_token_is_refused_and_right_one_sets_a_strict_cookie(anonymous):
    assert anonymous.post("/api/login", json={"token": "x" * 30}, headers=CSRF).status_code == 401
    cookie = anonymous.post("/api/login", json={"token": TOKEN}, headers=CSRF).headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie
    assert TOKEN not in cookie
    assert anonymous.get("/api/state").status_code == 200


def test_logout_ends_the_session_even_if_the_cookie_is_replayed(client):
    cookie = client.cookies.get("tgcli_web")
    assert client.post("/api/logout").status_code == 200
    client.cookies.set("tgcli_web", cookie)
    assert client.get("/api/state").status_code == 401


@pytest.mark.parametrize("host", ["evil.example", "localhost.evil.example", "192.168.1.20:8080", ""])
def test_unexpected_host_names_are_refused(client, host):
    assert client.get("/api/state", headers={"host": host}).status_code == 421


@pytest.mark.parametrize("host", ["127.0.0.1:8080", "[::1]:8080", "LOCALHOST"])
def test_local_host_names_are_accepted(client, host):
    assert client.get("/api/state", headers={"host": host}).status_code == 200


def test_an_operator_can_allow_a_host(tmp_path):
    from fastapi.testclient import TestClient

    app = create_app(Settings(token=TOKEN, data_dir=tmp_path, allowed_hosts=frozenset({"console.internal"})))
    assert TestClient(app, base_url="http://console.internal").get("/").status_code == 200


def test_a_change_needs_the_custom_header_and_a_same_origin(client):
    assert client.post("/api/logout", headers={"X-Tgcli-Web": "0"}).status_code == 403
    assert client.post("/api/logout", headers={"origin": "https://evil.example"}).status_code == 403
    assert client.post("/api/logout", headers={"origin": "null"}).status_code == 403
    assert client.post("/api/logout", headers={"origin": "http://localhost:8080"}).status_code == 200


def test_security_headers_and_no_api_docs(client):
    headers = client.get("/").headers
    assert "default-src 'self'" in headers["content-security-policy"]
    assert headers["x-frame-options"] == "DENY" and headers["cache-control"] == "no-store"
    assert client.get("/docs").status_code == 404
    assert client.get("/openapi.json").status_code == 404


def test_health_check_answers_any_host_and_says_nothing(anonymous):
    response = anonymous.get("/healthz", headers={"host": "10.1.2.3"})
    assert response.json() == {"ok": True}


def test_a_short_login_token_is_refused(tmp_path):
    with pytest.raises(ValueError):
        create_app(Settings(token="password", data_dir=tmp_path))


def test_the_retired_endpoints_are_gone(client):
    for path in ("/api/update", "/api/restart", "/api/cli/pull", "/api/cli/switch-branch", "/api/webui/pull"):
        assert client.post(path).status_code in (404, 405)


@pytest.mark.parametrize("tenant", ["evil.example/", "a.b", "acme@evil", "acme:80", "", "-acme", "acme#"])
def test_a_tenant_name_cannot_redirect_the_api_key(tenant):
    with pytest.raises(ValueError):
        Connections("twingate.com").add(tenant, "key123", check=False)


def test_the_key_goes_only_to_the_tenant_and_no_keychain_is_used(monkeypatch):
    """Also guards the two private attributes of the pinned CLI client that DirectClient sets."""
    seen = {}

    def post(url, json=None, headers=None, timeout=None):
        seen.update(url=url, key=headers["X-API-KEY"])
        response = requests.Response()
        response.status_code = 200
        response._content = b'{"data": {}}'
        return response

    monkeypatch.setattr(requests, "post", post)
    monkeypatch.setattr("tgcli.client.session.SessionManager.get_token", lambda *a: pytest.fail("keychain read"))
    DirectClient("acme", "secret-key", "twingate.com").execute("query { x }")
    assert seen == {"url": "https://acme.twingate.com/api/graphql/", "key": "secret-key"}


def test_keys_are_never_sent_back(client, app, monkeypatch):
    monkeypatch.setattr(DirectClient, "execute", lambda self, *a: {"data": {}})
    made = client.post("/api/connections", json={"tenant": "Acme", "api_key": "very-secret-key"})
    assert made.json()["tenant"] == "acme"
    assert "very-secret-key" not in made.text + client.get("/api/state").text


def test_a_large_login_request_is_refused_before_it_is_read(anonymous):
    assert anonymous.post("/api/login", json={"token": "x" * 10000}, headers=CSRF).status_code == 413
