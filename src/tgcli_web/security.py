"""Who may talk to the console. It holds tenant API keys, so every API call needs a login.

- A login token (random, printed at startup) is exchanged for an HttpOnly, SameSite=Strict session cookie.
- The Host header must be one we expect, which stops DNS-rebinding pages from reaching a local server.
- A request that changes anything must carry a custom header and a same-origin Origin, so other sites cannot send it.
"""

from __future__ import annotations

import hmac
import secrets
from urllib.parse import urlsplit

COOKIE = "tgcli_web"
CSRF_HEADER = "x-tgcli-web"
LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
MIN_TOKEN_LENGTH = 16
HEADERS = {
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


def host_name(header: str) -> str:
    """``localhost:8080`` -> ``localhost``, ``[::1]:8080`` -> ``::1``. Empty when it cannot be read."""
    try:
        return (urlsplit(f"//{header}").hostname or "").lower()
    except ValueError:
        return ""


def same_origin(origin: str, host: str) -> bool:
    try:
        return urlsplit(origin).netloc.lower() == host.lower()
    except ValueError:
        return False


class Logins:
    def __init__(self, token: str) -> None:
        if len(token) < MIN_TOKEN_LENGTH:
            raise ValueError(f"The login token must be at least {MIN_TOKEN_LENGTH} characters.")
        self._token = token
        self._sessions: set[str] = set()

    def login(self, token: str) -> str | None:
        if not hmac.compare_digest(token.encode(), self._token.encode()):
            return None
        session = secrets.token_urlsafe(32)
        self._sessions.add(session)
        return session

    def valid(self, session: str | None) -> bool:
        return bool(session) and session in self._sessions

    def logout(self, session: str | None) -> None:
        self._sessions.discard(session or "")
