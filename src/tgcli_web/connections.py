"""Tenant connections. API keys are held in memory only: nothing is written to disk or a keychain."""

from __future__ import annotations

import re
import secrets
import threading
from dataclasses import dataclass

from tgcli.client.client import TwingateClient

TENANT_NAME = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
# Any read works; this one is cheap and allowed to a read-only key.
CHECK_QUERY = "query { remoteNetworks { pageInfo { hasNextPage } } }"


class DirectClient(TwingateClient):
    """The CLI's client, given a key directly instead of looking up a saved CLI session."""

    def __init__(self, tenant: str, token: str, hostname: str) -> None:
        super().__init__(f"web:{tenant}")
        self._token = token
        self._url = f"https://{tenant}.{hostname}/api/graphql/"


@dataclass
class Connection:
    id: str
    tenant: str
    client: DirectClient

    def public(self) -> dict:
        return {"id": self.id, "tenant": self.tenant}


class Connections:
    def __init__(self, hostname: str) -> None:
        # The hostname comes from the operator, never from the browser: an API key is only ever sent there.
        self.hostname = hostname
        self._items: dict[str, Connection] = {}
        self._lock = threading.Lock()

    def add(self, tenant: str, token: str, check: bool = True) -> Connection:
        """Connect to a tenant. Raises ValueError for a bad name or key, and the CLI's errors when the API refuses."""
        tenant = tenant.strip().lower()
        token = token.strip()
        if not TENANT_NAME.match(tenant):
            raise ValueError("Enter only the tenant name: for acme.twingate.com that is 'acme'.")
        if not token or not token.isascii() or not token.isprintable() or " " in token:
            raise ValueError("That does not look like an API key.")
        client = DirectClient(tenant, token, self.hostname)
        if check:
            client.execute(CHECK_QUERY)
        connection = Connection(secrets.token_hex(8), tenant, client)
        with self._lock:
            self._items[connection.id] = connection
        return connection

    def get(self, connection_id: str) -> Connection | None:
        with self._lock:
            return self._items.get(connection_id)

    def remove(self, connection_id: str) -> None:
        with self._lock:
            self._items.pop(connection_id, None)

    def public(self) -> list[dict]:
        with self._lock:
            return [c.public() for c in self._items.values()]
