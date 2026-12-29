"""``tgcli-web serve``."""

from __future__ import annotations

import os
import secrets
from pathlib import Path

import typer

from tgcli_web import VERSION

app = typer.Typer(name="tgcli-web", help="A local web console for the Twingate CLI.", no_args_is_help=True)


@app.callback(invoke_without_command=True)
def callback(version: bool = typer.Option(False, "-v", "--version", is_eager=True, help="Show version and exit.")) -> None:
    if version:
        typer.echo(f"tgcli-web {VERSION}")
        raise typer.Exit()


@app.command()
def serve(
    port: int = typer.Option(8080, "-p", "--port", help="Port to listen on."),
    host: str = typer.Option("127.0.0.1", "-h", "--host", help="Address to bind to. Leave it unless you run in a container."),
) -> None:
    """Start the console.

    Environment: TWINGATE_TENANT and TWINGATE_API_KEY connect at startup; TGCLI_WEB_TOKEN sets the login token
    (otherwise a new one is made each time); TGCLI_WEB_DATA is where backups and snapshots are kept;
    TGCLI_WEB_ALLOWED_HOSTS lists extra host names (comma separated) the console may be reached by.
    """
    import uvicorn
    from tgcli.client.exceptions import TwingateError

    from tgcli_web.app import Settings, create_app

    token = os.environ.get("TGCLI_WEB_TOKEN") or secrets.token_urlsafe(24)
    settings = Settings(
        token=token,
        data_dir=Path(os.environ.get("TGCLI_WEB_DATA") or Path.home() / ".tgcli-web"),
        allowed_hosts=frozenset(
            h.strip().lower() for h in os.environ.get("TGCLI_WEB_ALLOWED_HOSTS", "").split(",") if h.strip()
        ),
        hostname=os.environ.get("TWINGATE_HOSTNAME") or "twingate.com",
    )
    try:
        application = create_app(settings)
    except ValueError as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(1)

    tenant, key = os.environ.get("TWINGATE_TENANT"), os.environ.get("TWINGATE_API_KEY")
    if tenant and key:
        try:
            application.state.connections.add(tenant, key)
            typer.echo(f"Connected to {tenant}.")
        except (ValueError, TwingateError) as exc:
            typer.echo(f"Could not connect to {tenant}: {exc}", err=True)

    typer.echo(f"\nOpen:  http://localhost:{port}/#token={token}")
    typer.echo(f"Backups and snapshots are kept in {settings.data_dir}\n")
    uvicorn.run(application, host=host, port=port, log_level="warning")


def main() -> None:
    app()
