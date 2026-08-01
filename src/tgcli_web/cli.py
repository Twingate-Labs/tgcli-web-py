"""CLI entry point for tgcli-web-py."""

from __future__ import annotations

import typer

from tgcli_web import VERSION

app = typer.Typer(
    name="tgcli-web",
    help="Twingate Web UI — browse, export, and import Twingate tenants.",
    no_args_is_help=True,
    invoke_without_command=True,
)


@app.callback()
def callback(
    version: bool = typer.Option(False, "-v", "--version", is_eager=True, help="Show version and exit."),
) -> None:
    if version:
        typer.echo(f"tgcli-web-py {VERSION}")
        raise typer.Exit()


@app.command("serve")
def serve(
    port: int = typer.Option(8080, "-p", "--port", help="Port to listen on."),
    host: str = typer.Option("127.0.0.1", "-h", "--host", help="Host to bind to."),
) -> None:
    """Start the web UI server."""
    from tgcli_web.app import start_server
    start_server(host=host, port=port)


def main() -> None:
    app()
