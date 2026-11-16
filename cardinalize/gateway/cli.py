"""Typer CLI for the gateway. Kept separate so the runtime imports without typer."""

from __future__ import annotations

import typer

from .config import GatewayConfig
from .proxy import GatewayApp
from .server import login_chatgpt, login_claude, print_status, serve

app = typer.Typer(help="Cardinalize subscription-OAuth LLM gateway.", no_args_is_help=True)


@app.command("serve")
def _serve() -> None:
    """Start the gateway proxy server."""
    serve()


@app.command("status")
def _status() -> None:
    """Show subscription sign-in status."""
    print_status()


@app.command("login")
def _login(provider: str = typer.Argument(..., help="claude or chatgpt"),
           manual: bool = typer.Option(False, "--manual", help="Paste the redirect URL by hand.")) -> None:
    """Sign in to a subscription via the browser."""
    gateway = GatewayApp(GatewayConfig())
    provider = provider.lower()
    if provider == "claude":
        ok = login_claude(gateway)
    elif provider == "chatgpt":
        ok = login_chatgpt(gateway, manual=manual)
    else:
        typer.echo(f"Unknown provider: {provider} (use claude or chatgpt)")
        raise typer.Exit(2)
    raise typer.Exit(0 if ok else 1)


@app.command("logout")
def _logout(provider: str = typer.Argument(..., help="claude or chatgpt")) -> None:
    """Remove stored subscription credentials."""
    gateway = GatewayApp(GatewayConfig())
    provider = provider.lower()
    if provider == "claude":
        gateway.claude.logout()
    elif provider == "chatgpt":
        gateway.chatgpt.logout()
    else:
        typer.echo(f"Unknown provider: {provider}")
        raise typer.Exit(2)
    typer.echo(f"Signed out of {provider}.")


if __name__ == "__main__":
    app()
