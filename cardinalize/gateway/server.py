"""Run the gateway and drive logins (library surface, no CLI framework).

``serve()`` starts the proxy; ``login_claude`` / ``login_chatgpt`` run an
interactive terminal sign-in. The typer CLI wrapper lives in ``cli.py`` so this
module (and the proxy runtime) import with only stdlib + httpx.
"""

from __future__ import annotations

import time
import webbrowser
from http.server import ThreadingHTTPServer

from rich.console import Console

from .config import GatewayConfig
from .oauth import OAuthError, create_state, generate_pkce, parse_redirect_input
from .proxy import GatewayApp, _CallbackServer, build_handler

console = Console()


def serve(cfg: GatewayConfig | None = None) -> None:
    cfg = cfg or GatewayConfig()
    gateway = GatewayApp(cfg)
    handler = build_handler(gateway)
    httpd = ThreadingHTTPServer((cfg.host, cfg.port), handler)
    console.print(f"[green]Cardinalize gateway[/] listening on [bold]{cfg.base_url}[/]")
    console.print(f"  Claude  (anthropic format):        [cyan]{cfg.claude_base_url}[/]")
    console.print(f"  ChatGPT (openai-responses format): [cyan]{cfg.chatgpt_base_url}[/]")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        console.print("\n[yellow]Shutting down.[/]")
    finally:
        httpd.server_close()
        gateway.close()


def print_status(cfg: GatewayConfig | None = None) -> None:
    st = GatewayApp(cfg or GatewayConfig()).status()
    for name, p in st["providers"].items():
        state = "[green]signed in[/]" if p["authenticated"] else "[yellow]not signed in[/]"
        extra = f" (account {p['account_id']})" if p.get("account_id") else ""
        console.print(f"  {name:8s} {state}{extra}")


def login_claude(gateway: GatewayApp) -> bool:
    verifier, challenge = generate_pkce()
    state = create_state()
    url = gateway.claude.build_authorize_url(challenge, state)
    console.print("\n[bold]Signing in with Claude[/] [dim](claude.ai subscription)[/]")
    console.print("[dim]Unofficial: uses Claude Code's OAuth client; may breach Anthropic's ToS.[/]\n")
    console.print("Open this URL in your browser to authorize:")
    console.print(f"[cyan]{url}[/]\n")
    _open(url)
    pasted = console.input("Paste the code shown after authorizing (code#state): ").strip()
    code, returned_state = parse_redirect_input(pasted)
    if returned_state is not None and returned_state != state:
        console.print("[red]State mismatch — aborting (possible CSRF).[/]")
        return False
    try:
        record = gateway.claude.exchange_code(code or "", verifier, state=state)
    except OAuthError as exc:
        console.print(f"[red]Sign-in failed:[/] {exc}")
        return False
    gateway.claude.save_record(record)
    console.print("[green]Signed in with your Claude subscription.[/]")
    console.print(f"  Point engines' Anthropic BaseURL at [cyan]{gateway.cfg.claude_base_url}[/]")
    return True


def login_chatgpt(gateway: GatewayApp, *, manual: bool = False) -> bool:
    verifier, challenge = generate_pkce()
    state = create_state()
    url = gateway.chatgpt.build_authorize_url(challenge, state)
    cfg = gateway.cfg.chatgpt
    console.print("\n[bold]Signing in with ChatGPT[/] [dim](ChatGPT Plus/Pro subscription)[/]")
    console.print("[dim]Unofficial: uses OpenAI's Codex CLI client; may breach OpenAI's ToS.[/]\n")
    server = None
    if not manual:
        try:
            server = _CallbackServer(cfg.callback_host, cfg.callback_port, cfg.callback_path)
        except OSError:
            server = None
    console.print("Open this URL in your browser to authorize:")
    console.print(f"[cyan]{url}[/]\n")
    _open(url)
    code: str | None = None
    if server is not None:
        console.print("[dim]Waiting for the browser sign-in to complete…[/]")
        for _ in range(300):
            if server.done():
                break
            time.sleep(1)
        server.shutdown()
        res = server.result
        if res.get("error"):
            console.print(f"[red]Sign-in failed:[/] {res['error']}")
            return False
        if res.get("state") != state:
            console.print("[red]State mismatch — aborting (possible CSRF).[/]")
            return False
        code = res.get("code")
    if not code:
        pasted = console.input("Paste the full redirect URL (or code#state): ").strip()
        code, returned_state = parse_redirect_input(pasted)
        if returned_state is not None and returned_state != state:
            console.print("[red]State mismatch — aborting.[/]")
            return False
    try:
        record = gateway.chatgpt.exchange_code(code or "", verifier)
    except OAuthError as exc:
        console.print(f"[red]Sign-in failed:[/] {exc}")
        return False
    gateway.chatgpt.save_record(record)
    console.print("[green]Signed in with your ChatGPT subscription.[/]")
    console.print(f"  Point engines' OpenAI-Responses BaseURL at [cyan]{gateway.cfg.chatgpt_base_url}[/]")
    return True


def _open(url: str) -> None:
    try:
        webbrowser.open(url)
    except Exception:  # noqa: BLE001,S110 - opening a browser is best-effort
        pass
