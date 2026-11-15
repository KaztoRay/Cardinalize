"""Cardinalize command-line interface.

    cardinalize preflight    --engagement FILE   # authorization + audit + engine status
    cardinalize scope-check  --engagement FILE   # how each target resolves against scope
    cardinalize engines                          # list adapters and availability
    cardinalize audit-verify --engagement FILE   # check the audit chain is intact
    cardinalize run          --engagement FILE   # enforced preflight (engines must be wired)
"""

from __future__ import annotations

from typing import Optional

import typer
from rich.console import Console
from rich.table import Table

from cardinalize import __version__
from cardinalize.core.config import load_engagement
from cardinalize.core.orchestrator import Orchestrator

app = typer.Typer(add_completion=False, help="Cardinalize — authorized AI red-team orchestration.")
console = Console()

_ENGAGEMENT = typer.Option(..., "--engagement", "-e", help="Path to an engagement YAML file.")


@app.command()
def version() -> None:
    console.print(f"Cardinalize {__version__}")


@app.command()
def engines() -> None:
    """List built-in engine adapters and whether each is installed/reachable."""
    from cardinalize.engines.base import registry
    from cardinalize.engines.cyberstrike_adapter import register_builtin_adapters

    register_builtin_adapters()
    table = Table(title="Engine adapters")
    table.add_column("engine")
    table.add_column("license")
    table.add_column("available")
    for a in registry.all():
        table.add_row(a.name, a.source_license, "✓" if a.available() else "—")
    console.print(table)


@app.command()
def preflight(engagement: str = _ENGAGEMENT) -> None:
    orch = Orchestrator(load_engagement(engagement))
    pf = orch.preflight()
    table = Table(title="Preflight")
    table.add_column("check")
    table.add_column("value")
    table.add_row("scope", pf.scope_name)
    table.add_row("authorization active", f"{pf.authorization_active} ({pf.authorization_reason})")
    table.add_row("audit chain intact", str(pf.audit_intact))
    table.add_row("targets", str(pf.target_count))
    table.add_row("enabled engines", ", ".join(pf.enabled_engines) or "—")
    table.add_row("available engines", ", ".join(pf.available_engines) or "— (none installed)")
    console.print(table)
    if not pf.authorization_active:
        console.print("[red]Engagement is not authorized right now — actions would be denied.[/red]")


@app.command("scope-check")
def scope_check(engagement: str = _ENGAGEMENT) -> None:
    orch = Orchestrator(load_engagement(engagement))
    table = Table(title=f"Scope check — {orch.scope.name}")
    table.add_column("target")
    table.add_column("in scope")
    table.add_column("reason")
    for value, allowed, reason in orch.scope_check():
        table.add_row(value, "[green]✓[/green]" if allowed else "[red]✗[/red]", reason)
    console.print(table)


@app.command("audit-verify")
def audit_verify(engagement: str = _ENGAGEMENT) -> None:
    orch = Orchestrator(load_engagement(engagement))
    ok, reason = orch.audit.verify()
    style = "green" if ok else "red"
    console.print(f"[{style}]audit chain: {reason}[/{style}]")


@app.command()
def run(engagement: str = _ENGAGEMENT) -> None:
    """Run the enforced preflight. Live testing requires wired engines (see README)."""
    orch = Orchestrator(load_engagement(engagement))
    pf = orch.preflight()
    console.print(f"[bold]Engagement:[/bold] {orch.engagement.engagement_id} "
                  f"(client: {orch.engagement.client})")
    if not pf.authorization_active:
        console.print(f"[red]Refusing to run: {pf.authorization_reason}[/red]")
        raise typer.Exit(code=2)
    if not pf.available_engines:
        console.print("[yellow]No engines installed. Run scripts/setup-engines first; "
                      "safety+verification layers are active but have nothing to drive.[/yellow]")
    console.print("[green]Preflight passed. Every action would pass scope → authorization → "
                  "approval → audit, and every hypothesis through verification.[/green]")


def main(argv: Optional[list[str]] = None) -> None:  # pragma: no cover
    app()


if __name__ == "__main__":  # pragma: no cover
    app()
