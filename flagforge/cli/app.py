from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import Optional

import typer

from .. import __version__
from ..agents import ClassificationAgent, Orchestrator, ReconnaissanceAgent
from ..config import config_path, load_settings
from ..config.settings import sessions_dir
from ..ingest import ingest
from ..llm import build_llm
from ..memory import SessionStore
from ..sandbox import Sandbox
from ..tools import default_registry
from . import display
from .display import console

app = typer.Typer(
    add_completion=False,
    help="FlagForge — autonomous, tool-driven CTF solver.",
    no_args_is_help=True,
)


def _run_dir(run_id: str) -> Path:
    d = sessions_dir() / "runs" / run_id
    d.mkdir(parents=True, exist_ok=True)
    return d


@app.command()
def solve(
    path: Optional[str] = typer.Argument(None, help="File, directory, or .zip to solve."),
    description: Optional[str] = typer.Option(None, "--description", "-d",
                                              help="Natural-language challenge description."),
    flag_format: Optional[str] = typer.Option(None, "--flag-format", "-f",
                                               help="Expected flag format, e.g. 'FLAG{...}' or a regex."),
    hint: list[str] = typer.Option([], "--hint", "-H", help="Extra clue (repeatable)."),
    max_steps: Optional[int] = typer.Option(None, "--max-steps", help="Override step budget."),
    timeout: Optional[int] = typer.Option(None, "--timeout", help="Per-command timeout (s)."),
    verify_sha256: Optional[str] = typer.Option(None, "--verify-sha256",
                                                help="sha256 of the true flag, used as a verification oracle."),
    use_llm: Optional[bool] = typer.Option(None, "--llm/--no-llm",
                                           help="Force LLM reasoning on/off (default: config)."),
    as_json: bool = typer.Option(False, "--json", help="Emit the report as JSON only."),
):
    """Autonomously investigate and attempt to solve a challenge."""
    if not path and not description:
        console.print("[red]Provide a PATH or --description.[/]")
        raise typer.Exit(2)

    settings = load_settings()
    if max_steps:
        settings.max_steps = max_steps
    if timeout:
        settings.command_timeout_s = timeout
    if use_llm is not None:
        settings.llm_enabled = use_llm

    run_id = uuid.uuid4().hex[:12]
    workdir = _run_dir(run_id)

    if not as_json:
        display.banner()
        if path:
            console.print(f"[dim]input:[/] {path}")
        if description:
            console.print(f"[dim]description:[/] {description}")

    try:
        challenge = ingest(path, workdir, description=description,
                           flag_format=flag_format or settings.default_flag_format,
                           hints=list(hint))
    except FileNotFoundError as exc:
        console.print(f"[red]{exc}[/]")
        raise typer.Exit(2)

    llm = build_llm(settings)
    orch = Orchestrator(settings, llm=llm)
    observer = None if as_json else display.make_observer(verbose=True)
    out = orch.solve(challenge, observer=observer, verify_sha256=verify_sha256,
                     session_id=run_id)

    store = SessionStore()
    saved = store.save(out.report)

    if as_json:
        console.print_json(json.dumps(out.report, default=str))
    else:
        console.rule("[bold]Result")
        display.render_result(out.report)
        console.print(f"[dim]report saved: {saved}[/]")

    raise typer.Exit(0 if out.result.solved else 1)


@app.command()
def analyze(path: str = typer.Argument(..., help="File/dir/zip to inspect (recon + classify only).")):
    """Run reconnaissance and classification without attempting to solve."""
    settings = load_settings()
    run_id = uuid.uuid4().hex[:12]
    workdir = _run_dir(run_id)
    challenge = ingest(path, workdir, flag_format=settings.default_flag_format)

    display.banner()
    recon = ReconnaissanceAgent().run(challenge)
    cls = ClassificationAgent().run(recon)

    from rich.table import Table
    t = Table(title="Artifacts", header_style="bold")
    t.add_column("name")
    t.add_column("kind")
    t.add_column("size", justify="right")
    t.add_column("entropy", justify="right")
    for a in challenge.artifacts:
        t.add_row(a.name, a.kind, str(a.size), str(recon.entropy_by_artifact.get(a.name, "-")))
    console.print(t)

    t2 = Table(title="Findings", header_style="bold")
    t2.add_column("artifact")
    t2.add_column("kind", style="dim")
    t2.add_column("summary", overflow="fold")
    for f in recon.findings:
        t2.add_row(f.artifact, f.kind, f.summary)
    console.print(t2)

    console.print(f"[bold]Likely category:[/] {cls.primary.label}")
    console.print(f"[dim]{cls.rationale}[/]")


@app.command()
def tools():
    """Show the tool registry and which tools are available on this machine."""
    from rich.table import Table
    reg = default_registry()
    display.banner()
    t = Table(title="Tool registry", header_style="bold")
    t.add_column("tool")
    t.add_column("status", justify="center")
    t.add_column("categories", style="dim")
    t.add_column("note", overflow="fold", style="dim")
    for spec in reg.all():
        status = "[green]✓ available[/]" if spec.available else "[red]✗ missing[/]"
        cats = ",".join(c.value for c in spec.categories)
        note = "built-in" if spec.is_python else (spec.resolved_path or spec.install_hint)
        t.add_row(spec.name, status, cats, note)
    console.print(t)

    sb = Sandbox(load_settings()).status()
    console.print(f"[bold]Sandbox:[/] {sb.mode} [dim]({sb.detail})[/]")
    avail = len(reg.available())
    console.print(f"[dim]{avail}/{len(reg.all())} tools available "
                  f"({len(reg.missing())} external tools missing — see notes).[/]")


@app.command()
def config(
    show: bool = typer.Option(True, "--show/--no-show", help="Print the current configuration."),
    init: bool = typer.Option(False, "--init", help="Write a default config file."),
    set_: list[str] = typer.Option([], "--set", "-s", help="Set a value, key=value (repeatable)."),
):
    """View or edit FlagForge configuration."""
    settings = load_settings()
    changed = False
    for item in set_:
        if "=" not in item:
            console.print(f"[red]bad --set '{item}', expected key=value[/]")
            continue
        key, val = item.split("=", 1)
        if not hasattr(settings, key):
            console.print(f"[red]unknown key '{key}'[/]")
            continue
        cur = getattr(settings, key)
        try:
            if isinstance(cur, bool):
                val_cast = val.lower() in {"1", "true", "yes", "on"}
            elif isinstance(cur, int):
                val_cast = int(val)
            elif isinstance(cur, float):
                val_cast = float(val)
            else:
                val_cast = val
        except ValueError:
            console.print(f"[red]cannot cast '{val}' for '{key}'[/]")
            continue
        setattr(settings, key, val_cast)
        changed = True
        console.print(f"[green]set[/] {key} = {val_cast}")

    if init or changed:
        p = settings.save()
        console.print(f"[dim]saved config: {p}[/]")

    if show:
        from dataclasses import asdict
        data = asdict(settings)
        data["llm_api_key"] = "***set***" if settings.llm_api_key else ""
        console.print_json(json.dumps(data, default=str))
        console.print(f"[dim]config path: {config_path()}[/]")


@app.command()
def report(
    session_id: str = typer.Argument(..., help="Session id to display."),
    as_json: bool = typer.Option(False, "--json"),
    full: bool = typer.Option(True, "--full/--brief"),
    timeline: bool = typer.Option(False, "--timeline", help="Also show the reasoning timeline."),
):
    """Show a saved session report."""
    store = SessionStore()
    data = store.load(session_id)
    if data is None:
        console.print(f"[red]no session '{session_id}'. Known sessions:[/]")
        for s in store.list_sessions()[:20]:
            console.print(f"  {s['session_id']}  solved={s['solved']}  {s['source']}")
        raise typer.Exit(2)
    if as_json:
        console.print_json(json.dumps(data, default=str))
        return
    if full:
        display.render_report_full(data)
    else:
        display.render_result(data)
    if timeline:
        display.render_timeline(data)


@app.command()
def sessions():
    """List saved sessions."""
    from rich.table import Table
    store = SessionStore()
    t = Table(title="Sessions", header_style="bold")
    t.add_column("id")
    t.add_column("solved", justify="center")
    t.add_column("flag", overflow="fold")
    t.add_column("source", overflow="fold", style="dim")
    for s in store.list_sessions():
        t.add_row(s["session_id"], "✓" if s["solved"] else "—", s.get("flag") or "-", str(s["source"]))
    console.print(t)


@app.command()
def version():
    """Print the FlagForge version."""
    console.print(f"FlagForge {__version__}")


if __name__ == "__main__":
    app()
