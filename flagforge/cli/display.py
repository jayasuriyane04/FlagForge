from __future__ import annotations

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

console = Console()

_STAGE_STYLE = {
    "recon": "cyan",
    "classify": "magenta",
    "plan": "blue",
    "execute": "yellow",
    "step_result": "white",
    "adapt": "bright_magenta",
    "replan": "bright_blue",
    "verify": "bold green",
    "report": "green",
}


def banner() -> None:
    console.print(Panel.fit(
        Text("FlagForge", style="bold green") + Text("  autonomous CTF solver", style="dim"),
        border_style="green",
    ))


def make_observer(verbose: bool = True):
    """Return an observer callback that live-prints agent progress."""
    def observer(stage: str, detail: dict) -> None:
        style = _STAGE_STYLE.get(stage, "white")
        if stage == "recon" and "findings" in detail:
            console.print(f"[{style}]● recon[/] {detail['findings']} finding(s)")
        elif stage == "classify":
            sec = ", ".join(detail.get("secondary", [])) or "-"
            console.print(f"[{style}]● classify[/] primary=[bold]{detail['primary']}[/] "
                          f"secondary={sec}")
            if verbose:
                console.print(f"    [dim]{detail.get('rationale','')}[/]")
        elif stage == "plan":
            names = ", ".join(s for s, _ in detail.get("steps", []))
            console.print(f"[{style}]● plan[/] {len(detail.get('steps', []))} step(s): {names}")
        elif stage == "execute":
            console.print(f"[{style}]▶ step {detail['n']}[/] [bold]{detail['solver']}[/] "
                          f"[dim]— {detail['reason']}[/]")
        elif stage == "step_result":
            mark = "[green]✓[/]" if detail["ok"] else "[dim]·[/]"
            console.print(f"  {mark} {detail['summary']}")
            for note in detail.get("notes", []):
                console.print(f"    [dim]{note}[/]")
        elif stage == "adapt":
            console.print(f"[{style}]↻ adapt[/] new artifacts: "
                          f"{', '.join(detail.get('new_artifacts', []))}")
        elif stage == "replan":
            pick = detail.get("llm_pick")
            extra = f" (LLM chose {pick})" if pick else ""
            console.print(f"[{style}]⟲ replan #{detail['n']}[/] "
                          f"{', '.join(detail.get('steps', []))}{extra}")
        elif stage == "verify":
            console.print(f"[{style}]★ VERIFIED FLAG[/] {detail['flag']}")
    return observer


def render_result(report: dict) -> None:
    solved = report.get("solved")
    flag = report.get("flag")
    if solved and flag:
        console.print(Panel(Text(flag, style="bold green"),
                            title="[bold green]FLAG FOUND[/]", border_style="green"))
    else:
        console.print(Panel(
            Text(report.get("explanation", "No flag found."), style="yellow"),
            title="[yellow]NO VERIFIED FLAG[/]", border_style="yellow"))

    cls = report.get("classification")
    if cls:
        console.print(f"[bold]Category:[/] {cls['primary_label']} "
                      f"[dim]({cls['source']})[/]")

    cands = report.get("candidates", [])
    if cands:
        t = Table(title="Candidates", show_lines=False, header_style="bold")
        t.add_column("flag", overflow="fold")
        t.add_column("verified", justify="center")
        t.add_column("conf", justify="right")
        t.add_column("source", overflow="fold", style="dim")
        for c in cands[:10]:
            t.add_row(c["value"], "✓" if c["verified"] else "—",
                      f"{c['confidence']:.2f}", c["source"])
        console.print(t)

    console.print(f"[dim]session {report.get('session_id')} · "
                  f"{report.get('elapsed_s')}s · {report.get('stop_reason','')}[/]")


def render_report_full(report: dict) -> None:
    render_result(report)
    strat = report.get("strategy", [])
    if strat:
        t = Table(title="Strategy / steps", header_style="bold")
        t.add_column("#", justify="right")
        t.add_column("solver")
        t.add_column("ok", justify="center")
        t.add_column("summary", overflow="fold")
        for i, s in enumerate(strat, 1):
            t.add_row(str(i), s["solver"], "✓" if s["ok"] else "·", s["summary"])
        console.print(t)
    recon = report.get("recon", {})
    findings = recon.get("findings", [])
    if findings:
        t = Table(title="Reconnaissance", header_style="bold")
        t.add_column("artifact")
        t.add_column("kind", style="dim")
        t.add_column("finding", overflow="fold")
        for f in findings[:25]:
            t.add_row(f["artifact"], f["kind"], f["summary"])
        console.print(t)
    failed = report.get("failed_attempts", [])
    if failed:
        console.print("[bold]Failed / unresolved:[/]")
        for f in failed:
            console.print(f"  [dim]- {f}[/]")


def render_timeline(report: dict) -> None:
    timeline = report.get("timeline", [])
    if not timeline:
        return
    t = Table(title="Reasoning timeline", header_style="bold")
    t.add_column("t(s)", justify="right")
    t.add_column("stage")
    t.add_column("action")
    t.add_column("detail", overflow="fold", style="dim")
    for e in timeline:
        t.add_row(f"{e['t']:.2f}", e["stage"], e["action"], e.get("detail", ""))
    console.print(t)
