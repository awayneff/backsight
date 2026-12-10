"""Terminal and JSON reporting."""

from __future__ import annotations

import json
from pathlib import Path

from rich import box
from rich.console import Console
from rich.table import Table

from .runner import RunResult

LEVEL_STYLES = {
    "critical": "bold red",
    "high": "red",
    "medium": "yellow",
    "low": "cyan",
    "informational": "dim",
}

LEVEL_TAGS = {
    "critical": "CRIT",
    "high": "HIGH",
    "medium": "MED",
    "low": "LOW",
    "informational": "INFO",
}


def _style(score: float) -> str:
    if score >= 0.9:
        return "green"
    if score >= 0.5:
        return "yellow"
    return "red"


def _score(score: float) -> str:
    return f"[{_style(score)}]{score:.2f}[/{_style(score)}]"


def render_results(
    results: list[RunResult],
    console: Console,
    *,
    title: str = "Backsight — detection backtest",
) -> None:
    table = Table(
        title=title,
        header_style="bold",
        title_justify="left",
        box=box.SIMPLE_HEAD,
        padding=(0, 1),
    )
    table.add_column("Rule", overflow="ellipsis", no_wrap=True, max_width=36)
    table.add_column("Hits", justify="right", no_wrap=True, min_width=4)
    table.add_column("TP", justify="right", no_wrap=True, min_width=3)
    table.add_column("FP", justify="right", no_wrap=True, min_width=3)
    table.add_column("P", justify="right", no_wrap=True, min_width=4)
    table.add_column("R", justify="right", no_wrap=True, min_width=4)
    table.add_column("ms", justify="right", no_wrap=True, min_width=4)

    for result in results:
        level_style = LEVEL_STYLES.get(result.level, "white")
        tag = LEVEL_TAGS.get(result.level, result.level[:4].upper())
        rule_cell = f"[{level_style}]{tag}[/{level_style}] {result.title}"

        if result.error:
            table.add_row(rule_cell, "-", "-", "-", "-", "-", "-")
            continue

        recall = _score(result.recall) if result.positives else "[dim]n/a[/dim]"

        table.add_row(
            rule_cell,
            str(result.matches),
            str(result.tp),
            str(result.fp),
            _score(result.precision),
            recall,
            f"{result.elapsed_ms:.1f}",
        )

    console.print(table)

    errors = [result for result in results if result.error]
    if errors:
        console.print("\n[bold red]Errors[/bold red]")
        for result in errors:
            console.print(f"  [red]•[/red] {result.title}: {result.error}")

    _render_summary(results, console)


def _render_summary(results: list[RunResult], console: Console) -> None:
    evaluated = [result for result in results if not result.error]
    scored = [result for result in evaluated if result.positives > 0]

    total_matches = sum(result.matches for result in evaluated)
    total_tp = sum(result.tp for result in evaluated)
    total_fp = sum(result.fp for result in evaluated)

    if scored:
        mean_precision = sum(result.precision for result in scored) / len(scored)
        mean_recall = sum(result.recall for result in scored) / len(scored)
        quality = (
            f"mean precision {_score(mean_precision)}, mean recall {_score(mean_recall)}"
        )
    else:
        quality = "no rules had labeled positives to score"

    console.print(
        f"\n[bold]{len(evaluated)}[/bold] rules evaluated, "
        f"[bold]{total_matches}[/bold] unique events matched "
        f"([green]{total_tp}[/green] TP / [red]{total_fp}[/red] FP); {quality}."
    )
    if errors := [result for result in results if result.error]:
        console.print(f"[red]{len(errors)} rule(s) failed to compile or run.[/red]")

    console.print(
        "[dim]P = TP/(TP+FP). R is measured against labeled events whose technique "
        "matches the rule's Sigma attack.tXXXX tags, falling back to the rule's "
        "logsource. Rules with no labeled positives show n/a; FN/F1 are in --json.[/dim]"
    )


def write_json(results: list[RunResult], path: str | Path) -> None:
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(
        json.dumps([result.to_dict() for result in results], indent=2) + "\n",
        encoding="utf-8",
    )
