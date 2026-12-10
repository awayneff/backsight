"""Command-line interface."""

from __future__ import annotations

import argparse
from pathlib import Path

from rich.console import Console
from rich.syntax import Syntax

from . import __version__, db, generator, loader, report
from . import rules as rules_mod
from .compiler import compile_rule
from .errors import BacksightError, CompileError
from .runner import run_rules

console = Console()
err_console = Console(stderr=True)


def _config(args: argparse.Namespace) -> db.CHConfig:
    return db.CHConfig(
        host=args.host,
        port=args.port,
        user=args.user,
        password=args.password,
        database=args.database,
    )


def _rules_path(value: str | None) -> Path:
    return Path(value) if value else rules_mod.default_rules_dir()


def _add_connection_args(parser: argparse.ArgumentParser) -> None:
    env = db.CHConfig.from_env()
    parser.add_argument("--host", default=env.host, help="ClickHouse host (default: %(default)s)")
    parser.add_argument(
        "--port", type=int, default=env.port, help="ClickHouse HTTP port (default: %(default)s)"
    )
    parser.add_argument("--user", default=env.user, help="ClickHouse user (default: %(default)s)")
    parser.add_argument("--password", default=env.password, help="ClickHouse password")
    parser.add_argument(
        "--database", default=env.database, help="ClickHouse database (default: %(default)s)"
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="backsight",
        description="Backtest Sigma detections against ClickHouse telemetry.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    subparsers = parser.add_subparsers(dest="command", required=True)

    init = subparsers.add_parser("init", help="create the database and events table")
    _add_connection_args(init)
    init.set_defaults(func=cmd_init)

    load = subparsers.add_parser("load", help="load synthetic or JSONL telemetry")
    _add_connection_args(load)
    load.add_argument("--source", help="newline-delimited JSON file to load")
    load.add_argument(
        "--events",
        type=int,
        default=5000,
        help="synthetic benign events (default: 5000)",
    )
    load.add_argument("--seed", type=int, default=42, help="synthetic data seed")
    load.add_argument("--truncate", action="store_true", help="empty the table before loading")
    load.set_defaults(func=cmd_load)

    compile_cmd = subparsers.add_parser("compile", help="print ClickHouse SQL for Sigma rules")
    compile_cmd.add_argument("--rules", help="rule file or directory (default: bundled rules)")
    compile_cmd.add_argument("--limit", type=int, help="append a LIMIT to each query")
    compile_cmd.add_argument("--out", help="write all compiled statements to a .sql file")
    compile_cmd.set_defaults(func=cmd_compile)

    run = subparsers.add_parser("run", help="backtest rules and print precision/recall")
    _add_connection_args(run)
    run.add_argument("--rules", help="rule file or directory (default: bundled rules)")
    run.add_argument("--timeout", type=int, default=60, help="per-query timeout in seconds")
    run.add_argument("--json", dest="json_path", help="write full results as JSON")
    run.set_defaults(func=cmd_run)

    demo = subparsers.add_parser("demo", help="load synthetic data and backtest the bundled rules")
    _add_connection_args(demo)
    demo.add_argument("--rules", help="rule file or directory (default: bundled rules)")
    demo.add_argument("--events", type=int, default=5000, help="synthetic benign events")
    demo.add_argument("--seed", type=int, default=42, help="synthetic data seed")
    demo.add_argument("--json", dest="json_path", help="write full results as JSON")
    demo.set_defaults(func=cmd_demo)

    status = subparsers.add_parser("status", help="show event and label counts")
    _add_connection_args(status)
    status.set_defaults(func=cmd_status)

    return parser


def cmd_init(args: argparse.Namespace) -> int:
    config = _config(args)
    client = db.init_database(config)
    db.create_schema(client)
    console.print(f"[green]✓[/green] schema ready in [bold]{config.database}.events[/bold]")
    console.print(f"  events currently stored: {db.count_events(client):,}")
    return 0


def cmd_load(args: argparse.Namespace) -> int:
    config = _config(args)
    client = db.connect(config)
    db.create_schema(client)

    if args.source:
        events = loader.load_jsonl(args.source)
        origin = args.source
    else:
        events = generator.generate_events(seed=args.seed, benign=args.events)
        origin = f"synthetic (seed={args.seed})"

    if args.truncate:
        db.truncate(client)

    inserted = db.insert_events(client, events)
    labeled = sum(1 for event in events if event["label"] == 1)
    console.print(
        f"[green]✓[/green] loaded [bold]{inserted:,}[/bold] events "
        f"([red]{labeled:,}[/red] labeled malicious) from {origin}"
    )
    return 0


def cmd_compile(args: argparse.Namespace) -> int:
    loaded = rules_mod.load_rules(_rules_path(args.rules))
    chunks: list[str] = []
    errors = 0

    for item in loaded:
        if item.error:
            err_console.print(f"[red]✗[/red] {item.path}: {item.error}")
            errors += 1
            continue

        try:
            rule = compile_rule(item.data or {}, path=str(item.path), limit=args.limit)
        except CompileError as exc:
            err_console.print(f"[red]✗[/red] {item.path}: {exc}")
            errors += 1
            continue

        chunks.append(f"-- {rule.title} ({rule.rule_id})\n{rule.sql};\n")
        if not args.out:
            console.print(f"\n[bold]{rule.title}[/bold] [dim]({item.path})[/dim]")
            console.print(Syntax(rule.sql, "sql", word_wrap=True))

    if args.out:
        destination = Path(args.out)
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text("\n".join(chunks), encoding="utf-8")
        console.print(
            f"[green]✓[/green] wrote {len(chunks)} statement(s) to [bold]{destination}[/bold]"
        )

    return 1 if errors else 0


def cmd_run(args: argparse.Namespace) -> int:
    config = _config(args)
    client = db.connect(config)
    loaded = rules_mod.load_rules(_rules_path(args.rules))

    console.print(
        f"Running [bold]{len(loaded)}[/bold] rules against "
        f"[bold]{config.database}.events[/bold]…"
    )
    results = run_rules(client, loaded, timeout=args.timeout)
    report.render_results(results, console)

    if args.json_path:
        report.write_json(results, args.json_path)
        console.print(f"[green]✓[/green] results written to [bold]{args.json_path}[/bold]")

    return 1 if any(result.error for result in results) else 0


def cmd_demo(args: argparse.Namespace) -> int:
    config = _config(args)
    client = db.init_database(config)
    db.create_schema(client)
    db.truncate(client)

    events = generator.generate_events(seed=args.seed, benign=args.events)
    inserted = db.insert_events(client, events)
    labeled = sum(1 for event in events if event["label"] == 1)

    console.print(
        f"[green]✓[/green] loaded [bold]{inserted:,}[/bold] synthetic events "
        f"([red]{labeled:,}[/red] labeled malicious) into {config.database}.events"
    )

    loaded = rules_mod.load_rules(_rules_path(args.rules))
    results = run_rules(client, loaded)
    report.render_results(
        results,
        console,
        title="Backsight demo — Sigma rules vs. synthetic telemetry",
    )

    if args.json_path:
        report.write_json(results, args.json_path)
        console.print(f"[green]✓[/green] results written to [bold]{args.json_path}[/bold]")

    console.print(
        "\n[dim]Next: swap the synthetic data for a real dataset, add rules under "
        "src/backsight/rules/, or point --rules at a SigmaHQ checkout.[/dim]"
    )
    return 1 if any(result.error for result in results) else 0


def cmd_status(args: argparse.Namespace) -> int:
    config = _config(args)
    client = db.connect(config)

    console.print(f"events: [bold]{db.count_events(client):,}[/bold]")
    for label, count in db.label_summary(client):
        console.print(f"  label={label}: {count:,}")

    scenarios = db.scenario_summary(client)
    if scenarios:
        console.print("\nlabeled malicious events by scenario:")
        for scenario, technique, count in scenarios:
            console.print(f"  {technique:10} {scenario:24} {count:>6,}")

    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        return int(args.func(args))
    except BacksightError as exc:
        err_console.print(f"[red]error:[/red] {exc}")
        return 1
    except KeyboardInterrupt:
        err_console.print("\ninterrupted")
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
