"""Run compiled rules against ClickHouse and score them."""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import asdict, dataclass

from clickhouse_connect.driver.client import Client

from .compiler import CompiledRule, compile_rule, quote
from .db import TABLE, query
from .errors import CompileError
from .rules import LoadedRule
from .scoring import compute_metrics


@dataclass
class RunResult:
    rule_id: str
    title: str
    level: str
    path: str
    event_type: str | None
    techniques: tuple[str, ...]
    matches: int
    tp: int
    fp: int
    fn: int
    positives: int
    precision: float
    recall: float
    f1: float
    elapsed_ms: float
    sql: str
    error: str | None = None

    def to_dict(self) -> dict:
        data = asdict(self)
        data["techniques"] = list(self.techniques)
        return data


def _positives_sql(rule: CompiledRule, table: str) -> str:
    conditions = ["label = 1"]

    if rule.event_type:
        conditions.append(f"event_type = {quote(rule.event_type)}")

    if rule.techniques:
        techniques = ", ".join(quote(technique) for technique in rule.techniques)
        conditions.append(f"technique IN ({techniques})")

    return f"SELECT count() FROM {table} WHERE " + " AND ".join(conditions)


def _scoring_sql(rule: CompiledRule, table: str) -> str:
    return f"""
        SELECT
            uniqExact(event_id) AS matches,
            uniqExactIf(event_id, label = 1) AS tp,
            uniqExactIf(event_id, label = 0) AS fp
        FROM {table}
        WHERE event_id IN ({rule.sql})
    """


def _failed(loaded: LoadedRule, error: str) -> RunResult:
    data = loaded.data or {}
    return RunResult(
        rule_id=str(data.get("id") or loaded.path.stem),
        title=str(data.get("title") or loaded.path.stem),
        level=str(data.get("level") or "medium"),
        path=str(loaded.path),
        event_type=None,
        techniques=(),
        matches=0,
        tp=0,
        fp=0,
        fn=0,
        positives=0,
        precision=0.0,
        recall=0.0,
        f1=0.0,
        elapsed_ms=0.0,
        sql="",
        error=error,
    )


def evaluate_rule(
    client: Client,
    loaded: LoadedRule,
    *,
    table: str = TABLE,
    timeout: int = 60,
) -> RunResult:
    if loaded.error:
        return _failed(loaded, loaded.error)

    started = time.perf_counter()
    try:
        rule = compile_rule(loaded.data or {}, path=str(loaded.path), table=table)
        settings = {"max_execution_time": timeout}

        score_rows = query(client, _scoring_sql(rule, table), settings)
        if not score_rows:
            raise RuntimeError("scoring query returned no rows")

        matches, tp, fp = (int(value) for value in score_rows[0])

        positive_rows = query(client, _positives_sql(rule, table), settings)
        positives = int(positive_rows[0][0]) if positive_rows else 0

        metrics = compute_metrics(tp, fp, positives)
        elapsed_ms = (time.perf_counter() - started) * 1000

        return RunResult(
            rule_id=rule.rule_id,
            title=rule.title,
            level=rule.level,
            path=rule.path,
            event_type=rule.event_type,
            techniques=rule.techniques,
            matches=matches,
            tp=metrics.tp,
            fp=metrics.fp,
            fn=metrics.fn,
            positives=metrics.positives,
            precision=metrics.precision,
            recall=metrics.recall,
            f1=metrics.f1,
            elapsed_ms=elapsed_ms,
            sql=rule.sql,
        )
    except CompileError as exc:
        return _failed(loaded, f"compile: {exc}")
    except Exception as exc:  # keep one bad rule from aborting the run
        return _failed(loaded, f"query: {exc}")


def run_rules(
    client: Client,
    rules: list[LoadedRule],
    *,
    table: str = TABLE,
    timeout: int = 60,
    on_result: Callable[[RunResult], None] | None = None,
) -> list[RunResult]:
    results: list[RunResult] = []
    for loaded in rules:
        result = evaluate_rule(client, loaded, table=table, timeout=timeout)
        results.append(result)
        if on_result:
            on_result(result)
    return results
