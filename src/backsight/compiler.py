# src/backsight/compiler.py
"""Compile Sigma rules into ClickHouse SQL

The compiler deliberately targets one wide, normalized table. Selections are
compiled into boolean expressions, then the Sigma condition combines them.
Aggregations are rewritten into a join against a grouped subquery so the rule
still returns matching event IDs (which is what the backtester scores)
"""

from __future__ import annotations

import base64
import hashlib
import re
from dataclasses import dataclass
from typing import Any

from .condition import Node, parse_condition, to_sql
from .errors import CompileError, UnsupportedFeature
from .mappings import resolve_field, resolve_logsource
from .schema import NUMERIC_COLUMNS

_IDENTIFIER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_TECHNIQUE_RE = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.IGNORECASE)
_TIMEFRAME_RE = re.compile(r"^(\d+)\s*(s|m|h|d)$", re.IGNORECASE)
_AGGREGATION_RE = re.compile(
    r"^(?P<func>count|sum|avg|min|max)\s*\((?P<arg>[^)]*)\)"
    r"(?:\s+by\s+(?P<by>[^><=]+?))?"
    r"\s*(?P<op>>=|<=|==|=|>|<)\s*(?P<threshold>\d+)\s*$",
    re.IGNORECASE,
)

_TIMEFRAME_UNITS = {"s": "second", "m": "minute", "h": "hour", "d": "day"}
_VALUE_MODIFIERS = {
    "contains",
    "startswith",
    "endswith",
    "re",
    "cidr",
    "exists",
    "gt",
    "gte",
    "lt",
    "lte",
    "fieldref",
    "cased",
    "base64",
    "all",
    "windash",
}


@dataclass(frozen=True)
class Aggregation:
    function: str
    argument: str | None
    group_by: tuple[str, ...]
    operator: str
    threshold: int
    timeframe: str | None


@dataclass(frozen=True)
class CompiledRule:
    rule_id: str
    title: str
    level: str
    path: str
    sql: str
    event_type: str | None
    techniques: tuple[str, ...]
    tags: tuple[str, ...]
    description: str
    aggregation: Aggregation | None


def quote(value: str) -> str:
    """Quote a ClickHouse string literal (backslash escaping)."""

    escaped = value.replace("\\", "\\\\").replace("'", "\\'")
    return f"'{escaped}'"


def to_like(value: str) -> str:
    """Translate Sigma wildcards (``*``/``?``) into SQL LIKE wildcards."""

    out: list[str] = []
    for char in value:
        if char == "\\":
            out.append("\\\\")
        elif char == "%":
            out.append("\\%")
        elif char == "_":
            out.append("\\_")
        elif char == "*":
            out.append("%")
        elif char == "?":
            out.append("_")
        else:
            out.append(char)
    return "".join(out)


def _ident(value: str) -> str:
    if not _IDENTIFIER_RE.match(value):
        raise CompileError(f"invalid identifier: {value!r}")
    return value


def _split_aggregation(condition: str) -> tuple[str, str | None]:
    if "|" not in condition:
        return condition, None
    base, aggregation = condition.split("|", 1)
    return base.strip(), aggregation.strip()


def _parse_timeframe(timeframe: str | None) -> str | None:
    if not timeframe:
        return None
    match = _TIMEFRAME_RE.match(timeframe.strip())
    if not match:
        raise CompileError(
            f"unsupported timeframe {timeframe!r}; expected e.g. 30s, 5m, 1h, 1d"
        )
    quantity, unit = match.groups()
    return f"INTERVAL {int(quantity)} {_TIMEFRAME_UNITS[unit.lower()]}"


def parse_aggregation(text: str, timeframe: str | None = None) -> Aggregation:
    match = _AGGREGATION_RE.match(text.strip())
    if not match:
        raise UnsupportedFeature(
            f"unsupported aggregation {text!r}; expected e.g. 'count() by user > 5'"
        )

    function = match.group("func").lower()
    argument = (match.group("arg") or "").strip()
    group_text = (match.group("by") or "").strip()
    operator = match.group("op")
    if operator == "==":
        operator = "="

    group_by: list[str] = []
    if group_text:
        for field in group_text.split(","):
            field = field.strip()
            if field:
                group_by.append(resolve_field(field))

    if function == "count" and not argument:
        argument_column = None
    elif argument:
        argument_column = resolve_field(argument)
    else:
        raise CompileError(f"{function}() requires a field argument")

    return Aggregation(
        function=function,
        argument=argument_column,
        group_by=tuple(group_by),
        operator=operator,
        threshold=int(match.group("threshold")),
        timeframe=_parse_timeframe(timeframe),
    )


def _aggregate_expression(aggregation: Aggregation) -> str:
    if aggregation.function == "count" and aggregation.argument is None:
        return "count()"
    return f"{aggregation.function}({aggregation.argument})"


def _build_aggregation_sql(table: str, where: str, aggregation: Aggregation) -> str:
    aggregate = _aggregate_expression(aggregation)
    having = f"{aggregate} {aggregation.operator} {aggregation.threshold}"

    group_selects: list[str] = []
    group_aliases: list[str] = []
    join_conditions: list[str] = []

    for column in aggregation.group_by:
        group_selects.append(column)
        group_aliases.append(column)
        join_conditions.append(f"e.{column} = g.{column}")

    if aggregation.timeframe:
        interval = aggregation.timeframe
        group_selects.append(f"toStartOfInterval(ts, {interval}) AS bucket")
        group_aliases.append("bucket")
        join_conditions.append(f"toStartOfInterval(e.ts, {interval}) = g.bucket")

    # No grouping at all: the rule is "more than N events anywhere".
    if not group_selects:
        return (
            f"SELECT event_id FROM {table} WHERE {where} "
            f"AND ((SELECT {aggregate} FROM {table} WHERE {where}) "
            f"{aggregation.operator} {aggregation.threshold})"
        )

    inner = (
        f"SELECT {', '.join(group_selects)} FROM {table} WHERE {where} "
        f"GROUP BY {', '.join(group_aliases)} HAVING {having}"
    )
    return (
        f"SELECT e.event_id FROM (SELECT * FROM {table} WHERE {where}) AS e "
        f"INNER JOIN ({inner}) AS g ON {' AND '.join(join_conditions)}"
    )


def _parse_field_key(key: str) -> tuple[str, set[str]]:
    parts = [part.strip() for part in key.split("|")]
    field = parts[0]
    if not field:
        raise CompileError(f"empty field name in {key!r}")

    modifiers = {part.lower() for part in parts[1:] if part}
    unknown = modifiers - _VALUE_MODIFIERS
    if unknown:
        raise UnsupportedFeature(
            f"unsupported Sigma modifier(s) {', '.join(sorted(unknown))} on {field!r}"
        )
    return field, modifiers


def _compile_scalar(field: str, value: Any, modifiers: set[str]) -> str:
    column = resolve_field(field)

    if "windash" in modifiers and isinstance(value, str):
        variants = [value]
        if value.startswith("-"):
            variants.append("/" + value[1:])
        elif value.startswith("/"):
            variants.append("-" + value[1:])
        if len(variants) > 1:
            remaining = modifiers - {"windash"}
            expressions = [_compile_scalar(field, variant, remaining) for variant in variants]
            return "(" + " OR ".join(expressions) + ")"

    if value is None:
        return f"{column} = ''"

    if "exists" in modifiers:
        present = value is True or str(value).lower() in {"true", "1"}
        return f"{column} != ''" if present else f"{column} = ''"

    if "cidr" in modifiers:
        return f"isIPAddressInRange({column}, {quote(str(value))})"

    if "re" in modifiers:
        pattern = str(value)
        if "cased" not in modifiers:
            pattern = f"(?i){pattern}"
        return f"match({column}, {quote(pattern)})"

    if "fieldref" in modifiers:
        other = resolve_field(str(value))
        if "cased" in modifiers:
            return f"{column} = {other}"
        return f"lowerUTF8({column}) = lowerUTF8({other})"

    comparison = modifiers & {"gt", "gte", "lt", "lte"}
    if comparison:
        if len(comparison) > 1:
            raise CompileError(f"conflicting comparison modifiers on {field!r}")
        operator = {"gt": ">", "gte": ">=", "lt": "<", "lte": "<="}[comparison.pop()]
        if column in NUMERIC_COLUMNS:
            return f"{column} {operator} {value}"
        return f"toFloat64OrZero({column}) {operator} {value}"

    cased = "cased" in modifiers
    if "base64" in modifiers:
        value = base64.b64encode(str(value).encode("utf-8")).decode("ascii")
        cased = True

    if isinstance(value, bool):
        return f"{column} = {1 if value else 0}"
    if isinstance(value, (int, float)):
        if column in NUMERIC_COLUMNS:
            return f"{column} = {value}"
        return f"{column} = {quote(str(value))}"

    text = str(value)
    match_modifiers = [m for m in ("contains", "startswith", "endswith") if m in modifiers]
    if len(match_modifiers) > 1:
        raise CompileError(f"conflicting string modifiers on {field!r}")
    match_modifier = match_modifiers[0] if match_modifiers else None

    if match_modifier == "contains":
        if cased:
            return f"positionUTF8({column}, {quote(text)}) > 0"
        return f"positionCaseInsensitiveUTF8({column}, {quote(text)}) > 0"

    if match_modifier == "startswith":
        if cased:
            return f"startsWith({column}, {quote(text)})"
        return f"startsWith(lowerUTF8({column}), lowerUTF8({quote(text)}))"

    if match_modifier == "endswith":
        if cased:
            return f"endsWith({column}, {quote(text)})"
        return f"endsWith(lowerUTF8({column}), lowerUTF8({quote(text)}))"

    if "*" in text or "?" in text:
        pattern = to_like(text)
        if cased:
            return f"{column} LIKE {quote(pattern)}"
        return f"lowerUTF8({column}) LIKE lowerUTF8({quote(pattern)})"

    if cased:
        return f"{column} = {quote(text)}"
    return f"lowerUTF8({column}) = lowerUTF8({quote(text)})"


def _compile_field(key: str, value: Any) -> str:
    field, modifiers = _parse_field_key(key)

    if isinstance(value, dict):
        if not value:
            raise CompileError(f"empty mapping for field {field!r}")
        expressions = []
        for modifier, inner_value in value.items():
            inner_key = f"{field}|{modifier}" if modifier else field
            expressions.append(_compile_field(inner_key, inner_value))
        return "(" + " AND ".join(expressions) + ")"

    if isinstance(value, list):
        if not value:
            raise CompileError(f"empty value list for field {field!r}")
        expressions = [_compile_scalar(field, item, modifiers) for item in value]
        joiner = " AND " if "all" in modifiers else " OR "
        return "(" + joiner.join(expressions) + ")"

    return _compile_scalar(field, value, modifiers)


def compile_selection(selection: Any) -> str:
    if isinstance(selection, dict):
        if not selection:
            raise CompileError("empty selection")
        expressions = [_compile_field(key, value) for key, value in selection.items()]
        return "(" + " AND ".join(expressions) + ")"

    if isinstance(selection, list):
        if not selection:
            raise CompileError("empty selection list")
        if not all(isinstance(item, dict) for item in selection):
            raise UnsupportedFeature("a selection list must contain only mappings")
        expressions = [compile_selection(item) for item in selection]
        return "(" + " OR ".join(expressions) + ")"

    raise CompileError(f"unsupported selection type: {type(selection).__name__}")


def _extract_techniques(tags: Any) -> tuple[str, ...]:
    found: list[str] = []
    if isinstance(tags, str):
        tags = [tags]
    if not isinstance(tags, list):
        return ()

    for tag in tags:
        if not isinstance(tag, str):
            continue
        match = _TECHNIQUE_RE.match(tag.strip())
        if match:
            technique = match.group(1).upper()
            if technique not in found:
                found.append(technique)
    return tuple(found)


def compile_rule(
    rule: dict,
    *,
    path: str = "<memory>",
    table: str = "events",
    limit: int | None = None,
) -> CompiledRule:
    """Compile one parsed Sigma document into SQL for the events table."""

    if not isinstance(rule, dict):
        raise CompileError("rule is not a mapping")

    table = _ident(table)

    detection = rule.get("detection")
    if not isinstance(detection, dict):
        raise CompileError("rule has no detection block")

    condition_text = detection.get("condition")
    if not isinstance(condition_text, str) or not condition_text.strip():
        raise CompileError("rule has no detection.condition")

    selections = {
        name: value for name, value in detection.items() if name not in ("condition", "timeframe")
    }
    if not selections:
        raise CompileError("rule has no selections")

    selection_sql = {name: compile_selection(value) for name, value in selections.items()}

    base_condition, aggregation_text = _split_aggregation(condition_text)
    node: Node = parse_condition(base_condition)
    condition_sql = to_sql(node, selection_sql)

    logsource = rule.get("logsource") or {}
    event_type = resolve_logsource(logsource)

    where = condition_sql
    if event_type:
        where = f"(event_type = {quote(event_type)}) AND {condition_sql}"

    timeframe = detection.get("timeframe") or rule.get("timeframe")
    aggregation = None
    if aggregation_text:
        aggregation = parse_aggregation(aggregation_text, timeframe)
        sql = _build_aggregation_sql(table, where, aggregation)
    else:
        sql = f"SELECT event_id FROM {table} WHERE {where}"

    if limit is not None:
        if limit < 1:
            raise CompileError("limit must be at least 1")
        sql += f" LIMIT {int(limit)}"

    title = str(rule.get("title") or "<untitled>")
    rule_id = str(rule.get("id") or "").strip()
    if not rule_id:
        digest = hashlib.sha1(f"{path}:{title}".encode()).hexdigest()[:12]
        rule_id = f"local-{digest}"

    tags = rule.get("tags") or []
    if isinstance(tags, str):
        tags = [tags]

    return CompiledRule(
        rule_id=rule_id,
        title=title,
        level=str(rule.get("level") or "medium"),
        path=path,
        sql=sql,
        event_type=event_type,
        techniques=_extract_techniques(tags),
        tags=tuple(str(tag) for tag in tags),
        description=str(rule.get("description") or "").strip(),
        aggregation=aggregation,
    )
