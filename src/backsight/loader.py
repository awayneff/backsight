"""Load already-normalized JSONL telemetry into the event schema."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .errors import CompileError
from .generator import SCENARIO_TECHNIQUE
from .schema import COLUMNS

_INT_COLUMNS = {"event_code", "dst_port", "label"}


def _parse_time(value: Any) -> datetime:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=UTC)
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(value, UTC)
    if isinstance(value, str):
        text = value.strip()
        if not text:
            raise CompileError("event is missing a timestamp")
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError as exc:
            raise CompileError(f"invalid timestamp {value!r}: {exc}") from exc
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)
    raise CompileError(f"unsupported timestamp value: {value!r}")


def _normalize(raw: dict, index: int) -> dict[str, Any]:
    event: dict[str, Any] = {}
    for column in COLUMNS:
        value = raw.get(column, "")
        if column in _INT_COLUMNS:
            try:
                event[column] = int(value or 0)
            except (TypeError, ValueError) as exc:
                raise CompileError(f"event {index}: {column} must be an integer") from exc
        else:
            event[column] = "" if value is None else str(value)

    event["ts"] = _parse_time(raw.get("ts"))
    event["event_id"] = str(raw.get("event_id") or f"e{index:08d}")

    if not event["technique"] and event["scenario"]:
        event["technique"] = SCENARIO_TECHNIQUE.get(event["scenario"], "")

    if event["process_path"] and not event["process_name"]:
        event["process_name"] = event["process_path"].replace("/", "\\").split("\\")[-1]

    return event


def load_jsonl(path: str | Path) -> list[dict[str, Any]]:
    """Read newline-delimited JSON; every line must be one event mapping."""

    source = Path(path)
    if not source.exists():
        raise CompileError(f"source file does not exist: {source}")

    events: list[dict[str, Any]] = []
    for index, line in enumerate(source.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            raw = json.loads(line)
        except json.JSONDecodeError as exc:
            raise CompileError(f"{source}:{index}: invalid JSON: {exc}") from exc
        if not isinstance(raw, dict):
            raise CompileError(f"{source}:{index}: expected a JSON object")
        events.append(_normalize(raw, index))

    if not events:
        raise CompileError(f"no events found in {source}")

    return events
