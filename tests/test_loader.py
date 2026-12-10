# tests/test_loader.py

import json

import pytest

from backsight.errors import CompileError
from backsight.loader import load_jsonl


def test_load_jsonl_normalizes_types(tmp_path):
    source = tmp_path / "events.ndjson"
    source.write_text(
        "\n".join(
            [
                json.dumps(
                    {
                        "ts": "2026-01-01T12:00:00Z",
                        "event_type": "process_start",
                        "process_path": r"C:\Windows\System32\cmd.exe",
                        "event_code": "4688",
                        "label": "1",
                        "scenario": "encoded_powershell",
                    }
                ),
                "",
            ]
        ),
        encoding="utf-8",
    )

    events = load_jsonl(source)
    assert len(events) == 1

    event = events[0]
    assert event["ts"].isoformat() == "2026-01-01T12:00:00+00:00"
    assert event["event_code"] == 4688
    assert event["dst_port"] == 0
    assert event["label"] == 1
    assert event["process_name"] == "cmd.exe"
    assert event["technique"] == "T1059.001"
    assert event["event_id"] == "e00000001"


def test_load_jsonl_missing_timestamp_raises(tmp_path):
    source = tmp_path / "bad.ndjson"
    source.write_text(json.dumps({"event_type": "auth"}) + "\n", encoding="utf-8")

    with pytest.raises(CompileError):
        load_jsonl(source)


def test_load_jsonl_invalid_json_raises(tmp_path):
    source = tmp_path / "bad.ndjson"
    source.write_text("{not json}\n", encoding="utf-8")

    with pytest.raises(CompileError):
        load_jsonl(source)
