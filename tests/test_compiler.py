# tests/test_compiler.py

import pytest

from backsight.compiler import compile_rule
from backsight.errors import CompileError, UnsupportedFeature


def rule(detection: dict, *, logsource: dict | None = None, tags=None) -> dict:
    return {
        "title": "Test rule",
        "id": "11111111-2222-3333-4444-555555555555",
        "level": "high",
        "logsource": logsource or {"product": "windows", "category": "process_creation"},
        "detection": detection,
        "tags": tags or [],
    }


def test_endswith_and_logsource():
    compiled = compile_rule(
        rule({"selection": {"Image|endswith": r"\powershell.exe"}, "condition": "selection"})
    )
    assert "event_type = 'process_start'" in compiled.sql
    assert "endsWith(lowerUTF8(process_path), lowerUTF8(" in compiled.sql
    assert "powershell.exe" in compiled.sql
    assert compiled.event_type == "process_start"


def test_contains_list_is_or_by_default():
    compiled = compile_rule(
        rule(
            {
                "selection": {"CommandLine|contains": ["-enc", "-encodedcommand"]},
                "condition": "selection",
            }
        )
    )
    assert "command_line" in compiled.sql
    assert " OR " in compiled.sql
    assert "positionCaseInsensitiveUTF8" in compiled.sql


def test_contains_all_is_and():
    compiled = compile_rule(
        rule(
            {
                "selection": {"CommandLine|contains|all": ["alpha", "beta"]},
                "condition": "selection",
            }
        )
    )
    assert " AND " in compiled.sql
    assert " OR " not in compiled.sql


def test_filter_condition():
    compiled = compile_rule(
        rule(
            {
                "selection": {"eventName": "CreateAccessKey"},
                "filter": {"userIdentity.arn|contains": "automation"},
                "condition": "selection and not filter",
            },
            logsource={"product": "aws", "service": "cloudtrail"},
        )
    )
    assert "event_type = 'cloud_api'" in compiled.sql
    assert "api_action" in compiled.sql
    assert "NOT" in compiled.sql
    assert "user" in compiled.sql


def test_wildcard_value_becomes_like():
    compiled = compile_rule(
        rule({"selection": {"CommandLine": "*powershell*"}, "condition": "selection"})
    )
    assert "LIKE" in compiled.sql
    assert "%powershell%" in compiled.sql


def test_cased_modifier():
    compiled = compile_rule(
        rule({"selection": {"CommandLine|contains|cased": "Secret"}, "condition": "selection"})
    )
    assert "positionUTF8(command_line, 'Secret') > 0" in compiled.sql


def test_null_value_is_empty_string():
    compiled = compile_rule(
        rule({"selection": {"Image": None}, "condition": "selection"})
    )
    assert "process_path = ''" in compiled.sql


def test_cidr_modifier():
    compiled = compile_rule(
        rule(
            {
                "selection": {"DestinationIp|cidr": "10.0.0.0/8"},
                "condition": "selection",
            },
            logsource={"category": "network_connection"},
        )
    )
    assert "isIPAddressInRange(dst_ip, '10.0.0.0/8')" in compiled.sql


def test_numeric_comparison():
    compiled = compile_rule(
        rule(
            {"selection": {"EventID|gte": 4000}, "condition": "selection"},
            logsource={"product": "windows", "service": "security"},
        )
    )
    assert "event_code >= 4000" in compiled.sql


def test_fieldref():
    compiled = compile_rule(
        rule(
            {"selection": {"Image|fieldref": "ParentImage"}, "condition": "selection"}
        )
    )
    assert "lowerUTF8(process_path) = lowerUTF8(parent_process_path)" in compiled.sql


def test_aggregation_with_timeframe():
    compiled = compile_rule(
        rule(
            {
                "selection": {"EventID": 4625},
                "condition": "selection | count() by User > 5",
                "timeframe": "5m",
            },
            logsource={"product": "windows", "service": "security"},
        )
    )
    assert compiled.aggregation is not None
    assert "INNER JOIN" in compiled.sql
    assert "GROUP BY user, bucket" in compiled.sql
    assert "HAVING count() > 5" in compiled.sql
    assert "INTERVAL 5 minute" in compiled.sql
    assert "event_type = 'auth'" in compiled.sql


def test_aggregation_without_group_is_scalar_subquery():
    compiled = compile_rule(
        rule({"selection": {"EventID": 4625}, "condition": "selection | count() > 5"})
    )
    assert "SELECT count() FROM events" in compiled.sql
    assert "> 5" in compiled.sql


def test_techniques_are_normalized():
    compiled = compile_rule(
        rule(
            {"selection": {"Image": "x"}, "condition": "selection"},
            tags=["attack.execution", "attack.t1059.001", "attack.t1059.001"],
        )
    )
    assert compiled.techniques == ("T1059.001",)


def test_limit_is_appended():
    compiled = compile_rule(
        rule({"selection": {"Image": "x"}, "condition": "selection"}), limit=10
    )
    assert compiled.sql.endswith("LIMIT 10")


def test_unsupported_modifier_raises():
    with pytest.raises(UnsupportedFeature):
        compile_rule(
            rule(
                {
                    "selection": {"CommandLine|base64offset": "foo"},
                    "condition": "selection",
                }
            )
        )


def test_unmapped_field_raises():
    with pytest.raises(CompileError):
        compile_rule(
            rule({"selection": {"TotallyUnknownField": "x"}, "condition": "selection"})
        )


def test_unknown_selection_raises():
    with pytest.raises(CompileError):
        compile_rule(
            rule({"selection": {"Image": "x"}, "condition": "selection and missing"})
        )
