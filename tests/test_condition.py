import pytest

from backsight.condition import ConditionError, Ref, parse_condition, to_sql

SELECTIONS = {
    "selection1": "a = 1",
    "selection2": "b = 2",
    "filter": "c = 3",
}


def test_simple_reference():
    node = parse_condition("selection1")
    assert node == Ref("selection1")
    assert to_sql(node, SELECTIONS) == "(a = 1)"


def test_and_not():
    node = parse_condition("selection1 and not filter")
    sql = to_sql(node, SELECTIONS)
    assert "a = 1" in sql
    assert "NOT (c = 3)" in sql


def test_parentheses_and_or():
    node = parse_condition("(selection1 or selection2) and filter")
    sql = to_sql(node, SELECTIONS)
    assert sql.startswith("(")
    assert " OR " in sql
    assert " AND " in sql


def test_one_of_them_is_or():
    node = parse_condition("1 of them")
    sql = to_sql(node, SELECTIONS)
    assert " OR " in sql
    assert " AND " not in sql


def test_all_of_them_is_and():
    node = parse_condition("all of them")
    sql = to_sql(node, SELECTIONS)
    assert " AND " in sql
    assert " OR " not in sql


def test_quantified_pattern():
    node = parse_condition("2 of selection*")
    sql = to_sql(node, SELECTIONS)
    assert ">= 2" in sql
    assert "selection1" not in sql  # names are compiled to SQL, not left bare
    assert "a = 1" in sql and "b = 2" in sql


def test_unknown_selection_raises():
    node = parse_condition("selection1 or missing")
    with pytest.raises(ConditionError):
        to_sql(node, SELECTIONS)


def test_malformed_condition_raises():
    with pytest.raises(ConditionError):
        parse_condition("selection1 and")


def test_empty_condition_raises():
    with pytest.raises(ConditionError):
        parse_condition("   ")
