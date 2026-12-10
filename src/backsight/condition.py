# src/backsight/condition.py

"""A tiny parser for the Sigma condition grammar

Supported: selection references, ``and``/``or``/``not``, parentheses, and
quantified expressions such as ``1 of them``, ``all of selection*`` and
``2 of filter*``. Aggregations are split off before parsing (see compiler.py)
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass

from .errors import CompileError


class ConditionError(CompileError):
    """The condition expression is malformed or references unknown selections"""


@dataclass(frozen=True)
class Ref:
    name: str


@dataclass(frozen=True)
class And:
    children: tuple[Node, ...]


@dataclass(frozen=True)
class Or:
    children: tuple[Node, ...]


@dataclass(frozen=True)
class Not:
    child: Node


@dataclass(frozen=True)
class Of:
    """``N of pattern``; ``count=None`` means all"""

    count: int | None
    pattern: str


Node = Ref | And | Or | Not | Of

_TOKEN_RE = re.compile(r"\(|\)|[^\s()]+")
_QUANTIFIERS = {"all", "any"}
_LOGIC = {"and", "or", "not", "of"}


def tokenize(text: str) -> list[str]:
    return _TOKEN_RE.findall(text)


class _Parser:
    def __init__(self, tokens: list[str]) -> None:
        self.tokens = tokens
        self.index = 0

    def peek(self, offset: int = 0) -> str | None:
        index = self.index + offset
        if index >= len(self.tokens):
            return None
        return self.tokens[index]

    def take(self) -> str:
        token = self.peek()
        if token is None:
            raise ConditionError("unexpected end of condition")
        self.index += 1
        return token

    def expect(self, literal: str) -> None:
        token = self.take()
        if token.lower() != literal:
            raise ConditionError(f"expected {literal!r}, got {token!r}")

    def parse(self) -> Node:
        node = self.parse_or()
        if self.peek() is not None:
            raise ConditionError(f"unexpected token {self.peek()!r}")
        return node

    def parse_or(self) -> Node:
        children = [self.parse_and()]
        while self.peek() is not None and self.peek().lower() == "or":
            self.take()
            children.append(self.parse_and())
        return children[0] if len(children) == 1 else Or(tuple(children))

    def parse_and(self) -> Node:
        children = [self.parse_not()]
        while self.peek() is not None and self.peek().lower() == "and":
            self.take()
            children.append(self.parse_not())
        return children[0] if len(children) == 1 else And(tuple(children))

    def parse_not(self) -> Node:
        if self.peek() is not None and self.peek().lower() == "not":
            self.take()
            return Not(self.parse_not())
        return self.parse_primary()

    def parse_primary(self) -> Node:
        token = self.peek()
        if token is None:
            raise ConditionError("unexpected end of condition")

        if token == "(":
            self.take()
            node = self.parse_or()
            self.expect(")")
            return node

        lowered = token.lower()
        next_token = self.peek(1)

        # "1 of them", "all of selection*", "any of filter*"
        is_quantifier = lowered in _QUANTIFIERS or token.isdigit()
        if is_quantifier and next_token is not None and next_token.lower() == "of":
            if lowered == "all":
                count: int | None = None
            elif lowered == "any":
                count = 1
            else:
                count = int(token)

            self.take()  # count
            self.expect("of")
            pattern = self.take()
            if pattern in ("(", ")") or pattern.lower() in _LOGIC:
                raise ConditionError(f"expected a selection pattern after 'of', got {pattern!r}")
            return Of(count=count, pattern=pattern)

        if lowered in _LOGIC or token in ("(", ")"):
            raise ConditionError(f"unexpected token {token!r}")

        self.take()
        return Ref(token)


def parse_condition(text: str) -> Node:
    text = text.strip()
    if not text:
        raise ConditionError("empty condition")
    return _Parser(tokenize(text)).parse()


def _expand(pattern: str, names: tuple[str, ...]) -> list[str]:
    if pattern == "them":
        return list(names)
    if "*" in pattern or "?" in pattern:
        matched = sorted(fnmatch.filter(names, pattern))
        if not matched:
            raise ConditionError(f"pattern {pattern!r} matches no selections")
        return matched
    if pattern not in names:
        raise ConditionError(
            f"condition references unknown selection {pattern!r}; "
            f"available selections: {', '.join(sorted(names))}"
        )
    return [pattern]


def to_sql(node: Node, selection_sql: dict[str, str]) -> str:
    """Render a condition AST as a ClickHouse boolean expression."""

    names = tuple(selection_sql)

    if isinstance(node, Ref):
        if node.name not in selection_sql:
            raise ConditionError(
                f"condition references unknown selection {node.name!r}; "
                f"available selections: {', '.join(sorted(names))}"
            )
        return f"({selection_sql[node.name]})"

    if isinstance(node, And):
        return "(" + " AND ".join(to_sql(child, selection_sql) for child in node.children) + ")"

    if isinstance(node, Or):
        return "(" + " OR ".join(to_sql(child, selection_sql) for child in node.children) + ")"

    if isinstance(node, Not):
        return f"(NOT {to_sql(node.child, selection_sql)})"

    if isinstance(node, Of):
        expanded = _expand(node.pattern, names)
        expressions = [to_sql(Ref(name), selection_sql) for name in expanded]

        if node.count is None:
            return "(" + " AND ".join(expressions) + ")"
        if node.count == 1:
            return "(" + " OR ".join(expressions) + ")"
        summed = " + ".join(f"if({expr}, 1, 0)" for expr in expressions)
        return f"(({summed}) >= {node.count})"

    raise ConditionError(f"unsupported condition node: {node!r}")
