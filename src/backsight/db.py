"""ClickHouse access: connection, schema, inserts, queries."""

from __future__ import annotations

import os
import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import clickhouse_connect
from clickhouse_connect.driver.client import Client

from .errors import ConnectionFailed
from .schema import COLUMNS

TABLE = "events"
_IDENTIFIER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

DEFAULT_SETTINGS: dict[str, Any] = {
    "max_execution_time": 60,
    "max_memory_usage": 4_000_000_000,
}


@dataclass(frozen=True)
class CHConfig:
    host: str = "localhost"
    port: int = 8123
    user: str = "default"
    password: str = ""
    database: str = "backsight"

    @classmethod
    def from_env(cls) -> CHConfig:
        return cls(
            host=os.getenv("BACKSIGHT_CH_HOST", "localhost"),
            port=int(os.getenv("BACKSIGHT_CH_PORT", "8123")),
            user=os.getenv("BACKSIGHT_CH_USER", "default"),
            password=os.getenv("BACKSIGHT_CH_PASSWORD", ""),
            database=os.getenv("BACKSIGHT_CH_DATABASE", "backsight"),
        )

    def with_overrides(self, **overrides: Any) -> CHConfig:
        values = {
            "host": self.host,
            "port": self.port,
            "user": self.user,
            "password": self.password,
            "database": self.database,
        }
        values.update({key: value for key, value in overrides.items() if value is not None})
        return CHConfig(**values)


def _ident(value: str) -> str:
    if not _IDENTIFIER_RE.match(value):
        raise ConnectionFailed(f"invalid ClickHouse identifier: {value!r}")
    return value


def connect(config: CHConfig, database: str | None = None) -> Client:
    try:
        return clickhouse_connect.get_client(
            host=config.host,
            port=config.port,
            username=config.user,
            password=config.password,
            database=database or config.database,
            connect_timeout=5,
        )
    except Exception as exc:  # driver raises several concrete types
        target = database or config.database
        raise ConnectionFailed(
            f"could not connect to ClickHouse at {config.host}:{config.port} "
            f"(database {target!r}): {exc}. Is `make ch-up` running?"
        ) from exc


def init_database(config: CHConfig) -> Client:
    """Create the database if needed, then return a client connected to it."""

    if config.database != "default":
        try:
            admin = connect(config, database="default")
            admin.command(f"CREATE DATABASE IF NOT EXISTS {_ident(config.database)}")
            admin.close()
        except ConnectionFailed:
            raise
        except Exception as exc:
            raise ConnectionFailed(f"could not create database {config.database!r}: {exc}") from exc

    return connect(config)


def schema_sql() -> str:
    return Path(__file__).with_name("schema.sql").read_text(encoding="utf-8")


def create_schema(client: Client) -> None:
    for statement in schema_sql().split(";"):
        statement = statement.strip()
        if statement:
            client.command(statement)


def truncate(client: Client, table: str = TABLE) -> None:
    client.command(f"TRUNCATE TABLE IF EXISTS {_ident(table)}")


def count_events(client: Client, table: str = TABLE) -> int:
    rows = client.query(f"SELECT count() FROM {_ident(table)}").result_rows
    return int(rows[0][0]) if rows else 0


def label_summary(client: Client, table: str = TABLE) -> list[tuple[int, int]]:
    rows = client.query(
        f"SELECT label, count() FROM {_ident(table)} GROUP BY label ORDER BY label"
    ).result_rows
    return [(int(label), int(count)) for label, count in rows]


def scenario_summary(client: Client, table: str = TABLE) -> list[tuple[str, str, int]]:
    rows = client.query(
        f"""
        SELECT scenario, technique, count()
        FROM {_ident(table)}
        WHERE label = 1
        GROUP BY scenario, technique
        ORDER BY count() DESC
        """
    ).result_rows
    return [(str(scenario), str(technique), int(count)) for scenario, technique, count in rows]


def insert_events(client: Client, events: Iterable[dict], table: str = TABLE) -> int:
    rows = [tuple(event[column] for column in COLUMNS) for event in events]
    if not rows:
        return 0

    batch_size = 5000
    for start in range(0, len(rows), batch_size):
        client.insert(
            _ident(table),
            rows[start : start + batch_size],
            column_names=list(COLUMNS),
        )
    return len(rows)


def query(client: Client, sql: str, settings: dict[str, Any] | None = None) -> list[tuple]:
    effective = dict(DEFAULT_SETTINGS)
    if settings:
        effective.update(settings)
    return client.query(sql, settings=effective).result_rows
