# tests/test_integration.py

import os

import pytest

from backsight import db, generator, rules
from backsight.runner import run_rules

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        os.getenv("BACKSIGHT_INTEGRATION") != "1",
        reason="set BACKSIGHT_INTEGRATION=1 with ClickHouse running",
    ),
]


def test_end_to_end_backtest():
    config = db.CHConfig.from_env().with_overrides(database="backsight_it")
    client = db.init_database(config)

    try:
        db.create_schema(client)
        db.truncate(client)

        events = generator.generate_events(seed=42, benign=200)
        db.insert_events(client, events)
        assert db.count_events(client) == len(events)

        loaded = rules.load_rules(rules.default_rules_dir())
        results = run_rules(client, loaded)

        assert len(results) == 7
        assert all(result.error is None for result in results)

        by_title = {result.title: result for result in results}
        encoded = by_title["Encoded PowerShell Command"]
        assert encoded.tp == 40
        assert encoded.precision == 1.0
        assert encoded.recall == 1.0

        broad = by_title["Any PowerShell Execution (broad demo rule)"]
        assert broad.fp > 0
        assert broad.precision < 1.0
    finally:
        client.close()
        admin = db.connect(config, database="default")
        admin.command("DROP DATABASE IF EXISTS backsight_it")
        admin.close()
