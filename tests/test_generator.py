# tests/test_generator.py

from collections import Counter
from datetime import datetime, timedelta

from backsight.generator import generate_events
from backsight.schema import COLUMNS


def test_generator_is_deterministic():
    first = generate_events(seed=7, benign=100)
    second = generate_events(seed=7, benign=100)

    assert len(first) == len(second)
    assert [event["event_id"] for event in first] == [event["event_id"] for event in second]
    assert [event["ts"] for event in first] == [event["ts"] for event in second]


def test_every_event_has_the_full_schema():
    events = generate_events(seed=1, benign=50)
    for event in events:
        assert set(event) == set(COLUMNS)
        assert event["event_id"]
        assert isinstance(event["ts"], datetime)
        assert isinstance(event["label"], int)
        assert isinstance(event["dst_port"], int)
        assert isinstance(event["event_code"], int)


def test_event_ids_are_unique():
    events = generate_events(seed=3, benign=200)
    assert len({event["event_id"] for event in events}) == len(events)


def test_expected_scenario_counts():
    events = generate_events(seed=42, benign=100)
    counts = Counter(event["scenario"] for event in events if event["label"] == 1)
    assert counts == {
        "encoded_powershell": 40,
        "lsass_dump": 25,
        "certutil_download": 25,
        "dns_exfil": 60,
        "cloud_persistence": 30,
        "brute_force": 80,
    }


def test_attack_events_carry_techniques():
    events = generate_events(seed=42, benign=10)
    attacks = [event for event in events if event["label"] == 1]
    assert attacks
    for event in attacks:
        assert event["technique"].startswith("T")


def test_brute_force_fits_in_five_minute_buckets():
    events = generate_events(seed=42, benign=10)
    failures = [
        event
        for event in events
        if event["scenario"] == "brute_force" and event["auth_result"] == "failure"
    ]

    by_user: dict[str, list] = {}
    for event in failures:
        by_user.setdefault(event["user"], []).append(event["ts"])

    assert len(by_user) == 8
    for timestamps in by_user.values():
        assert len(timestamps) == 10
        assert max(timestamps) - min(timestamps) <= timedelta(minutes=5)
