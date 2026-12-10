# tests/test_scoring.py

from backsight.scoring import compute_metrics


def test_metrics_perfect():
    metrics = compute_metrics(tp=10, fp=0, positives=10)
    assert metrics.precision == 1.0
    assert metrics.recall == 1.0
    assert metrics.f1 == 1.0
    assert metrics.fn == 0


def test_metrics_with_false_positives():
    metrics = compute_metrics(tp=10, fp=5, positives=10)
    assert metrics.precision == 10 / 15
    assert metrics.recall == 1.0
    assert metrics.fn == 0


def test_metrics_with_false_negatives():
    metrics = compute_metrics(tp=8, fp=0, positives=10)
    assert metrics.precision == 1.0
    assert metrics.recall == 0.8
    assert metrics.fn == 2


def test_metrics_without_positives():
    metrics = compute_metrics(tp=0, fp=0, positives=0)
    assert metrics.precision == 0.0
    assert metrics.recall == 0.0
    assert metrics.f1 == 0.0


def test_recall_is_clamped_when_tp_exceeds_positives():
    metrics = compute_metrics(tp=12, fp=0, positives=10)
    assert metrics.positives == 12
    assert metrics.recall == 1.0
    assert metrics.fn == 0
