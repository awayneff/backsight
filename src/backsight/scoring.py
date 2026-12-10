"""Detection quality metrics."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Metrics:
    tp: int
    fp: int
    fn: int
    positives: int
    precision: float
    recall: float
    f1: float


def compute_metrics(tp: int, fp: int, positives: int) -> Metrics:
    """Compute precision/recall for event-level alerts.

    ``positives`` is the number of labeled events the rule was expected to
    cover. If a rule matches more labeled events than the expected set (for
    example because a technique tag spans multiple scenarios), we clamp the
    denominator so recall never exceeds 1.
    """

    tp = max(int(tp), 0)
    fp = max(int(fp), 0)
    positives = max(int(positives), tp)

    fn = positives - tp
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / positives if positives else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0

    return Metrics(
        tp=tp,
        fp=fp,
        fn=fn,
        positives=positives,
        precision=precision,
        recall=recall,
        f1=f1,
    )
