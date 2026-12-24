"""통계 보조 함수."""
from __future__ import annotations

import math
from collections import Counter


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def interval_stats(times: list[float]) -> tuple[float, float]:
    """(평균 간격, 변동계수 CV). 간격 < 2개면 (0, inf)."""
    if len(times) < 3:
        return 0.0, float("inf")
    d = [b - a for a, b in zip(times, times[1:])]
    mean = sum(d) / len(d)
    if mean <= 0:
        return 0.0, float("inf")
    var = sum((x - mean) ** 2 for x in d) / len(d)
    return mean, math.sqrt(var) / mean
