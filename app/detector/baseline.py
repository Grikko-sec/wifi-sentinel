"""정상 기준선: 지수이동평균/분산 + 이미 관측한 외부 목적지 집합."""
from __future__ import annotations

import time


class Baseline:
    def __init__(self, alpha: float = 0.1):
        self.alpha = alpha
        self.stats: dict[tuple[str, str], list[float]] = {}   # (scope, metric) -> [mean, var, n]
        self.known_dests: set[str] = set()
        self.dirty: set[tuple[str, str]] = set()

    def get(self, scope: str, metric: str) -> tuple[float, float, int]:
        m, v, n = self.stats.get((scope, metric), [0.0, 0.0, 0])
        return m, v, int(n)

    def update(self, scope: str, metric: str, value: float) -> None:
        k = (scope, metric)
        m, v, n = self.stats.get(k, [value, 0.0, 0])
        if n == 0:
            m, v = value, 0.0
        else:
            d = value - m
            m += self.alpha * d
            v = (1 - self.alpha) * (v + self.alpha * d * d)
        self.stats[k] = [m, v, n + 1]
        self.dirty.add(k)

    def load(self, storage) -> None:
        for r in storage.query("SELECT scope, metric, mean_value, variance, sample_count FROM baselines"):
            if r["scope"] == "dest":
                self.known_dests.add(r["metric"])
            else:
                self.stats[(r["scope"], r["metric"])] = [r["mean_value"], r["variance"], r["sample_count"]]

    def save(self, storage) -> None:
        now = time.time()
        rows = [(s, m, "all", *self.stats[(s, m)][:2], int(self.stats[(s, m)][2]), now) for s, m in self.dirty
                if (s, m) in self.stats]
        self.dirty.clear()
        with storage._lock:  # noqa: SLF001
            storage.conn.executemany(
                "INSERT INTO baselines(scope,metric,time_bucket,mean_value,variance,sample_count,updated_at)"
                " VALUES(?,?,?,?,?,?,?) ON CONFLICT(scope,metric,time_bucket) DO UPDATE SET "
                "mean_value=excluded.mean_value, variance=excluded.variance, sample_count=excluded.sample_count,"
                " updated_at=excluded.updated_at", rows)
            storage.conn.executemany(
                "INSERT OR IGNORE INTO baselines(scope,metric,time_bucket,mean_value,variance,sample_count,updated_at)"
                " VALUES('dest',?,'all',0,0,1,?)", [(d, now) for d in self.known_dests])
            storage.conn.commit()
