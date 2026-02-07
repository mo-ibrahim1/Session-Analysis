from __future__ import annotations

from dataclasses import dataclass
from statistics import median
from typing import Iterable

from .model import TCPSession


@dataclass(frozen=True)
class Histogram:
    bin_edges: list[float]  # length bins+1
    counts: list[int]  # length bins


def rtt_series_ms(session: TCPSession) -> list[tuple[float, float]]:
    """
    Returns [(t_rel_s, rtt_ms), ...] using session.metrics.rtt_points.
    """
    if not session.metrics.rtt_points:
        return []
    t0 = float(session.packets[0].ts) if session.packets else float(session.metrics.rtt_points[0][0])
    out: list[tuple[float, float]] = []
    for ts, rtt_s in session.metrics.rtt_points:
        out.append((float(ts) - t0, float(rtt_s) * 1000.0))
    return out


def rolling_median(values: list[float], window: int) -> list[float]:
    if window <= 1:
        return list(values)
    w = int(window)
    if not values:
        return []
    if len(values) <= w:
        m = float(median(values))
        return [m for _ in values]
    half = w // 2
    out: list[float] = []
    for i in range(len(values)):
        a = i - half
        if a < 0:
            a = 0
        if a > len(values) - w:
            a = len(values) - w
        b = a + w
        out.append(float(median(values[a:b])))
    return out


def percentile(values: list[float], p: float) -> float | None:
    if not values:
        return None
    vs = sorted(float(x) for x in values)
    if len(vs) == 1:
        return float(vs[0])
    k = (float(p) / 100.0) * (len(vs) - 1)
    f = int(k)
    c = min(len(vs) - 1, f + 1)
    if f == c:
        return float(vs[f])
    d = k - f
    return float(vs[f] * (1.0 - d) + vs[c] * d)


def histogram(values: Iterable[float], *, bins: int = 20) -> Histogram:
    vs = [float(v) for v in values]
    if not vs:
        return Histogram(bin_edges=[], counts=[])
    b = max(1, int(bins))
    vmin = min(vs)
    vmax = max(vs)
    if vmax == vmin:
        return Histogram(bin_edges=[vmin, vmax], counts=[len(vs)])
    width = (vmax - vmin) / b
    edges = [vmin + i * width for i in range(b + 1)]
    counts = [0 for _ in range(b)]
    for v in vs:
        idx = int((v - vmin) / width)
        if idx >= b:
            idx = b - 1
        if idx < 0:
            idx = 0
        counts[idx] += 1
    return Histogram(bin_edges=edges, counts=counts)


def throughput_buckets(
    session: TCPSession, *, bucket_s: float = 0.1
) -> list[tuple[float, int, int]]:
    """
    Returns [(bucket_start_rel_s, bytes_dir0, bytes_dir1), ...] over TCP payload bytes.
    """
    if not session.packets:
        return []
    b = float(bucket_s)
    if b <= 0:
        b = 0.1
    t0 = float(session.packets[0].ts)
    buckets: dict[int, list[int]] = {}
    for p in session.packets:
        if p.payload_len <= 0:
            continue
        idx = int((float(p.ts) - t0) / b)
        cur = buckets.get(idx)
        if cur is None:
            cur = [0, 0]
            buckets[idx] = cur
        cur[int(p.direction)] += int(p.payload_len)
    out: list[tuple[float, int, int]] = []
    for idx in sorted(buckets):
        v = buckets[idx]
        out.append((idx * b, int(v[0]), int(v[1])))
    return out


def session_metric_value(session: TCPSession, metric: str) -> float | None:
    m = session.metrics
    payload = max(1, int(m.payload_bytes))
    denom_missing = max(1, int(m.payload_bytes) + int(m.missing_bytes))

    if metric == "retransmit_bytes":
        return float(m.retransmit_bytes)
    if metric == "missing_bytes":
        return float(m.missing_bytes)
    if metric == "out_of_order_segments":
        return float(m.out_of_order_segments)
    if metric == "payload_bytes":
        return float(m.payload_bytes)
    if metric == "handshake_rtt_ms":
        return None if m.handshake_rtt_s is None else float(m.handshake_rtt_s) * 1000.0
    if metric == "median_rtt_ms":
        med = m.median_rtt_s()
        return None if med is None else float(med) * 1000.0
    if metric == "quality_score":
        return None if m.quality_score is None else float(m.quality_score)
    if metric == "retransmit_ratio_pct":
        return float(m.retransmit_bytes) * 100.0 / payload
    if metric == "missing_ratio_pct":
        return float(m.missing_bytes) * 100.0 / denom_missing
    return None


def top_sessions(
    sessions: Iterable[TCPSession], *, metric: str, n: int = 20
) -> list[tuple[TCPSession, float]]:
    scored: list[tuple[TCPSession, float]] = []
    for s in sessions:
        v = session_metric_value(s, metric)
        if v is None:
            continue
        scored.append((s, float(v)))
    scored.sort(key=lambda t: t[1], reverse=True)
    return scored[: max(1, int(n))]
