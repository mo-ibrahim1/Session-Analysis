from __future__ import annotations

import csv
import json
import base64
from typing import Iterable

from .http import HttpMessage, HttpPerfSummary, HttpTransaction
from .model import TCPSession
from .security import HttpSensitiveFinding


def export_sessions_json(path: str, sessions: Iterable[TCPSession]) -> None:
    payload = []
    for i, s in enumerate(sessions, start=1):
        payload.append(
            {
                "id": i,
                "flow": {"a": s.key.a.label(), "b": s.key.b.label()},
                "metrics": {
                    "packets": s.metrics.packets,
                    "payload_bytes": s.metrics.payload_bytes,
                    "retransmit_bytes": s.metrics.retransmit_bytes,
                    "missing_bytes": s.metrics.missing_bytes,
                    "out_of_order_segments": s.metrics.out_of_order_segments,
                    "handshake_rtt_s": s.metrics.handshake_rtt_s,
                    "median_rtt_s": s.metrics.median_rtt_s(),
                    "quality_score": s.metrics.quality_score,
                    "quality_issues": list(s.metrics.quality_issues),
                },
                "duration_s": s.duration_s(),
            }
        )
    with open(path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)


def export_sessions_csv(path: str, sessions: Iterable[TCPSession]) -> None:
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(
            f,
            fieldnames=[
                "id",
                "a_ip",
                "a_port",
                "b_ip",
                "b_port",
                "packets",
                "payload_bytes",
                "duration_s",
                "retransmit_bytes",
                "missing_bytes",
                "out_of_order_segments",
                "handshake_rtt_ms",
                "median_rtt_ms",
                "quality_score",
                "quality_issues",
            ],
        )
        w.writeheader()
        for i, s in enumerate(sessions, start=1):
            score = s.metrics.quality_score
            w.writerow(
                {
                    "id": i,
                    "a_ip": s.key.a.ip,
                    "a_port": s.key.a.port,
                    "b_ip": s.key.b.ip,
                    "b_port": s.key.b.port,
                    "packets": s.metrics.packets,
                    "payload_bytes": s.metrics.payload_bytes,
                    "duration_s": f"{s.duration_s():.6f}",
                    "retransmit_bytes": s.metrics.retransmit_bytes,
                    "missing_bytes": s.metrics.missing_bytes,
                    "out_of_order_segments": s.metrics.out_of_order_segments,
                    "handshake_rtt_ms": (
                        f"{(s.metrics.handshake_rtt_s or 0.0) * 1000.0:.3f}"
                        if s.metrics.handshake_rtt_s is not None
                        else ""
                    ),
                    "median_rtt_ms": (
                        f"{(s.metrics.median_rtt_s() or 0.0) * 1000.0:.3f}"
                        if s.metrics.median_rtt_s() is not None
                        else ""
                    ),
                    "quality_score": "" if score is None else score,
                    "quality_issues": ";".join(s.metrics.quality_issues),
                }
            )


def export_http_json(path: str, messages: Iterable[HttpMessage]) -> None:
    payload = []
    for m in messages:
        payload.append(
            {
                "session": m.session,
                "direction": m.direction,
                "kind": m.kind,
                "start_line": m.start_line,
                "headers": dict(m.headers),
                "body_len": m.body_len,
                "body_preview_b64": base64.b64encode(m.body_preview).decode("ascii"),
                "truncated": m.truncated,
            }
        )
    with open(path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)


def export_http_csv(path: str, messages: Iterable[HttpMessage]) -> None:
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(
            f,
            fieldnames=["session", "direction", "kind", "start_line", "body_len", "headers"],
        )
        w.writeheader()
        for m in messages:
            headers_flat = "; ".join([f"{k}: {v}" for k, v in m.headers.items()])
            w.writerow(
                {
                    "session": m.session,
                    "direction": m.direction,
                    "kind": m.kind,
                    "start_line": m.start_line,
                    "body_len": m.body_len,
                    "headers": headers_flat,
                }
            )


def export_http_perf_csv(path: str, summaries: Iterable[HttpPerfSummary]) -> None:
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(
            f,
            fieldnames=[
                "host",
                "method",
                "path",
                "count",
                "responses",
                "errors",
                "p50_ttfb_ms",
                "p95_ttfb_ms",
                "p50_total_ms",
                "p95_total_ms",
                "status_counts_json",
            ],
        )
        w.writeheader()
        for s in summaries:
            w.writerow(
                {
                    "host": s.host,
                    "method": s.method,
                    "path": s.path,
                    "count": s.count,
                    "responses": s.responses,
                    "errors": s.errors,
                    "p50_ttfb_ms": f"{s.p50_ttfb_ms:.3f}" if s.p50_ttfb_ms is not None else "",
                    "p95_ttfb_ms": f"{s.p95_ttfb_ms:.3f}" if s.p95_ttfb_ms is not None else "",
                    "p50_total_ms": f"{s.p50_total_ms:.3f}" if s.p50_total_ms is not None else "",
                    "p95_total_ms": f"{s.p95_total_ms:.3f}" if s.p95_total_ms is not None else "",
                    "status_counts_json": json.dumps(s.status_counts, sort_keys=True),
                }
            )


def export_http_perf_json(
    path: str,
    summaries: Iterable[HttpPerfSummary],
    transactions: Iterable[HttpTransaction] | None = None,
) -> None:
    payload = {
        "summaries": [
            {
                "host": s.host,
                "method": s.method,
                "path": s.path,
                "count": s.count,
                "responses": s.responses,
                "errors": s.errors,
                "status_counts": dict(s.status_counts),
                "p50_ttfb_ms": s.p50_ttfb_ms,
                "p95_ttfb_ms": s.p95_ttfb_ms,
                "p50_total_ms": s.p50_total_ms,
                "p95_total_ms": s.p95_total_ms,
            }
            for s in summaries
        ]
    }
    if transactions is not None:
        payload["transactions"] = [
            {
                "session": t.session,
                "host": t.host,
                "method": t.method,
                "path": t.path,
                "request_start_line": t.request_start_line,
                "response_start_line": t.response_start_line,
                "status_code": t.status_code,
                "ttfb_ms": (t.ttfb_s * 1000.0) if t.ttfb_s is not None else None,
                "total_ms": (t.total_s * 1000.0) if t.total_s is not None else None,
                "request_bytes": t.request_bytes,
                "response_bytes": t.response_bytes,
            }
            for t in transactions
        ]
    with open(path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)


def export_http_security_csv(path: str, findings: Iterable[HttpSensitiveFinding]) -> None:
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(
            f,
            fieldnames=["session", "direction", "kind", "category", "key", "value_preview", "start_line"],
        )
        w.writeheader()
        for it in findings:
            w.writerow(
                {
                    "session": it.session,
                    "direction": it.direction,
                    "kind": it.kind,
                    "category": it.category,
                    "key": it.key,
                    "value_preview": it.value_preview,
                    "start_line": it.start_line,
                }
            )


def export_http_security_json(path: str, findings: Iterable[HttpSensitiveFinding]) -> None:
    payload = [
        {
            "session": f.session,
            "direction": f.direction,
            "kind": f.kind,
            "category": f.category,
            "key": f.key,
            "value_preview": f.value_preview,
            "start_line": f.start_line,
        }
        for f in findings
    ]
    with open(path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
