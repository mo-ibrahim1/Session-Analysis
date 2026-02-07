from __future__ import annotations

import argparse
import os
import re
from dataclasses import dataclass, field
from statistics import median

from .export import (
    export_http_csv,
    export_http_json,
    export_http_perf_csv,
    export_http_perf_json,
    export_http_security_csv,
    export_http_security_json,
    export_sessions_csv,
    export_sessions_json,
)
from .formatting import ellipsize, format_table, prompt_int, prompt_nonempty
from .http import (
    HttpMessage,
    HttpPerfSummary,
    http_messages_for_sessions,
    http_perf_summary_for_sessions,
    parse_http_streams,
)
from .model import TCPSession
from .security import HttpSensitiveFinding, analyze_http_security
from .tcp import compute_quality_metrics, compute_rtt_metrics, make_tcp_sessions, reassembly_stats


ASCII_BANNER = r"""
          ┌───────────────┐
          │   PCAP File   │
          └───────┬───────┘
                  │
                  ▼
       ┌─────────────────────┐
       │  Lite TCP Sessions   │
       │ (make_tcp_sessions)  │
       └─────────┬───────────┘
                 │
                 ▼
       ┌─────────────────────┐
       │  TCPSession Class    │
       │  - Linearize SEQ/ACK │
       │  - Find retransmits  │
       │  - Build stream      │
       └─────────┬───────────┘
                 │
                 ▼
       ┌─────────────────────┐
       │ HTTP Session Parser │
       │ (parse_http_streams)│
       │ - Extract Request/  │
       │   Response          │
       └─────────┬───────────┘
                 │
                 ▼
        ┌────────────────────┐
        │ Metrics & Analysis │
        │ - RTT              │
        │ - Retransmits      │
        │ - Lost packets     │
        │ - Stream quality   │
        └─────────┬─────────┘
                  │
          ┌───────┴────────┐
          │     GUI Layer   │
          │ - Session Table │
          │ - Packet Viewer │
          │ - Stream Plot   │
          │ - HTTP Metrics  │
          └─────────────────┘
                  │
                  ▼
          ┌───────────────┐
          │ User Interaction │
          │ - Prompts       │
          │ - Filters       │
          │ - Export CSV    │
          └───────────────┘                 TCP & HTTP Analysis Suite
"""


@dataclass
class AppState:
    pcap_path: str | None = None
    sessions: list[TCPSession] = field(default_factory=list)
    active_sessions: list[TCPSession] = field(default_factory=list)
    http_cache_all: list[HttpMessage] | None = None


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="speed", description="TCP & HTTP analysis from PCAP")
    ap.add_argument("pcap", nargs="?", help="PCAP/PCAPNG file path")
    ns = ap.parse_args(argv)

    state = AppState()
    if ns.pcap:
        load_capture(state, ns.pcap)

    print(ASCII_BANNER)
    while True:
        print_menu()
        choice = input("> ").strip()
        if choice == "1":
            ensure_loaded(state)
            view_sessions(state.active_sessions)
        elif choice == "2":
            ensure_loaded(state)
            view_specific_session(state)
        elif choice == "3":
            ensure_loaded(state)
            inspect_suspicious(state.active_sessions)
        elif choice == "4":
            ensure_loaded(state)
            filter_sessions(state)
        elif choice == "5":
            ensure_loaded(state)
            view_http(state)
        elif choice == "6":
            ensure_loaded(state)
            analyze_retransmits_rtt(state.active_sessions)
        elif choice == "7":
            ensure_loaded(state)
            export_data(state)
        elif choice == "8":
            ensure_loaded(state)
            advanced_search(state)
        elif choice == "9":
            return 0
        else:
            continue


def print_menu() -> None:
    print(
        """
MAIN MENU:
[1] View All TCP Sessions
[2] View a Specific Session
[3] Inspect Suspicious Sessions
[4] Filter Sessions
[5] View HTTP Requests / Responses
[6] Analyze Retransmits and RTT
[7] Export Data (CSV / JSON)
[8] Advanced Search
[9] Exit
----------------------------------------------------
""".rstrip()
    )


def ensure_loaded(state: AppState) -> None:
    if state.sessions:
        return
    path = prompt_nonempty("PCAP/PCAPNG path: ")
    load_capture(state, path)


def load_capture(state: AppState, path: str) -> None:
    path = os.path.expanduser(path)
    if not os.path.exists(path):
        raise FileNotFoundError(path)
    print(f"Loading: {path}")
    sessions = make_tcp_sessions(path)
    for s in sessions:
        reassembly_stats(s)
        compute_rtt_metrics(s)
        compute_quality_metrics(s)
    state.pcap_path = path
    state.sessions = sessions
    state.active_sessions = list(sessions)
    state.http_cache_all = None
    print(f"Loaded {len(state.sessions)} TCP sessions.")


def _session_rows(sessions: list[TCPSession]) -> list[list[str]]:
    rows: list[list[str]] = []
    for i, s in enumerate(sessions, start=1):
        dur = s.duration_s()
        hs = s.metrics.handshake_rtt_s
        med = s.metrics.median_rtt_s()
        score = s.metrics.quality_score
        rows.append(
            [
                str(i),
                ellipsize(s.key.label(), 55),
                str(s.metrics.packets),
                str(s.metrics.payload_bytes),
                f"{dur:.3f}",
                str(s.metrics.retransmit_bytes),
                str(s.metrics.missing_bytes),
                "" if score is None else str(score),
                f"{(hs * 1000.0):.2f}" if hs is not None else "",
                f"{(med * 1000.0):.2f}" if med is not None else "",
                "Y" if s.metrics.maybe_http1 else "",
            ]
        )
    return rows


def view_sessions(sessions: list[TCPSession]) -> None:
    if not sessions:
        print("No sessions.")
        return
    headers = [
        "ID",
        "Flow",
        "Pkts",
        "Bytes",
        "Dur(s)",
        "RetrB",
        "MissB",
        "Score",
        "HS RTT(ms)",
        "Med RTT(ms)",
        "HTTP?",
    ]
    print(format_table(_session_rows(sessions), headers))


def view_specific_session(state: AppState) -> None:
    view_sessions(state.active_sessions)
    if not state.active_sessions:
        return
    idx = prompt_int("Session ID: ", min_value=1, max_value=len(state.active_sessions))
    s = state.active_sessions[idx - 1]
    print("")
    print(s.key.label())
    print(f"- Packets: {s.metrics.packets}")
    print(f"- Payload bytes: {s.metrics.payload_bytes}")
    print(f"- Duration (s): {s.duration_s():.6f}")
    print(f"- Retransmit bytes: {s.metrics.retransmit_bytes}")
    print(f"- Missing bytes (capture gaps): {s.metrics.missing_bytes}")
    if s.metrics.quality_score is not None:
        print(f"- Quality score: {s.metrics.quality_score}")
    if s.metrics.quality_issues:
        print(f"- Quality issues: {', '.join(s.metrics.quality_issues)}")
    if s.metrics.handshake_rtt_s is not None:
        print(f"- Handshake RTT (ms): {s.metrics.handshake_rtt_s * 1000.0:.3f}")
    if s.metrics.rtt_samples_s:
        samples_ms = [x * 1000.0 for x in s.metrics.rtt_samples_s]
        print(f"- RTT samples: {len(samples_ms)} (median {median(samples_ms):.2f} ms)")
    if s.metrics.rtt_points:
        print(f"- RTT points: {len(s.metrics.rtt_points)}")
    if s.metrics.maybe_http1:
        print("- HTTP/1.x: maybe (payload signatures)")


def inspect_suspicious(sessions: list[TCPSession]) -> None:
    sus = [
        s
        for s in sessions
        if s.metrics.retransmit_bytes > 0 or s.metrics.missing_bytes > 0 or s.metrics.out_of_order_segments > 0
    ]
    sus.sort(key=lambda s: (s.metrics.missing_bytes, s.metrics.retransmit_bytes), reverse=True)
    if not sus:
        print("No suspicious sessions by current heuristics.")
        return
    print("Suspicious sessions (sorted by missing/retransmit bytes):")
    view_sessions(sus[:50])


def filter_sessions(state: AppState) -> None:
    ip_sub = input("Filter by IP contains (blank=skip): ").strip()
    port = input("Filter by port equals (blank=skip): ").strip()
    min_bytes_raw = input("Min payload bytes (blank=0): ").strip()
    http_only = input("HTTP only? (y/N): ").strip().lower() == "y"

    port_n: int | None = None
    if port:
        try:
            port_n = int(port)
        except ValueError:
            port_n = None

    min_bytes = 0
    if min_bytes_raw:
        try:
            min_bytes = int(min_bytes_raw)
        except ValueError:
            min_bytes = 0

    out: list[TCPSession] = []
    for s in state.sessions:
        if ip_sub and (ip_sub not in s.key.a.ip and ip_sub not in s.key.b.ip):
            continue
        if port_n is not None and port_n not in (s.key.a.port, s.key.b.port):
            continue
        if s.metrics.payload_bytes < min_bytes:
            continue
        if http_only and not s.metrics.maybe_http1:
            continue
        out.append(s)

    state.active_sessions = out
    state.http_cache_all = None
    print(f"Active sessions: {len(state.active_sessions)} (of {len(state.sessions)})")


def view_http(state: AppState) -> None:
    print("[1] Parse HTTP for ALL active sessions")
    print("[2] Parse HTTP for a specific session")
    print("[3] HTTP Perf Summary (active sessions)")
    print("[4] HTTP Security Scan (active sessions)")
    print("[5] Back")
    c = input("> ").strip()
    if c == "1":
        msgs = http_messages_for_sessions(state.active_sessions)
        _print_http_messages(msgs)
    elif c == "2":
        view_sessions(state.active_sessions)
        if not state.active_sessions:
            return
        idx = prompt_int("Session ID: ", min_value=1, max_value=len(state.active_sessions))
        msgs = parse_http_streams(state.active_sessions[idx - 1])
        _print_http_messages(msgs)
    elif c == "3":
        summaries, _txs = http_perf_summary_for_sessions(state.active_sessions)
        _print_http_perf_summary(summaries[:50])
    elif c == "4":
        msgs = http_messages_for_sessions(state.active_sessions)
        findings = analyze_http_security(msgs)
        _print_security_findings(findings[:200])
    else:
        return


def _print_http_messages(msgs: list[HttpMessage]) -> None:
    if not msgs:
        print("No HTTP/1.x messages parsed.")
        return
    rows = []
    for i, m in enumerate(msgs, start=1):
        rows.append(
            [
                str(i),
                ellipsize(m.session, 45),
                m.direction,
                m.kind,
                ellipsize(m.start_line, 70),
                str(m.body_len),
            ]
        )
    print(format_table(rows, ["#", "Session", "Dir", "Kind", "Start-Line", "Body"]))


def _print_http_perf_summary(summaries: list[HttpPerfSummary]) -> None:
    if not summaries:
        print("No HTTP transactions (or no timing data available).")
        return
    rows: list[list[str]] = []
    for s in summaries:
        rows.append(
            [
                ellipsize(s.host, 28),
                s.method,
                ellipsize(s.path, 45),
                str(s.count),
                str(s.errors),
                "" if s.p50_ttfb_ms is None else f"{s.p50_ttfb_ms:.1f}",
                "" if s.p95_ttfb_ms is None else f"{s.p95_ttfb_ms:.1f}",
                "" if s.p50_total_ms is None else f"{s.p50_total_ms:.1f}",
                "" if s.p95_total_ms is None else f"{s.p95_total_ms:.1f}",
            ]
        )
    print(
        format_table(
            rows,
            ["Host", "M", "Path", "Cnt", "Err", "P50TTFB", "P95TTFB", "P50Tot", "P95Tot"],
        )
    )


def analyze_retransmits_rtt(sessions: list[TCPSession]) -> None:
    if not sessions:
        print("No sessions.")
        return
    top_retr = sorted(sessions, key=lambda s: s.metrics.retransmit_bytes, reverse=True)[:20]
    top_miss = sorted(sessions, key=lambda s: s.metrics.missing_bytes, reverse=True)[:20]
    top_rtt = sorted(
        [s for s in sessions if s.metrics.median_rtt_s() is not None],
        key=lambda s: s.metrics.median_rtt_s() or 0.0,
        reverse=True,
    )[:20]

    print("Top retransmit bytes:")
    view_sessions(top_retr)
    print("\nTop missing bytes (gaps in capture):")
    view_sessions(top_miss)
    if top_rtt:
        print("\nTop median RTT (ms):")
        view_sessions(top_rtt)


def export_data(state: AppState) -> None:
    print("[1] Export active sessions CSV")
    print("[2] Export active sessions JSON")
    print("[3] Export HTTP (ALL active sessions) CSV")
    print("[4] Export HTTP (ALL active sessions) JSON")
    print("[5] Export HTTP Perf Summary CSV")
    print("[6] Export HTTP Perf Summary JSON")
    print("[7] Export HTTP Security CSV")
    print("[8] Export HTTP Security JSON")
    print("[9] Back")
    c = input("> ").strip()
    if c == "1":
        path = prompt_nonempty("Output CSV path: ")
        export_sessions_csv(path, state.active_sessions)
        print(f"Wrote {path}")
    elif c == "2":
        path = prompt_nonempty("Output JSON path: ")
        export_sessions_json(path, state.active_sessions)
        print(f"Wrote {path}")
    elif c == "3":
        path = prompt_nonempty("Output CSV path: ")
        msgs = http_messages_for_sessions(state.active_sessions)
        export_http_csv(path, msgs)
        print(f"Wrote {path}")
    elif c == "4":
        path = prompt_nonempty("Output JSON path: ")
        msgs = http_messages_for_sessions(state.active_sessions)
        export_http_json(path, msgs)
        print(f"Wrote {path}")
    elif c == "5":
        path = prompt_nonempty("Output CSV path: ")
        summaries, _txs = http_perf_summary_for_sessions(state.active_sessions)
        export_http_perf_csv(path, summaries)
        print(f"Wrote {path}")
    elif c == "6":
        path = prompt_nonempty("Output JSON path: ")
        summaries, txs = http_perf_summary_for_sessions(state.active_sessions)
        export_http_perf_json(path, summaries, txs)
        print(f"Wrote {path}")
    elif c == "7":
        path = prompt_nonempty("Output CSV path: ")
        msgs = http_messages_for_sessions(state.active_sessions)
        findings = analyze_http_security(msgs)
        export_http_security_csv(path, findings)
        print(f"Wrote {path}")
    elif c == "8":
        path = prompt_nonempty("Output JSON path: ")
        msgs = http_messages_for_sessions(state.active_sessions)
        findings = analyze_http_security(msgs)
        export_http_security_json(path, findings)
        print(f"Wrote {path}")
    else:
        return


def advanced_search(state: AppState) -> None:
    # Cache to avoid reparsing when searching repeatedly.
    if state.http_cache_all is None:
        print("Parsing HTTP across active sessions...")
        state.http_cache_all = http_messages_for_sessions(state.active_sessions)
        print(f"Parsed {len(state.http_cache_all)} messages.")

    q = prompt_nonempty("Regex to search (start_line/headers/body_preview): ")
    rx = re.compile(q.encode("utf-8", errors="ignore"), flags=re.IGNORECASE)
    matches: list[HttpMessage] = []
    for m in state.http_cache_all:
        hay = (
            (m.start_line + "\n").encode("utf-8", errors="ignore")
            + ("\n".join([f"{k}: {v}" for k, v in m.headers.items()])).encode("utf-8", errors="ignore")
            + b"\n"
            + m.body_preview
        )
        if rx.search(hay):
            matches.append(m)

    print(f"Matches: {len(matches)}")
    _print_http_messages(matches[:200])


def _print_security_findings(findings: list[HttpSensitiveFinding]) -> None:
    if not findings:
        print("No security findings.")
        return
    rows: list[list[str]] = []
    for i, f in enumerate(findings, start=1):
        rows.append(
            [
                str(i),
                f.category,
                f.key,
                ellipsize(f.value_preview, 28),
                ellipsize(f.session, 36),
                ellipsize(f.start_line, 60),
            ]
        )
    print(format_table(rows, ["#", "Category", "Key", "Value", "Session", "Start-Line"]))
