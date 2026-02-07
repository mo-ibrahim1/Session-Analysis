from __future__ import annotations

from bisect import bisect_left
from dataclasses import dataclass
from typing import Iterable

from .model import DirectionReassembly, Endpoint, FlowKey, StreamChunk, TCPSession, TcpPacket
from .pcap import ParsedTcp, iter_tcp_packets


TCP_FIN = 0x01
TCP_SYN = 0x02
TCP_RST = 0x04
TCP_PSH = 0x08
TCP_ACK = 0x10
TCP_URG = 0x20
TCP_ECE = 0x40
TCP_CWR = 0x80

SEQ_MOD = 2**32


def _seq_rel(seq: int, base: int) -> int:
    return (seq - base) & 0xFFFFFFFF


def _seg_covered_len(pkt: TcpPacket) -> int:
    extra = 0
    if pkt.flags & TCP_SYN:
        extra += 1
    if pkt.flags & TCP_FIN:
        extra += 1
    return pkt.payload_len + extra


@dataclass
class _RangeSet:
    # Sorted, merged ranges [start, end)
    ranges: list[tuple[int, int]]

    def __init__(self) -> None:
        self.ranges = []

    def add(self, start: int, end: int) -> int:
        if end <= start:
            return 0

        ranges = self.ranges
        i = bisect_left(ranges, (start, end))
        if i > 0 and ranges[i - 1][1] >= start:
            i -= 1

        new_start, new_end = start, end
        overlap = 0
        j = i
        while j < len(ranges) and ranges[j][0] <= new_end:
            a, b = ranges[j]
            overlap += max(0, min(b, end) - max(a, start))
            new_start = min(new_start, a)
            new_end = max(new_end, b)
            j += 1

        ranges[i:j] = [(new_start, new_end)]
        return overlap

    def covered_bytes(self) -> int:
        return sum(b - a for a, b in self.ranges)


def make_tcp_sessions(pcap_path: str, *, max_packets: int | None = None) -> list[TCPSession]:
    sessions: dict[FlowKey, TCPSession] = {}
    count = 0

    for parsed in iter_tcp_packets(pcap_path):
        key, direction, pkt = _to_session_packet(parsed)
        sess = sessions.get(key)
        if sess is None:
            sess = TCPSession(key=key)
            sessions[key] = sess
        sess.add(pkt)
        if (not sess.metrics.maybe_http1) and _maybe_http1(pkt.payload):
            sess.metrics.maybe_http1 = True

        count += 1
        if max_packets is not None and count >= max_packets:
            break

    # Ensure chronological ordering.
    out = list(sessions.values())
    for s in out:
        s.packets.sort(key=lambda p: p.ts)
    return out


def _maybe_http1(payload: bytes) -> bool:
    if not payload:
        return False
    head = payload[:64]
    if head.startswith(b"HTTP/1."):
        return True
    for m in (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ", b"PATCH "):
        if head.startswith(m):
            return True
    return False


def _to_session_packet(parsed: ParsedTcp) -> tuple[FlowKey, int, TcpPacket]:
    src = Endpoint(ip=parsed.ip_str_src, port=parsed.sport, ip_bytes=parsed.ip_bytes_src)
    dst = Endpoint(ip=parsed.ip_str_dst, port=parsed.dport, ip_bytes=parsed.ip_bytes_dst)
    key, flip = FlowKey.canonical(src, dst)
    direction = flip

    pkt = TcpPacket(
        ts=parsed.ts,
        direction=direction,
        seq=parsed.seq,
        ack=parsed.ack,
        flags=parsed.flags,
        win=parsed.win,
        payload=parsed.payload,
    )
    return key, direction, pkt


def reassemble_session(session: TCPSession) -> tuple[DirectionReassembly, DirectionReassembly]:
    """
    Best-effort TCP payload reassembly per direction.

    Returns (a->b, b->a) in FlowKey direction.
    """
    r0 = _reassemble_direction(list(session.packets_by_dir(0)), with_data=True)
    r1 = _reassemble_direction(list(session.packets_by_dir(1)), with_data=True)
    session.metrics.retransmit_bytes = r0.retransmit_bytes + r1.retransmit_bytes
    session.metrics.missing_bytes = r0.missing_bytes + r1.missing_bytes
    session.metrics.out_of_order_segments = r0.out_of_order_segments + r1.out_of_order_segments
    return r0, r1


def reassembly_stats(session: TCPSession) -> tuple[DirectionReassembly, DirectionReassembly]:
    """
    Like reassemble_session(), but avoids materializing full byte streams.
    """
    r0 = _reassemble_direction(list(session.packets_by_dir(0)), with_data=False)
    r1 = _reassemble_direction(list(session.packets_by_dir(1)), with_data=False)
    session.metrics.retransmit_bytes = r0.retransmit_bytes + r1.retransmit_bytes
    session.metrics.missing_bytes = r0.missing_bytes + r1.missing_bytes
    session.metrics.out_of_order_segments = r0.out_of_order_segments + r1.out_of_order_segments
    return r0, r1


def _reassemble_direction(pkts: list[TcpPacket], *, with_data: bool) -> DirectionReassembly:
    base_seq = None
    segs_seq: list[tuple[int, bytes, float]] = []
    segs_seq_len: list[tuple[int, int]] = []

    # Out-of-order segments by arrival order.
    out_of_order = 0
    last_rel = None
    for p in pkts:
        if base_seq is None:
            base_seq = p.seq
        if p.payload_len:
            rel = _seq_rel(p.seq, base_seq)
            if last_rel is not None and rel < last_rel:
                out_of_order += 1
            last_rel = rel
            if with_data:
                segs_seq.append((rel, p.payload, p.ts))
            else:
                segs_seq_len.append((rel, p.payload_len))

    if base_seq is None:
        return DirectionReassembly(
            data=b"",
            covered_bytes=0,
            retransmit_bytes=0,
            missing_bytes=0,
            out_of_order_segments=0,
        )

    if with_data:
        segs_seq.sort(key=lambda t: t[0])
    else:
        segs_seq_len.sort(key=lambda t: t[0])

    ranges = _RangeSet()
    missing_bytes = 0
    retransmit_bytes = 0
    assembled = bytearray() if with_data else None
    chunks: list[StreamChunk] = []
    cursor = 0
    if with_data:
        for rel_seq, payload, ts in segs_seq:
            end = rel_seq + len(payload)
            retransmit_bytes += ranges.add(rel_seq, end)

            if rel_seq > cursor:
                missing_bytes += rel_seq - cursor
                cursor = rel_seq
            if end <= cursor:
                continue

            take = payload[cursor - rel_seq :]
            assert assembled is not None
            start_off = len(assembled)
            assembled.extend(take)
            end_off = len(assembled)
            if end_off > start_off:
                chunks.append(StreamChunk(start=start_off, end=end_off, ts=float(ts)))
            cursor = end
    else:
        for rel_seq, plen in segs_seq_len:
            end = rel_seq + plen
            retransmit_bytes += ranges.add(rel_seq, end)
            if rel_seq > cursor:
                missing_bytes += rel_seq - cursor
                cursor = rel_seq
            cursor = max(cursor, end)

    return DirectionReassembly(
        data=bytes(assembled) if assembled is not None else b"",
        covered_bytes=ranges.covered_bytes(),
        retransmit_bytes=retransmit_bytes,
        missing_bytes=missing_bytes,
        out_of_order_segments=out_of_order,
        chunks=chunks,
    )


def compute_quality_metrics(session: TCPSession) -> None:
    """
    Populate session.metrics.quality_score and session.metrics.quality_issues.

    This is a best-effort heuristic intended for quick triage.
    """
    m = session.metrics

    payload = max(0, int(m.payload_bytes))
    retrans = max(0, int(m.retransmit_bytes))
    missing = max(0, int(m.missing_bytes))
    ooo = max(0, int(m.out_of_order_segments))

    denom = max(1, payload + missing)
    missing_ratio = missing / denom
    retrans_ratio = retrans / max(1, payload)

    score = 100.0
    score -= min(60.0, missing_ratio * 140.0)
    score -= min(30.0, retrans_ratio * 80.0)
    score -= min(10.0, float(ooo) * 1.0)

    hs = m.handshake_rtt_s
    if hs is not None:
        # Penalize >250ms handshake RTT up to 10 points.
        score -= min(10.0, max(0.0, float(hs) - 0.25) * 20.0)

    med = m.median_rtt_s()
    if med is not None:
        # Penalize >150ms median RTT up to 10 points.
        score -= min(10.0, max(0.0, float(med) - 0.15) * 20.0)

    issues: list[str] = []
    if missing > 0:
        issues.append("missing_bytes")
    if retrans > 0:
        issues.append("retransmits")
    if ooo > 0:
        issues.append("out_of_order")
    if hs is not None and hs >= 0.25:
        issues.append("slow_handshake_rtt")
    if med is not None and med >= 0.15:
        issues.append("high_median_rtt")

    m.quality_score = int(max(0.0, min(100.0, score)))
    m.quality_issues = issues


def compute_rtt_metrics(session: TCPSession) -> None:
    """
    Populate session.metrics.handshake_rtt_s and session.metrics.rtt_samples_s.
    """
    if not session.packets:
        return

    # Use first SYN and first SYN-ACK for handshake RTT estimate.
    syn_ts = None
    syn_dir = None
    synack_ts = None
    for p in session.packets:
        if syn_ts is None and (p.flags & TCP_SYN) and not (p.flags & TCP_ACK):
            syn_ts = p.ts
            syn_dir = p.direction
            continue
        if (
            syn_ts is not None
            and synack_ts is None
            and (p.flags & TCP_SYN)
            and (p.flags & TCP_ACK)
            and p.direction != syn_dir
        ):
            synack_ts = p.ts
            break
    if syn_ts is not None and synack_ts is not None:
        session.metrics.handshake_rtt_s = float(max(0.0, synack_ts - syn_ts))

    # RTT samples from data-segment ACKing.
    bases = _direction_bases(session)
    if bases[0] is None or bases[1] is None:
        return

    pending: list[list[tuple[int, float]]] = [[], []]  # per direction: (end_seq_rel, ts_sent)
    samples: list[float] = []
    points: list[tuple[float, float]] = []

    for p in session.packets:
        d = p.direction
        other = 1 - d
        base_d = bases[d]
        base_other = bases[other]
        if base_d is None or base_other is None:
            continue

        cov_len = _seg_covered_len(p)
        if cov_len:
            end_seq_rel = _seq_rel((p.seq + cov_len) & 0xFFFFFFFF, base_d)
            pending[d].append((end_seq_rel, p.ts))

        if p.flags & TCP_ACK:
            ack_rel = _seq_rel(p.ack, base_other)
            q = pending[other]
            # pending is in send order; in normal flows end_seq_rel increases.
            while q and q[0][0] <= ack_rel:
                end_rel, ts_sent = q.pop(0)
                if p.ts >= ts_sent:
                    rtt = float(p.ts - ts_sent)
                    samples.append(rtt)
                    points.append((float(p.ts), rtt))

    session.metrics.rtt_samples_s = samples
    session.metrics.rtt_points = points


def _direction_bases(session: TCPSession) -> list[int | None]:
    bases: list[int | None] = [None, None]
    for d in (0, 1):
        for p in session.packets_by_dir(d):
            bases[d] = p.seq
            break
    return bases


def summarize_sessions(sessions: Iterable[TCPSession]) -> dict[str, float]:
    sess_list = list(sessions)
    packets = sum(s.metrics.packets for s in sess_list)
    payload_bytes = sum(s.metrics.payload_bytes for s in sess_list)
    retransmit_bytes = sum(s.metrics.retransmit_bytes for s in sess_list)
    missing_bytes = sum(s.metrics.missing_bytes for s in sess_list)
    return {
        "sessions": float(len(sess_list)),
        "packets": float(packets),
        "payload_bytes": float(payload_bytes),
        "retransmit_bytes": float(retransmit_bytes),
        "missing_bytes": float(missing_bytes),
    }
