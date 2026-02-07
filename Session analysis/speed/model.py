from __future__ import annotations

from dataclasses import dataclass, field
from statistics import median
from typing import Iterable


@dataclass(frozen=True)
class Endpoint:
    ip: str
    port: int
    ip_bytes: bytes

    def sort_key(self) -> tuple[bytes, int]:
        return (self.ip_bytes, self.port)

    def label(self) -> str:
        return f"{self.ip}:{self.port}"


@dataclass(frozen=True)
class FlowKey:
    a: Endpoint
    b: Endpoint

    @staticmethod
    def canonical(src: Endpoint, dst: Endpoint) -> tuple["FlowKey", int]:
        if src.sort_key() <= dst.sort_key():
            return FlowKey(a=src, b=dst), 0
        return FlowKey(a=dst, b=src), 1

    def label(self) -> str:
        return f"{self.a.label()} <-> {self.b.label()}"


@dataclass(frozen=True)
class TcpPacket:
    ts: float
    direction: int  # 0: a->b, 1: b->a (relative to FlowKey)
    seq: int
    ack: int
    flags: int
    win: int
    payload: bytes = b""

    @property
    def payload_len(self) -> int:
        return len(self.payload)


@dataclass
class DirectionReassembly:
    data: bytes
    covered_bytes: int
    retransmit_bytes: int
    missing_bytes: int
    out_of_order_segments: int
    # Mapping from assembled-stream offsets -> best-effort timestamps.
    # Offsets are in the assembled byte stream (i.e. gaps are skipped).
    chunks: list["StreamChunk"] = field(default_factory=list)


@dataclass(frozen=True)
class StreamChunk:
    start: int  # inclusive (assembled offset)
    end: int  # exclusive (assembled offset)
    ts: float  # packet timestamp (best-effort)


@dataclass
class SessionMetrics:
    packets: int = 0
    payload_bytes: int = 0
    retransmit_bytes: int = 0
    missing_bytes: int = 0
    out_of_order_segments: int = 0
    handshake_rtt_s: float | None = None
    rtt_samples_s: list[float] = field(default_factory=list)
    rtt_points: list[tuple[float, float]] = field(default_factory=list)  # (ts, rtt_s)
    maybe_http1: bool = False
    quality_score: int | None = None
    quality_issues: list[str] = field(default_factory=list)

    def median_rtt_s(self) -> float | None:
        if not self.rtt_samples_s:
            return None
        return float(median(self.rtt_samples_s))


@dataclass
class TCPSession:
    key: FlowKey
    packets: list[TcpPacket] = field(default_factory=list)
    client_dir: int | None = None  # 0 means a->b is client->server
    metrics: SessionMetrics = field(default_factory=SessionMetrics)

    def add(self, pkt: TcpPacket) -> None:
        self.packets.append(pkt)
        self.metrics.packets += 1
        self.metrics.payload_bytes += pkt.payload_len

    def duration_s(self) -> float:
        if not self.packets:
            return 0.0
        return float(self.packets[-1].ts - self.packets[0].ts)

    def endpoints_by_dir(self, direction: int) -> tuple[Endpoint, Endpoint]:
        if direction == 0:
            return self.key.a, self.key.b
        return self.key.b, self.key.a

    def ensure_client_direction(self, syn_flag: int, ack_flag: int) -> int:
        if self.client_dir is not None:
            return self.client_dir

        for pkt in self.packets:
            if (pkt.flags & syn_flag) and not (pkt.flags & ack_flag):
                self.client_dir = pkt.direction
                return self.client_dir

        for pkt in self.packets:
            if pkt.payload_len > 0:
                self.client_dir = pkt.direction
                return self.client_dir

        self.client_dir = 0
        return self.client_dir

    def packets_by_dir(self, direction: int) -> Iterable[TcpPacket]:
        return (p for p in self.packets if p.direction == direction)
