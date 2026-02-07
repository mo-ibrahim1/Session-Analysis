from __future__ import annotations

import os
import socket
from dataclasses import dataclass
from typing import Iterable, Iterator


try:
    import dpkt
except ImportError as exc:  # pragma: no cover
    dpkt = None  # type: ignore[assignment]
    _dpkt_import_error: Exception = exc
else:  # pragma: no cover
    _dpkt_import_error = Exception("dpkt import error unavailable")


@dataclass(frozen=True)
class ParsedTcp:
    ts: float
    ip_bytes_src: bytes
    ip_bytes_dst: bytes
    ip_str_src: str
    ip_str_dst: str
    family: int
    sport: int
    dport: int
    seq: int
    ack: int
    flags: int
    win: int
    payload: bytes


def _inet_ntop(family: int, addr: bytes) -> str:
    try:
        return socket.inet_ntop(family, addr)
    except OSError:
        return repr(addr)


def _guess_ip(buf: bytes):
    # Try Ethernet first; if it fails, treat as raw IP.
    if dpkt is None:
        raise RuntimeError(
            "dpkt is required. Install with: python -m pip install -r requirements.txt"
        ) from _dpkt_import_error
    try:
        eth = dpkt.ethernet.Ethernet(buf)
        return eth.data
    except Exception:
        try:
            return dpkt.ip.IP(buf)
        except Exception:
            try:
                return dpkt.ip6.IP6(buf)
            except Exception:
                return None


def _open_reader(fileobj):
    if dpkt is None:
        raise RuntimeError(
            "dpkt is required. Install with: python -m pip install -r requirements.txt"
        ) from _dpkt_import_error

    # dpkt auto-detect isn't reliable across pcap/pcapng, so try both.
    try:
        return dpkt.pcap.Reader(fileobj)
    except (ValueError, dpkt.dpkt.NeedData, dpkt.dpkt.UnpackError):
        fileobj.seek(0)
        return dpkt.pcapng.Reader(fileobj)


def iter_tcp_packets(path: str) -> Iterator[ParsedTcp]:
    if not os.path.exists(path):
        raise FileNotFoundError(path)

    # Keep the file handle open for the lifetime of the iterator.
    with open(path, "rb") as f:
        reader = _open_reader(f)
        for ts, buf in reader:
            ip = _guess_ip(buf)
            if ip is None:
                continue

            family: int | None = None
            if isinstance(ip, dpkt.ip.IP):
                family = socket.AF_INET
                ip_bytes_src = ip.src
                ip_bytes_dst = ip.dst
            elif isinstance(ip, dpkt.ip6.IP6):
                family = socket.AF_INET6
                ip_bytes_src = ip.src
                ip_bytes_dst = ip.dst
            else:
                continue

            tcp = ip.data
            if not isinstance(tcp, dpkt.tcp.TCP):
                continue

            yield ParsedTcp(
                ts=float(ts),
                ip_bytes_src=ip_bytes_src,
                ip_bytes_dst=ip_bytes_dst,
                ip_str_src=_inet_ntop(family, ip_bytes_src),
                ip_str_dst=_inet_ntop(family, ip_bytes_dst),
                family=family,
                sport=int(tcp.sport),
                dport=int(tcp.dport),
                seq=int(tcp.seq) & 0xFFFFFFFF,
                ack=int(tcp.ack) & 0xFFFFFFFF,
                flags=int(tcp.flags),
                win=int(tcp.win),
                payload=bytes(tcp.data) if tcp.data else b"",
            )
