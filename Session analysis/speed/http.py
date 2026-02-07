from __future__ import annotations

from dataclasses import dataclass
from bisect import bisect_right
from collections import Counter
from typing import Iterable, Iterator

from .model import TCPSession
from .tcp import TCP_ACK, TCP_SYN, reassemble_session


@dataclass(frozen=True)
class HttpMessage:
    session: str
    direction: str  # "c->s" or "s->c" (best-effort)
    kind: str  # "request" or "response"
    start_line: str
    headers: dict[str, str]
    body_len: int
    body_preview: bytes
    truncated: bool


HTTP_METHODS = {
    "GET",
    "POST",
    "PUT",
    "DELETE",
    "HEAD",
    "OPTIONS",
    "PATCH",
    "TRACE",
    "CONNECT",
}


def parse_http_streams(session: TCPSession, *, preview_limit: int = 2048) -> list[HttpMessage]:
    """
    Parse HTTP/1.x messages from both reassembled directions.
    """
    r0, r1 = reassemble_session(session)
    client_dir = session.ensure_client_direction(TCP_SYN, TCP_ACK)

    out: list[HttpMessage] = []
    for d, data in ((0, r0.data), (1, r1.data)):
        label = "c->s" if d == client_dir else "s->c"
        out.extend(_parse_http1_messages(data, session.key.label(), label, preview_limit=preview_limit))
    return out


def _parse_http1_messages(
    data: bytes, session_label: str, direction_label: str, *, preview_limit: int
) -> list[HttpMessage]:
    out: list[HttpMessage] = []
    i = 0
    n = len(data)

    while i < n:
        # Trim leading CRLF noise.
        while i < n and data[i : i + 2] == b"\r\n":
            i += 2
        if i >= n:
            break

        # Find a candidate start line.
        line_end = data.find(b"\r\n", i)
        if line_end == -1:
            break
        start_line_bytes = data[i:line_end]
        try:
            start_line = start_line_bytes.decode("iso-8859-1")
        except Exception:
            i += 1
            continue

        kind = _classify_start_line(start_line)
        if kind is None:
            i += 1
            continue

        headers_end = data.find(b"\r\n\r\n", line_end + 2)
        if headers_end == -1:
            break

        header_block = data[line_end + 2 : headers_end]
        headers = _parse_headers(header_block)
        body_start = headers_end + 4

        body, body_len, consumed = _read_body(data, body_start, headers, kind=kind)
        if consumed is None:
            # Incomplete body; stop here.
            break

        preview = body[:preview_limit]
        out.append(
            HttpMessage(
                session=session_label,
                direction=direction_label,
                kind=kind,
                start_line=start_line,
                headers=headers,
                body_len=body_len,
                body_preview=preview,
                truncated=(len(preview) != len(body)),
            )
        )
        i = body_start + consumed

    return out


def _classify_start_line(start_line: str) -> str | None:
    if start_line.startswith("HTTP/1."):
        return "response"

    parts = start_line.split(" ")
    if len(parts) < 3:
        return None
    if parts[0] not in HTTP_METHODS:
        return None
    if not parts[-1].startswith("HTTP/1."):
        return None
    return "request"


def _parse_headers(block: bytes) -> dict[str, str]:
    headers: dict[str, str] = {}
    for raw_line in block.split(b"\r\n"):
        if not raw_line:
            continue
        if b":" not in raw_line:
            continue
        k, v = raw_line.split(b":", 1)
        try:
            key = k.decode("iso-8859-1").strip().lower()
            val = v.decode("iso-8859-1").strip()
        except Exception:
            continue
        if key:
            # Combine duplicates conservatively.
            if key in headers:
                headers[key] = f"{headers[key]}, {val}"
            else:
                headers[key] = val
    return headers


def _read_body(data: bytes, body_start: int, headers: dict[str, str], *, kind: str):
    """
    Returns (body_bytes, body_len, consumed_bytes) or consumed_bytes=None if incomplete.
    """
    te = headers.get("transfer-encoding", "").lower()
    if "chunked" in te:
        return _read_chunked(data, body_start)

    cl = headers.get("content-length")
    if cl is None:
        return b"", 0, 0

    try:
        length = int(cl.strip())
    except ValueError:
        return b"", 0, 0

    end = body_start + length
    if end > len(data):
        return b"", length, None
    body = data[body_start:end]
    return body, length, length


def _read_chunked(data: bytes, body_start: int):
    i = body_start
    out = bytearray()
    n = len(data)

    while True:
        line_end = data.find(b"\r\n", i)
        if line_end == -1:
            return b"", 0, None
        line = data[i:line_end]
        semi = line.find(b";")
        if semi != -1:
            line = line[:semi]
        try:
            chunk_size = int(line.strip(), 16)
        except ValueError:
            return b"", 0, None
        i = line_end + 2
        if chunk_size == 0:
            # trailers until CRLF
            trailers_end = data.find(b"\r\n\r\n", i)
            if trailers_end == -1:
                # Could also be a single CRLF with no trailers.
                if data[i : i + 2] == b"\r\n":
                    return bytes(out), len(out), (i + 2) - body_start
                return b"", 0, None
            return bytes(out), len(out), (trailers_end + 4) - body_start

        if i + chunk_size + 2 > n:
            return b"", 0, None
        out.extend(data[i : i + chunk_size])
        i = i + chunk_size
        if data[i : i + 2] != b"\r\n":
            return b"", 0, None
        i += 2


def http_messages_for_sessions(sessions: Iterable[TCPSession]) -> list[HttpMessage]:
    out: list[HttpMessage] = []
    for s in sessions:
        out.extend(parse_http_streams(s))
    return out


@dataclass(frozen=True)
class HttpTransaction:
    session: str
    host: str
    method: str
    path: str
    request_start_line: str
    response_start_line: str | None
    status_code: int | None
    ttfb_s: float | None  # response_first_byte - request_last_byte
    total_s: float | None  # response_last_byte - request_first_byte
    request_bytes: int
    response_bytes: int | None


@dataclass(frozen=True)
class HttpPerfSummary:
    host: str
    method: str
    path: str
    count: int
    responses: int
    errors: int
    status_counts: dict[int, int]
    p50_ttfb_ms: float | None
    p95_ttfb_ms: float | None
    p50_total_ms: float | None
    p95_total_ms: float | None


def http_transactions(session: TCPSession, *, preview_limit: int = 2048) -> list[HttpTransaction]:
    """
    Best-effort pairing of HTTP/1 request->response along with rough timing estimates.

    Timing is derived from reassembly "chunk" timestamps (packet timestamps), so it is approximate.
    """
    r0, r1 = reassemble_session(session)
    client_dir = session.ensure_client_direction(TCP_SYN, TCP_ACK)

    if client_dir == 0:
        c = r0
        s = r1
    else:
        c = r1
        s = r0

    req_spans = list(
        _parse_http1_messages_spans(
            c.data, session.key.label(), "c->s", preview_limit=preview_limit
        )
    )
    resp_spans = list(
        _parse_http1_messages_spans(
            s.data, session.key.label(), "s->c", preview_limit=preview_limit
        )
    )

    c_starts = [ch.start for ch in c.chunks]
    s_starts = [ch.start for ch in s.chunks]

    resp_i = 0
    out: list[HttpTransaction] = []
    for req_msg, req_start, req_end in req_spans:
        method, path = _parse_request_line(req_msg.start_line)
        host = (req_msg.headers.get("host") or "").strip()

        req_first_ts = _ts_at_offset(c.chunks, c_starts, req_start)
        req_last_ts = _ts_at_offset(c.chunks, c_starts, max(req_start, req_end - 1))

        first_resp = None
        last_resp = None
        while resp_i < len(resp_spans):
            cand = resp_spans[resp_i]
            resp_i += 1
            if first_resp is None:
                first_resp = cand
            last_resp = cand

            code = _parse_status_code(cand[0].start_line)
            # Consume informational (1xx) responses, if any, but stop at the first non-1xx.
            if code is None or code < 100 or code >= 200:
                break

        resp_start_line = last_resp[0].start_line if last_resp is not None else None
        status_code = _parse_status_code(resp_start_line) if resp_start_line is not None else None

        if first_resp is not None:
            _, resp_start, _ = first_resp
            resp_first_ts = _ts_at_offset(s.chunks, s_starts, resp_start)
        else:
            resp_first_ts = None

        if last_resp is not None:
            _, _, resp_end = last_resp
            resp_last_ts = _ts_at_offset(s.chunks, s_starts, max(0, resp_end - 1))
            resp_bytes = int(resp_end - last_resp[1])
        else:
            resp_last_ts = None
            resp_bytes = None

        ttfb_s = None
        if req_last_ts is not None and resp_first_ts is not None:
            ttfb_s = float(resp_first_ts - req_last_ts)

        total_s = None
        if req_first_ts is not None and resp_last_ts is not None:
            total_s = float(resp_last_ts - req_first_ts)

        out.append(
            HttpTransaction(
                session=session.key.label(),
                host=host,
                method=method or "",
                path=path or "",
                request_start_line=req_msg.start_line,
                response_start_line=resp_start_line,
                status_code=status_code,
                ttfb_s=ttfb_s,
                total_s=total_s,
                request_bytes=int(req_end - req_start),
                response_bytes=resp_bytes,
            )
        )

    return out


def http_transactions_for_sessions(
    sessions: Iterable[TCPSession], *, preview_limit: int = 2048
) -> list[HttpTransaction]:
    out: list[HttpTransaction] = []
    for s in sessions:
        out.extend(http_transactions(s, preview_limit=preview_limit))
    return out


def http_perf_summary(transactions: Iterable[HttpTransaction]) -> list[HttpPerfSummary]:
    grouped: dict[tuple[str, str, str], list[HttpTransaction]] = {}
    for t in transactions:
        key = (t.host, t.method, t.path)
        grouped.setdefault(key, []).append(t)

    out: list[HttpPerfSummary] = []
    for (host, method, path), txs in grouped.items():
        ttfb_ms = [t.ttfb_s * 1000.0 for t in txs if t.ttfb_s is not None]
        total_ms = [t.total_s * 1000.0 for t in txs if t.total_s is not None]

        status_counts: Counter[int] = Counter()
        responses = 0
        errors = 0
        for t in txs:
            if t.status_code is None:
                continue
            responses += 1
            status_counts[int(t.status_code)] += 1
            if int(t.status_code) >= 400:
                errors += 1

        out.append(
            HttpPerfSummary(
                host=host,
                method=method,
                path=path,
                count=len(txs),
                responses=responses,
                errors=errors,
                status_counts=dict(status_counts),
                p50_ttfb_ms=_percentile(ttfb_ms, 50.0),
                p95_ttfb_ms=_percentile(ttfb_ms, 95.0),
                p50_total_ms=_percentile(total_ms, 50.0),
                p95_total_ms=_percentile(total_ms, 95.0),
            )
        )

    out.sort(
        key=lambda s: (
            -(s.p95_total_ms or -1.0),
            -(s.p95_ttfb_ms or -1.0),
            -s.count,
            s.host,
            s.method,
            s.path,
        )
    )
    return out


def http_perf_summary_for_sessions(
    sessions: Iterable[TCPSession], *, preview_limit: int = 2048
) -> tuple[list[HttpPerfSummary], list[HttpTransaction]]:
    txs = http_transactions_for_sessions(sessions, preview_limit=preview_limit)
    return http_perf_summary(txs), txs


def _parse_http1_messages_spans(
    data: bytes, session_label: str, direction_label: str, *, preview_limit: int
) -> Iterator[tuple[HttpMessage, int, int]]:
    """
    Like _parse_http1_messages(), but includes (start_offset, end_offset) in the assembled stream.
    """
    i = 0
    n = len(data)

    while i < n:
        while i < n and data[i : i + 2] == b"\r\n":
            i += 2
        if i >= n:
            break

        start_i = i
        line_end = data.find(b"\r\n", i)
        if line_end == -1:
            break
        start_line_bytes = data[i:line_end]
        try:
            start_line = start_line_bytes.decode("iso-8859-1")
        except Exception:
            i += 1
            continue

        kind = _classify_start_line(start_line)
        if kind is None:
            i += 1
            continue

        headers_end = data.find(b"\r\n\r\n", line_end + 2)
        if headers_end == -1:
            break

        header_block = data[line_end + 2 : headers_end]
        headers = _parse_headers(header_block)
        body_start = headers_end + 4

        body, body_len, consumed = _read_body(data, body_start, headers, kind=kind)
        if consumed is None:
            break

        end_i = body_start + consumed
        preview = body[:preview_limit]
        msg = HttpMessage(
            session=session_label,
            direction=direction_label,
            kind=kind,
            start_line=start_line,
            headers=headers,
            body_len=body_len,
            body_preview=preview,
            truncated=(len(preview) != len(body)),
        )
        yield msg, start_i, end_i
        i = end_i


def _ts_at_offset(chunks, chunk_starts, offset: int) -> float | None:
    if not chunks:
        return None
    i = bisect_right(chunk_starts, offset) - 1
    if i < 0:
        return None
    ch = chunks[i]
    if offset < ch.end:
        return float(ch.ts)
    return None


def _parse_request_line(start_line: str) -> tuple[str | None, str | None]:
    parts = start_line.split(" ")
    if len(parts) < 2:
        return None, None
    return parts[0], parts[1]


def _parse_status_code(start_line: str | None) -> int | None:
    if not start_line:
        return None
    parts = start_line.split(" ")
    if len(parts) < 2:
        return None
    try:
        return int(parts[1])
    except ValueError:
        return None


def _percentile(values: list[float], p: float) -> float | None:
    if not values:
        return None
    vs = sorted(values)
    if len(vs) == 1:
        return float(vs[0])
    # Nearest-rank with linear interpolation.
    k = (p / 100.0) * (len(vs) - 1)
    f = int(k)
    c = min(len(vs) - 1, f + 1)
    if f == c:
        return float(vs[f])
    d = k - f
    return float(vs[f] * (1.0 - d) + vs[c] * d)
