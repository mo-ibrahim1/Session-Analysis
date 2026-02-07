from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable

from .http import HttpMessage


@dataclass(frozen=True)
class HttpSensitiveFinding:
    session: str
    direction: str
    kind: str  # request/response
    category: str  # auth_header / cookie / set_cookie / sensitive_param / token_like
    key: str  # header name / param name / detector
    value_preview: str
    start_line: str


SENSITIVE_PARAM_KEYS = {
    "token",
    "access_token",
    "id_token",
    "refresh_token",
    "auth",
    "authorization",
    "apikey",
    "api_key",
    "key",
    "secret",
    "password",
    "passwd",
    "pwd",
    "session",
    "sessionid",
    "sid",
    "cookie",
    "jwt",
    "signature",
    "sig",
}


_JWT_RE = re.compile(r"\b[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")
_LONG_HEX_RE = re.compile(r"\b[0-9a-fA-F]{32,}\b")
_BEARER_RE = re.compile(r"(?i)\bbearer\s+([A-Za-z0-9._~-]{12,})")


def analyze_http_security(messages: Iterable[HttpMessage], *, preview_limit: int = 120) -> list[HttpSensitiveFinding]:
    """
    Best-effort detection of potentially sensitive HTTP material.

    Uses only parsed start-line/headers and body_preview (not full bodies).
    """
    out: list[HttpSensitiveFinding] = []
    for m in messages:
        start_line = m.start_line

        # Auth headers
        for hk in ("authorization", "proxy-authorization"):
            if hk in m.headers:
                out.append(
                    HttpSensitiveFinding(
                        session=m.session,
                        direction=m.direction,
                        kind=m.kind,
                        category="auth_header",
                        key=hk,
                        value_preview=_redact(m.headers.get(hk, ""), preview_limit),
                        start_line=start_line,
                    )
                )

        # Cookies
        if "cookie" in m.headers:
            out.append(
                HttpSensitiveFinding(
                    session=m.session,
                    direction=m.direction,
                    kind=m.kind,
                    category="cookie",
                    key="cookie",
                    value_preview=_redact(m.headers.get("cookie", ""), preview_limit),
                    start_line=start_line,
                )
            )
        if "set-cookie" in m.headers:
            out.append(
                HttpSensitiveFinding(
                    session=m.session,
                    direction=m.direction,
                    kind=m.kind,
                    category="set_cookie",
                    key="set-cookie",
                    value_preview=_redact(m.headers.get("set-cookie", ""), preview_limit),
                    start_line=start_line,
                )
            )

        # Sensitive query params (requests only)
        if m.kind == "request":
            method, path = _parse_request_line(start_line)
            if path:
                for k, v in _iter_query_params(path):
                    k_norm = k.strip().lower()
                    if k_norm in SENSITIVE_PARAM_KEYS:
                        out.append(
                            HttpSensitiveFinding(
                                session=m.session,
                                direction=m.direction,
                                kind=m.kind,
                                category="sensitive_param",
                                key=k,
                                value_preview=_redact(v, preview_limit),
                                start_line=start_line,
                            )
                        )

        # Token-like patterns in headers and preview
        hay = "\n".join([m.start_line, *[f"{k}: {v}" for k, v in m.headers.items()]])
        preview_text = m.body_preview.decode("iso-8859-1", errors="replace")
        hay += "\n" + preview_text

        for detector, rx in (("jwt", _JWT_RE), ("long_hex", _LONG_HEX_RE)):
            if rx.search(hay):
                out.append(
                    HttpSensitiveFinding(
                        session=m.session,
                        direction=m.direction,
                        kind=m.kind,
                        category="token_like",
                        key=detector,
                        value_preview=detector,
                        start_line=start_line,
                    )
                )
                break

        m_bearer = _BEARER_RE.search(hay)
        if m_bearer is not None:
            out.append(
                HttpSensitiveFinding(
                    session=m.session,
                    direction=m.direction,
                    kind=m.kind,
                    category="token_like",
                    key="bearer",
                    value_preview=_redact(m_bearer.group(1), preview_limit),
                    start_line=start_line,
                )
            )

    return out


def _redact(value: str, limit: int) -> str:
    v = value.strip()
    if not v:
        return ""
    if len(v) <= 12:
        return "*" * len(v)
    head = v[:4]
    tail = v[-4:]
    mid = "*" * max(4, min(len(v) - 8, 24))
    s = f"{head}{mid}{tail}"
    if len(s) > limit:
        s = s[:limit] + "…"
    return s


def _parse_request_line(start_line: str) -> tuple[str | None, str | None]:
    parts = start_line.split(" ")
    if len(parts) < 2:
        return None, None
    return parts[0], parts[1]


def _iter_query_params(path: str):
    qpos = path.find("?")
    if qpos == -1:
        return
    qs = path[qpos + 1 :]
    if "#" in qs:
        qs = qs.split("#", 1)[0]
    for part in qs.split("&"):
        if not part:
            continue
        if "=" in part:
            k, v = part.split("=", 1)
        else:
            k, v = part, ""
        yield k, v

