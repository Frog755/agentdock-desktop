"""FakeIP-aware public HTTPS probing (DoH + direct SNI) and cloudflared cancel-storm detection."""

from __future__ import annotations

import collections
import http.client
import ipaddress
import json
import re
import socket
import ssl
import threading
import time
import urllib.parse
import urllib.request
from typing import Any, Optional

_FAKEIP_NET = ipaddress.ip_network("198.18.0.0/15")
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_DOH_ENDPOINTS = (
    "https://1.1.1.1/dns-query?name={host}&type=A",
    "https://223.5.5.5/resolve?name={host}&type=A",
)
_DOH_CACHE_TTL = 120.0
_DOH_CACHE_LOCK = threading.Lock()
_DOH_CACHE: dict[str, tuple[float, list[str]]] = {}

_CF_CANCEL_RE = re.compile(
    r"failed to proxy HTTP.*context canceled|Unable to reach the origin service.*context canceled",
    re.I,
)
_CF_FAKEIP_RE = re.compile(r"\b198\.1[89]\.\d{1,3}\.\d{1,3}\b")


def is_fakeip_ipv4(ip: str) -> bool:
    """Return True if *ip* lies in RFC 2544 198.18.0.0/15 (Clash/Mihomo/sing-box FakeIP range)."""
    try:
        addr = ipaddress.ip_address((ip or "").strip())
        return isinstance(addr, ipaddress.IPv4Address) and addr in _FAKEIP_NET
    except ValueError:
        return False


def is_public_ipv4(ip: str) -> bool:
    """Return True if *ip* is a globally routable public IPv4 address (excluding FakeIP and CGNAT)."""
    try:
        addr = ipaddress.ip_address((ip or "").strip())
        return (
            isinstance(addr, ipaddress.IPv4Address)
            and addr.is_global
            and addr not in _FAKEIP_NET
            and addr not in _CGNAT_NET
        )
    except ValueError:
        return False


def clear_doh_cache() -> None:
    """Clear the in-memory DoH resolution cache (mainly for tests)."""
    with _DOH_CACHE_LOCK:
        _DOH_CACHE.clear()


def resolve_public_ipv4_doh(host: str, timeout: float = 3.0) -> list[str]:
    """Resolve globally routable IPv4 addresses for *host* via IP-addressed DoH JSON endpoints."""
    clean_host = (host or "").strip().rstrip(".").lower()
    if not clean_host:
        return []
    now = time.monotonic()
    with _DOH_CACHE_LOCK:
        hit = _DOH_CACHE.get(clean_host)
        if hit is not None and hit[0] > now:
            return list(hit[1])

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    quoted = urllib.parse.quote(clean_host, safe="")
    for tmpl in _DOH_ENDPOINTS:
        ep = tmpl.format(host=quoted)
        req = urllib.request.Request(ep, headers={"Accept": "application/dns-json"}, method="GET")
        try:
            with opener.open(req, timeout=timeout) as resp:
                if resp.status != 200:
                    continue
                raw = resp.read(65536)
            payload = json.loads(raw.decode("utf-8", errors="replace"))
            answers = payload.get("Answer") if isinstance(payload, dict) else None
            if not isinstance(answers, list):
                continue
            ips = [
                str(ans.get("data", "")).strip()
                for ans in answers
                if isinstance(ans, dict) and ans.get("type") == 1 and is_public_ipv4(str(ans.get("data", "")))
            ]
            if ips:
                with _DOH_CACHE_LOCK:
                    _DOH_CACHE[clean_host] = (time.monotonic() + _DOH_CACHE_TTL, list(ips))
                return ips
        except Exception:
            continue
    return []


class _DirectSNIHTTPSConnection(http.client.HTTPSConnection):
    """Connect TCP directly to a resolved IPv4 while presenting *sni_host* in TLS SNI."""

    def __init__(self, connect_ip: str, sni_host: str, port: int = 443, timeout: float = 4.5) -> None:
        ctx = ssl.create_default_context()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        super().__init__(sni_host, port=port, timeout=timeout, context=ctx)
        self._connect_ip = connect_ip
        self._sni_host = sni_host

    def connect(self) -> None:
        raw = socket.create_connection((self._connect_ip, self.port), self.timeout)
        try:
            self.sock = self._context.wrap_socket(raw, server_hostname=self._sni_host)
        except BaseException:
            raw.close()
            raise


def probe_https_direct_ip(
    ip: str,
    sni_host: str,
    port: int,
    path: str,
    timeout: float = 4.5,
    headers: Optional[dict[str, str]] = None,
    max_bytes: int = 8192,
) -> tuple[int, dict[str, Any], float]:
    """Perform a single non-redirecting HTTPS GET to *ip*:*port* using *sni_host* for TLS SNI and Host."""
    t0 = time.perf_counter()
    conn: Optional[_DirectSNIHTTPSConnection] = None
    try:
        conn = _DirectSNIHTTPSConnection(ip, sni_host, port=port, timeout=timeout)
        req_headers = {"Host": sni_host if port == 443 else f"{sni_host}:{port}", "Connection": "close"}
        if headers:
            req_headers.update(headers)
        conn.request("GET", path, headers=req_headers)
        resp = conn.getresponse()
        raw = resp.read(max_bytes + 1)
        ms = round((time.perf_counter() - t0) * 1000, 1)
        if len(raw) > max_bytes:
            return resp.status, {"error": "健康响应过大"}, ms
        text = raw.decode("utf-8", errors="replace")
        data = json.loads(text) if text.strip().startswith("{") else {"raw": text}
        return resp.status, data, ms
    except Exception as exc:
        ms = round((time.perf_counter() - t0) * 1000, 1)
        return 0, {"error": str(exc)}, ms
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def host_resolves_fakeip(host: str, port: int = 443) -> bool:
    """Return True if system DNS resolves *host* to any FakeIP (198.18.0.0/15)."""
    try:
        infos = socket.getaddrinfo(host, port, family=socket.AF_INET, type=socket.SOCK_STREAM)
    except OSError:
        return False
    for info in infos:
        sockaddr = info[4]
        if sockaddr and is_fakeip_ipv4(str(sockaddr[0])):
            return True
    return False


class CancelStormTracker:
    """Detect half-open HTTP/2 cloudflared cancel storms with window, cooldown, and hourly cap.

    Separates storm detections (quick alerts + named triggers) from actual tunnel rebuilds so
    quick-tunnel warnings never consume rebuild quotas or inflate rebuild telemetry.
    """

    def __init__(
        self,
        window_sec: float = 45.0,
        threshold: int = 6,
        cooldown_sec: float = 120.0,
        max_per_hour: int = 4,
    ) -> None:
        self._window_sec = float(window_sec)
        self._threshold = max(1, int(threshold))
        self._cooldown_sec = float(cooldown_sec)
        self._max_per_hour = max(1, int(max_per_hour))
        self._lock = threading.Lock()
        self._fakeip_seen = False
        self._events: collections.deque[float] = collections.deque()
        self._detections: collections.deque[float] = collections.deque()
        self._rebuilds: collections.deque[float] = collections.deque()
        self._last_action: float = 0.0
        self._last_event_ts: float = 0.0

    @property
    def fakeip_seen(self) -> bool:
        with self._lock:
            return self._fakeip_seen

    def _prune_hour(self, dq: collections.deque[float], now: float) -> int:
        cutoff = now - 3600.0
        while dq and dq[0] < cutoff:
            dq.popleft()
        return len(dq)

    def detections_in_last_hour(self, now: Optional[float] = None) -> int:
        ts = time.monotonic() if now is None else now
        with self._lock:
            return self._prune_hour(self._detections, ts)

    def rebuilds_in_last_hour(self, now: Optional[float] = None) -> int:
        ts = time.monotonic() if now is None else now
        with self._lock:
            return self._prune_hour(self._rebuilds, ts)

    def can_rebuild(self, now: Optional[float] = None) -> bool:
        ts = time.monotonic() if now is None else now
        with self._lock:
            return self._prune_hour(self._rebuilds, ts) < self._max_per_hour

    def observe(self, line: str, now: Optional[float] = None) -> bool:
        """Inspect one cloudflared log line; return True if a new storm burst is detected (outside cooldown)."""
        ts = time.monotonic() if now is None else now
        with self._lock:
            if _CF_FAKEIP_RE.search(line):
                self._fakeip_seen = True
            if not _CF_CANCEL_RE.search(line):
                return False

            cutoff = ts - self._window_sec
            while self._events and self._events[0] < cutoff:
                self._events.popleft()
            self._events.append(ts)
            self._last_event_ts = ts

            if len(self._events) < self._threshold:
                return False
            if self._last_action and (ts - self._last_action) < self._cooldown_sec:
                return False

            self._events.clear()
            self._last_action = ts
            self._prune_hour(self._detections, ts)
            self._detections.append(ts)
            return True

    def record_rebuild(self, now: Optional[float] = None) -> bool:
        """Record an actual tunnel rebuild attempt if under hourly cap; returns False if capped."""
        ts = time.monotonic() if now is None else now
        with self._lock:
            if self._prune_hour(self._rebuilds, ts) >= self._max_per_hour:
                return False
            self._rebuilds.append(ts)
            return True

    def reset_on_fresh_health(self, probe_ts: Optional[float] = None) -> bool:
        """Clear accumulated cancel events only if the healthy probe happened after the latest burst event."""
        ts = time.monotonic() if probe_ts is None else probe_ts
        with self._lock:
            if ts < self._last_event_ts:
                return False
            self._events.clear()
            return True

    def reset(self) -> None:
        """Unconditionally clear accumulated cancel events."""
        with self._lock:
            self._events.clear()
