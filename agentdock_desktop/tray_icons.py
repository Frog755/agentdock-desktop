"""Pure-Python antialiased status icon rasterizer for native system trays (zero Qt/Pillow deps)."""

from __future__ import annotations

import functools
import math

STATE_COLORS: dict[str, str] = {
    "green": "#22c55e",
    "yellow": "#f59e0b",
    "red": "#ef4444",
    "stopped": "#64748b",
    "setup": "#38bdf8",
}

_BG_RGB = (0x0F, 0x17, 0x2A)


def _hex_to_rgb(color_hex: str) -> tuple[int, int, int]:
    h = color_hex.lstrip("#")
    return int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)


def _smoothstep(edge0: float, edge1: float, x: float) -> float:
    if x <= edge0:
        return 0.0
    if x >= edge1:
        return 1.0
    t = (x - edge0) / (edge1 - edge0)
    return t * t * (3.0 - 2.0 * t)


def _blend(dst: tuple[int, int, int], src: tuple[int, int, int], alpha: float) -> tuple[int, int, int]:
    inv = 1.0 - alpha
    return (
        int(round(dst[0] * inv + src[0] * alpha)),
        int(round(dst[1] * inv + src[1] * alpha)),
        int(round(dst[2] * inv + src[2] * alpha)),
    )


@functools.lru_cache(maxsize=32)
def render_status_rgba(state_key: str, size: int = 32) -> bytes:
    """Render an antialiased circular status icon (dark slate disk + colored ring + inner dot) as RGBA bytes."""
    fg = _hex_to_rgb(STATE_COLORS.get(state_key, "#94a3b8"))
    cx = (size - 1) / 2.0
    r_outer = size * 0.44
    r_ring_in = size * 0.34
    r_dot = size * 0.19
    aa = 1.0

    buf = bytearray(size * size * 4)
    idx = 0
    for y in range(size):
        dy = y - cx
        for x in range(size):
            d = math.hypot(x - cx, dy)
            disk_a = 1.0 - _smoothstep(r_outer - aa, r_outer + aa, d)
            if disk_a <= 0.0:
                idx += 4
                continue
            ring_a = _smoothstep(r_ring_in - aa, r_ring_in + aa, d)
            dot_a = 1.0 - _smoothstep(r_dot - aa, r_dot + aa, d)
            fg_mix = max(ring_a, dot_a)
            r, g, b = _blend(_BG_RGB, fg, fg_mix)
            buf[idx] = r
            buf[idx + 1] = g
            buf[idx + 2] = b
            buf[idx + 3] = int(round(disk_a * 255))
            idx += 4
    return bytes(buf)


@functools.lru_cache(maxsize=32)
def render_status_argb_be(state_key: str, size: int = 32) -> bytes:
    """Render as network-byte-order ARGB32 required by org.kde.StatusNotifierItem IconPixmap."""
    rgba = render_status_rgba(state_key, size)
    out = bytearray(len(rgba))
    for i in range(0, len(rgba), 4):
        out[i] = rgba[i + 3]      # A
        out[i + 1] = rgba[i]      # R
        out[i + 2] = rgba[i + 1]  # G
        out[i + 3] = rgba[i + 2]  # B
    return bytes(out)


@functools.lru_cache(maxsize=32)
def render_status_bgra_premul(state_key: str, size: int = 32) -> bytes:
    """Render as premultiplied BGRA bytes suitable for Windows 32-bit DIB HICON creation."""
    rgba = render_status_rgba(state_key, size)
    out = bytearray(len(rgba))
    for i in range(0, len(rgba), 4):
        a = rgba[i + 3]
        out[i] = (rgba[i + 2] * a) // 255      # B
        out[i + 1] = (rgba[i + 1] * a) // 255  # G
        out[i + 2] = (rgba[i] * a) // 255      # R
        out[i + 3] = a                         # A
    return bytes(out)
