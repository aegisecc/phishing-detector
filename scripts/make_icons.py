"""Generate the extension's toolbar icons (shield in 4 states) without image libraries."""
import struct
import zlib
from pathlib import Path

COLORS = {"green": (46, 125, 50), "yellow": (249, 168, 37), "red": (198, 40, 40), "grey": (117, 117, 117)}
OUT = Path(__file__).resolve().parent.parent / "extension" / "icons"


def shield(x: float, y: float) -> bool:
    # Unit square coords: flat-topped shield narrowing to a point at the bottom.
    if y < 0.08 or y > 0.95 or x < 0.12 or x > 0.88:
        return False
    if y < 0.55:
        return True
    half = 0.38 * (0.95 - y) / 0.40
    return abs(x - 0.5) <= half


def mark(x: float, y: float, kind: str) -> bool:
    # White glyph inside the shield: tick (safe), "!" (warning), dot (unknown).
    def seg(ax, ay, bx, by, w=0.07):
        dx, dy = bx - ax, by - ay
        t = max(0.0, min(1.0, ((x - ax) * dx + (y - ay) * dy) / (dx * dx + dy * dy)))
        px, py = ax + t * dx, ay + t * dy
        return (x - px) ** 2 + (y - py) ** 2 <= w * w
    if kind == "tick":
        return seg(0.30, 0.46, 0.45, 0.62) or seg(0.45, 0.62, 0.72, 0.32)
    if kind == "bang":
        return seg(0.5, 0.22, 0.5, 0.52, 0.075) or (x - 0.5) ** 2 + (y - 0.68) ** 2 <= 0.075 ** 2
    return (x - 0.5) ** 2 + (y - 0.45) ** 2 <= 0.1 ** 2


def png(size: int, rgb, kind: str) -> bytes:
    ss = 4
    rows = []
    for j in range(size):
        row = bytearray([0])
        for i in range(size):
            cov = white = 0
            for sj in range(ss):
                for si in range(ss):
                    x, y = (i + (si + .5) / ss) / size, (j + (sj + .5) / ss) / size
                    if shield(x, y):
                        cov += 1
                        white += mark(x, y, kind)
            n = ss * ss
            a = cov / n
            w = white / max(1, cov)
            r, g, b = (round(c * (1 - w) + 255 * w) for c in rgb)
            row += bytes([r, g, b, round(a * 255)])
        rows.append(bytes(row))

    def chunk(tag, data):
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data))

    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(b"".join(rows), 9)) + chunk(b"IEND", b""))


if __name__ == "__main__":
    OUT.mkdir(parents=True, exist_ok=True)
    for name, rgb in COLORS.items():
        for size in (16, 32, 48, 128):
            kind = {"green": "tick", "grey": "dot"}.get(name, "bang")
            (OUT / f"{name}-{size}.png").write_bytes(png(size, rgb, kind))
    print("icons written to", OUT)
