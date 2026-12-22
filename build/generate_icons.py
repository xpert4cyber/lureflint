"""Generate crisp multi-resolution Lureflint PNG favicons and favicon.ico using pure Python stdlib."""
import math
import os
import struct
import zlib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ICONS_DIR = os.path.join(ROOT, "assets", "icons")
os.makedirs(ICONS_DIR, exist_ok=True)


def clamp(v):
    return 0 if v < 0 else (255 if v > 255 else int(round(v)))


def blend(dst, src):
    """Alpha-composite src (r,g,b,a 0..1) over dst (r,g,b,a 0..1)."""
    sa = src[3]
    if sa <= 0.0:
        return dst
    da = dst[3]
    out_a = sa + da * (1.0 - sa)
    if out_a <= 0.0:
        return (0.0, 0.0, 0.0, 0.0)
    r = (src[0] * sa + dst[0] * da * (1.0 - sa)) / out_a
    g = (src[1] * sa + dst[1] * da * (1.0 - sa)) / out_a
    b = (src[2] * sa + dst[2] * da * (1.0 - sa)) / out_a
    return (r, g, b, out_a)


def point_in_tri(px, py, ax, ay, bx, by, cx, cy):
    d1 = (px - bx) * (ay - by) - (ax - bx) * (py - by)
    d2 = (px - cx) * (by - cy) - (bx - cx) * (py - cy)
    d3 = (px - ax) * (cy - ay) - (cx - ax) * (py - ay)
    has_neg = (d1 < 0) or (d2 < 0) or (d3 < 0)
    has_pos = (d1 > 0) or (d2 > 0) or (d3 > 0)
    return not (has_neg and has_pos)


def dist_seg(px, py, ax, ay, bx, by):
    vx, vy = bx - ax, by - ay
    wx, wy = px - ax, py - ay
    c1 = wx * vx + wy * vy
    if c1 <= 0:
        return math.hypot(px - ax, py - ay)
    c2 = vx * vx + vy * vy
    if c2 <= c1:
        return math.hypot(px - bx, py - by)
    t = c1 / c2
    return math.hypot(px - (ax + t * vx), py - (ay + t * vy))


def rounded_rect_sdf(x, y, cx, cy, hw, hh, r):
    dx = abs(x - cx) - (hw - r)
    dy = abs(y - cy) - (hh - r)
    return math.hypot(max(dx, 0.0), max(dy, 0.0)) + min(max(dx, dy), 0.0) - r


def sample_logo(u, v):
    """Sample Lureflint faceted prism logo in normalized [0, 64] coordinate space."""
    col = (0.0, 0.0, 0.0, 0.0)
    # Rounded square badge
    d = rounded_rect_sdf(u, v, 32.0, 32.0, 30.0, 30.0, 14.0)
    if d <= 0.0:
        t = (u + v) / 128.0
        bg = (13.0 * (1 - t) + 6.0 * t, 23.0 * (1 - t) + 10.0 * t, 42.0 * (1 - t) + 18.0 * t, 1.0)
        col = bg
        if d >= -2.2:
            col = blend(col, (34.0, 211.0, 238.0, 0.65))

    # Incoming lure beam (rose-amber)
    dl = dist_seg(u, v, 8.0, 36.0, 26.0, 32.0)
    if dl <= 2.1:
        t = max(0.0, min(1.0, (u - 8.0) / 18.0))
        col = blend(col, (244.0, 63.0 + 95.0 * t, 94.0 - 83.0 * t, 1.0))

    # Output IOC spectrum rays
    if dist_seg(u, v, 39.0, 27.0, 55.0, 19.0) <= 1.85:
        col = blend(col, (34.0, 211.0, 238.0, 1.0))
    if dist_seg(u, v, 40.0, 32.0, 56.0, 32.0) <= 1.85:
        col = blend(col, (16.0, 185.0, 129.0, 1.0))
    if dist_seg(u, v, 39.0, 37.0, 55.0, 45.0) <= 1.85:
        col = blend(col, (129.0, 140.0, 248.0, 1.0))

    # Crystal outer glow border triangles
    if point_in_tri(u, v, 32, 9, 32, 32, 16.5, 32):
        col = blend(col, (34, 211, 238, 0.35))
    if point_in_tri(u, v, 32, 9, 47.5, 32, 32, 32):
        col = blend(col, (34, 211, 238, 0.35))

    # Four faceted flint crystal faces
    if point_in_tri(u, v, 32, 10, 32, 32, 18, 32):
        col = blend(col, (34.0, 211.0, 238.0, 1.0))
    elif point_in_tri(u, v, 32, 10, 46, 32, 32, 32):
        col = blend(col, (99.0, 102.0, 241.0, 0.96))
    elif point_in_tri(u, v, 18, 32, 32, 32, 32, 54):
        col = blend(col, (8.0, 145.0, 178.0, 0.96))
    elif point_in_tri(u, v, 32, 32, 46, 32, 32, 54):
        col = blend(col, (30.0, 58.0, 95.0, 0.98))

    # Crisp central white spark diamond
    if point_in_tri(u, v, 32, 25.5, 37, 32, 27, 32) or point_in_tri(u, v, 27, 32, 37, 32, 32, 38.5):
        col = blend(col, (248.0, 250.0, 252.0, 1.0))

    return col


def render_png_bytes(size, ss=3):
    raw = bytearray()
    for y in range(size):
        raw.append(0)  # filter byte
        for x in range(size):
            ar = ag = ab = aa = 0.0
            for sy in range(ss):
                for sx in range(ss):
                    u = ((x + (sx + 0.5) / ss) / size) * 64.0
                    v = ((y + (sy + 0.5) / ss) / size) * 64.0
                    r, g, b, a = sample_logo(u, v)
                    ar += r * a
                    ag += g * a
                    ab += b * a
                    aa += a
            n = ss * ss
            aa_avg = aa / n
            if aa_avg > 0.001:
                r = clamp(ar / aa)
                g = clamp(ag / aa)
                b = clamp(ab / aa)
                a = clamp(aa_avg * 255.0)
            else:
                r = g = b = a = 0
            raw.extend((r, g, b, a))

    def chunk(tag, data):
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    idat = zlib.compress(bytes(raw), level=9)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")


def write_ico(path, png_blobs):
    # ICONDIR header
    header = struct.pack("<HHH", 0, 1, len(png_blobs))
    entries = bytearray()
    offset = 6 + 16 * len(png_blobs)
    for size, blob in png_blobs:
        w = 0 if size >= 256 else size
        entries.extend(struct.pack("<BBBBHHII", w, w, 0, 0, 1, 32, len(blob), offset))
        offset += len(blob)
    with open(path, "wb") as f:
        f.write(header + bytes(entries) + b"".join(b for _, b in png_blobs))


def main():
    sizes = [16, 32, 48, 180, 192, 512]
    blobs = {}
    for s in sizes:
        ss = 4 if s <= 48 else (2 if s <= 192 else 1)
        data = render_png_bytes(s, ss=ss)
        blobs[s] = data
        if s == 180:
            name = "apple-touch-icon.png"
        elif s in (192, 512):
            name = f"icon-{s}.png"
        else:
            name = f"favicon-{s}x{s}.png"
        with open(os.path.join(ICONS_DIR, name), "wb") as f:
            f.write(data)
    write_ico(os.path.join(ROOT, "favicon.ico"), [(16, blobs[16]), (32, blobs[32]), (48, blobs[48])])
    print("Generated icons:", sorted(os.listdir(ICONS_DIR)), "+ favicon.ico")


if __name__ == "__main__":
    main()
