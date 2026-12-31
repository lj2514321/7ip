"""Generate clean vector-styled anti-aliased zipp icons (PNG + multi-size ICO) with pure Python."""
import math
import struct
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def render_icon_rgba(size: int, supersample: int = 2) -> bytes:
    ss = supersample
    w = size * ss
    out = bytearray(size * size * 4)

    def sample(px: float, py: float) -> tuple[float, float, float, float]:
        # Normalized coordinates in [0, 1]
        u = px / w
        v = py / w
        # Rounded square SDF (padding 0.06, radius 0.22)
        cx, cy = abs(u - 0.5), abs(v - 0.5)
        half = 0.44
        rad = 0.21
        qx = max(cx - (half - rad), 0.0)
        qy = max(cy - (half - rad), 0.0)
        dist = math.hypot(qx, qy) - rad
        if dist > 0.008:
            return (0.0, 0.0, 0.0, 0.0)
        alpha = max(0.0, min(1.0, 0.5 - dist / 0.012))

        # Modern blue gradient (#3B82F6 -> #1D4ED8)
        t = max(0.0, min(1.0, 0.2 * u + 0.8 * v))
        r = 59.0 * (1.0 - t) + 29.0 * t
        g = 130.0 * (1.0 - t) + 78.0 * t
        b = 246.0 * (1.0 - t) + 216.0 * t

        # Subtle top highlight sheen
        if v < 0.35:
            sheen = (0.35 - v) * 0.22
            r += (255.0 - r) * sheen
            g += (255.0 - g) * sheen
            b += (255.0 - b) * sheen

        # Zipper central track + alternating teeth (white)
        in_white = False
        # Vertical spine (subtle light stripe)
        if 0.468 <= u <= 0.532 and 0.14 <= v <= 0.54:
            in_white = False
            r = r * 0.45 + 255.0 * 0.55
            g = g * 0.45 + 255.0 * 0.55
            b = b * 0.45 + 255.0 * 0.55

        # Alternating teeth down the zipper
        for i in range(6):
            ty0 = 0.16 + i * 0.068
            ty1 = ty0 + 0.040
            if ty0 <= v <= ty1:
                if i % 2 == 0 and 0.37 <= u <= 0.50:
                    in_white = True
                elif i % 2 == 1 and 0.50 <= u <= 0.63:
                    in_white = True

        # Zipper pull tab (rounded capsule below teeth)
        if 0.415 <= u <= 0.585 and 0.54 <= v <= 0.83:
            # Outer rounded pill
            pcx = abs(u - 0.5)
            pcy = abs(v - 0.685)
            pqx = max(pcx - 0.025, 0.0)
            pqy = max(pcy - 0.085, 0.0)
            pd = math.hypot(pqx, pqy) - 0.06
            if pd <= 0.0:
                # Inner cutout hole
                hcx = abs(u - 0.5)
                hcy = abs(v - 0.725)
                hqx = max(hcx - 0.008, 0.0)
                hqy = max(hcy - 0.032, 0.0)
                hd = math.hypot(hqx, hqy) - 0.028
                if hd > 0.0:
                    in_white = True

        if in_white:
            r, g, b = 255.0, 255.0, 255.0

        return (r, g, b, alpha)

    inv = 1.0 / (ss * ss)
    for y in range(size):
        for x in range(size):
            sr = sg = sb = sa = 0.0
            for sy in range(ss):
                for sx in range(ss):
                    r, g, b, a = sample(x * ss + sx + 0.5, y * ss + sy + 0.5)
                    sr += r * a
                    sg += g * a
                    sb += b * a
                    sa += a
            sa *= inv
            idx = (y * size + x) * 4
            if sa > 0.0:
                out[idx] = int(round(max(0.0, min(255.0, sr * inv / sa))))
                out[idx + 1] = int(round(max(0.0, min(255.0, sg * inv / sa))))
                out[idx + 2] = int(round(max(0.0, min(255.0, sb * inv / sa))))
                out[idx + 3] = int(round(max(0.0, min(255.0, sa * 255.0))))
    return bytes(out)


def encode_png(size: int, rgba: bytes) -> bytes:
    stride = size * 4
    raw = bytearray()
    for y in range(size):
        raw.append(0)
        raw.extend(rgba[y * stride : (y + 1) * stride])

    def chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(bytes(raw), 9)) + chunk(b"IEND", b"")


def write_ico(path: Path, png_by_size: list[tuple[int, bytes]]) -> None:
    count = len(png_by_size)
    header = struct.pack("<HHH", 0, 1, count)
    entries = bytearray()
    offset = 6 + 16 * count
    blobs = bytearray()
    for sz, png in png_by_size:
        dim = 0 if sz >= 256 else sz
        entries.extend(struct.pack("<BBBBHHII", dim, dim, 0, 0, 1, 32, len(png), offset))
        blobs.extend(png)
        offset += len(png)
    path.write_bytes(header + bytes(entries) + bytes(blobs))


def main() -> None:
    assets = ROOT / "assets"
    assets.mkdir(exist_ok=True)
    appx_assets = ROOT / "packaging" / "win11-context-menu" / "Assets"
    appx_assets.mkdir(parents=True, exist_ok=True)

    ico_sizes = [16, 32, 48, 64, 128, 256]
    png_entries = []
    for sz in ico_sizes:
        ss = 3 if sz <= 64 else 2
        png = encode_png(sz, render_icon_rgba(sz, ss))
        png_entries.append((sz, png))
        if sz == 256:
            (assets / "zipp.png").write_bytes(png)

    write_ico(assets / "zipp.ico", png_entries)

    for name, sz in [("StoreLogo.png", 50), ("Square44x44Logo.png", 44), ("Square150x150Logo.png", 150)]:
        png = encode_png(sz, render_icon_rgba(sz, 2))
        (appx_assets / name).write_bytes(png)

    print("Generated icons:")
    for p in [assets / "zipp.png", assets / "zipp.ico", *sorted(appx_assets.glob("*.png"))]:
        print(f"  {p.relative_to(ROOT)} | {p.stat().st_size} bytes")


if __name__ == "__main__":
    main()
