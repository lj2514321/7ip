"""Generate real archive samples for empirical testing of zipp-7z and zipp-core."""
import os
import subprocess
import struct
import zipfile
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "tests-artifacts"
OUT.mkdir(exist_ok=True)
SRC = OUT / "src"
SRC.mkdir(exist_ok=True)

import shutil

def find_7z_exe() -> str:
    env_exe = os.environ.get("ZIPP_7Z_EXE")
    if env_exe and Path(env_exe).is_file():
        return env_exe
    for candidate in (
        r"C:\Program Files\NVIDIA Corporation\NVIDIA App\7z.exe",
        r"C:\Program Files\7-Zip\7z.exe",
    ):
        if Path(candidate).is_file():
            return candidate
    found = shutil.which("7z") or shutil.which("7z.exe")
    if found:
        return found
    raise FileNotFoundError("7z.exe not found (set ZIPP_7Z_EXE)")


SEVENZ = find_7z_exe()


def write_raw_zip(path: Path, entries: list[tuple[bytes, int, bytes, bytes]]) -> None:
    """Write a minimal valid ZIP (store method) with full control over flags, raw name bytes, and extra field."""
    local_parts = []
    cd_parts = []
    offset = 0
    for raw_name, flags, data, extra in entries:
        crc = zlib.crc32(data) & 0xFFFFFFFF
        size = len(data)
        lfh = struct.pack(
            "<IHHHHHIIIHH",
            0x04034B50, 20, flags, 0, 0, 0, crc, size, size, len(raw_name), len(extra)
        )
        local_parts.append(lfh + raw_name + extra + data)
        cdh = struct.pack(
            "<IHHHHHHIIIHHHHHII",
            0x02014B50, 20, 20, flags, 0, 0, 0, crc, size, size,
            len(raw_name), len(extra), 0, 0, 0, 0, offset
        )
        cd_parts.append(cdh + raw_name + extra)
        offset += len(lfh) + len(raw_name) + len(extra) + size

    cd_data = b"".join(cd_parts)
    eocd = struct.pack(
        "<IHHHHIIH",
        0x06054B50, 0, 0, len(entries), len(entries), len(cd_data), offset, 0
    )
    path.write_bytes(b"".join(local_parts) + cd_data + eocd)


def make_infozip_unicode_extra(raw_name: bytes, unicode_name: str) -> bytes:
    utf8 = unicode_name.encode("utf-8")
    crc = zlib.crc32(raw_name) & 0xFFFFFFFF
    payload = struct.pack("<BI", 1, crc) + utf8
    return struct.pack("<HH", 0x7075, len(payload)) + payload


def _both16(v: int) -> bytes:
    return struct.pack("<H", v) + struct.pack(">H", v)


def _both32(v: int) -> bytes:
    return struct.pack("<I", v) + struct.pack(">I", v)


def _iso_dir_record(lba: int, size: int, flags: int, ident: bytes) -> bytes:
    rec = bytearray()
    rec.append(0)  # placeholder for record length
    rec.append(0)  # extended attribute record length
    rec.extend(_both32(lba))
    rec.extend(_both32(size))
    rec.extend(bytes([126, 12, 31, 12, 0, 0, 0]))  # 2026-12-31 12:00:00 UTC
    rec.append(flags)
    rec.append(0)  # file unit size
    rec.append(0)  # interleave gap
    rec.extend(_both16(1))  # volume sequence number
    rec.append(len(ident))
    rec.extend(ident)
    if len(ident) % 2 == 0:
        rec.append(0)
    rec[0] = len(rec)
    return bytes(rec)


def write_minimal_iso9660(path: Path, file_name: bytes, payload: bytes) -> None:
    """Write a valid ECMA-119 / ISO 9660 disc image containing one file at the root."""
    sector = 2048
    root_lba = 18
    file_lba = 19
    file_sectors = max(1, (len(payload) + sector - 1) // sector)
    total_sectors = file_lba + file_sectors

    # Root directory sector (LBA 18)
    dot = _iso_dir_record(root_lba, sector, 0x02, b"\x00")
    dotdot = _iso_dir_record(root_lba, sector, 0x02, b"\x01")
    frec = _iso_dir_record(file_lba, len(payload), 0x00, file_name + b";1")
    root_dir = (dot + dotdot + frec).ljust(sector, b"\x00")

    # Primary Volume Descriptor (LBA 16)
    pvd = bytearray(sector)
    pvd[0] = 1
    pvd[1:6] = b"CD001"
    pvd[6] = 1
    pvd[8:40] = b"WIN32".ljust(32, b" ")
    pvd[40:72] = b"7IP_ISO_TEST".ljust(32, b" ")
    pvd[80:88] = _both32(total_sectors)
    pvd[120:124] = _both16(1)
    pvd[124:128] = _both16(1)
    pvd[128:132] = _both16(sector)
    pvd[156:190] = _iso_dir_record(root_lba, sector, 0x02, b"\x00")
    pvd[881] = 1

    # Volume Descriptor Set Terminator (LBA 17)
    vdst = bytearray(sector)
    vdst[0] = 0xFF
    vdst[1:6] = b"CD001"
    vdst[6] = 1

    data_sectors = payload.ljust(file_sectors * sector, b"\x00")
    image = bytes(16 * sector) + bytes(pvd) + bytes(vdst) + root_dir + data_sectors
    path.write_bytes(image)


def _rar5_vint(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def _rar5_block(header_type: int, flags: int, body: bytes) -> bytes:
    inner = _rar5_vint(header_type) + _rar5_vint(flags) + body
    size_bytes = _rar5_vint(len(inner))
    crc = zlib.crc32(size_bytes + inner) & 0xFFFFFFFF
    return struct.pack("<I", crc) + size_bytes + inner


def write_minimal_rar5(path: Path, file_name: str, payload: bytes) -> None:
    """Write a valid RAR 5.0 (store method) single-file archive."""
    sig = b"Rar!\x1a\x07\x01\x00"
    main_hdr = _rar5_block(1, 0, _rar5_vint(0))

    name_bytes = file_name.encode("utf-8")
    data_crc = zlib.crc32(payload) & 0xFFFFFFFF
    # Header flags: 0x0002 = data area present.
    # File flags:   0x0004 = CRC32 present.
    file_body = (
        _rar5_vint(len(payload))      # data size
        + _rar5_vint(0x04)            # file flags (CRC32 present)
        + _rar5_vint(len(payload))    # unpacked size
        + _rar5_vint(0x20)            # Windows archive attribute
        + struct.pack("<I", data_crc) # data CRC32
        + _rar5_vint(0)               # compression info: method=0 (store), v0
        + _rar5_vint(0)               # host OS: Windows
        + _rar5_vint(len(name_bytes)) # name length
        + name_bytes
    )
    file_hdr = _rar5_block(2, 0x02, file_body)
    end_hdr = _rar5_block(5, 0, _rar5_vint(0))
    path.write_bytes(sig + main_hdr + file_hdr + payload + end_hdr)


def main() -> None:
    # 1. Mixed GBK + UTF-8 + Info-ZIP 0x7075 ZIP
    gbk_name = "中文目录/测试文档.txt".encode("gb18030")
    utf8_name = "现代目录/说明.txt".encode("utf-8")
    legacy_ascii_fallback = b"unicode_extra/readme.txt"
    extra_7075 = make_infozip_unicode_extra(legacy_ascii_fallback, "扩展头目录/正确中文名.txt")

    mixed_zip = OUT / "mixed_gbk_utf8.zip"
    write_raw_zip(mixed_zip, [
        (gbk_name, 0, "你好，这是GBK旧ZIP内容！".encode("utf-8"), b""),
        (utf8_name, 1 << 11, "Hello UTF-8 ZIP entry!".encode("utf-8"), b""),
        (legacy_ascii_fallback, 0, "Info-ZIP 0x7075 verified!".encode("utf-8"), extra_7075),
    ])

    # 2. Pure GBK multi-root ZIP
    gbk_zip = OUT / "pure_gbk.zip"
    write_raw_zip(gbk_zip, [
        ("报表一.txt".encode("gbk"), 0, b"report 1", b""),
        ("报表二.txt".encode("gbk"), 0, b"report 2", b""),
    ])

    # 3. Single root folder (generic name `dist`) ZIP
    single_zip = OUT / "single_dist.zip"
    with zipfile.ZipFile(single_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("dist/index.html", "<h1>zipp</h1>")
        zf.writestr("dist/app.js", "console.log('ok')")

    # 4. Header-encrypted .7z created by real 7z.exe 26.01
    sample_dir = SRC / "secret_pkg"
    sample_dir.mkdir(parents=True, exist_ok=True)
    (sample_dir / "hello.txt").write_text("secret payload 12345", encoding="utf-8")
    (sample_dir / "nested").mkdir(exist_ok=True)
    (sample_dir / "nested" / "info.md").write_text("# Encrypted Header OK", encoding="utf-8")

    enc_7z = OUT / "header_encrypted.7z"
    if enc_7z.exists():
        enc_7z.unlink()
    subprocess.run(
        [SEVENZ, "a", "-t7z", "-pzipp-secret", "-mhe=on", str(enc_7z), str(sample_dir)],
        check=True,
    )

    # 5. Content-only encrypted .7z
    content_enc_7z = OUT / "content_encrypted.7z"
    if content_enc_7z.exists():
        content_enc_7z.unlink()
    subprocess.run(
        [SEVENZ, "a", "-t7z", "-pzipp-content", "-mhe=off", str(content_enc_7z), str(sample_dir)],
        check=True,
    )

    # 6. Zip Slip malicious path test sample
    slip_zip = OUT / "zip_slip.zip"
    write_raw_zip(slip_zip, [
        (b"../evil.txt", 1 << 11, b"should be blocked", b""),
    ])

    # 7. Real ISO 9660 image (magic `CD001` at 0x8001)
    write_minimal_iso9660(
        OUT / "sample.iso",
        b"HELLO.TXT",
        b"Hello from real ISO 9660 image!\n",
    )

    # 8. Real RAR 5.0 archive (store method)
    write_minimal_rar5(
        OUT / "sample_v5.rar",
        "readme_rar5.txt",
        b"Hello from real RAR5 archive!\n",
    )

    print("Generated samples:")
    for p in sorted(OUT.glob("*")):
        if p.is_file():
            print(f"  {p.name} | {p.stat().st_size} bytes")


if __name__ == "__main__":
    main()
