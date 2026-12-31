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

    print("Generated samples:")
    for p in sorted(OUT.glob("*")):
        if p.is_file():
            print(f"  {p.name} | {p.stat().st_size} bytes")


if __name__ == "__main__":
    main()
