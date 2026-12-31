# Third-Party Notices & License Compliance

## zipp
- License: GPL-3.0-or-later

## 7-Zip (`7z.dll` / `7z.so`)
- `zipp` dynamically loads the unmodified official `7z.dll` (or `7z.so`) at runtime from `<exe_dir>/lib/7z.dll` (no static linking or modification).
- 7-Zip is licensed under the **GNU LGPL v2.1+** (with **unRAR restriction** for the RAR decompression code: you may not use the unRAR source code to reverse-engineer the RAR compression algorithm).
- Users may replace `lib/7z.dll` with any compatible official 7-Zip build.
- Official source & full license: https://www.7-zip.org/

## Slint
- Used under its open-source license (**GPL-3.0-only** / compatible with GPL-3.0-or-later distribution of `zipp`).
- https://slint.dev/

## Other Key Dependencies
- `encoding_rs` (Apache-2.0 / MIT)
- `chardetng` (Apache-2.0 / MIT)
- `crc32fast` (MIT / Apache-2.0)
- `libloading` (ISC)
- `windows-sys` (MIT / Apache-2.0)
- `rfd` (MIT)
- `chrono` (MIT / Apache-2.0)
- `image` (MIT / Apache-2.0)
- `thiserror` / `anyhow` (MIT / Apache-2.0)
