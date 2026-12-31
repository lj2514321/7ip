---
description: 7ip 仓库开发、7z.dll 26.01 集成与 Win11 打包安全护栏
---

# 7ip Workspace Rules

## 1. 构建与测试环境
- 执行 Cargo 命令前需将 `$env:USERPROFILE\.cargo\bin` 置于 `PATH` 首位。
- 拉取 crates.io 新依赖若被本地代理（`127.0.0.1:7890`）阻断，先设 `$env:NO_PROXY='*'` 并移除 `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`。
- 集成测试需设置 `$env:ZIPP_7Z_DLL = "C:\Program Files\NVIDIA Corporation\NVIDIA App\7z.dll"`。
- 本机无 Windows Kits（无 `rc.exe`/`makeappx.exe`），PE 图标由 `crates/zipp-app/build.rs` 调用 `C:\mingw64\bin\windres.exe` 输出 COFF `.o` 供 MSVC 链接。

## 2. `7z.dll 26.01` 实测不变量
- 勿改动已实测的 `com.rs` 常量：`KPID_ENCRYPTED = 15`（`VT_BOOL`）、`HANDLER_PROP_UPDATE = 4`。
- 内容加密 `.7z` 输错密码可能返回 `OP_RES_DATA_ERROR (2)` 或 `OP_RES_CRC_ERROR (3)` 而非 `9`，必须保留 `op_res_is_wrong_password(code, password_requested)` 判定。
- 从脚本或测试调用 `7z.exe l -slt` 读取中文文件名时必须传 `-sccUTF-8`。
- `7z.dll` COM 对象严格线程亲和，必须固定在创建它的单一工作线程中使用与释放。

## 3. 双二进制、UI 与系统集成约束
- 保持 `7ip-app`（`WINDOWS_GUI`）与 `7ip-cli`（`CONSOLE`）双入口分离，避免 PowerShell 管道触发 `os error 232`（内部 Cargo crate 名仍保持 `zipp-*`）。
- `packaging/win11-context-menu/AppxManifest.xml` 中 `Application Id` 必须字母开头（`SevenIp`），`desktop5:Verb Id` 必须满足正则 `([A-Za-z0-9]*)`（禁用 `.`，保持 `SevenIpRoot`），`<com:Extension>` 必须位于 `<desktop4:Extension>` 之前；`zipp-shell-ext/exports.def` 保留 `PRIVATE` 以消除 `LNK4104`。
- **系统安全**：未经用户明确要求，不要结束 `explorer.exe` 或卸载本机已注册的 Sparse Package（`zipp.win11.contextmenu` / `7ip.win11.contextmenu`）；仅修改文档或注释时不要重跑 `--release` 覆盖 `dist/`。
