# 7ip

> 仓库：https://github.com/lj2514321/7ip（因 Rust 库 crate 名不能以数字开头，内部工作区 crate 仍保留 `zipp-*` 命名，产品名称、二进制产物与系统集成均统一为 `7ip`。）

基于 `7z.dll` 的现代轻量开源解/压缩工具（**Rust + Slint**，Windows 优先，架构保留跨平台分层）。

## 特性亮点
- **秒开无黑框**：Release 采用 Slint `renderer-software` + `WINDOWS_GUI` 子系统（热启动 ~190 ms、常驻内存 ~27 MB）。
- **UI v2 无边框双主题**：DWM 原生圆角无分层一体化窗口、浅色 + Win11 中性炭灰深色主题（跟随系统或手动切换）、幽灵工具栏、23 个统一 SVG 图标、可拖拽预览分栏（220–520 px）、表头排序、摘要卡片、完整键盘快捷键与状态栏编码快捷切换。
- **双入口架构**：`7ip-app.exe`（桌面 GUI）+ `7ip-cli.exe`（标准控制台 CLI，兼容 PowerShell 管道与脚本）。
- **直连 `7z.dll` 26.01**：支持 60 种格式浏览、解压、测试、内存流预览与真实取消；覆盖 26 个精选归档/镜像扩展名（含 `rar`/`r00`/`001`/`iso`/`udf`/`img`/`wim`/`esd`/`cab`/`dmg`/`vhd`/`vhdx` 等）；64 KiB 魔数嗅探与多候选回退（UDF 优先于 ISO、`Rar`/`Rar5` 与错扩展名自动识别）；支持 `IArchiveOpenVolumeCallback` 分卷与 `.001` 拼合流打开及缺卷报错；`.tar.gz`/`.tar.xz`/`.tar.bz2`/`.tar.zst` 自动透明穿透；写入支持 7 种格式（ZIP / 7z / TAR / TAR.GZ / TAR.XZ / TAR.BZ2 / WIM）与 6 套内置预设/过滤规则。
- **中文/日韩旧 ZIP 自动识别**：纯 Rust 中央目录预扫描（支持 Zip64、Info-ZIP `0x7075` 优先、`chardetng`/`encoding_rs` 探测混合编码），支持手动切换编码重开。
- **智能解压与安全防护**：防套娃 + 通用目录名提示 + 分卷去重 + Zip Slip 路径穿越拦截 + 高危扩展名/双扩展名/`U+202E` 伪装名二次确认。
- **系统集成**：Windows Credential Manager 持久化密码本 + 管理弹窗、经典 HKCU 右键菜单、Win11 一级右键菜单 COM DLL（`zipp_shell_ext.dll` + Sparse Package）、`WM_DROPFILES` 拖入打开/压缩、OLE 延迟解压 `CF_HDROP` 拖出到桌面/资源管理器、回收站安全删除。

## 下载与安装
前往 [Releases](https://github.com/lj2514321/7ip/releases) 获取 Windows x64 发布包：
- **安装版**：`7ip-<tag>-windows-x64-setup.exe`（默认当前用户免管理员安装，可选桌面快捷方式、经典 HKCU 右键菜单与 `OpenWithProgids` 非侵入关联，卸载自动清理）
- **便携版**：`7ip-<tag>-windows-x64.zip`（解压即用，内置 `lib/7z.dll`）

## 目录结构
- `crates/zipp-core/`：核心模型、智能解压、安全校验、ZIP 编码预扫描、预设与过滤、密码状态机
- `crates/zipp-7z/`：最小化 `#[repr(C)]` `7z.dll` COM 绑定（读写双向 + 分卷流）
- `crates/zipp-keyring/`：密码本抽象与 Windows Credential Manager 实现
- `crates/zipp-os/`：HKCU 右键菜单/文件关联、回收站、OLE 延迟 `DoDragDrop` 拖出
- `crates/zipp-shell-ext/`：Win11 原生一级右键 `IExplorerCommand` COM DLL（145 KB）
- `crates/zipp-app/`：Slint GUI（`7ip-app`）与控制台 CLI（`7ip-cli`）
- `ui/`：Slint 界面定义（`theme.slint`、`dialogs.slint`、`main.slint`）与 23 个 SVG 图标
- `docs/`：[design.md](docs/design.md)、[contracts.md](docs/contracts.md)、[THIRD_PARTY_NOTICES.md](docs/THIRD_PARTY_NOTICES.md)

## 双二进制用法

### `7ip-app.exe`（桌面 GUI）
| 命令 | 说明 |
| :--- | :--- |
| `7ip-app.exe` | 打开欢迎页 |
| `7ip-app.exe <archive>` / `--gui <archive>` | 打开指定压缩包浏览 |
| `7ip-app.exe --compress <inputs...>` | 打开压缩对话框并预填输入文件/目录 |
| `7ip-app.exe --theme light\|dark\|system ...` | 临时覆盖外观主题 |

### `7ip-cli.exe`（控制台 CLI）
| 命令 | 说明 |
| :--- | :--- |
| `7ip-cli.exe formats` | 列出 `7z.dll` 支持的格式与写入能力 |
| `7ip-cli.exe list <archive> [--password <pw>] [--encoding <label>]` | 列出条目及编码探测结果 |
| `7ip-cli.exe extract <archive> <dest> [--smart] [--password <pw>] [--encoding <label>]` | 解压到指定目录（`--smart` 开启防套娃） |
| `7ip-cli.exe smart-extract <archive>` | 智能解压到同级目录（冲突自动重命名并打开目录） |
| `7ip-cli.exe mem <archive> <entry_id> [--max-bytes <n>] [--password <pw>]` | 单条目解压至内存（默认上限 1 MiB） |
| `7ip-cli.exe create <output> <inputs...> [options]` | 创建 ZIP/7z/TAR（支持 `--level`、`--password`、`--encrypt-headers`、`--zip-enc`、`--volume-bytes`、`--exclude-junk`、`--exclude-dev`、`--exclude`） |
| `7ip-cli.exe register-menu \| unregister-menu` | 注册/卸载 HKCU 经典右键菜单（免管理员） |
| `7ip-cli.exe register-assoc \| unregister-assoc` | 注册/卸载 HKCU `OpenWithProgids` 非侵入关联 |

## 常用构建与测试命令
```powershell
# 运行全套单元测试与实机集成测试
cargo test --workspace

# 一键构建 Release 并打包绿色便携版到 dist/
powershell -ExecutionPolicy Bypass -File .\scripts\build_dist.ps1

# Win11 原生一级右键菜单注册 / 卸载
powershell -ExecutionPolicy Bypass -File .\scripts\register_win11_menu.ps1
powershell -ExecutionPolicy Bypass -File .\scripts\unregister_win11_menu.ps1
```

## Win11 一级右键菜单排查说明
1. **需要开发者模式**：松散包注册（`Add-AppxPackage -Register`）要求系统已开启 Developer Mode（`AllowDevelopmentWithoutDevLicense = 1`），无签名包在非开发者模式环境下会被拦截，生产分发需签名 `.msix`。
2. **清单 `Verb Id` 限制**：`desktop5:Verb Id` 不允许含 `.`（已统一为 `SevenIpRoot`），`Application Id` 须以字母开头（`SevenIp`），修改清单后需先卸载再重新注册。
3. **注册后暂未显示**：可注销重登或重启资源管理器（`Stop-Process -Name explorer -Force`）以刷新 Explorer 缓存；如 `zipp_shell_ext.dll` 被 `dllhost.exe` 占用导致覆盖失败，先卸载菜单或结束对应 `dllhost.exe` 再打包。

## 许可
项目本体采用 **GPL-3.0-or-later**，动态加载官方原版 `7z.dll`（LGPL v2.1+，含 unRAR 限制声明），详见 [docs/THIRD_PARTY_NOTICES.md](docs/THIRD_PARTY_NOTICES.md)。
