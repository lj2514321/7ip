# 7ip 设计规格文档

> 版本：v1.0（实现对齐版）  
> 定位：基于官方 `7z.dll` / `7z.so` 的现代轻量开源解/压缩工具（Windows 优先，保留跨平台架构边界）。  
> 接口契约与实测 ABI 常量详见 [contracts.md](contracts.md)。  
> 注：因 Rust 库 crate 名不能以数字开头，内部工作区 crate 保持 `zipp-*`，对外产品名、二进制 (`7ip-app.exe` / `7ip-cli.exe`)、配置目录与系统注册均统一为 `7ip`。

---

## 1. 产品定位与实现范围

### 核心目标
- **秒开、轻量、无广告**：Release 采用 Slint `renderer-software` + `WINDOWS_GUI` 子系统，实测热启动 ~190 ms、常驻内存 ~27 MB；右键操作直接走 CLI/参数不强制拉起多余界面。
- **差异化高频体验**：
  1. 智能解压（防套娃 + 多选分卷去重 + 通用目录名提示 + Zip Slip 防护）
  2. 中文 / 日韩旧 ZIP 编码自动识别（兼容混合编码包，状态栏一键切换编码重开）
  3. 加密包记忆与常用密码本（Windows Credential Manager 存储，区分包头加密与内容加密自动试密）
- **现代交互**：无边框一体化双主题（浅色 + Win11 中性炭灰深色）、精简幽灵工具栏、23 个统一 SVG 图标、精简压缩预设视图 + 可折叠高级选项、内存流预览与高危文件安全拦截。

### 当前状态与延后项
- **已完成（v0.2.0）**：
  - 6-crate workspace：`zipp-core`、`zipp-7z`、`zipp-keyring`、`zipp-os`、`zipp-shell-ext`、`zipp-app`（双二进制 `7ip-app.exe` + `7ip-cli.exe`）。
  - 浏览、解压、测试、内存流预览（文本 ≤ 2 MiB / 图片 ≤ 20 MiB）、64 KiB 魔数嗅探与多候选回退（UDF 优先于 ISO、`Rar`/`Rar5`、错扩展名）、`IArchiveOpenVolumeCallback` 分卷与 `.001` 拼合流、复合 `.tar.*` 透明穿透、26 个精选归档/镜像扩展名入口。
  - 创建压缩包：7 种写入格式（ZIP / 7z / TAR / TAR.GZ / TAR.XZ / TAR.BZ2 / WIM）、6 套内置预设、加密、分卷、过滤规则与自定义预设。
  - 系统集成：HKCU 经典右键菜单与 `OpenWithProgids`、Win11 一级右键菜单 COM DLL（`IExplorerCommand` + Sparse Package）、`WM_DROPFILES` 拖入、OLE 延迟解压 `CF_HDROP` `DoDragDrop` 拖出、回收站删除、PE 图标嵌入。
- **延后到后续阶段**：
  - 正式代码签名 MSIX Sparse Package 分发（当前为 Developer Mode 松散注册）。
  - 虚拟流拖出（`IStream` / `CFSTR_FILEDESCRIPTORW`，目前为延迟落盘 `CF_HDROP`）。
  - macOS / Linux GUI 与 `7z.so` 实机打包验证（trait 边界已预留）。

---

## 2. 技术栈与开源合规

| 层面 | 选型 | 备注 |
| :--- | :--- | :--- |
| 语言 | Rust (2021 edition) | `unsafe` 严格隔离在 `zipp-7z`、`zipp-os`、`zipp-shell-ext` 与 `zipp-app` 的 Win32 适配模块 |
| UI | Slint 1.19 | `renderer-software` + `backend-winit` + `compat-1-18` + `raw-window-handle-06` |
| 压缩内核 | 官方原版 `7z.dll` 26.01 (x64) | 动态加载，最小化 `#[repr(C)]` COM vtable 读写双向绑定 |
| 编码探测 | `chardetng` + `encoding_rs` + `crc32fast` | 搭配纯 Rust ZIP 中央目录预扫描（支持 Zip64 与 `0x7075`） |
| 凭证库 | Windows Credential Manager | `PasswordStore` trait 抽象预留 Keychain / Secret Service |
| 打包构建 | `cargo` + `windres.exe` + `build_dist.ps1` | 输出绿色便携包 `dist/`，含 `lib/7z.dll` 与 `zipp_shell_ext.dll` |
| 许可证 | GPL-3.0-or-later | 动态加载未修改官方 `7z.dll`（LGPL v2.1+，含 unRAR 限制声明） |

---

## 3. Cargo Workspace 分层

```text
zipp/
├── Cargo.toml
├── assets/                   # 应用图标 (zipp.png / zipp.ico 6 尺寸)
├── docs/
│   ├── design.md             # 设计规格（本文）
│   ├── contracts.md          # 接口契约、ABI 常量与文件格式
│   └── THIRD_PARTY_NOTICES.md
├── packaging/
│   └── win11-context-menu/   # AppxManifest.xml 与菜单资源 PNG
├── scripts/                  # build_dist / register_win11_menu / unregister_win11_menu / gen_*
├── ui/                       # theme.slint / dialogs.slint / main.slint / icons/*.svg (23 个)
└── crates/
    ├── zipp-core/            # 纯领域逻辑：模型、trait、安全、智能解压、ZIP 预扫描、预设与过滤、密码状态机
    ├── zipp-7z/              # 7z.dll 动态加载与最小化 COM vtable（IInArchive / IOutArchive / 分卷流）
    ├── zipp-keyring/         # PasswordStore trait 与 Windows Credential Manager 实现
    ├── zipp-os/              # ShellIntegration、HKCU 菜单/关联、回收站、延迟 CF_HDROP DoDragDrop
    ├── zipp-shell-ext/       # Win11 原生一级右键 IExplorerCommand COM DLL（145 KB）
    └── zipp-app/             # 双二进制：zipp-app (WINDOWS_GUI) + zipp-cli (CONSOLE)
```

### 依赖与线程规则
- `zipp-core` 不依赖 Slint、Windows API 或 `7z.dll`。
- `zipp-7z` 的所有 COM 对象固定在创建它的单一工作线程内使用与释放，GUI 通过 `mpsc` 通道收发 `WorkerCmd` / `WorkerEvent`。
- `zipp-shell-ext` 仅依赖 Windows 系统库（`ole32`/`kernel32`），零第三方 crate 依赖。

---

## 4. 关键设计与实机验证结论

### 4.1 `7z.dll 26.01` 动态加载与实测 Quirks
- 绝对路径优先：`ZIPP_7Z_DLL`（仅绝对路径）→ `<exe_dir>/lib/7z.dll` → `<exe_dir>/7z.dll` → 系统 7-Zip 安装目录。
- 实测 `GetPropertyInfo` 与 `tar` `UpdateItems` 追踪确认 `kpidEncrypted = 15`（`VT_BOOL`）、`KPID_IS_ANTI = 21`（`25` 实为 `kpidUser`）、`NHandlerPropID::kUpdate = 4`。
- 实测内容加密 `.7z` 输错密码时返回 `op_res = 2 (kDataError)` 而非 `9 (kWrongPassword)`，因此结合 `password_requested` 判定错误密码。
- 进度节流 `60 ms`；取消操作返回 `E_ABORT`，并在压缩取消后自动删除半成品输出文件。

### 4.2 旧 ZIP 编码自动探测
- 纯 Rust 预扫描支持 Zip64 EOCD（上限 `256 MiB` 中央目录）与 Info-ZIP `0x7075`（CRC32 校验通过优先）。
- 仅对未设 `bit 11` 且非纯 ASCII、无有效 `0x7075` 的条目执行 `chardetng` 采样探测（低置信度 UTF-8 自动回退 `GB18030`）。
- 兼容同一 ZIP 内混合编码；失败时平滑降级到 `7z.dll` 原始名称。

### 4.3 智能解压、冲突处理与安全防护
- **Zip Slip 防护**：建流前经 `sanitize_archive_path` 拦截 `..`、绝对路径、盘符/UNC 及控制字符。
- **防套娃**：顶层 `<= 1` 项直接解出（命中通用目录名如 `dist`/`src`/`build` 时仅提示不改名）；顶层 `>= 2` 项包裹同名文件夹。
- **分卷去重**：识别 `.001`、`.z01`、`.partN.rar` 仅保留首卷。
- **高危拦截**：双击 `.exe`/`.bat`/`.ps1`/`.lnk`/双扩展名/`U+202E` 等伪装文件强制二次确认。
- **失败清理**：`take_last_created_paths()` 仅记录本次新建路径，取消/失败后提示用户清理半成品。

### 4.4 UI v2 无边框双主题设计
- `no-frame: true` 自定义标题栏配合 DWM `DWMWCP_ROUND` 原生圆角与阴影，统一 `Theme.bg` 消除窗体与内容分层。
- 浅色主题 + Win11 中性炭灰深色主题（`#1C1D21` / `#23252B` / `#31343C`），支持跟随系统（`AppsUseLightTheme`）与手动切换，并同步 `Palette.color-scheme`。
- 标题栏拖动区限制在左侧弹性布局内，移动超过 3px 后调用异步 `PostMessageW(WM_NCLBUTTONDOWN, HTCAPTION, 0)`；最小化/最大化/还原直接走 Win32 `ShowWindow`，确保右侧窗口按钮与工具栏幽灵按钮点击完全灵敏。
- 偏好（主题、预览栏开关与宽度、窗口尺寸、解压后动作、上次目录）持久化在 `%APPDATA%\7ip\settings.tsv`；自定义压缩预设持久化在 `presets.tsv`。

### 4.5 Windows 11 原生一级右键菜单
- `zipp_shell_ext.dll` 通过 `exports.def` 以 `PRIVATE` 导出 `DllGetClassObject` / `DllCanUnloadNow`，注册独立 CLSID `{8E5B2D41-7C3A-4F92-9A6E-1B0D5C8A2E47}`。
- `AppxManifest.xml` 对齐 Win11 Sparse Package 规范：`Identity Name="7ip.win11.contextmenu"`、`Application Id="SevenIp"`、`Verb Id="SevenIpRoot"`（满足 schema 正则，无点号且 `Application Id` 字母开头）、`AppListEntry="none"`、`unvirtualizedResources`、`<com:Extension>` 置于 `<desktop4:Extension>` 之前。

### 4.6 预览与拖放
- 内存流预览（文本 ≤ `2 MiB`，图片 ≤ `20 MiB`）；嵌套压缩包允许临时解压并在新 `zipp-app` 窗口打开。
- 拖入：`SetWindowSubclass` 拦截 `WM_DROPFILES`（压缩包打开浏览，普通文件/目录唤起压缩对话框）。
- 拖出：OLE `DoDragDrop` + 延迟 `CF_HDROP`，仅在目标窗口调用 `GetData` 时才触发解压，窗口内拖动或 Esc 取消零写入。
