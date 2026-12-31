# 7ip 接口契约与协议规范

> 适用版本：v0.1.0（实现基线：`rustc 1.101.0` / `7z.dll 26.01 x64` / `slint 1.19`）  
> 本文档仅描述当前代码库中**已实现并经验证**的真实契约、常量、线程不变量与文件格式。

---

## 1. `zipp-core` 核心 Trait 与纯函数契约

### 1.1 `ArchiveEngine` 与 `ArchiveHandle`（`crates/zipp-core/src/engine.rs`）

| 接口 | 前置条件 / 入参 | 后置条件 / 返回 | 错误与不变量 |
| :--- | :--- | :--- | :--- |
| `ArchiveEngine::supported_formats(&self)` | 引擎已完成加载 | 返回 `&[ArchiveFormatInfo]`（名称、小写无点扩展名、`can_update`） | 只读借用，顺序稳定 |
| `ArchiveEngine::open(&self, path, encoding_override, on_password)` | `path` 可读；`encoding_override` 可为 `encoding_rs` 标签（如 `"gb18030"`） | 返回 `Box<dyn ArchiveHandle>`；对于 `.zip` 自动附带中央目录编码覆盖映射 | 若包头加密且 `on_password` 返回 `None` 返回 `PasswordRequired { OpenHeader }`；返回非 `S_OK` / `S_FALSE` 且请求过密码返回 `WrongPassword { OpenHeader }` |
| `ArchiveHandle::info(&self)` | 句柄有效 | 返回 `&ArchiveInfo`（含 `detected_encoding`、`header_encrypted`、`has_encrypted_entries`） | 打开后元数据不可变 |
| `ArchiveHandle::entries(&self)` | 句柄有效 | 返回 `&[ArchiveEntry]`（0-based `EntryId`） | 路径统一使用 `/` 分隔；原始引擎名保存在 `engine_path` |
| `ArchiveHandle::extract(&mut self, options, on_progress, on_conflict, on_password)` | `options.destination` 为目标根路径；`options.test_only == true` 时禁止落盘 | 返回 `ExtractReport`（统计文件/目录/跳过/重命名/写入字节与 `created_paths`） | ① 每条输出路径在建流前必须经过 `sanitize_archive_path`；② `on_progress` 返回 `false` 时立即中止并返回 `EngineError::Cancelled`；③ `indices` 会排序去重；`None` 映射为 `u32::MAX`（全量）；④ 取消/失败后仍可通过 `take_last_created_paths()` 获取本次新建路径用于清理 |
| `ArchiveHandle::extract_entry_to_memory(&mut self, entry_id, max_bytes, password)` | `entry_id` 为有效条目索引 | 将单条目解压至内存并返回 `Vec<u8>`，写入严格受 `max_bytes` 上限约束 | 不触碰磁盘；密码错误按 `op_res_is_wrong_password` 判定 |
| `ArchiveHandle::take_last_created_paths(&mut self)` | 调用 `extract` 后 | 取出并清空最近一次 `extract` 创建的路径列表 | 仅包含本次新建项，不含目标目录原有文件 |

> **错误语义**：`EngineError` 区分 `LibraryNotFound`、`LibraryLoadFailed`、`UnsupportedFormat`、`OpenFailed`、`PasswordRequired { stage }`、`WrongPassword { stage }`、`Cancelled`、`UnsafePath`、`ExtractFailed { code, detail }`、`CompressFailed`、`Io`、`ComError { hr, detail }`。

### 1.2 `ConflictResolver` 与 `auto_rename_path`（`crates/zipp-core/src/conflict.rs`）
- `ConflictAction`：`Prompt | Overwrite | OverwriteIfOlder | Skip | AutoRename`。
- `ConflictResolver::resolve(&mut self, info: &ConflictInfo) -> ConflictDecision` 在 `GetStream` 创建输出流前触发，返回动作及 `apply_to_all`。
- `auto_rename_path(path)`：若目标不存在则原样返回；否则依次探测 `stem (2).ext` .. `stem (10000).ext`，兜底 `stem (copy).ext`。

### 1.3 `PasswordStateMachine` 与 `PasswordPrompt`（`crates/zipp-core/src/password.rs`）
- 构造时去重并丢弃空密码；自动候选尝试上限为 `candidates.len().min(32)`。
- 手动输入上限 `max_manual_attempts = 5`；超出后 `next_auto()` 返回 `PasswordAttempt::Exhausted`，防止死循环。
- 阶段枚举：`PasswordStage::OpenHeader` / `PasswordStage::ExtractContent`。

### 1.4 路径安全与高危检测（`crates/zipp-core/src/safety.rs`）
- `sanitize_archive_path(raw: &str) -> Result<PathBuf, SafetyError>`：
  - 拒绝空字符串（`Empty`）、`\0` 及 `< 0x20` 控制字符（`ControlChar`）；
  - 拒绝 `/`、`\` 开头绝对路径（`Absolute`）；
  - 拒绝 Windows 盘符 `C:` 及 `Component::Prefix` / `RootDir`（`DriveOrUnc`）；
  - 将 `\` 规范化为 `/`，跳过 `.` 与空段，遇到 `..` 返回 `ParentTraversal`。
- `is_dangerous_entry(path: &str) -> Vec<DangerReason>`：
  - 检测双向控制字符 `U+202E`、`U+202D`、`U+2066`、`U+2067`（`BidiOverrideControl`）；
  - 去除文件名尾部空格/点号后检查 19 类危险外扩展名（`exe/bat/cmd/ps1/msi/lnk/scr/vbs/vbe/js/jse/wsf/wsh/hta/com/pif/reg/dll/jar`）；
  - 若存在前一级诱饵扩展名（`pdf/doc/docx/xls/xlsx/ppt/pptx/txt/jpg/jpeg/png/gif/mp4/mp3/zip/rar/7z`），追加 `DoubleExtension { inner, outer }`。

### 1.5 智能解压与分卷去重（`crates/zipp-core/src/smart_extract.rs`）
- `archive_stem(path)`：优先剥离 `.tar.gz/.tar.xz/.tar.bz2/.tar.zst/.7z.001/.zip.001` 与 `.partN.*`，否则取 `file_stem()`，兜底 `"extracted"`。
- `plan_smart_extract(archive_path, destination, entries) -> SmartExtractPlan`：
  - 顶层有效项数量 `<= 1` → `SmartExtractTarget::Direct`（`target_dir = destination`）；若唯一顶层项是目录且命中通用名集合 `{dist, src, build, out, output, files, release, debug, app, data}`（忽略大小写），写入 `generic_single_folder_hint`（不自动改名）。
  - 顶层有效项数量 `>= 2` → `SmartExtractTarget::WrapInFolder(stem)`（`target_dir = destination.join(stem)`）。
- `deduplicate_volumes(paths)`：识别 `.001/.002...`、`.z01/.z02...`（主卷 `.zip`）、`.partN.rar`（主卷 `.part1.rar` 或零填充 `.part01.rar`），按 `(parent_dir_lower, group_key)` 去重；若主卷存在于磁盘则替换为首卷路径。

### 1.6 ZIP 中央目录预扫描（`crates/zipp-core/src/zip_scan.rs`）
- 仅在尾部 `min(file_len, 65535 + 22)` 字节中从后向前定位 `EOCD (0x06054b50)` 并校验注释长度精确匹配文件尾。
- 当 `total_entries == 0xFFFF` 或 `cd_size/cd_offset == 0xFFFFFFFF` 时，读取 `Zip64 EOCD Locator (0x07064b50)` 与 `Zip64 EOCD (0x06064b50)`。
- 中央目录大小防护上限：`256 MiB`；越界或非标准结构返回 `ZipScanWarning::NotZipOrUnsupported`，调用方平滑降级到 `7z.dll` 原始路径。
- 单条目解码优先级：① GPBF `bit 11 (1<<11)` → 原生 UTF-8（不覆盖）；② Info-ZIP `0x7075`（`version == 1` 且 `crc32(raw_name) == crc`）→ UTF-8 覆盖；③ 纯 ASCII → 跳过；④ 否则用 `encoding_override` 或 `chardetng` 采样探测（最多采样 8192 字节；若猜为 UTF-8 但 `confident == false`，回退 `GB18030`）。

### 1.7 压缩与过滤（`crates/zipp-core/src/compress.rs`）
- `CompressFormat`：`Zip ("zip")`、`SevenZip ("7z")`、`Tar ("tar")`、`TarGz ("tar.gz")`、`TarXz ("tar.xz")`、`TarBz2 ("tar.bz2")`、`Wim ("wim")`。
- `ZipEncryption`：`Aes256 ("AES256")`、`ZipCrypto ("ZipCrypto")`。
- 内置 6 套预设 ID：`compat-zip`、`balanced-7z`、`ultra-7z`、`store-zip`、`split-7z`（100 MB 分卷）、`linux-targz`。
- 过滤列表：
  - `JUNK_PATTERNS`：`Thumbs.db`、`desktop.ini`、`.DS_Store`、`__MACOSX`、`*.tmp`、`~$*`
  - `DEV_PATTERNS`：`.git`、`node_modules`、`target`、`__pycache__`、`.venv`、`*.pyc`
- `collect_compress_items(sources, filters)`：递归排序遍历目录，`archive_path` 统一使用 `/`；`attrib` 目录为 `0x10`、文件为 `0x20`；统计 `included_files` / `included_dirs` / `excluded_count` / `total_bytes`。
- 预设持久化：`load_custom_presets(path)` / `save_custom_presets(path, presets)`，见 §6.2。

---

## 2. `zipp-7z` 动态加载与 COM ABI 契约

### 2.1 `7z.dll` / `7z.so` 搜索顺序（`crates/zipp-7z/src/loader.rs`）
1. 环境变量 `ZIPP_7Z_DLL`（**仅接受绝对路径**）。
2. 可执行文件同级 `<exe_dir>/lib/7z.dll`，其次 `<exe_dir>/7z.dll`。
3. 系统安装路径：
   - Windows：`C:\Program Files\7-Zip\7z.dll`、`C:\Program Files (x86)\7-Zip\7z.dll`
   - 非 Windows：`/usr/lib/7zip/7z.so`、`/usr/lib/p7zip/7z.so`

### 2.2 线程亲和性与生命周期不变量
- 所有 `IInArchive`、`IOutArchive`、`IInStream`、`IOutStream` 与回调 COM 对象均为单线程驱动，**必须固定在创建它的工作线程内使用与释放**（`SevenZipArchive` 不实现 `Send`/`Sync`）。
- 进度回调默认节流 `60 ms`（达到 `total_bytes` 时必发一次）；返回 `false` 后在 `SetCompleted` / `GetStream` 返回 `E_ABORT (0x80004004)`。
- 取消压缩时，`SevenZipEngine::compress` 会自动删除本次生成的 `output_files` 半成品。
- `MAX_CHECK_START_POSITION = 4 MiB`（用于自解压包/偏移头识别）；`HEADER_PROBE_LEN = 64 KiB`（覆盖 ISO 9660 `0x8001`、UDF 与 TAR 魔数）。
- 复合 `.tar.*` 透明穿透阈值：`COMPOUND_MAX_OUTER_BYTES = 64 MiB`、`COMPOUND_MAX_INNER_BYTES = 256 MiB`（超限平滑回退单层显示）。

### 2.3 实测验证的 `7z.dll 26.01` 常量映射（`crates/zipp-7z/src/com.rs`）

**`NHandlerPropID`**：`kName = 0`、`kClassID = 1`、`kExtension = 2`、`kUpdate = 4`、`kSignature = 6`、`kMultiSignature = 7`、`kSignatureOffset = 8`。

**`kpid*` 条目属性 ID**：

| 常量 | ID | `VARTYPE` | 说明 |
| :--- | :---: | :---: | :--- |
| `KPID_PATH` | `3` | `VT_BSTR (8)` | 条目路径（写入时转为 `\`） |
| `KPID_IS_DIR` | `6` | `VT_BOOL (11)` | 是否目录 |
| `KPID_SIZE` | `7` | `VT_UI8 (21)` | 解压后大小 |
| `KPID_PACK_SIZE` | `8` | `VT_UI8 (21)` | 压缩后大小 |
| `KPID_ATTRIB` | `9` | `VT_UI4 (19)` | Windows 文件属性 |
| `KPID_CTIME` / `ATIME` / `MTIME` | `10 / 11 / 12` | `VT_FILETIME (64)` | 100ns 自 1601-01-01 |
| `KPID_ENCRYPTED` | **`15`** | `VT_BOOL (11)` | 是否加密（实测为 15，非 25/26） |
| `KPID_CRC` | `19` | `VT_UI4 (19)` | CRC32 |
| `KPID_METHOD` | `22` | `VT_BSTR (8)` | 压缩算法描述 |
| `KPID_IS_ANTI` | `21` | `VT_BOOL (11)` | 是否 Anti 条目（实测 `25` 为 `kpidUser`，压缩写入 `tar` 传 `VT_BOOL` 会触发 `E_INVALIDARG`） |

**密码错误判定 quirk**：`7z.dll 26.01` 对内容加密 `.7z` 输错密码时可能返回 `OP_RES_DATA_ERROR (2)` 或 `OP_RES_CRC_ERROR (3)` 而非 `OP_RES_WRONG_PASSWORD (9)`，因此契约统一为：
```rust
code == OP_RES_WRONG_PASSWORD
    || (password_requested && (code == OP_RES_DATA_ERROR || code == OP_RES_CRC_ERROR))
```

**压缩属性（`ISetProperties`）**：
- `7z`：`x`（0–9）、`mt=true`；有密码时设置 `he`（`encrypt_headers`）。
- `zip`：`x`（0–9）、**恒设 `cu=true`（UTF-8 文件名）**、`mt=true`；有密码时设置 `em`（`"AES256"` / `"ZipCrypto"`）。
- `tar` / `wim`：无附加属性；`tar.gz` / `tar.xz` / `tar.bz2` 采用两阶段 `tar` → `gzip`/`xz`/`bzip2` 管道（外层传递压缩等级 `x` 夹紧至 `1..=9`），完成后自动清理临时 `.tar`。

---

## 3. `zipp-keyring` 凭证库契约

- Trait `PasswordStore: Send + Sync`（`crates/zipp-keyring/src/lib.rs`）：
  - `list(&self) -> Result<Vec<String>, KeyringError>`：返回去重后的纯密码列表。
  - `list_entries(&self) -> Result<Vec<(String, String)>, KeyringError>`：返回 `(label, password)` 列表。
  - `save(&self, label, password)`：按 `label` 覆盖写入。
  - `remove(&self, label)`：幂等删除（不存在时返回 `Ok(())`）。
- Windows 默认实现 `WindowsCredentialStore::new("7ip:pw:")`：
  - 使用 `CRED_TYPE_GENERIC`、`CRED_PERSIST_LOCAL_MACHINE`、`UserName = "7ip"`、`TargetName = "7ip:pw:<label>"`、UTF-8 `CredentialBlob`。
  - `ERROR_NOT_FOUND` 在枚举时返回空列表、删除时视为成功。
- 测试/非 Windows 默认实现：`MemoryPasswordStore`（进程内 `Mutex<Vec<(String, String)>>`）。

---

## 4. `zipp-os` 系统集成与拖出契约

### 4.1 `ShellIntegration: Send + Sync`（`crates/zipp-os/src/lib.rs`）
- `reveal_in_file_manager(path)`：文件用 `explorer.exe /select,<path>`，目录直接 `explorer.exe <path>`。
- `move_to_recycle_bin(path)`：`SHFileOperationW(FO_DELETE, FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_SILENT | FOF_NOERRORUI)`；`pFrom` 必须以双 `\0` 结尾；路径不存在时幂等返回 `Ok(())`。
- `register_context_menu(exe_path)` / `unregister_context_menu()`（HKCU 免管理员）：
  - 压缩：`Software\Classes\*\shell\7ip.compress`、`Software\Classes\Directory\shell\7ip.compress` → `"<exe>" --compress "%1"`。
  - 打开 / 智能解压：`Software\Classes\SystemFileAssociations\{ext}\shell\7ip.{open,smart_extract}` → `"<exe>" "%1"` / `"<exe>" smart-extract "%1"`。
- `register_file_associations(exe_path)` / `unregister_file_associations()`：
  - 创建 `Software\Classes\7ip.archive` 并在 `Software\Classes\{ext}\OpenWithProgids` 下非侵入写入空值 `"7ip.archive"`。
- 覆盖扩展名（26 个，单一事实源 `zipp_core::SUPPORTED_ARCHIVE_EXTS`）：`.zip .7z .rar .r00 .001 .tar .gz .tgz .xz .txz .bz2 .tbz2 .zst .tzst .iso .udf .img .wim .esd .cab .dmg .vhd .vhdx .lzma .lzh .arj`。

### 4.2 延迟 OLE `CF_HDROP` 拖出（`crates/zipp-os/src/drag_out.rs`）
- `start_drag_out(materializer) -> Result<bool, OsError>`：
  - 同步调用 `OleInitialize` → `DoDragDrop(DROPEFFECT_COPY)` → 释放 COM 对象 → 若本次初始化成功则 `OleUninitialize`。
  - **严格延迟解压**：只有目标窗口调用 `IDataObject::GetData(CF_HDROP, DVASPECT_CONTENT, TYMED_HGLOBAL)` 时才会执行 `materializer`（最多执行一次并缓存路径）；在窗口内拖动或按 Esc 取消产生**零磁盘写入**。
  - 返回 `Ok(true)` 当且仅当 `hr == DRAGDROP_S_DROP && effect != 0`。
- `cleanup_stale_drag_temp(max_age_secs)`：清理 `%TEMP%\7ip-drag\` 下修改时间超过阈值的临时目录/文件。

---

## 5. `zipp-shell-ext` Win11 一级右键菜单 COM DLL 契约

- DLL 产物：`zipp_shell_ext.dll`（cdylib，导出定义见 `crates/zipp-shell-ext/exports.def`，`PRIVATE` 消除 `LNK4104`）。
- 导出函数：`DllMain`、`DllGetClassObject`、`DllCanUnloadNow`。
- 唯一标识符：
  - `CLSID_ZIPP_EXPLORER_COMMAND` = `{8E5B2D41-7C3A-4F92-9A6E-1B0D5C8A2E47}`
  - 子命令 CanonicalName：`Root` (`...2D42`)、`Open` (`...2D43`)、`SmartExtract` (`...2D44`)、`Compress` (`...2D45`)
- 行为契约：
  - 根项 `7ip`：`GetFlags` 返回 `ECF_HASSUBCOMMANDS (1)`，`GetIcon` 返回 `<7ip-app.exe>,0`，`GetState` 恒为 `ECS_ENABLED (0)`。
  - `Open` / `SmartExtract`：仅在单选且扩展名属于 26 种精选归档/镜像扩展名（与 `zipp_core::SUPPORTED_ARCHIVE_EXTS` 对齐）时返回 `ECS_ENABLED (0)`，否则 `ECS_HIDDEN (2)`。
  - `Compress`：对任意文件/目录返回 `ECS_ENABLED (0)`。
  - `Invoke`：通过 `CreateProcessW` 拉起同目录或父目录的 `7ip-app.exe`（参数分别 `<path>`、`smart-extract <path>`、`--compress <paths...>`）。
- Sparse Package 清单约束（`packaging/win11-context-menu/AppxManifest.xml`）：
  - 包身份：`7ip.win11.contextmenu`（`Publisher="CN=7ip-dev"`，`ProcessorArchitecture="x64"`，`MinVersion="10.0.22000.0"`）。
  - `Application Id` 必须以字母开头（当前 `SevenIp`），`desktop5:Verb Id` 必须满足 schema 正则 `([A-Za-z0-9]*)`（当前 `SevenIpRoot`）。
  - `<uap:VisualElements AppListEntry="none" ... />`；`<com:Extension>` 位于 `<desktop4:Extension>` 之前；`<rescap:Capability Name="unvirtualizedResources" />`。

---

## 6. `zipp-app` / `zipp-cli` 进程、消息与配置契约

### 6.1 双二进制与命令行契约
- `7ip-app.exe`（Release 子系统 `windows`）：
  - 无参数 → 打开欢迎页；`<existing_path>` 或 `--gui [path]` → 浏览窗口；`--compress <paths...>` → 压缩对话框。
  - 任意位置支持 `--theme light|dark|system`。
  - 亦兼容 CLI 子命令（通过 `AttachConsole` 挂载父控制台，管道场景建议使用 `7ip-cli.exe`）。
- `7ip-cli.exe`（子系统 `console`，标准 stdout/stderr，适合管道与脚本）：
  - `formats`
  - `list <archive> [--password <pw>] [--encoding <label>]`
  - `extract <archive> <dest> [--smart] [--password <pw>] [--encoding <label>]`
  - `smart-extract <archive>`（解压到同级目录，冲突自动重命名并打开目录）
  - `mem <archive> <entry_id> [--max-bytes <n>] [--password <pw>]`（默认 `1048576`）
  - `create <output> <inputs...> [--level N] [--password pw] [--encrypt-headers] [--zip-enc aes256|zipcrypto] [--volume-bytes N] [--exclude-junk] [--exclude-dev] [--exclude pat]`
  - `register-menu | unregister-menu | register-assoc | unregister-assoc`（始终优先注册同级 `7ip-app.exe`）
  - 退出码：`0` 成功，非 `0` 失败（错误信息输出至 stderr）。

### 6.2 持久化文件格式

**`settings.tsv`**（路径：`%APPDATA%\7ip\settings.tsv` 或 `~/.config/7ip/settings.tsv`，`key=value` 行格式）：

| 键 | 取值范围 / 默认 | 说明 |
| :--- | :--- | :--- |
| `theme_mode` | `system` \| `light` \| `dark`（默认 `system`） | `system` 读取 HKCU `AppsUseLightTheme` |
| `show_preview` | `0` \| `1`（默认 `1`） | 是否显示右侧预览栏 |
| `preview_width` | `220..=520`（默认 `300`） | 预览栏宽度（px） |
| `window_width` | `780..=2560`（默认 `1080`） | 窗口宽度（px） |
| `window_height` | `480..=1600`（默认 `680`） | 窗口高度（px） |
| `open_folder_after` | `0` \| `1`（默认 `1`） | 解压完成后打开目录 |
| `recycle_source_after` | `0` \| `1`（默认 `0`） | 解压完成后将原包移入回收站 |
| `last_extract_dir` | 路径字符串（默认空） | 上次解压目标目录 |

**`presets.tsv`**（`%APPDATA%\7ip\presets.tsv`，制表符分隔，9 列，`#` 开头为注释）：
```text
id	label	format	level	encrypt_headers	zip_encryption	volume_bytes	exclude_junk	exclude_dev
```
- `format`：`zip` \| `7z` \| `tar`；`level`：`0..=9`；`encrypt_headers` / `exclude_junk` / `exclude_dev`：`0` \| `1`；`zip_encryption`：`aes256` \| `zipcrypto`；`volume_bytes`：`0` 表示不分卷。

### 6.3 GUI ↔ 工作线程通信与窗口集成
- **单向消息通道**（`crates/zipp-app/src/worker.rs`）：
  - `WorkerCmd`：`Open`、`Extract`、`Preview`、`OpenExternal`、`ExtractForDrag { reply }`、`Compress`、`ListPasswords`、`DeletePassword`、`ClearPasswords`、`Shutdown`。
  - `WorkerEvent`：`EngineReady`、`EngineMissing`、`ArchiveOpened`、`OpenFailed`、`TaskStarted`、`TaskProgress`、`TaskFinished`、`PreviewReady`、`RequestPassword { reply }`、`RequestConflict { reply }`、`ExternalReady`、`AskCleanup`、`PasswordsListed`。
  - 交互请求（`RequestPassword` / `RequestConflict` / `ExtractForDrag`）携带一次性 `mpsc::Sender` 回传通道；关闭弹窗或通道断开时安全回退取消/跳过。
- **预览阈值**（`crates/zipp-app/src/format.rs`）：文本 `MAX_TEXT_PREVIEW_BYTES = 2 MiB`，图片 `MAX_IMAGE_PREVIEW_BYTES = 20 MiB`。
- **拖入窗口**（`crates/zipp-app/src/drop_target.rs`）：Win32 `SetWindowSubclass`（ID `0x5A495050`）拦截 `WM_DROPFILES`，`WM_NCDESTROY` 时自动摘除子类并释放上下文。
- **无边框窗口**（`crates/zipp-app/src/dwm.rs`）：`DWMWA_WINDOW_CORNER_PREFERENCE = DWMWCP_ROUND (2)`、`DWMWA_USE_IMMERSIVE_DARK_MODE = 20`；标题栏拖动使用阈值后异步 `PostMessageW(WM_NCLBUTTONDOWN, HTCAPTION, 0)`，最小化/最大化/还原使用 `ShowWindow`，关闭调用 `slint::quit_event_loop()`。
