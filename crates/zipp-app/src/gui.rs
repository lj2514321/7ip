use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::Ordering;
use std::sync::mpsc::{self, Sender};
use std::time::Duration;

use anyhow::Result;
use slint::{
    ComponentHandle, Image, ModelRc, Rgba8Pixel, SharedPixelBuffer, SharedString, Timer, TimerMode,
    VecModel,
};
use zipp_core::{
    builtin_presets, collect_compress_items, load_custom_presets, save_custom_presets,
    ArchiveEntry, CompressFormat, CompressOptions, CompressPreset, ConflictAction, EntryId,
    FilterRules, PasswordStage, ZipEncryption,
};

use crate::format::{
    build_breadcrumbs, build_display_items, encoding_display_label, encoding_from_combo_index,
    format_bytes, format_danger_reasons, format_time, icon_kind_for_item, is_nested_archive,
    sort_display_items, DisplayItem, SortColumn,
};
use crate::settings::{AppSettings, ThemeMode};
use crate::worker::{spawn_worker, PreviewPayload, WorkerCmd, WorkerEvent};

slint::include_modules!();

pub enum GuiLaunch {
    Empty,
    OpenArchive(PathBuf),
    Compress(Vec<PathBuf>),
}

struct AppState {
    archive_path: Option<PathBuf>,
    archive_name: String,
    entries: Vec<ArchiveEntry>,
    current_dir: String,
    search_query: String,
    visible_items: Vec<DisplayItem>,
    selected_entry: Option<(EntryId, String)>,
    pending_pw_reply: Option<Sender<Option<(String, bool)>>>,
    pending_conflict_reply: Option<Sender<(Option<ConflictAction>, bool)>>,
    pending_danger_entry: Option<(EntryId, String)>,
    pending_cleanup_paths: Vec<PathBuf>,
    cmp_sources: Vec<PathBuf>,
    cmp_presets: Vec<CompressPreset>,
    custom_presets_path: PathBuf,
    settings_path: PathBuf,
    settings: AppSettings,
    sort_column: SortColumn,
    sort_ascending: bool,
    detected_encoding: Option<String>,
    worker_tx: Sender<WorkerCmd>,
}

fn default_custom_presets_path() -> PathBuf {
    #[cfg(windows)]
    {
        if let Ok(appdata) = std::env::var("APPDATA") {
            return PathBuf::from(appdata).join("zipp").join("presets.tsv");
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home).join(".config").join("zipp").join("presets.tsv");
    }
    PathBuf::from("presets.tsv")
}

fn level_from_index(idx: i32) -> u32 {
    match idx {
        0 => 0,
        1 => 1,
        2 => 3,
        3 => 5,
        4 => 7,
        _ => 9,
    }
}

fn index_from_level(level: u32) -> i32 {
    match level {
        0 => 0,
        1..=2 => 1,
        3..=4 => 2,
        5..=6 => 3,
        7..=8 => 4,
        _ => 5,
    }
}

fn volume_from_index(idx: i32) -> Option<u64> {
    const MB: u64 = 1024 * 1024;
    match idx {
        1 => Some(10 * MB),
        2 => Some(50 * MB),
        3 => Some(100 * MB),
        4 => Some(500 * MB),
        5 => Some(1024 * MB),
        6 => Some(4096 * MB),
        _ => None,
    }
}

fn index_from_volume(vol: Option<u64>) -> i32 {
    const MB: u64 = 1024 * 1024;
    match vol {
        Some(v) if v == 10 * MB => 1,
        Some(v) if v == 50 * MB => 2,
        Some(v) if v == 100 * MB => 3,
        Some(v) if v == 500 * MB => 4,
        Some(v) if v == 1024 * MB => 5,
        Some(v) if v == 4096 * MB => 6,
        _ => 0,
    }
}

fn format_from_index(idx: i32) -> CompressFormat {
    match idx {
        1 => CompressFormat::SevenZip,
        2 => CompressFormat::Tar,
        _ => CompressFormat::Zip,
    }
}

fn index_from_format(fmt: CompressFormat) -> i32 {
    match fmt {
        CompressFormat::Zip => 0,
        CompressFormat::SevenZip => 1,
        CompressFormat::Tar => 2,
    }
}

fn replace_archive_ext(path_str: &str, format: CompressFormat) -> String {
    let trimmed = path_str.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let p = Path::new(trimmed);
    let stem = p
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "archive".to_string());
    let parent = p.parent().unwrap_or_else(|| Path::new(""));
    parent
        .join(format!("{stem}.{}", format.extension()))
        .display()
        .to_string()
}

impl AppState {
    fn refresh_compress_summary(&self, ui: &MainWindow) {
        if self.cmp_sources.is_empty() {
            ui.set_cmp_source_summary(SharedString::from("未选择文件"));
            ui.set_cmp_filter_summary(SharedString::new());
            return;
        }
        let summary = if self.cmp_sources.len() == 1 {
            self.cmp_sources[0]
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| self.cmp_sources[0].display().to_string())
        } else {
            format!("已选择 {} 个文件/文件夹", self.cmp_sources.len())
        };
        ui.set_cmp_source_summary(SharedString::from(summary));

        let filters = FilterRules::from_custom_text(
            ui.get_cmp_exclude_junk(),
            ui.get_cmp_exclude_dev(),
            ui.get_cmp_custom_excludes().as_str(),
        );
        let plan = collect_compress_items(&self.cmp_sources, &filters);
        ui.set_cmp_filter_summary(SharedString::from(format!(
            "包含 {} 个 · 忽略 {} 个 ({})",
            plan.included_files,
            plan.excluded_count,
            format_bytes(plan.total_bytes)
        )));
    }

    fn apply_preset_to_ui(&self, ui: &MainWindow, preset: &CompressPreset) {
        ui.set_cmp_format_index(index_from_format(preset.format));
        ui.set_cmp_level_index(index_from_level(preset.level));
        ui.set_cmp_encrypt_headers(preset.encrypt_headers);
        ui.set_cmp_zip_enc_index(match preset.zip_encryption {
            ZipEncryption::Aes256 => 0,
            ZipEncryption::ZipCrypto => 1,
        });
        ui.set_cmp_volume_index(index_from_volume(preset.volume_bytes));
        ui.set_cmp_exclude_junk(preset.exclude_junk);
        ui.set_cmp_exclude_dev(preset.exclude_dev);
        let cur_out = ui.get_cmp_output_path().to_string();
        if !cur_out.is_empty() {
            ui.set_cmp_output_path(SharedString::from(replace_archive_ext(&cur_out, preset.format)));
        }
        self.refresh_compress_summary(ui);
    }

    fn sync_preset_labels(&self, ui: &MainWindow) {
        let labels: Vec<SharedString> = self
            .cmp_presets
            .iter()
            .map(|p| SharedString::from(p.label.as_str()))
            .collect();
        ui.set_cmp_preset_labels(ModelRc::new(VecModel::from(labels)));
    }

    fn refresh_view(&mut self, ui: &MainWindow) {
        let mut items = build_display_items(&self.entries, &self.current_dir, &self.search_query);
        sort_display_items(&mut items, self.sort_column, self.sort_ascending);
        let rows: Vec<EntryRow> = items
            .iter()
            .map(|item| EntryRow {
                id: item.id.map(|i| i as i32).unwrap_or(-1),
                name: SharedString::from(item.name.as_str()),
                full_path: SharedString::from(item.full_path.as_str()),
                is_dir: item.is_dir,
                is_parent: item.is_parent,
                size_text: SharedString::from(if item.is_dir {
                    "—".to_string()
                } else {
                    format_bytes(item.size)
                }),
                pack_size_text: SharedString::from(if item.is_dir {
                    "—".to_string()
                } else {
                    item.pack_size.map(format_bytes).unwrap_or_else(|| "—".to_string())
                }),
                mtime_text: SharedString::from(format_time(item.mtime)),
                encrypted: item.encrypted,
                dangerous: item.dangerous,
                encoding_overridden: item.encoding_overridden,
                icon_kind: SharedString::from(icon_kind_for_item(item)),
            })
            .collect();

        let crumbs: Vec<BreadcrumbItem> = build_breadcrumbs(&self.archive_name, &self.current_dir)
            .into_iter()
            .map(|(label, path)| BreadcrumbItem {
                label: SharedString::from(label),
                path: SharedString::from(path),
            })
            .collect();

        self.visible_items = items;
        ui.set_rows(ModelRc::new(VecModel::from(rows)));
        ui.set_breadcrumbs(ModelRc::new(VecModel::from(crumbs)));
        ui.set_selected_index(-1);
    }

    fn persist_settings(&mut self, ui: &MainWindow) {
        self.settings.show_preview = ui.get_show_preview();
        self.settings.preview_width = ui.get_preview_width().clamp(220.0, 520.0);
        self.settings.open_folder_after = ui.get_opt_open_folder_after();
        self.settings.recycle_source_after = ui.get_opt_recycle_source_after();
        let logical = ui.window().size().to_logical(ui.window().scale_factor());
        if logical.width >= 780.0 && logical.height >= 480.0 {
            self.settings.window_width = logical.width;
            self.settings.window_height = logical.height;
        }
        self.settings.save(&self.settings_path);
    }
}

fn theme_index(mode: ThemeMode) -> i32 {
    match mode {
        ThemeMode::System => 0,
        ThemeMode::Light => 1,
        ThemeMode::Dark => 2,
    }
}

fn theme_from_index(idx: i32) -> ThemeMode {
    match idx {
        1 => ThemeMode::Light,
        2 => ThemeMode::Dark,
        _ => ThemeMode::System,
    }
}

fn apply_theme(ui: &MainWindow, dark: bool) {
    ui.invoke_apply_dark(dark);
    crate::dwm::sync_window_frame(ui.window(), dark);
}

pub fn run_gui(launch: GuiLaunch, theme_override: Option<ThemeMode>) -> Result<()> {
    zipp_os::cleanup_stale_drag_temp(3600);
    let ui = MainWindow::new()?;
    let (ev_tx, ev_rx) = mpsc::channel::<WorkerEvent>();
    let (drop_tx, drop_rx) = mpsc::channel::<Vec<PathBuf>>();

    let settings_path = AppSettings::default_path();
    let mut settings = AppSettings::load(&settings_path);
    let active_theme = theme_override.unwrap_or(settings.theme_mode);
    settings.theme_mode = active_theme;
    apply_theme(&ui, active_theme.resolve_dark());
    ui.set_theme_mode_index(theme_index(active_theme));
    ui.set_show_preview(settings.show_preview);
    ui.set_preview_width(settings.preview_width);
    ui.set_opt_open_folder_after(settings.open_folder_after);
    ui.set_opt_recycle_source_after(settings.recycle_source_after);
    ui.window().set_size(slint::LogicalSize::new(
        settings.window_width,
        settings.window_height,
    ));

    let worker = spawn_worker(move |ev| {
        let _ = ev_tx.send(ev);
    });
    let worker_tx = worker.tx.clone();
    let cancel_flag = worker.cancel_flag.clone();

    let presets_path = default_custom_presets_path();
    let mut all_presets = builtin_presets();
    all_presets.extend(load_custom_presets(&presets_path));

    let state = Rc::new(RefCell::new(AppState {
        archive_path: None,
        archive_name: String::new(),
        entries: Vec::new(),
        current_dir: String::new(),
        search_query: String::new(),
        visible_items: Vec::new(),
        selected_entry: None,
        pending_pw_reply: None,
        pending_conflict_reply: None,
        pending_danger_entry: None,
        pending_cleanup_paths: Vec::new(),
        cmp_sources: Vec::new(),
        cmp_presets: all_presets,
        custom_presets_path: presets_path,
        settings_path,
        settings,
        sort_column: SortColumn::Name,
        sort_ascending: true,
        detected_encoding: None,
        worker_tx: worker_tx.clone(),
    }));
    state.borrow().sync_preset_labels(&ui);

    // Drain worker events and drag-drop events cleanly on the Slint UI thread.
    let timer = Timer::default();
    let ui_weak = ui.as_weak();
    let state_poll = Rc::clone(&state);
    timer.start(TimerMode::Repeated, Duration::from_millis(20), move || {
        let Some(ui) = ui_weak.upgrade() else {
            return;
        };
        while let Ok(ev) = ev_rx.try_recv() {
            handle_worker_event(&ui, &state_poll, ev);
        }
        while let Ok(dropped) = drop_rx.try_recv() {
            handle_dropped_paths(&ui, &state_poll, dropped);
        }
    });

    // Open archive dialog
    {
        let tx = worker_tx.clone();
        ui.on_open_archive_clicked(move || {
            let picked = rfd::FileDialog::new()
                .add_filter(
                    "压缩包",
                    &["zip", "7z", "rar", "tar", "gz", "tgz", "xz", "bz2", "zst", "iso", "wim"],
                )
                .add_filter("所有文件", &["*"])
                .pick_file();
            if let Some(path) = picked {
                let _ = tx.send(WorkerCmd::Open {
                    path,
                    encoding_override: None,
                });
            }
        });
    }

    // Smart extract directly next to archive
    {
        let state = Rc::clone(&state);
        let ui_weak = ui.as_weak();
        ui.on_smart_extract_clicked(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            let st = state.borrow();
            let Some(ref archive_path) = st.archive_path else {
                return;
            };
            let dest = archive_path
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from("."));
            let _ = st.worker_tx.send(WorkerCmd::Extract {
                destination: dest,
                smart: true,
                test_only: false,
                open_folder_after: ui.get_opt_open_folder_after(),
                recycle_source_after: ui.get_opt_recycle_source_after(),
            });
        });
    }

    // Extract to chosen directory
    {
        let state = Rc::clone(&state);
        let ui_weak = ui.as_weak();
        ui.on_extract_to_clicked(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            let mut st = state.borrow_mut();
            let start_dir = st
                .settings
                .last_extract_dir
                .clone()
                .filter(|p| p.is_dir())
                .or_else(|| {
                    st.archive_path
                        .as_ref()
                        .and_then(|p| p.parent())
                        .map(Path::to_path_buf)
                });
            let mut dialog = rfd::FileDialog::new();
            if let Some(dir) = start_dir {
                dialog = dialog.set_directory(dir);
            }
            if let Some(dest) = dialog.pick_folder() {
                st.settings.last_extract_dir = Some(dest.clone());
                st.persist_settings(&ui);
                let _ = st.worker_tx.send(WorkerCmd::Extract {
                    destination: dest,
                    smart: false,
                    test_only: false,
                    open_folder_after: ui.get_opt_open_folder_after(),
                    recycle_source_after: ui.get_opt_recycle_source_after(),
                });
            }
        });
    }

    // Test integrity
    {
        let state = Rc::clone(&state);
        ui.on_test_archive_clicked(move || {
            let st = state.borrow();
            let _ = st.worker_tx.send(WorkerCmd::Extract {
                destination: PathBuf::new(),
                smart: false,
                test_only: true,
                open_folder_after: false,
                recycle_source_after: false,
            });
        });
    }

    // Encoding selector
    {
        let state = Rc::clone(&state);
        let ui_weak = ui.as_weak();
        ui.on_encoding_changed(move |idx| {
            let Some(ui) = ui_weak.upgrade() else { return };
            let st = state.borrow();
            ui.set_encoding_index(idx);
            ui.set_encoding_label(SharedString::from(encoding_display_label(
                idx,
                st.detected_encoding.as_deref(),
            )));
            let Some(ref path) = st.archive_path else {
                return;
            };
            let enc = encoding_from_combo_index(idx).map(str::to_string);
            let _ = st.worker_tx.send(WorkerCmd::Open {
                path: path.clone(),
                encoding_override: enc,
            });
        });
    }

    // Column sorting
    {
        let state = Rc::clone(&state);
        let ui_weak = ui.as_weak();
        ui.on_sort_clicked(move |col_idx| {
            let Some(ui) = ui_weak.upgrade() else { return };
            let mut st = state.borrow_mut();
            let col = SortColumn::from_index(col_idx);
            if st.sort_column == col {
                st.sort_ascending = !st.sort_ascending;
            } else {
                st.sort_column = col;
                st.sort_ascending = matches!(col, SortColumn::Name);
            }
            ui.set_sort_column(col_idx);
            ui.set_sort_ascending(st.sort_ascending);
            st.refresh_view(&ui);
        });
    }

    // Theme mode switching
    {
        let state = Rc::clone(&state);
        let ui_weak = ui.as_weak();
        ui.on_theme_mode_changed(move |idx| {
            let Some(ui) = ui_weak.upgrade() else { return };
            let mode = theme_from_index(idx);
            ui.set_theme_mode_index(idx);
            apply_theme(&ui, mode.resolve_dark());
            let mut st = state.borrow_mut();
            st.settings.theme_mode = mode;
            st.persist_settings(&ui);
        });
    }

    // Persist preview & option toggles
    {
        let state = Rc::clone(&state);
        let ui_weak = ui.as_weak();
        ui.on_toggle_preview_changed(move |_shown| {
            if let Some(ui) = ui_weak.upgrade() {
                state.borrow_mut().persist_settings(&ui);
            }
        });
    }
    {
        let state = Rc::clone(&state);
        let ui_weak = ui.as_weak();
        ui.on_options_changed(move || {
            if let Some(ui) = ui_weak.upgrade() {
                state.borrow_mut().persist_settings(&ui);
            }
        });
    }

    // Keyboard Backspace -> navigate parent directory
    {
        let state = Rc::clone(&state);
        let ui_weak = ui.as_weak();
        ui.on_navigate_parent(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            let mut st = state.borrow_mut();
            if st.current_dir.is_empty() {
                return;
            }
            st.current_dir = st
                .current_dir
                .trim_matches('/')
                .rsplit_once('/')
                .map(|(p, _)| p.to_string())
                .unwrap_or_default();
            st.refresh_view(&ui);
        });
    }

    // Search filter
    {
        let state = Rc::clone(&state);
        let ui_weak = ui.as_weak();
        ui.on_search_changed(move |query| {
            let Some(ui) = ui_weak.upgrade() else { return };
            let mut st = state.borrow_mut();
            st.search_query = query.to_string();
            st.refresh_view(&ui);
        });
    }

    // Breadcrumb navigation
    {
        let state = Rc::clone(&state);
        let ui_weak = ui.as_weak();
        ui.on_breadcrumb_clicked(move |path| {
            let Some(ui) = ui_weak.upgrade() else { return };
            let mut st = state.borrow_mut();
            st.search_query.clear();
            ui.set_search_query(SharedString::new());
            st.current_dir = path.to_string();
            st.refresh_view(&ui);
        });
    }

    // Single-click row -> preview
    {
        let state = Rc::clone(&state);
        let ui_weak = ui.as_weak();
        ui.on_row_selected(move |idx| {
            let Some(ui) = ui_weak.upgrade() else { return };
            let mut st = state.borrow_mut();
            let Some(item) = st.visible_items.get(idx as usize).cloned() else {
                return;
            };
            if item.is_dir || item.is_parent {
                st.selected_entry = None;
                ui.set_preview_kind(SharedString::from("empty"));
                ui.set_preview_title(SharedString::new());
                ui.set_preview_meta(SharedString::new());
                return;
            }
            if let Some(id) = item.id {
                st.selected_entry = Some((id, item.full_path.clone()));
                if ui.get_show_preview() {
                    ui.set_preview_kind(SharedString::from("loading"));
                    ui.set_preview_title(SharedString::from(item.name.as_str()));
                    ui.set_preview_meta(SharedString::from(format_bytes(item.size)));
                    let _ = st.worker_tx.send(WorkerCmd::Preview {
                        entry_id: id,
                        path: item.full_path,
                        size: item.size,
                    });
                }
            }
        });
    }

    // Double-click row -> enter dir or safely open file
    {
        let state = Rc::clone(&state);
        let ui_weak = ui.as_weak();
        ui.on_row_activated(move |idx| {
            let Some(ui) = ui_weak.upgrade() else { return };
            let mut st = state.borrow_mut();
            let Some(item) = st.visible_items.get(idx as usize).cloned() else {
                return;
            };
            if item.is_dir || item.is_parent {
                st.search_query.clear();
                ui.set_search_query(SharedString::new());
                st.current_dir = item.full_path;
                st.refresh_view(&ui);
                return;
            }
            if let Some(id) = item.id {
                if let Some(warning) = format_danger_reasons(&item.full_path) {
                    st.pending_danger_entry = Some((id, item.full_path.clone()));
                    ui.set_danger_entry_path(SharedString::from(item.full_path));
                    ui.set_danger_warning_text(SharedString::from(warning));
                    ui.set_show_danger_dialog(true);
                } else {
                    let _ = st.worker_tx.send(WorkerCmd::OpenExternal {
                        entry_id: id,
                        path: item.full_path,
                    });
                }
            }
        });
    }

    // Drag-out to Windows Explorer / Desktop via lazy CF_HDROP OLE DoDragDrop.
    {
        let state = Rc::clone(&state);
        let ui_weak = ui.as_weak();
        ui.on_row_drag_out(move |idx| {
            let Some(ui) = ui_weak.upgrade() else { return };
            let (full_path, is_dir, tx) = {
                let st = state.borrow();
                let Some(item) = st.visible_items.get(idx as usize) else {
                    return;
                };
                if item.is_parent {
                    return;
                }
                (item.full_path.clone(), item.is_dir, st.worker_tx.clone())
            };

            let display_name = full_path
                .rsplit('/')
                .next()
                .unwrap_or(&full_path)
                .to_string();
            let result = zipp_os::start_drag_out(move || {
                let (rtx, rrx) = mpsc::channel();
                tx.send(WorkerCmd::ExtractForDrag {
                    full_path,
                    is_dir,
                    reply: rtx,
                })
                .map_err(|e| format!("worker channel closed: {e}"))?;
                rrx.recv()
                    .map_err(|e| format!("drag extraction cancelled: {e}"))?
            });

            match result {
                Ok(true) => {
                    ui.set_status_message(SharedString::from(format!("已拖出「{display_name}」")));
                    ui.set_status_is_error(false);
                }
                Ok(false) => {}
                Err(err) => {
                    ui.set_status_message(SharedString::from(format!("拖出失败：{err}")));
                    ui.set_status_is_error(true);
                }
            }
        });
    }

    // Preview "open external" button
    {
        let state = Rc::clone(&state);
        let ui_weak = ui.as_weak();
        ui.on_preview_open_external(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            let mut st = state.borrow_mut();
            let Some((id, path)) = st.selected_entry.clone() else {
                return;
            };
            if let Some(warning) = format_danger_reasons(&path) {
                st.pending_danger_entry = Some((id, path.clone()));
                ui.set_danger_entry_path(SharedString::from(path));
                ui.set_danger_warning_text(SharedString::from(warning));
                ui.set_show_danger_dialog(true);
            } else {
                let _ = st.worker_tx.send(WorkerCmd::OpenExternal { entry_id: id, path });
            }
        });
    }

    // Password modal callbacks
    {
        let state = Rc::clone(&state);
        let ui_weak = ui.as_weak();
        ui.on_password_submitted(move |pw, rem| {
            let Some(ui) = ui_weak.upgrade() else { return };
            ui.set_show_password_dialog(false);
            ui.set_pw_input(SharedString::new());
            if let Some(reply) = state.borrow_mut().pending_pw_reply.take() {
                let _ = reply.send(Some((pw.to_string(), rem)));
            }
        });
    }
    {
        let state = Rc::clone(&state);
        let ui_weak = ui.as_weak();
        ui.on_password_cancelled(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            ui.set_show_password_dialog(false);
            ui.set_pw_input(SharedString::new());
            if let Some(reply) = state.borrow_mut().pending_pw_reply.take() {
                let _ = reply.send(None);
            }
        });
    }

    // Progress cancel
    {
        let flag = cancel_flag.clone();
        let ui_weak = ui.as_weak();
        ui.on_progress_cancel_clicked(move || {
            flag.store(true, Ordering::SeqCst);
            if let Some(ui) = ui_weak.upgrade() {
                ui.set_progress_cancelling(true);
            }
        });
    }

    // Conflict modal callback
    {
        let state = Rc::clone(&state);
        let ui_weak = ui.as_weak();
        ui.on_conflict_decided(move |action_str, apply_all| {
            let Some(ui) = ui_weak.upgrade() else { return };
            ui.set_show_conflict_dialog(false);
            ui.set_conflict_apply_all(false);
            let decision = match action_str.as_str() {
                "overwrite" => Some(ConflictAction::Overwrite),
                "older" => Some(ConflictAction::OverwriteIfOlder),
                "skip" => Some(ConflictAction::Skip),
                "rename" => Some(ConflictAction::AutoRename),
                _ => None,
            };
            if let Some(reply) = state.borrow_mut().pending_conflict_reply.take() {
                let _ = reply.send((decision, apply_all));
            }
        });
    }

    // Danger modal callbacks
    {
        let state = Rc::clone(&state);
        let ui_weak = ui.as_weak();
        ui.on_danger_confirmed(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            ui.set_show_danger_dialog(false);
            let mut st = state.borrow_mut();
            if let Some((entry_id, path)) = st.pending_danger_entry.take() {
                let _ = st.worker_tx.send(WorkerCmd::OpenExternal { entry_id, path });
            }
        });
    }
    {
        let state = Rc::clone(&state);
        let ui_weak = ui.as_weak();
        ui.on_danger_cancelled(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            ui.set_show_danger_dialog(false);
            state.borrow_mut().pending_danger_entry = None;
        });
    }

    // Custom frameless titlebar controls
    {
        let ui_weak = ui.as_weak();
        ui.on_win_drag(move || {
            if let Some(ui) = ui_weak.upgrade() {
                crate::dwm::begin_native_drag(ui.window());
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        ui.on_win_minimize(move || {
            if let Some(ui) = ui_weak.upgrade() {
                crate::dwm::minimize_window(ui.window());
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        ui.on_win_toggle_maximize(move || {
            if let Some(ui) = ui_weak.upgrade() {
                let zoomed = crate::dwm::toggle_maximize_window(ui.window());
                ui.set_win_maximized(zoomed);
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        ui.on_win_close(move || {
            if let Some(ui) = ui_weak.upgrade() {
                let _ = ui.hide();
            }
            let _ = slint::quit_event_loop();
        });
    }

    // Dismiss status banner
    {
        let ui_weak = ui.as_weak();
        ui.on_dismiss_status(move || {
            if let Some(ui) = ui_weak.upgrade() {
                ui.set_status_message(SharedString::new());
            }
        });
    }

    // Open New Archive dialog
    {
        let state = Rc::clone(&state);
        let ui_weak = ui.as_weak();
        ui.on_new_archive_clicked(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            let st = state.borrow();
            st.sync_preset_labels(&ui);
            let idx = ui.get_cmp_preset_index().max(0) as usize;
            if let Some(preset) = st.cmp_presets.get(idx) {
                st.apply_preset_to_ui(&ui, preset);
            }
            ui.set_show_compress_dialog(true);
        });
    }
    {
        let state = Rc::clone(&state);
        let ui_weak = ui.as_weak();
        ui.on_cmp_add_files(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            if let Some(files) = rfd::FileDialog::new().pick_files() {
                let mut st = state.borrow_mut();
                for f in files {
                    if !st.cmp_sources.contains(&f) {
                        st.cmp_sources.push(f);
                    }
                }
                if ui.get_cmp_output_path().is_empty() {
                    if let Some(first) = st.cmp_sources.first() {
                        let fmt = format_from_index(ui.get_cmp_format_index());
                        let stem = first.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "archive".to_string());
                        let parent = first.parent().unwrap_or_else(|| Path::new("."));
                        ui.set_cmp_output_path(SharedString::from(parent.join(format!("{stem}.{}", fmt.extension())).display().to_string()));
                    }
                }
                st.refresh_compress_summary(&ui);
            }
        });
    }
    {
        let state = Rc::clone(&state);
        let ui_weak = ui.as_weak();
        ui.on_cmp_add_folder(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            if let Some(dir) = rfd::FileDialog::new().pick_folder() {
                let mut st = state.borrow_mut();
                if !st.cmp_sources.contains(&dir) {
                    st.cmp_sources.push(dir.clone());
                }
                if ui.get_cmp_output_path().is_empty() {
                    let fmt = format_from_index(ui.get_cmp_format_index());
                    let stem = dir.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "archive".to_string());
                    let parent = dir.parent().unwrap_or_else(|| Path::new("."));
                    ui.set_cmp_output_path(SharedString::from(parent.join(format!("{stem}.{}", fmt.extension())).display().to_string()));
                }
                st.refresh_compress_summary(&ui);
            }
        });
    }
    {
        let state = Rc::clone(&state);
        let ui_weak = ui.as_weak();
        ui.on_cmp_clear_sources(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            let mut st = state.borrow_mut();
            st.cmp_sources.clear();
            st.refresh_compress_summary(&ui);
        });
    }
    {
        let ui_weak = ui.as_weak();
        ui.on_cmp_browse_output(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            let fmt = format_from_index(ui.get_cmp_format_index());
            if let Some(path) = rfd::FileDialog::new()
                .add_filter(fmt.format_name(), &[fmt.extension()])
                .save_file()
            {
                ui.set_cmp_output_path(SharedString::from(path.display().to_string()));
            }
        });
    }
    {
        let state = Rc::clone(&state);
        let ui_weak = ui.as_weak();
        ui.on_cmp_preset_changed(move |idx| {
            let Some(ui) = ui_weak.upgrade() else { return };
            let st = state.borrow();
            if let Some(preset) = st.cmp_presets.get(idx.max(0) as usize) {
                st.apply_preset_to_ui(&ui, preset);
            }
        });
    }
    {
        let ui_weak = ui.as_weak();
        ui.on_cmp_format_changed(move |idx| {
            let Some(ui) = ui_weak.upgrade() else { return };
            let fmt = format_from_index(idx);
            let cur = ui.get_cmp_output_path().to_string();
            if !cur.is_empty() {
                ui.set_cmp_output_path(SharedString::from(replace_archive_ext(&cur, fmt)));
            }
        });
    }
    {
        let state = Rc::clone(&state);
        let ui_weak = ui.as_weak();
        ui.on_cmp_filter_changed(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            state.borrow().refresh_compress_summary(&ui);
        });
    }
    {
        let state = Rc::clone(&state);
        let ui_weak = ui.as_weak();
        ui.on_cmp_save_preset(move |raw_name| {
            let Some(ui) = ui_weak.upgrade() else { return };
            let name = raw_name.trim().to_string();
            if name.is_empty() {
                return;
            }
            let preset = CompressPreset {
                id: format!("custom-{}", st_timestamp()),
                label: format!("★ {name}"),
                format: format_from_index(ui.get_cmp_format_index()),
                level: level_from_index(ui.get_cmp_level_index()),
                encrypt_headers: ui.get_cmp_encrypt_headers(),
                zip_encryption: if ui.get_cmp_zip_enc_index() == 1 {
                    ZipEncryption::ZipCrypto
                } else {
                    ZipEncryption::Aes256
                },
                volume_bytes: volume_from_index(ui.get_cmp_volume_index()),
                exclude_junk: ui.get_cmp_exclude_junk(),
                exclude_dev: ui.get_cmp_exclude_dev(),
            };
            let mut st = state.borrow_mut();
            st.cmp_presets.push(preset);
            let builtin_len = builtin_presets().len();
            let _ = save_custom_presets(&st.custom_presets_path, &st.cmp_presets[builtin_len..]);
            st.sync_preset_labels(&ui);
            ui.set_cmp_preset_index((st.cmp_presets.len() - 1) as i32);
            ui.set_cmp_custom_preset_name(SharedString::new());
            ui.set_status_message(SharedString::from(format!("已保存自定义预设「{name}」")));
            ui.set_status_is_error(false);
        });
    }
    {
        let state = Rc::clone(&state);
        let ui_weak = ui.as_weak();
        ui.on_cmp_submit(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            let st = state.borrow();
            if st.cmp_sources.is_empty() {
                ui.set_status_message(SharedString::from("请先添加要压缩的文件或文件夹。"));
                ui.set_status_is_error(true);
                return;
            }
            let out_str = ui.get_cmp_output_path().to_string();
            if out_str.trim().is_empty() {
                return;
            }
            let pw_raw = ui.get_cmp_password().to_string();
            let format = format_from_index(ui.get_cmp_format_index());
            let options = CompressOptions {
                output_path: PathBuf::from(out_str),
                sources: st.cmp_sources.clone(),
                format,
                level: level_from_index(ui.get_cmp_level_index()),
                password: if pw_raw.is_empty() || !format.supports_encryption() {
                    None
                } else {
                    Some(pw_raw)
                },
                encrypt_headers: ui.get_cmp_encrypt_headers(),
                zip_encryption: if ui.get_cmp_zip_enc_index() == 1 {
                    ZipEncryption::ZipCrypto
                } else {
                    ZipEncryption::Aes256
                },
                volume_bytes: volume_from_index(ui.get_cmp_volume_index()),
                filters: FilterRules::from_custom_text(
                    ui.get_cmp_exclude_junk(),
                    ui.get_cmp_exclude_dev(),
                    ui.get_cmp_custom_excludes().as_str(),
                ),
            };
            ui.set_show_compress_dialog(false);
            ui.set_cmp_password(SharedString::new());
            let _ = st.worker_tx.send(WorkerCmd::Compress { options });
        });
    }
    {
        let ui_weak = ui.as_weak();
        ui.on_cmp_cancel(move || {
            if let Some(ui) = ui_weak.upgrade() {
                ui.set_show_compress_dialog(false);
            }
        });
    }

    // Cleanup partial extraction dialog
    {
        let state = Rc::clone(&state);
        let ui_weak = ui.as_weak();
        ui.on_cleanup_decided(move |should_cleanup| {
            let Some(ui) = ui_weak.upgrade() else { return };
            ui.set_show_cleanup_dialog(false);
            let paths = std::mem::take(&mut state.borrow_mut().pending_cleanup_paths);
            if should_cleanup {
                let mut removed = 0usize;
                for p in paths.into_iter().rev() {
                    if p.is_file() {
                        if std::fs::remove_file(&p).is_ok() {
                            removed += 1;
                        }
                    } else if p.is_dir() {
                        if std::fs::remove_dir(&p).is_ok() {
                            removed += 1;
                        }
                    }
                }
                ui.set_status_message(SharedString::from(format!("已清理 {removed} 项未完成的文件/空目录。")));
                ui.set_status_is_error(false);
            }
        });
    }

    // Password book management dialog
    {
        let tx = worker_tx.clone();
        let ui_weak = ui.as_weak();
        ui.on_open_pwbook_clicked(move || {
            let Some(ui) = ui_weak.upgrade() else { return };
            ui.set_show_pwbook_dialog(true);
            let _ = tx.send(WorkerCmd::ListPasswords);
        });
    }
    {
        let tx = worker_tx.clone();
        ui.on_pwbook_delete(move |label| {
            let _ = tx.send(WorkerCmd::DeletePassword {
                label: label.to_string(),
            });
        });
    }
    {
        let tx = worker_tx.clone();
        ui.on_pwbook_clear(move || {
            let _ = tx.send(WorkerCmd::ClearPasswords);
        });
    }
    {
        let ui_weak = ui.as_weak();
        ui.on_pwbook_close(move || {
            if let Some(ui) = ui_weak.upgrade() {
                ui.set_show_pwbook_dialog(false);
            }
        });
    }

    // Handle initial launch mode (double-click open or right-click `--compress`).
    match launch {
        GuiLaunch::Empty => {}
        GuiLaunch::OpenArchive(path) => {
            let _ = worker_tx.send(WorkerCmd::Open {
                path,
                encoding_override: None,
            });
        }
        GuiLaunch::Compress(sources) => {
            let mut st = state.borrow_mut();
            st.cmp_sources = sources;
            st.sync_preset_labels(&ui);
            if let Some(preset) = st.cmp_presets.first() {
                st.apply_preset_to_ui(&ui, preset);
            }
            if let Some(first) = st.cmp_sources.first() {
                let fmt = format_from_index(ui.get_cmp_format_index());
                let stem = first
                    .file_stem()
                    .or_else(|| first.file_name())
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "archive".to_string());
                let parent = first.parent().unwrap_or_else(|| Path::new("."));
                ui.set_cmp_output_path(SharedString::from(
                    parent.join(format!("{stem}.{}", fmt.extension())).display().to_string(),
                ));
            }
            st.refresh_compress_summary(&ui);
            ui.set_show_compress_dialog(true);
        }
    }

    ui.show()?;
    crate::dwm::sync_window_frame(ui.window(), active_theme.resolve_dark());
    crate::drop_target::attach_drop_target(ui.window(), drop_tx);
    slint::run_event_loop()?;
    if theme_override.is_none() {
        state.borrow_mut().persist_settings(&ui);
    }
    let _ = ui.hide();
    let _ = worker_tx.send(WorkerCmd::Shutdown);
    Ok(())
}

fn handle_dropped_paths(ui: &MainWindow, state: &Rc<RefCell<AppState>>, paths: Vec<PathBuf>) {
    if paths.is_empty() {
        return;
    }
    if paths.len() == 1 && paths[0].is_file() {
        let ext = paths[0]
            .extension()
            .and_then(|e| e.to_str())
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        if matches!(
            ext.as_str(),
            "zip" | "7z" | "rar" | "tar" | "gz" | "tgz" | "xz" | "bz2" | "zst" | "iso" | "wim"
        ) {
            let _ = state.borrow().worker_tx.send(WorkerCmd::Open {
                path: paths[0].clone(),
                encoding_override: None,
            });
            return;
        }
    }

    let mut st = state.borrow_mut();
    st.cmp_sources = paths;
    st.sync_preset_labels(ui);
    if let Some(preset) = st.cmp_presets.first() {
        st.apply_preset_to_ui(ui, preset);
    }
    if let Some(first) = st.cmp_sources.first() {
        let fmt = format_from_index(ui.get_cmp_format_index());
        let stem = first
            .file_stem()
            .or_else(|| first.file_name())
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "archive".to_string());
        let parent = first.parent().unwrap_or_else(|| Path::new("."));
        ui.set_cmp_output_path(SharedString::from(
            parent
                .join(format!("{stem}.{}", fmt.extension()))
                .display()
                .to_string(),
        ));
    }
    st.refresh_compress_summary(ui);
    ui.set_show_compress_dialog(true);
}

fn st_timestamp() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn handle_worker_event(ui: &MainWindow, state: &Rc<RefCell<AppState>>, ev: WorkerEvent) {
    match ev {
        WorkerEvent::EngineReady { dll_path } => {
            ui.set_stats_label(SharedString::from(format!(
                "就绪 · {}",
                dll_path.file_name().unwrap_or_default().to_string_lossy()
            )));
        }
        WorkerEvent::EngineMissing { message } => {
            ui.set_status_message(SharedString::from(message));
            ui.set_status_is_error(true);
        }
        WorkerEvent::ArchiveOpened {
            info,
            entries,
            smart_hint,
        } => {
            let archive_name = info
                .path
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| info.path.display().to_string());

            let file_count = entries.iter().filter(|e| !e.is_dir).count();
            let dir_count = entries.iter().filter(|e| e.is_dir).count();
            let ratio_text = match info.total_pack_size {
                Some(ps) if info.total_size > 0 => {
                    format!("{:.1}%", (ps as f64 / info.total_size as f64) * 100.0)
                }
                _ => "—".to_string(),
            };

            ui.set_window_title(SharedString::from(format!("{archive_name} — zipp")));
            ui.set_has_archive(true);
            ui.set_archive_path(SharedString::from(info.path.display().to_string()));
            ui.set_archive_name(SharedString::from(archive_name.as_str()));
            ui.set_format_label(SharedString::from(info.format_name.to_uppercase()));
            ui.set_stats_label(SharedString::from(format!(
                "{} 项 · {}",
                info.entry_count,
                format_bytes(info.total_size)
            )));
            ui.set_summary_files(SharedString::from(file_count.to_string()));
            ui.set_summary_dirs(SharedString::from(dir_count.to_string()));
            ui.set_summary_total_size(SharedString::from(format_bytes(info.total_size)));
            ui.set_summary_pack_size(SharedString::from(
                info.total_pack_size
                    .map(format_bytes)
                    .unwrap_or_else(|| "—".to_string()),
            ));
            ui.set_summary_ratio(SharedString::from(ratio_text));
            ui.set_encoding_label(SharedString::from(encoding_display_label(
                ui.get_encoding_index(),
                info.detected_encoding.as_deref(),
            )));
            ui.set_header_encrypted(info.header_encrypted);
            ui.set_has_encrypted_entries(info.has_encrypted_entries);
            ui.set_smart_hint(SharedString::from(smart_hint.unwrap_or_default()));
            ui.set_status_message(SharedString::new());
            ui.set_preview_kind(SharedString::from("empty"));
            ui.set_preview_title(SharedString::new());
            ui.set_preview_meta(SharedString::new());

            let mut st = state.borrow_mut();
            let same_archive = st.archive_path.as_deref() == Some(info.path.as_path());
            st.detected_encoding = info.detected_encoding;
            st.archive_path = Some(info.path);
            st.archive_name = archive_name;
            st.entries = entries;
            if !same_archive {
                st.current_dir.clear();
                st.search_query.clear();
                ui.set_search_query(SharedString::new());
                ui.set_encoding_index(0);
                ui.set_encoding_label(SharedString::from(encoding_display_label(
                    0,
                    st.detected_encoding.as_deref(),
                )));
            }
            st.selected_entry = None;
            st.refresh_view(ui);
        }
        WorkerEvent::OpenFailed { message } => {
            ui.set_status_message(SharedString::from(message));
            ui.set_status_is_error(true);
        }
        WorkerEvent::TaskStarted { title } => {
            ui.set_is_busy(true);
            ui.set_progress_title(SharedString::from(title));
            ui.set_progress_entry(SharedString::new());
            ui.set_progress_value(0.0);
            ui.set_progress_bytes(SharedString::new());
            ui.set_progress_cancelling(false);
            ui.set_show_progress_dialog(true);
        }
        WorkerEvent::TaskProgress {
            completed,
            total,
            entry,
        } => {
            let ratio = if total > 0 {
                (completed as f64 / total as f64).clamp(0.0, 1.0) as f32
            } else {
                0.0
            };
            ui.set_progress_value(ratio);
            ui.set_progress_bytes(SharedString::from(format!(
                "{} / {}",
                format_bytes(completed),
                format_bytes(total)
            )));
            if let Some(name) = entry {
                ui.set_progress_entry(SharedString::from(name));
            }
        }
        WorkerEvent::TaskFinished { ok, message } => {
            ui.set_is_busy(false);
            ui.set_show_progress_dialog(false);
            ui.set_show_conflict_dialog(false);
            ui.set_show_password_dialog(false);
            ui.set_status_message(SharedString::from(message));
            ui.set_status_is_error(!ok);
        }
        WorkerEvent::PreviewReady(payload) => match payload {
            PreviewPayload::Text { title, meta, text } => {
                ui.set_preview_title(SharedString::from(title));
                ui.set_preview_meta(SharedString::from(meta));
                ui.set_preview_text(SharedString::from(text));
                ui.set_preview_kind(SharedString::from("text"));
            }
            PreviewPayload::Image {
                title,
                meta,
                width,
                height,
                rgba,
            } => {
                let mut buf = SharedPixelBuffer::<Rgba8Pixel>::new(width, height);
                buf.make_mut_bytes().copy_from_slice(&rgba);
                ui.set_preview_image(Image::from_rgba8(buf));
                ui.set_preview_title(SharedString::from(title));
                ui.set_preview_meta(SharedString::from(meta));
                ui.set_preview_kind(SharedString::from("image"));
            }
            PreviewPayload::Info {
                title,
                meta,
                message,
            } => {
                ui.set_preview_title(SharedString::from(title));
                ui.set_preview_meta(SharedString::from(meta));
                ui.set_preview_text(SharedString::from(message));
                ui.set_preview_kind(SharedString::from("info"));
            }
            PreviewPayload::Error { title, message } => {
                ui.set_preview_title(SharedString::from(title));
                ui.set_preview_meta(SharedString::new());
                ui.set_preview_text(SharedString::from(message));
                ui.set_preview_kind(SharedString::from("error"));
            }
        },
        WorkerEvent::RequestPassword {
            archive_name,
            stage,
            error_message,
            reply,
        } => {
            state.borrow_mut().pending_pw_reply = Some(reply);
            ui.set_archive_name(SharedString::from(archive_name));
            ui.set_pw_stage_label(SharedString::from(match stage {
                PasswordStage::OpenHeader => "包头加密",
                PasswordStage::ExtractContent => "内容加密",
            }));
            ui.set_pw_error_message(SharedString::from(error_message.unwrap_or_default()));
            ui.set_pw_input(SharedString::new());
            ui.set_show_password_dialog(true);
        }
        WorkerEvent::RequestConflict { info, reply } => {
            state.borrow_mut().pending_conflict_reply = Some(reply);
            ui.set_conflict_path(SharedString::from(info.destination_path.display().to_string()));
            ui.set_conflict_existing_size(SharedString::from(format_bytes(info.existing_size)));
            ui.set_conflict_existing_mtime(SharedString::from(format_time(info.existing_mtime)));
            ui.set_conflict_incoming_size(SharedString::from(format_bytes(info.incoming_size)));
            ui.set_conflict_incoming_mtime(SharedString::from(format_time(info.incoming_mtime)));
            ui.set_conflict_apply_all(false);
            ui.set_show_conflict_dialog(true);
        }
        WorkerEvent::ExternalReady { temp_file } => {
            let path_str = temp_file.to_string_lossy().into_owned();
            if is_nested_archive(&path_str) {
                if let Ok(exe) = std::env::current_exe() {
                    let _ = std::process::Command::new(exe).arg(&temp_file).spawn();
                    return;
                }
            }
            #[cfg(windows)]
            {
                let _ = std::process::Command::new("cmd")
                    .args(["/C", "start", "", &path_str])
                    .spawn();
            }
            #[cfg(not(windows))]
            {
                let _ = std::process::Command::new("xdg-open").arg(&temp_file).spawn();
            }
        }
        WorkerEvent::AskCleanup { paths, reason } => {
            let count = paths.len() as i32;
            state.borrow_mut().pending_cleanup_paths = paths;
            ui.set_cleanup_reason(SharedString::from(reason));
            ui.set_cleanup_item_count(count);
            ui.set_show_cleanup_dialog(true);
        }
        WorkerEvent::PasswordsListed { labels } => {
            let model: Vec<SharedString> = labels.into_iter().map(SharedString::from).collect();
            ui.set_pwbook_labels(ModelRc::new(VecModel::from(model)));
        }
    }
}
