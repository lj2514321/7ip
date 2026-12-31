use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;
use std::thread;

use zipp_7z::SevenZipEngine;
use zipp_core::{
    plan_smart_extract, ArchiveEngine, ArchiveEntry, ArchiveHandle, ArchiveInfo, CompressOptions,
    ConflictAction, ConflictInfo, EngineError, EntryId, ExtractOptions, PasswordAttempt,
    PasswordStage, PasswordStateMachine, ProgressEvent,
};
use zipp_keyring::default_password_store;
use zipp_os::default_shell_integration;

use crate::format::{preview_kind_for_path, PreviewKind, MAX_IMAGE_PREVIEW_BYTES, MAX_TEXT_PREVIEW_BYTES};

#[derive(Debug)]
pub enum WorkerCmd {
    Open {
        path: PathBuf,
        encoding_override: Option<String>,
    },
    Extract {
        destination: PathBuf,
        smart: bool,
        test_only: bool,
        open_folder_after: bool,
        recycle_source_after: bool,
    },
    Preview {
        entry_id: EntryId,
        path: String,
        size: u64,
    },
    OpenExternal {
        entry_id: EntryId,
        path: String,
    },
    ExtractForDrag {
        full_path: String,
        is_dir: bool,
        reply: Sender<Result<Vec<PathBuf>, String>>,
    },
    Compress {
        options: CompressOptions,
    },
    ListPasswords,
    DeletePassword {
        label: String,
    },
    ClearPasswords,
    Shutdown,
}

#[derive(Debug, Clone)]
pub enum PreviewPayload {
    Text {
        title: String,
        meta: String,
        text: String,
    },
    Image {
        title: String,
        meta: String,
        width: u32,
        height: u32,
        rgba: Vec<u8>,
    },
    Info {
        title: String,
        meta: String,
        message: String,
    },
    Error {
        title: String,
        message: String,
    },
}

#[derive(Debug)]
pub enum WorkerEvent {
    EngineReady {
        dll_path: PathBuf,
    },
    EngineMissing {
        message: String,
    },
    ArchiveOpened {
        info: ArchiveInfo,
        entries: Vec<ArchiveEntry>,
        smart_hint: Option<String>,
    },
    OpenFailed {
        message: String,
    },
    TaskStarted {
        title: String,
    },
    TaskProgress {
        completed: u64,
        total: u64,
        entry: Option<String>,
    },
    TaskFinished {
        ok: bool,
        message: String,
    },
    PreviewReady(PreviewPayload),
    RequestPassword {
        archive_name: String,
        stage: PasswordStage,
        error_message: Option<String>,
        reply: Sender<Option<(String, bool)>>,
    },
    RequestConflict {
        info: ConflictInfo,
        reply: Sender<(Option<ConflictAction>, bool)>,
    },
    ExternalReady {
        temp_file: PathBuf,
    },
    AskCleanup {
        paths: Vec<PathBuf>,
        reason: String,
    },
    PasswordsListed {
        labels: Vec<String>,
    },
}

pub struct WorkerHandle {
    pub tx: Sender<WorkerCmd>,
    pub cancel_flag: Arc<AtomicBool>,
}

pub fn spawn_worker<F>(on_event: F) -> WorkerHandle
where
    F: Fn(WorkerEvent) + Send + 'static,
{
    let (tx, rx): (Sender<WorkerCmd>, Receiver<WorkerCmd>) = mpsc::channel();
    let cancel_flag = Arc::new(AtomicBool::new(false));
    let cancel_clone = Arc::clone(&cancel_flag);

    thread::spawn(move || {
        let engine = match SevenZipEngine::load_default() {
            Ok(e) => {
                on_event(WorkerEvent::EngineReady {
                    dll_path: e.dll_path().to_path_buf(),
                });
                e
            }
            Err(err) => {
                on_event(WorkerEvent::EngineMissing {
                    message: format!("未找到 7z.dll：{err}"),
                });
                return;
            }
        };

        let keyring = default_password_store();
        let shell = default_shell_integration();
        let mut current: Option<Box<dyn ArchiveHandle>> = None;
        let mut current_path: Option<PathBuf> = None;
        let mut session_password: Option<String> = None;
        let mut drag_seq: u64 = 0;
        let temp_root = std::env::temp_dir().join("zipp-preview");
        let drag_root = std::env::temp_dir().join("zipp-drag");

        while let Ok(cmd) = rx.recv() {
            match cmd {
                WorkerCmd::Shutdown => break,
                WorkerCmd::Open {
                    path,
                    encoding_override,
                } => {
                    let archive_name = path
                        .file_name()
                        .map(|s| s.to_string_lossy().into_owned())
                        .unwrap_or_else(|| path.display().to_string());

                    if current_path.as_deref() != Some(path.as_path()) {
                        session_password = None;
                    }

                    let mut saved_pw = keyring.list().unwrap_or_default();
                    if let Some(ref sp) = session_password {
                        saved_pw.insert(0, sp.clone());
                    }

                    let mut sm = PasswordStateMachine::new(saved_pw);
                    let mut last_error: Option<String> = None;
                    let mut opened: Option<Box<dyn ArchiveHandle>> = None;

                    loop {
                        let mut provided: Option<String> = None;
                        let mut pw_cb = |stage: PasswordStage| {
                            match sm.next_auto() {
                                PasswordAttempt::Candidate(pw) => {
                                    provided = Some(pw.clone());
                                    return Some(pw);
                                }
                                PasswordAttempt::Exhausted => return None,
                                PasswordAttempt::NeedUserPrompt => {}
                            }
                            if !sm.record_manual_attempt() {
                                return None;
                            }
                            let (rtx, rrx) = mpsc::channel();
                            on_event(WorkerEvent::RequestPassword {
                                archive_name: archive_name.clone(),
                                stage,
                                error_message: last_error.clone(),
                                reply: rtx,
                            });
                            if let Ok(Some((pw, remember))) = rrx.recv() {
                                if remember {
                                    let _ = keyring.save(&archive_name, &pw);
                                }
                                provided = Some(pw.clone());
                                Some(pw)
                            } else {
                                None
                            }
                        };

                        match engine.open(&path, encoding_override.as_deref(), Some(&mut pw_cb)) {
                            Ok(h) => {
                                if let Some(pw) = provided {
                                    sm.mark_succeeded(pw.clone());
                                    session_password = Some(pw);
                                }
                                opened = Some(h);
                                break;
                            }
                            Err(EngineError::WrongPassword { .. }) => {
                                last_error = Some("密码不正确，请重试。".to_string());
                                continue;
                            }
                            Err(EngineError::PasswordRequired { .. }) => {
                                on_event(WorkerEvent::OpenFailed {
                                    message: "已取消输入密码，未打开压缩包。".to_string(),
                                });
                                break;
                            }
                            Err(err) => {
                                on_event(WorkerEvent::OpenFailed {
                                    message: format!("打开失败：{err}"),
                                });
                                break;
                            }
                        }
                    }

                    if let Some(handle) = opened {
                        let info = handle.info().clone();
                        let entries = handle.entries().to_vec();
                        let smart_hint = plan_smart_extract(&path, &path, &entries)
                            .generic_single_folder_hint
                            .map(|name| format!("单目录「{name}」"));
                        current_path = Some(path);
                        current = Some(handle);
                        on_event(WorkerEvent::ArchiveOpened {
                            info,
                            entries,
                            smart_hint,
                        });
                    }
                }
                WorkerCmd::Extract {
                    destination,
                    smart,
                    test_only,
                    open_folder_after,
                    recycle_source_after,
                } => {
                    let Some(handle) = current.as_mut() else {
                        continue;
                    };
                    let archive_path = current_path.clone().unwrap_or_default();
                    let archive_name = archive_path
                        .file_name()
                        .map(|s| s.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "archive".to_string());

                    let final_dest = if test_only {
                        destination
                    } else if smart {
                        plan_smart_extract(&archive_path, &destination, handle.entries()).target_dir
                    } else {
                        destination
                    };

                    cancel_clone.store(false, Ordering::SeqCst);
                    on_event(WorkerEvent::TaskStarted {
                        title: if test_only {
                            "正在测试完整性…".to_string()
                        } else {
                            "正在解压…".to_string()
                        },
                    });

                    let mut conflict_all: Option<ConflictAction> = None;
                    let mut saved_pw = keyring.list().unwrap_or_default();
                    if let Some(ref sp) = session_password {
                        saved_pw.insert(0, sp.clone());
                    }
                    let mut sm = PasswordStateMachine::new(saved_pw);
                    let mut last_pw_err: Option<String> = None;

                    loop {
                        let mut opts = ExtractOptions::new(&final_dest);
                        opts.test_only = test_only;
                        opts.default_conflict_action =
                            conflict_all.unwrap_or(ConflictAction::Prompt);
                        let mut provided_pw: Option<String> = None;

                        let mut progress_cb = |ev: ProgressEvent| {
                            if cancel_clone.load(Ordering::SeqCst) {
                                return false;
                            }
                            match ev {
                                ProgressEvent::Total { total_bytes } => {
                                    on_event(WorkerEvent::TaskProgress {
                                        completed: 0,
                                        total: total_bytes,
                                        entry: None,
                                    });
                                }
                                ProgressEvent::Update {
                                    completed_bytes,
                                    total_bytes,
                                    current_entry,
                                } => {
                                    on_event(WorkerEvent::TaskProgress {
                                        completed: completed_bytes,
                                        total: total_bytes,
                                        entry: current_entry,
                                    });
                                }
                            }
                            true
                        };

                        let mut conflict_cb = |info: &ConflictInfo| -> ConflictAction {
                            if let Some(action) = conflict_all {
                                return action;
                            }
                            let (rtx, rrx) = mpsc::channel();
                            on_event(WorkerEvent::RequestConflict {
                                info: info.clone(),
                                reply: rtx,
                            });
                            match rrx.recv() {
                                Ok((Some(action), apply_all)) => {
                                    if apply_all {
                                        conflict_all = Some(action);
                                    }
                                    action
                                }
                                _ => {
                                    cancel_clone.store(true, Ordering::SeqCst);
                                    ConflictAction::Skip
                                }
                            }
                        };

                        let mut pw_cb = |stage: PasswordStage| -> Option<String> {
                            match sm.next_auto() {
                                PasswordAttempt::Candidate(pw) => {
                                    provided_pw = Some(pw.clone());
                                    return Some(pw);
                                }
                                PasswordAttempt::Exhausted => return None,
                                PasswordAttempt::NeedUserPrompt => {}
                            }
                            if !sm.record_manual_attempt() {
                                return None;
                            }
                            let (rtx, rrx) = mpsc::channel();
                            on_event(WorkerEvent::RequestPassword {
                                archive_name: archive_name.clone(),
                                stage,
                                error_message: last_pw_err.clone(),
                                reply: rtx,
                            });
                            if let Ok(Some((pw, remember))) = rrx.recv() {
                                if remember {
                                    let _ = keyring.save(&archive_name, &pw);
                                }
                                provided_pw = Some(pw.clone());
                                Some(pw)
                            } else {
                                None
                            }
                        };

                        let result = handle.extract(
                            &opts,
                            Some(&mut progress_cb),
                            Some(&mut conflict_cb),
                            Some(&mut pw_cb),
                        );

                        match result {
                            Ok(report) => {
                                let _ = handle.take_last_created_paths();
                                if let Some(pw) = provided_pw {
                                    sm.mark_succeeded(pw.clone());
                                    session_password = Some(pw);
                                }
                                let mut recycled_note = "";
                                if !test_only && recycle_source_after {
                                    if shell.move_to_recycle_bin(&archive_path).is_ok() {
                                        recycled_note = "（原包已移入回收站）";
                                    }
                                }
                                let msg = if test_only {
                                    format!("完整性测试通过（共 {} 项）。", handle.info().entry_count)
                                } else {
                                    format!(
                                        "解压完成：{} 个文件，跳过 {}，重命名 {}{} → {}",
                                        report.extracted_files,
                                        report.skipped_files,
                                        report.renamed_files,
                                        recycled_note,
                                        final_dest.display()
                                    )
                                };
                                if !test_only && open_folder_after {
                                    let _ = shell.reveal_in_file_manager(&final_dest);
                                }
                                on_event(WorkerEvent::TaskFinished { ok: true, message: msg });
                                break;
                            }
                            Err(EngineError::WrongPassword { .. }) => {
                                let _ = handle.take_last_created_paths();
                                last_pw_err = Some("密码不正确，请重试。".to_string());
                                continue;
                            }
                            Err(EngineError::Cancelled) => {
                                let created = handle.take_last_created_paths();
                                on_event(WorkerEvent::TaskFinished {
                                    ok: false,
                                    message: "任务已取消。".to_string(),
                                });
                                if !test_only && !created.is_empty() {
                                    on_event(WorkerEvent::AskCleanup {
                                        paths: created,
                                        reason: "解压已中途取消。".to_string(),
                                    });
                                }
                                break;
                            }
                            Err(EngineError::PasswordRequired { .. }) => {
                                let _ = handle.take_last_created_paths();
                                on_event(WorkerEvent::TaskFinished {
                                    ok: false,
                                    message: "已取消输入密码。".to_string(),
                                });
                                break;
                            }
                            Err(err) => {
                                let created = handle.take_last_created_paths();
                                let reason = format!("解压失败：{err}");
                                on_event(WorkerEvent::TaskFinished {
                                    ok: false,
                                    message: reason.clone(),
                                });
                                if !test_only && !created.is_empty() {
                                    on_event(WorkerEvent::AskCleanup {
                                        paths: created,
                                        reason,
                                    });
                                }
                                break;
                            }
                        }
                    }
                }
                WorkerCmd::Preview {
                    entry_id,
                    path,
                    size,
                } => {
                    let Some(handle) = current.as_mut() else {
                        continue;
                    };
                    let title = path
                        .rsplit('/')
                        .next()
                        .unwrap_or(&path)
                        .to_string();
                    let kind = preview_kind_for_path(&path);
                    let meta = format!("大小：{}", crate::format::format_bytes(size));

                    match kind {
                        PreviewKind::Other => {
                            on_event(WorkerEvent::PreviewReady(PreviewPayload::Info {
                                title,
                                meta,
                                message: "暂不支持内置预览此格式。\n可双击或点击「外部打开」用系统程序查看。".to_string(),
                            }));
                        }
                        PreviewKind::Text if size > MAX_TEXT_PREVIEW_BYTES => {
                            on_event(WorkerEvent::PreviewReady(PreviewPayload::Info {
                                title,
                                meta,
                                message: "文本超过 2 MB 预览上限。\n请点击「外部打开」查看完整内容。".to_string(),
                            }));
                        }
                        PreviewKind::Image if size > MAX_IMAGE_PREVIEW_BYTES => {
                            on_event(WorkerEvent::PreviewReady(PreviewPayload::Info {
                                title,
                                meta,
                                message: "图片超过 20 MB 预览上限。\n请点击「外部打开」查看。".to_string(),
                            }));
                        }
                        PreviewKind::Text => {
                            match handle.extract_entry_to_memory(
                                entry_id,
                                MAX_TEXT_PREVIEW_BYTES,
                                session_password.as_deref(),
                            ) {
                                Ok(bytes) => {
                                    let text = String::from_utf8_lossy(&bytes).into_owned();
                                    on_event(WorkerEvent::PreviewReady(PreviewPayload::Text {
                                        title,
                                        meta,
                                        text,
                                    }));
                                }
                                Err(err) => {
                                    on_event(WorkerEvent::PreviewReady(PreviewPayload::Error {
                                        title,
                                        message: format!("无法读取预览：{err}"),
                                    }));
                                }
                            }
                        }
                        PreviewKind::Image => {
                            match handle.extract_entry_to_memory(
                                entry_id,
                                MAX_IMAGE_PREVIEW_BYTES,
                                session_password.as_deref(),
                            ) {
                                Ok(bytes) => match image::load_from_memory(&bytes) {
                                    Ok(img) => {
                                        let rgba = img.to_rgba8();
                                        let (width, height) = rgba.dimensions();
                                        on_event(WorkerEvent::PreviewReady(PreviewPayload::Image {
                                            title,
                                            meta: format!("{meta} · {width}×{height}"),
                                            width,
                                            height,
                                            rgba: rgba.into_raw(),
                                        }));
                                    }
                                    Err(err) => {
                                        on_event(WorkerEvent::PreviewReady(PreviewPayload::Error {
                                            title,
                                            message: format!("图片解码失败：{err}"),
                                        }));
                                    }
                                },
                                Err(err) => {
                                    on_event(WorkerEvent::PreviewReady(PreviewPayload::Error {
                                        title,
                                        message: format!("无法读取图片：{err}"),
                                    }));
                                }
                            }
                        }
                    }
                }
                WorkerCmd::Compress { options } => {
                    cancel_clone.store(false, Ordering::SeqCst);
                    on_event(WorkerEvent::TaskStarted {
                        title: "正在创建压缩包…".to_string(),
                    });
                    let mut progress_cb = |ev: ProgressEvent| {
                        if cancel_clone.load(Ordering::SeqCst) {
                            return false;
                        }
                        match ev {
                            ProgressEvent::Total { total_bytes } => {
                                on_event(WorkerEvent::TaskProgress {
                                    completed: 0,
                                    total: total_bytes,
                                    entry: None,
                                });
                            }
                            ProgressEvent::Update {
                                completed_bytes,
                                total_bytes,
                                current_entry,
                            } => {
                                on_event(WorkerEvent::TaskProgress {
                                    completed: completed_bytes,
                                    total: total_bytes,
                                    entry: current_entry,
                                });
                            }
                        }
                        true
                    };

                    match engine.compress(&options, Some(&mut progress_cb)) {
                        Ok(report) => {
                            let ratio = if report.input_bytes > 0 {
                                format!(
                                    "（{:.1}%）",
                                    (report.output_bytes as f64 / report.input_bytes as f64) * 100.0
                                )
                            } else {
                                String::new()
                            };
                            let vol_note = if report.output_files.len() > 1 {
                                format!("，共 {} 卷", report.output_files.len())
                            } else {
                                String::new()
                            };
                            let msg = format!(
                                "压缩完成：{} 个文件（忽略 {}）{} → {}{}",
                                report.files_added,
                                report.excluded_count,
                                ratio,
                                report.output_files[0].display(),
                                vol_note
                            );
                            on_event(WorkerEvent::TaskFinished { ok: true, message: msg });
                        }
                        Err(EngineError::Cancelled) => {
                            on_event(WorkerEvent::TaskFinished {
                                ok: false,
                                message: "已取消压缩，并清理了未完成的输出文件。".to_string(),
                            });
                        }
                        Err(err) => {
                            on_event(WorkerEvent::TaskFinished {
                                ok: false,
                                message: format!("压缩失败：{err}"),
                            });
                        }
                    }
                }
                WorkerCmd::ListPasswords => {
                    let labels = keyring
                        .list_entries()
                        .map(|v| v.into_iter().map(|(l, _)| l).collect())
                        .unwrap_or_default();
                    on_event(WorkerEvent::PasswordsListed { labels });
                }
                WorkerCmd::DeletePassword { label } => {
                    let _ = keyring.remove(&label);
                    let labels = keyring
                        .list_entries()
                        .map(|v| v.into_iter().map(|(l, _)| l).collect())
                        .unwrap_or_default();
                    on_event(WorkerEvent::PasswordsListed { labels });
                }
                WorkerCmd::ClearPasswords => {
                    if let Ok(entries) = keyring.list_entries() {
                        for (label, _) in entries {
                            let _ = keyring.remove(&label);
                        }
                    }
                    on_event(WorkerEvent::PasswordsListed { labels: Vec::new() });
                }
                WorkerCmd::ExtractForDrag {
                    full_path,
                    is_dir,
                    reply,
                } => {
                    let Some(handle) = current.as_mut() else {
                        let _ = reply.send(Err("no archive open".to_string()));
                        continue;
                    };
                    let clean_target = full_path.trim_matches('/');
                    let prefix = format!("{clean_target}/");
                    let indices: Vec<EntryId> = if is_dir {
                        handle
                            .entries()
                            .iter()
                            .filter(|e| {
                                let p = e.path.trim_matches('/');
                                p == clean_target || p.starts_with(&prefix)
                            })
                            .map(|e| e.id)
                            .collect()
                    } else {
                        handle
                            .entries()
                            .iter()
                            .filter(|e| e.path.trim_matches('/') == clean_target)
                            .map(|e| e.id)
                            .collect()
                    };

                    if indices.is_empty() {
                        let _ = reply.send(Err(format!("entry not found: {full_path}")));
                        continue;
                    }

                    drag_seq += 1;
                    let stage_dir = drag_root.join(format!("{}-{drag_seq}", std::process::id()));
                    if let Err(err) = std::fs::create_dir_all(&stage_dir) {
                        let _ = reply.send(Err(format!("failed to create drag temp dir: {err}")));
                        continue;
                    }

                    let mut opts = ExtractOptions::new(&stage_dir);
                    opts.indices = Some(indices);
                    opts.password = session_password.clone();
                    opts.default_conflict_action = ConflictAction::Overwrite;

                    match handle.extract(&opts, None, None, None) {
                        Ok(_) => {
                            let _ = handle.take_last_created_paths();
                            match zipp_core::sanitize_archive_path(clean_target) {
                                Ok(rel) => {
                                    let out_path = stage_dir.join(rel);
                                    if out_path.exists() {
                                        let _ = reply.send(Ok(vec![out_path]));
                                    } else {
                                        let _ = reply.send(Err(
                                            "extracted drag target missing on disk".to_string(),
                                        ));
                                    }
                                }
                                Err(err) => {
                                    let _ = reply.send(Err(format!("unsafe path: {err}")));
                                }
                            }
                        }
                        Err(err) => {
                            let _ = handle.take_last_created_paths();
                            let _ = reply.send(Err(format!("drag extract failed: {err}")));
                        }
                    }
                }
                WorkerCmd::OpenExternal { entry_id, path } => {
                    let Some(handle) = current.as_mut() else {
                        continue;
                    };
                    let session_dir = temp_root.join(format!("{}", std::process::id()));
                    let _ = std::fs::create_dir_all(&session_dir);
                    let mut opts = ExtractOptions::new(&session_dir);
                    opts.indices = Some(vec![entry_id]);
                    opts.password = session_password.clone();
                    opts.default_conflict_action = ConflictAction::Overwrite;
                    match handle.extract(&opts, None, None, None) {
                        Ok(_) => {
                            if let Ok(rel) = zipp_core::sanitize_archive_path(&path) {
                                let target = session_dir.join(rel);
                                if target.exists() {
                                    on_event(WorkerEvent::ExternalReady { temp_file: target });
                                }
                            }
                        }
                        Err(err) => {
                            on_event(WorkerEvent::TaskFinished {
                                ok: false,
                                message: format!("临时解压失败：{err}"),
                            });
                        }
                    }
                }
            }
        }

        // Best-effort cleanup of temp preview files created by this window process.
        let session_dir = temp_root.join(format!("{}", std::process::id()));
        if session_dir.exists() {
            let _ = std::fs::remove_dir_all(session_dir);
        }
    });

    WorkerHandle { tx, cancel_flag }
}
