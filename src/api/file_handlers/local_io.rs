use super::*;

const MAX_LOCAL_DIR_FILES: usize = 50_000;
/// Individual uploads that may fail in a row before the rest of a folder is reported as missed.
const MAX_CONSECUTIVE_FAILURES: usize = 5;

fn is_windows_reserved_device_name(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name).trim_end();
    let upper = stem.to_ascii_uppercase();
    matches!(upper.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || matches!(
            upper.as_bytes(),
            [b'C', b'O', b'M', b'1'..=b'9'] | [b'L', b'P', b'T', b'1'..=b'9']
        )
}

fn validate_single_filename(raw: &str) -> Result<String, ApiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 255
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains(['/', '\\', '\0', ':'])
        || is_windows_reserved_device_name(trimmed)
    {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "Invalid filename; path separators, traversal segments, alternate streams, and reserved device names are forbidden",
        ));
    }
    let mut comps = std::path::Path::new(trimmed).components();
    match (comps.next(), comps.next()) {
        (Some(std::path::Component::Normal(_)), None) => Ok(trimmed.to_string()),
        _ => Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "Invalid filename; must be a single relative filename",
        )),
    }
}

fn validate_no_parent_traversal(path: &std::path::Path) -> Result<(), ApiError> {
    if path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "Destination directory must not contain '..' traversal segments",
        ));
    }
    Ok(())
}

fn normalize_path_for_prefix_check(path: &std::path::Path) -> std::path::PathBuf {
    let resolved = match std::fs::canonicalize(path) {
        Ok(c) => c,
        Err(_) => {
            // Canonicalize the nearest existing ancestor so missing paths under symlinked
            // parents (e.g., /var/run -> /run) still match canonical protected roots.
            let mut tail = Vec::new();
            let mut cur = path;
            let mut base = None;
            while let Some(name) = cur.file_name() {
                tail.push(name.to_os_string());
                let Some(parent) = cur.parent() else {
                    break;
                };
                if parent.as_os_str().is_empty() {
                    break;
                }
                if let Ok(canon) = std::fs::canonicalize(parent) {
                    base = Some(canon);
                    break;
                }
                cur = parent;
            }
            if let Some(mut rebuilt) = base {
                for seg in tail.into_iter().rev() {
                    rebuilt.push(seg);
                }
                rebuilt
            } else {
                path.to_path_buf()
            }
        }
    };
    #[cfg(windows)]
    {
        let s = resolved.to_string_lossy();
        let stripped = if let Some(unc) = s.strip_prefix(r"\\?\UNC\") {
            format!(r"\\{unc}")
        } else {
            s.strip_prefix(r"\\?\").unwrap_or(&s).to_string()
        };
        std::path::PathBuf::from(stripped.to_ascii_lowercase())
    }
    #[cfg(not(windows))]
    {
        resolved
    }
}

fn collect_protected_backdit_roots(state: &ApiState) -> Vec<std::path::PathBuf> {
    let cfg = state.config.active();
    let mut roots = vec![
        normalize_path_for_prefix_check(&cfg.storage.data_dir),
        normalize_path_for_prefix_check(&cfg.storage.chunks_dir),
    ];
    if let Some(cfg_dir) = state.config.path().parent()
        && !cfg_dir.as_os_str().is_empty()
    {
        roots.push(normalize_path_for_prefix_check(cfg_dir));
    }
    if let Ok(default_cfg_dir) = crate::paths::try_config_dir() {
        roots.push(normalize_path_for_prefix_check(&default_cfg_dir));
    }
    if let Ok(default_data_dir) = crate::paths::try_data_dir() {
        roots.push(normalize_path_for_prefix_check(&default_data_dir));
    }
    roots
}

fn is_within_protected_roots(path: &std::path::Path, roots: &[std::path::PathBuf]) -> bool {
    let normalized = normalize_path_for_prefix_check(path);
    roots.iter().any(|root| normalized.starts_with(root))
}

fn truncate_pack_member_name(name: &str) -> String {
    if name.len() <= 255 {
        return name.to_string();
    }
    let mut out = String::new();
    for ch in name.chars() {
        if out.len() + ch.len_utf8() > 255 {
            break;
        }
        out.push(ch);
    }
    out
}

enum LocalUploadTarget {
    File {
        path: std::path::PathBuf,
        name: String,
    },
    Directory {
        root: std::path::PathBuf,
        files: Vec<(std::path::PathBuf, String, u64)>,
        skipped: SkippedEntries,
    },
}

const MAX_REPORTED_SKIPS: usize = 100;

/// Folder entries left out of a backup, so the caller can be told instead of guessing.
#[derive(Default)]
struct SkippedEntries {
    count: usize,
    examples: Vec<String>,
}

impl SkippedEntries {
    fn add(&mut self, path: &std::path::Path, reason: impl std::fmt::Display) {
        tracing::warn!(path = %path.display(), %reason, "Skipped during local folder backup");
        self.count += 1;
        if self.examples.len() < MAX_REPORTED_SKIPS {
            self.examples.push(format!("{}: {reason}", path.display()));
        }
    }
}

#[cfg(windows)]
fn is_reparse_point(meta: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(not(windows))]
fn is_reparse_point(_meta: &std::fs::Metadata) -> bool {
    false
}

fn collect_local_dir_files(
    dir: &std::path::Path,
    protected_roots: &[std::path::PathBuf],
    visited_dirs: &mut std::collections::HashSet<std::path::PathBuf>,
    out: &mut Vec<(std::path::PathBuf, String, u64)>,
    skipped: &mut SkippedEntries,
    max_files: usize,
) -> Result<(), ApiError> {
    let canonical = std::fs::canonicalize(dir)
        .map_err(|e| ApiError::from_source(StatusCode::BAD_REQUEST, e, "upload_local_dir"))?;
    if is_within_protected_roots(&canonical, protected_roots) {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "Uploading Backdit internal config, metadata, or shard storage directories is forbidden",
        ));
    }
    if !visited_dirs.insert(canonical.clone()) {
        return Ok(());
    }
    let mut entries = Vec::new();
    for entry in std::fs::read_dir(&canonical)
        .map_err(|e| ApiError::from_source(StatusCode::BAD_REQUEST, e, "upload_local_dir"))?
    {
        match entry {
            Ok(entry) => entries.push(entry),
            Err(error) => skipped.add(&canonical, error),
        }
    }
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let path = entry.path();
        let sym_meta = match std::fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(error) => {
                skipped.add(&path, error);
                continue;
            }
        };
        if sym_meta.file_type().is_symlink() || is_reparse_point(&sym_meta) {
            skipped.add(&path, "links are not followed");
            continue;
        }
        if sym_meta.is_dir() {
            if let Err(error) = std::fs::read_dir(&path) {
                skipped.add(&path, error);
                continue;
            }
            collect_local_dir_files(
                &path,
                protected_roots,
                visited_dirs,
                out,
                skipped,
                max_files,
            )?;
        } else if sym_meta.is_file() {
            let canonical_file = match std::fs::canonicalize(&path) {
                Ok(canonical) => canonical,
                Err(error) => {
                    skipped.add(&path, error);
                    continue;
                }
            };
            if is_within_protected_roots(&canonical_file, protected_roots) {
                return Err(ApiError::new(
                    StatusCode::FORBIDDEN,
                    "Uploading Backdit internal config, metadata, or shard storage directories is forbidden",
                ));
            }
            if let Err(error) = std::fs::File::open(&canonical_file) {
                skipped.add(&path, error);
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.is_empty() || matches!(name.as_str(), "." | "..") {
                continue;
            }
            if out.len() >= max_files {
                return Err(ApiError::new(
                    StatusCode::BAD_REQUEST,
                    format!(
                        "Folder has more than {max_files} files; nothing was queued. Back up its subfolders separately"
                    ),
                ));
            }
            out.push((
                canonical_file,
                truncate_pack_member_name(&name),
                sym_meta.len(),
            ));
        } else {
            skipped.add(&path, "not a regular file");
        }
    }
    Ok(())
}

/// POST /api/v1/files/upload-local - Stream a local file or folder directly from disk (zero staging copy).
pub async fn upload_local(
    State(state): State<Arc<ApiState>>,
    Json(payload): Json<LocalUploadRequest>,
) -> Result<(StatusCode, Json<LocalUploadResponse>), ApiError> {
    let raw_path = payload.path.trim().to_string();
    if raw_path.is_empty() || raw_path.contains('\0') {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "Local source path must be a non-empty valid path",
        ));
    }

    let protected_roots = collect_protected_backdit_roots(&state);
    let controller = crate::api::owner_uploads::controller(&state).await?;
    let profile = payload
        .stripe_mib
        .and_then(|m| crate::metadata::StripeProfile::new(m).ok())
        .unwrap_or_else(|| controller.default_stripe_profile());
    let overwrite_id = payload.overwrite_file_id;

    let target = state
        .workers
        .spawn_blocking(move || -> Result<LocalUploadTarget, ApiError> {
            let canonical = std::fs::canonicalize(&raw_path).map_err(|e| match e.kind() {
                std::io::ErrorKind::NotFound => ApiError::new(
                    StatusCode::NOT_FOUND,
                    format!("Local path does not exist: {raw_path}"),
                ),
                std::io::ErrorKind::PermissionDenied => ApiError::new(
                    StatusCode::FORBIDDEN,
                    format!("Local path is not readable: {raw_path}"),
                ),
                _ => ApiError::from_source(StatusCode::BAD_REQUEST, e, "upload_local"),
            })?;
            if is_within_protected_roots(&canonical, &protected_roots) {
                return Err(ApiError::new(
                    StatusCode::FORBIDDEN,
                    "Uploading Backdit internal config, metadata, or shard storage directories is forbidden",
                ));
            }
            let meta = std::fs::metadata(&canonical).map_err(|e| {
                ApiError::from_source(StatusCode::BAD_REQUEST, e, "upload_local_meta")
            })?;
            if meta.is_file() {
                std::fs::File::open(&canonical).map_err(|e| match e.kind() {
                    std::io::ErrorKind::PermissionDenied => ApiError::new(
                        StatusCode::FORBIDDEN,
                        format!("File is not readable: {}", canonical.display()),
                    ),
                    _ => ApiError::from_source(StatusCode::BAD_REQUEST, e, "upload_local_open"),
                })?;
                let name = canonical
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .filter(|n| !n.is_empty())
                    .unwrap_or_else(|| "unnamed".to_string());
                Ok(LocalUploadTarget::File {
                    path: canonical,
                    name,
                })
            } else if meta.is_dir() {
                if overwrite_id.is_some() {
                    return Err(ApiError::new(
                        StatusCode::BAD_REQUEST,
                        "overwrite_file_id cannot be used when uploading a directory",
                    ));
                }
                let mut visited = std::collections::HashSet::new();
                let mut files = Vec::new();
                let mut skipped = SkippedEntries::default();
                collect_local_dir_files(
                    &canonical,
                    &protected_roots,
                    &mut visited,
                    &mut files,
                    &mut skipped,
                    MAX_LOCAL_DIR_FILES,
                )?;
                if files.is_empty() {
                    return Err(ApiError::new(
                        StatusCode::BAD_REQUEST,
                        "Selected directory contains no readable regular files",
                    ));
                }
                Ok(LocalUploadTarget::Directory {
                    root: canonical,
                    files,
                    skipped,
                })
            } else {
                Err(ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "Local path must be a regular file or directory",
                ))
            }
        })
        .await
        .map_err(|e| {
            ApiError::from_source(StatusCode::INTERNAL_SERVER_ERROR, e, "upload_local_worker")
        })??;

    let mut skipped = SkippedEntries::default();
    let (kind, display_path, queued_files) = match target {
        LocalUploadTarget::File { path, name } => {
            let display = path.to_string_lossy().into_owned();
            let ctrl = controller.clone();
            state.workers.spawn(async move {
                if let Err(error) = ctrl
                    .upload_local_file_with_profile(path.clone(), Some(name), profile, overwrite_id)
                    .await
                {
                    tracing::warn!(path = %path.display(), %error, "Background local-path upload failed");
                }
            });
            ("file".to_string(), display, 1)
        }
        LocalUploadTarget::Directory {
            root,
            files,
            skipped: scan_skipped,
        } => {
            skipped = scan_skipped;
            let display = root.to_string_lossy().into_owned();
            let count = files.len();
            let ctrl = controller.clone();
            state.workers.spawn(async move {
                let pack_limit = crate::packs::PACK_TARGET - crate::packs::PACK_HEADER_BYTES;
                let mut builder: Option<crate::controller::packs::PackBuilder> = None;
                let mut unpacked = Vec::new();
                let mut missed = MissedFiles::default();

                for (file_path, file_name, size) in files {
                    if size > pack_limit {
                        if let Some(pack) = builder.take() {
                            flush_local_pack(&ctrl, pack, &mut missed).await;
                        }
                        if let Err(error) = ctrl
                            .upload_local_file_with_profile(
                                file_path.clone(),
                                Some(file_name),
                                profile,
                                None,
                            )
                            .await
                        {
                            tracing::warn!(path = %file_path.display(), %error, "Background local-path file upload failed");
                            missed.record_unstarted(1, &error);
                        }
                        continue;
                    }

                    if builder.as_ref().is_some_and(|p| p.would_fill(size))
                        && let Some(pack) = builder.take()
                    {
                        flush_local_pack(&ctrl, pack, &mut missed).await;
                    }
                    if builder.is_none() {
                        match crate::controller::packs::PackBuilder::new(&ctrl).await {
                            Ok(pack) => builder = Some(pack),
                            Err(error) => {
                                tracing::warn!(path = %file_path.display(), %error, "No pack available during local folder upload; will upload file individually");
                                unpacked.push((file_path, file_name));
                                continue;
                            }
                        }
                    }
                    if let Some(pack) = builder.as_mut()
                        && let Err(error) = pack.append_path(&file_path, file_name.clone()).await
                    {
                        tracing::warn!(path = %file_path.display(), %error, "Failed appending local file to pack; will retry it individually");
                        unpacked.push((file_path, file_name));
                    }
                }
                if let Some(pack) = builder.take() {
                    flush_local_pack(&ctrl, pack, &mut missed).await;
                }
                // Files that were locked, changed, or could not use a pack get one direct attempt.
                let mut failures = 0;
                let mut unpacked = unpacked.into_iter();
                while failures < MAX_CONSECUTIVE_FAILURES
                    && let Some((file_path, file_name)) = unpacked.next()
                {
                    if let Err(error) = ctrl
                        .upload_local_file_with_profile(
                            file_path.clone(),
                            Some(file_name),
                            profile,
                            None,
                        )
                        .await
                    {
                        tracing::warn!(path = %file_path.display(), %error, "Local file was not backed up during folder upload");
                        missed.record_unstarted(1, &error);
                        // An unreadable file says nothing about whether the next one can upload.
                        if !matches!(error, crate::controller::ControllerError::Io(_)) {
                            failures += 1;
                        }
                    } else {
                        failures = 0;
                    }
                }
                missed.record(unpacked.len(), "stopped after repeated upload failures");
                missed.report(&ctrl, &root, count).await;
            });
            ("directory".to_string(), display, count)
        }
    };

    let mut message = format!(
        "Queued {queued_files} local file(s) from {display_path} for direct zero-staging backup."
    );
    if let Some(first) = skipped.examples.first() {
        message.push_str(&format!(
            " Skipped {} item(s) that will not be backed up, starting with {first}.",
            skipped.count
        ));
    }
    Ok((
        StatusCode::ACCEPTED,
        Json(LocalUploadResponse {
            accepted: true,
            kind,
            path: display_path,
            queued_files,
            skipped_count: skipped.count,
            skipped: skipped.examples,
            message,
        }),
    ))
}

/// Folder files that ended up with neither a backup nor a transfer the user could resume.
#[derive(Default)]
struct MissedFiles {
    count: usize,
    first_reason: Option<String>,
}

impl MissedFiles {
    fn record(&mut self, count: usize, reason: impl std::fmt::Display) {
        if count > 0 {
            self.count += count;
            self.first_reason.get_or_insert_with(|| reason.to_string());
        }
    }

    /// Any other error leaves a paused transfer behind, which is already visible and resumable.
    fn record_unstarted(&mut self, count: usize, error: &crate::controller::ControllerError) {
        if matches!(error, crate::controller::ControllerError::Io(_)) {
            self.record(count, error);
        }
    }

    /// Show an incomplete folder backup in the transfer list, not only in the log.
    async fn report(
        self,
        controller: &crate::controller::Controller,
        root: &std::path::Path,
        total: usize,
    ) {
        let Some(reason) = self.first_reason else {
            return;
        };
        let error = format!(
            "{} of {total} files in this folder were not backed up. First reason: {reason}",
            self.count
        );
        tracing::warn!(path = %root.display(), %error, "Local folder backup is incomplete");
        if let Err(error) = controller.record_failed_upload(root, error).await {
            tracing::warn!(%error, "Failed recording incomplete folder backup");
        }
    }
}

async fn flush_local_pack(
    controller: &crate::controller::Controller,
    builder: crate::controller::packs::PackBuilder,
    missed: &mut MissedFiles,
) {
    let members = builder.member_count();
    match builder.seal(controller).await {
        Ok((mut source, record)) => {
            source.hand_off();
            let result = controller
                .upload_pack_file(source.path().to_path_buf(), record)
                .await;
            if let Err(error) = source.settle().await {
                tracing::warn!(%error, "Local pack source retained after uncertain cleanup");
            }
            if let Err(error) = result {
                tracing::warn!(%error, "Background local pack upload failed");
                missed.record_unstarted(members, &error);
            }
        }
        Err(error) => {
            tracing::warn!(%error, "Failed sealing local directory pack");
            missed.record(members, error);
        }
    }
}

/// POST /api/v1/files/:id/download-local - Restore a file straight to disk in the background.
pub async fn download_local(
    State(state): State<Arc<ApiState>>,
    Path(file_id): Path<String>,
    Json(payload): Json<LocalDownloadRequest>,
) -> Result<(StatusCode, Json<LocalDownloadResponse>), ApiError> {
    let uuid = file_id
        .parse::<Uuid>()
        .map_err(|_| ApiError::new(StatusCode::BAD_REQUEST, "Invalid file ID format"))?;

    let raw_dest_dir = payload.dest_dir.trim().to_string();
    if raw_dest_dir.is_empty() || raw_dest_dir.contains('\0') {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "Destination directory must be non-empty",
        ));
    }
    validate_no_parent_traversal(std::path::Path::new(&raw_dest_dir))?;
    let protected_roots = collect_protected_backdit_roots(&state);

    let manifest = state
        .db
        .get_file(&uuid)
        .map_err(|e| ApiError::from_source(StatusCode::NOT_FOUND, e, "download_local"))?;
    if manifest.storage == crate::metadata::FileStorage::PackData
        || state.db.is_backup_deleting(uuid).unwrap_or(false)
    {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "File not found"));
    }

    let safe_filename =
        validate_single_filename(payload.filename.as_deref().unwrap_or(&manifest.name))?;
    let overwrite = payload.overwrite;

    let dest_path = state
        .workers
        .spawn_blocking(move || -> Result<std::path::PathBuf, ApiError> {
            let canonical_dir =
                std::fs::canonicalize(&raw_dest_dir).map_err(|e| match e.kind() {
                    std::io::ErrorKind::NotFound => ApiError::new(
                        StatusCode::NOT_FOUND,
                        format!("Destination directory does not exist: {raw_dest_dir}"),
                    ),
                    std::io::ErrorKind::PermissionDenied => ApiError::new(
                        StatusCode::FORBIDDEN,
                        format!("Destination directory is not accessible: {raw_dest_dir}"),
                    ),
                    _ => ApiError::from_source(StatusCode::BAD_REQUEST, e, "download_local_dir"),
                })?;
            if !canonical_dir.is_dir() {
                return Err(ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "dest_dir must be an existing directory",
                ));
            }
            let target = canonical_dir.join(&safe_filename);
            if target.parent() != Some(canonical_dir.as_path()) {
                return Err(ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "Destination path escaped target directory",
                ));
            }
            if is_within_protected_roots(&canonical_dir, &protected_roots)
                || is_within_protected_roots(&target, &protected_roots)
            {
                return Err(ApiError::new(
                    StatusCode::FORBIDDEN,
                    "Destination directory cannot be inside Backdit config, data, or storage directories",
                ));
            }
            if !overwrite && std::fs::symlink_metadata(&target).is_ok() {
                return Err(ApiError::new(
                    StatusCode::CONFLICT,
                    format!(
                        "Destination file already exists: {} (set overwrite=true to replace)",
                        target.display()
                    ),
                ));
            }
            Ok(target)
        })
        .await
        .map_err(|e| {
            ApiError::from_source(
                StatusCode::INTERNAL_SERVER_ERROR,
                e,
                "download_local_worker",
            )
        })??;

    let controller = state
        .controller
        .read()
        .await
        .clone()
        .ok_or_else(|| ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "Daemon unavailable"))?;

    let display_dest = dest_path.to_string_lossy().into_owned();
    state.workers.spawn(async move {
        if let Err(error) = controller.download_file(uuid, dest_path.clone()).await {
            tracing::warn!(
                file_id = %uuid,
                destination = %dest_path.display(),
                %error,
                "Background local-path restore failed"
            );
        }
    });

    Ok((
        StatusCode::ACCEPTED,
        Json(LocalDownloadResponse {
            accepted: true,
            file_id: uuid.to_string(),
            destination_path: display_dest.clone(),
            message: format!("Restoring file in background to {display_dest}"),
        }),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folder_scan_refuses_to_cut_off_files_beyond_the_limit() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        for name in ["a.txt", "b.txt", "sub/c.txt"] {
            std::fs::write(dir.path().join(name), name).unwrap();
        }
        let scan = |max_files| {
            let mut files = Vec::new();
            collect_local_dir_files(
                dir.path(),
                &[],
                &mut Default::default(),
                &mut files,
                &mut SkippedEntries::default(),
                max_files,
            )
            .map(|()| files.len())
        };
        assert_eq!(scan(3).unwrap(), 3);
        assert!(scan(2).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn folder_scan_reports_entries_it_leaves_out() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("kept.txt"), b"kept").unwrap();
        std::os::unix::fs::symlink("kept.txt", dir.path().join("link.txt")).unwrap();
        let _socket =
            std::os::unix::net::UnixListener::bind(dir.path().join("daemon.sock")).unwrap();
        let mut files = Vec::new();
        let mut skipped = SkippedEntries::default();
        collect_local_dir_files(
            dir.path(),
            &[],
            &mut Default::default(),
            &mut files,
            &mut skipped,
            MAX_LOCAL_DIR_FILES,
        )
        .unwrap();
        assert_eq!(files.len(), 1);
        assert_eq!(skipped.count, 2);
        assert!(skipped.examples[0].contains("daemon.sock"));
        assert!(skipped.examples[1].contains("link.txt"));
    }

    #[test]
    fn validate_single_filename_rejects_ads_and_reserved_names() {
        for bad in [
            "foo.txt:stream",
            "CON",
            "con",
            "PRN",
            "AUX",
            "NUL",
            "nul.txt",
            "CON .txt",
            "COM1",
            "com9.log",
            "LPT1",
            "LPT9",
            "../secret",
            "a/b",
            r"a\b",
        ] {
            assert!(
                validate_single_filename(bad).is_err(),
                "expected filename to be rejected: {bad:?}"
            );
        }

        for good in [
            "report.txt",
            "console.txt",
            "com10.txt",
            "lpt0.txt",
            "notes",
        ] {
            assert_eq!(
                validate_single_filename(good).unwrap(),
                good,
                "expected filename to be accepted: {good:?}"
            );
        }
    }

    #[test]
    fn normalize_path_for_prefix_check_resolves_missing_child_ancestor() {
        let dir = tempfile::tempdir().unwrap();
        let canonical_root = normalize_path_for_prefix_check(dir.path());
        let missing_child = dir.path().join("missing-subdir").join("file.bin");
        let normalized_child = normalize_path_for_prefix_check(&missing_child);
        assert!(
            normalized_child.starts_with(&canonical_root),
            "expected {normalized_child:?} to start with {canonical_root:?}"
        );
        assert_eq!(
            normalized_child,
            canonical_root.join("missing-subdir").join("file.bin")
        );
    }
}
