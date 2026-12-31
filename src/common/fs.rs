//! Atomic filesystem helpers.
//!
//! These utilities implement a write-then-rename pattern to reduce the risk of
//! corrupting critical files (config, identity) on crash or power loss.

use std::fs::File;
use std::fs::OpenOptions;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use uuid::Uuid;

/// Atomically write bytes to `path` using a `.tmp` sibling file and rename.
///
/// Safety properties (best-effort, platform dependent):
/// - Data is written to a fresh temp file and `fsync`'d before rename.
/// - Rename atomically replaces the destination on Unix and Windows.
/// - On Unix we also attempt to `fsync` the parent directory.
///
/// A provided mode is applied at creation before writing secret bytes. On
/// Windows it selects a protected owner-only DACL instead of inherited access.
pub fn atomic_write(path: &Path, data: &[u8], unix_mode: Option<u32>) -> io::Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no filename"))?;

    // Create a unique sibling temp path.
    // Keep it in the same directory to maximize the chance rename is atomic.
    let mut last_err: Option<io::Error> = None;
    for _attempt in 0..5 {
        let tmp_name = format!("{}.tmp-{}", file_name.to_string_lossy(), Uuid::new_v4());
        let tmp_path: PathBuf = parent.join(tmp_name);

        let open = create_new_file(&tmp_path, unix_mode);

        let mut f = match open {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                last_err = Some(e);
                continue;
            }
            Err(e) => return Err(e),
        };

        // Write, flush, and fsync the file contents.
        if let Err(e) = f.write_all(data).and_then(|_| f.sync_all()) {
            let _ = remove_file_resilient(&tmp_path);
            return Err(e);
        }

        // Close handle before rename (best practice on Windows).
        drop(f);

        // std::fs::rename replaces existing files on Windows and Unix without
        // exposing a missing destination between deletion and replacement.
        let rename_result = rename_resilient(&tmp_path, path);

        if let Err(e) = rename_result {
            let _ = remove_file_resilient(&tmp_path);
            return Err(e);
        }

        // Best-effort directory fsync (Unix only).
        #[cfg(unix)]
        {
            // Opening a directory with File::open works on Unix.
            if let Ok(dir) = File::open(parent) {
                let _ = dir.sync_all();
            }
        }

        return Ok(());
    }

    Err(last_err.unwrap_or_else(|| io::Error::other("failed to create unique temp file")))
}

/// Create a file without an interval in which secret bytes inherit broad access.
pub(crate) fn create_new_file(path: &Path, mode: Option<u32>) -> io::Result<File> {
    #[cfg(windows)]
    if mode.is_some() {
        return create_owner_only_windows_file(path);
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    if let Some(mode) = mode {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode);
    }
    #[cfg(not(any(unix, windows)))]
    let _ = mode;
    options.open(path)
}

/// Create one private directory beneath an already selected application root.
/// Existing links and broad Unix permissions fail closed rather than being changed.
pub(crate) fn create_private_dir(path: &Path) -> io::Result<()> {
    #[cfg(windows)]
    let created = create_owner_only_windows_directory(path);
    #[cfg(not(windows))]
    let created = {
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(path)
    };
    match created {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.file_type().is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Private directory must not be a link",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Private directory permissions are too broad",
            ));
        }
    }
    Ok(())
}

#[cfg(windows)]
fn create_owner_only_windows_directory(path: &Path) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::{
            Authorization::{
                ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
            },
            SECURITY_ATTRIBUTES,
        },
        Storage::FileSystem::CreateDirectoryW,
    };
    let sddl: Vec<u16> = "D:P(A;OICI;FA;;;OW)\0".encode_utf16().collect();
    let mut descriptor = std::ptr::null_mut();
    // SAFETY: terminated input and live out pointer; descriptor is LocalAlloc-owned.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            std::ptr::null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor,
        bInheritHandle: 0,
    };
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    // SAFETY: both buffers and descriptor remain live for directory creation.
    let success = unsafe { CreateDirectoryW(wide.as_ptr(), &attributes) };
    let failure = (success == 0).then(io::Error::last_os_error);
    // SAFETY: conversion allocated the descriptor with LocalAlloc.
    unsafe {
        LocalFree(descriptor);
    }
    match failure {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

#[cfg(windows)]
fn create_owner_only_windows_file(path: &Path) -> io::Result<File> {
    use std::os::windows::{ffi::OsStrExt, io::FromRawHandle};
    use windows_sys::Win32::{
        Foundation::{INVALID_HANDLE_VALUE, LocalFree},
        Security::{
            Authorization::{
                ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
            },
            SECURITY_ATTRIBUTES,
        },
        Storage::FileSystem::{
            CREATE_NEW, CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_WRITE, FILE_SHARE_DELETE,
            FILE_SHARE_READ,
        },
    };
    // Protected DACL with one owner-rights ACE: no inherited group access.
    let sddl: Vec<u16> = "D:P(A;;FA;;;OW)\0".encode_utf16().collect();
    let mut descriptor = std::ptr::null_mut();
    // SAFETY: the UTF-16 buffer is terminated and descriptor is an out pointer.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            std::ptr::null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor,
        bInheritHandle: 0,
    };
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    // SAFETY: both buffers and the descriptor remain live for this synchronous
    // call. CREATE_NEW refuses to overwrite or follow an existing file.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_DELETE,
            &attributes,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        )
    };
    let failure = (handle == INVALID_HANDLE_VALUE).then(io::Error::last_os_error);
    // SAFETY: the conversion allocated descriptor with LocalAlloc.
    unsafe {
        LocalFree(descriptor);
    }
    if let Some(error) = failure {
        return Err(error);
    }
    // SAFETY: the successful handle is exclusively transferred to File.
    Ok(unsafe { File::from_raw_handle(handle) })
}

/// Convenience wrapper for atomic string writes.
pub fn atomic_write_string(path: &Path, content: &str) -> io::Result<()> {
    atomic_write(path, content.as_bytes(), None)
}

/// Helper to retry filesystem operations that fail due to transient sharing violations
/// (e.g. ERROR_SHARING_VIOLATION 32 or ERROR_ACCESS_DENIED 5 on Windows from antivirus or indexers).
pub fn retry_fs_sharing_violation<T, F>(mut op: F) -> io::Result<T>
where
    F: FnMut() -> io::Result<T>,
{
    let mut attempts = 0;
    let mut delay_ms = 5u64;
    loop {
        match op() {
            Ok(val) => return Ok(val),
            Err(err) => {
                attempts += 1;
                let is_transient = {
                    #[cfg(windows)]
                    {
                        // OS error 32 = ERROR_SHARING_VIOLATION, OS error 5 = ERROR_ACCESS_DENIED
                        err.raw_os_error() == Some(32) || err.raw_os_error() == Some(5)
                    }
                    #[cfg(not(windows))]
                    {
                        false
                    }
                };
                if is_transient && attempts < 5 {
                    std::thread::sleep(std::time::Duration::from_millis(delay_ms));
                    delay_ms = delay_ms.saturating_mul(3); // 5ms, 15ms, 45ms, 135ms
                    continue;
                }
                return Err(err);
            }
        }
    }
}

/// Remove a file with bounded retry on Windows sharing violations.
pub fn remove_file_resilient(path: &Path) -> io::Result<()> {
    retry_fs_sharing_violation(|| std::fs::remove_file(path))
}

/// Rename a file with bounded retry on Windows sharing violations.
pub fn rename_resilient(from: &Path, to: &Path) -> io::Result<()> {
    retry_fs_sharing_violation(|| std::fs::rename(from, to))
}

/// Persist an already-written temp file into `dest` via rename.
///
/// Intended for streaming workflows where content is written incrementally to a
/// temp file and only finalized after verification.
///
/// Notes:
/// - Caller should ensure the temp file has been flushed + fsynced and closed.
/// - On Unix, `rename` replaces the destination atomically.
/// - On Windows, we implement a best-effort replace using a backup rename.
pub fn persist_temp_file(tmp: &Path, dest: &Path) -> io::Result<()> {
    let parent = dest.parent().unwrap_or_else(|| Path::new("."));

    #[cfg(windows)]
    {
        if dest.exists() {
            let backup = parent.join(format!(
                "{}.bak-{}",
                dest.file_name().unwrap_or_default().to_string_lossy(),
                Uuid::new_v4()
            ));

            // Move existing destination out of the way.
            rename_resilient(dest, &backup)?;

            match rename_resilient(tmp, dest) {
                Ok(()) => {
                    let _ = remove_file_resilient(&backup);
                }
                Err(e) => {
                    // Attempt rollback.
                    let _ = rename_resilient(&backup, dest);
                    return Err(e);
                }
            }
        } else {
            // Destination doesn't exist.
            rename_resilient(tmp, dest)?;
        }

        Ok(())
    }

    #[cfg(not(windows))]
    {
        std::fs::rename(tmp, dest)?;

        // Best-effort directory fsync so the rename is durable.
        #[cfg(unix)]
        {
            if let Ok(dir) = File::open(parent) {
                let _ = dir.sync_all();
            }
        }

        Ok(())
    }
}

/// Acquire a non-blocking exclusive advisory lock on `file`, mapping contention
/// (`TryLockError::WouldBlock`) into `io::ErrorKind::WouldBlock`.
pub fn try_lock_exclusive(file: &File) -> io::Result<()> {
    file.try_lock().map_err(|err| match err {
        std::fs::TryLockError::WouldBlock => {
            io::Error::new(io::ErrorKind::WouldBlock, "file is already locked")
        }
        std::fs::TryLockError::Error(io_err) => io_err,
    })
}

/// Return free bytes available to the calling user on the filesystem containing `path`.
pub fn available_space(path: &Path) -> io::Result<u64> {
    disk_space_stats(path).map(|(available, _)| available)
}

/// Return total capacity in bytes of the filesystem containing `path`.
pub fn total_space(path: &Path) -> io::Result<u64> {
    disk_space_stats(path).map(|(_, total)| total)
}

#[cfg(windows)]
fn disk_space_stats(path: &Path) -> io::Result<(u64, u64)> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;

    let meta = std::fs::metadata(path)?;
    let query_dir = if meta.is_dir() {
        path
    } else {
        path.parent().unwrap_or(path)
    };
    let wide: Vec<u16> = query_dir.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut free_bytes_available = 0u64;
    let mut total_number_of_bytes = 0u64;
    // SAFETY: `wide` is NUL-terminated UTF-16 and both out-pointers are valid writable stack u64s
    // for the duration of this synchronous Win32 call.
    let ok = unsafe {
        GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &mut free_bytes_available,
            &mut total_number_of_bytes,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((free_bytes_available, total_number_of_bytes))
}

#[cfg(unix)]
fn disk_space_stats(path: &Path) -> io::Result<(u64, u64)> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "path contains interior NUL byte",
        )
    })?;
    // SAFETY: `libc::statvfs` is a plain C struct safe to zero-initialize before the OS populates it.
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: `c_path` is a valid NUL-terminated C string and `stat` is a valid writable pointer.
    if unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) } != 0 {
        return Err(io::Error::last_os_error());
    }
    #[allow(clippy::unnecessary_cast)]
    let frsize = if stat.f_frsize != 0 {
        stat.f_frsize as u64
    } else {
        stat.f_bsize as u64
    };
    #[allow(clippy::unnecessary_cast)]
    let available = (stat.f_bavail as u64).saturating_mul(frsize);
    #[allow(clippy::unnecessary_cast)]
    let total = (stat.f_blocks as u64).saturating_mul(frsize);
    Ok((available, total))
}

#[cfg(not(any(unix, windows)))]
fn disk_space_stats(_path: &Path) -> io::Result<(u64, u64)> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "disk space queries are not supported on this platform",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_write_creates_file_with_content() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        atomic_write(&path, b"hello", None).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"hello");
    }

    #[test]
    fn atomic_write_overwrites_existing_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, b"old").unwrap();
        atomic_write(&path, b"new", None).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"new");
    }

    #[test]
    fn persist_temp_file_moves_into_place() {
        let dir = tempfile::tempdir().unwrap();
        let tmp = dir.path().join("out.partial");
        let dest = dir.path().join("out.bin");
        std::fs::write(&tmp, b"data").unwrap();
        persist_temp_file(&tmp, &dest).unwrap();
        assert!(!tmp.exists());
        assert_eq!(std::fs::read(&dest).unwrap(), b"data");
    }

    #[test]
    fn persist_temp_file_replaces_existing_destination() {
        let dir = tempfile::tempdir().unwrap();
        let tmp = dir.path().join("out.partial");
        let dest = dir.path().join("out.bin");
        std::fs::write(&dest, b"old").unwrap();
        std::fs::write(&tmp, b"new").unwrap();
        persist_temp_file(&tmp, &dest).unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), b"new");
    }

    #[test]
    fn test_windows_file_operation_retry_helper() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("retry_test.bin");
        std::fs::write(&path, b"initial").unwrap();

        let mut attempts = 0;
        let result = retry_fs_sharing_violation(|| {
            attempts += 1;
            #[cfg(windows)]
            if attempts < 3 {
                return Err(io::Error::from_raw_os_error(32));
            }
            std::fs::remove_file(&path)
        });

        assert!(
            result.is_ok(),
            "Retry helper must succeed after transient failures"
        );
        #[cfg(windows)]
        assert_eq!(
            attempts, 3,
            "Must have retried exactly 3 times before succeeding"
        );
        #[cfg(not(windows))]
        assert_eq!(attempts, 1, "Non-Windows path removes on the first attempt");
        assert!(!path.exists());
    }

    #[test]
    fn disk_space_helpers_report_positive_bounds_for_dir_and_file() {
        let dir = tempfile::tempdir().unwrap();
        let avail = available_space(dir.path()).unwrap();
        let total = total_space(dir.path()).unwrap();
        assert!(avail > 0, "expected positive available space");
        assert!(
            total >= avail,
            "total space ({total}) must be >= available space ({avail})"
        );

        let file_path = dir.path().join("probe.bin");
        std::fs::write(&file_path, b"probe").unwrap();
        let file_avail = available_space(&file_path).unwrap();
        let file_total = total_space(&file_path).unwrap();
        assert!(file_avail > 0);
        assert_eq!(file_total, total);

        let missing = dir.path().join("does-not-exist-9d4e");
        let err = available_space(&missing).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn try_lock_exclusive_detects_contention_and_releases_on_drop() {
        let dir = tempfile::tempdir().unwrap();
        let lock_path = dir.path().join("test.lock");
        let first = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .unwrap();
        try_lock_exclusive(&first).unwrap();

        let second = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&lock_path)
            .unwrap();
        let err = try_lock_exclusive(&second).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);

        drop(first);
        try_lock_exclusive(&second).unwrap();
    }
}
