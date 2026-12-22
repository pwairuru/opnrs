//! Atomic, permission-aware file writes.
//!
//! Writes are logged at debug level with the destination path, octal mode and
//! byte count. Failures are logged at warn level before the error is returned.

use crate::crypto::random_token;
use crate::error::{Error, Result};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

/// Write `content` to `path` atomically with an exact permission `mode`.
///
/// * parent directories are created,
/// * data is written to a unique temporary file in the same directory,
/// * the file is `fsync`ed and renamed over the destination,
/// * the requested mode is applied exactly (independent of umask).
///
/// World-writable modes (`mode & 0o002`) and modes above `0o777` are rejected.
pub fn atomic_write(path: &Path, content: &[u8], mode: u32) -> Result<()> {
    validate_mode(mode)?;
    tracing::debug!(
        event = "fs.atomic_write",
        path = %path.display(),
        mode = %format!("{mode:o}"),
        bytes = content.len(),
        "writing file atomically"
    );
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    if let Some(dir) = parent {
        fs::create_dir_all(dir)?;
    }
    let file_name = path
        .file_name()
        .ok_or_else(|| Error::InvalidInput(format!("path has no file name: {}", path.display())))?;
    let dir = parent.unwrap_or_else(|| Path::new("."));
    let tmp_name = format!(
        ".{}.opnrs-tmp-{}-{}",
        file_name.to_string_lossy(),
        std::process::id(),
        random_token(8)
    );
    let tmp_path = dir.join(tmp_name);

    let write_result = (|| -> Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&tmp_path)?;
        file.write_all(content)?;
        file.sync_all()?;
        drop(file);
        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(mode))?;
        fs::rename(&tmp_path, path)?;
        if let Ok(dir_handle) = File::open(dir) {
            let _ = dir_handle.sync_all();
        }
        Ok(())
    })();

    if let Err(err) = &write_result {
        tracing::warn!(
            event = "fs.atomic_write_failed",
            path = %path.display(),
            mode = %format!("{mode:o}"),
            error = %err,
            "atomic write failed"
        );
        let _ = fs::remove_file(&tmp_path);
    }
    write_result
}

/// Convenience wrapper for UTF-8 text files.
pub fn atomic_write_text(path: &Path, content: &str, mode: u32) -> Result<()> {
    atomic_write(path, content.as_bytes(), mode)
}

fn validate_mode(mode: u32) -> Result<()> {
    if mode > 0o777 {
        return Err(Error::InvalidInput(format!(
            "permission mode {mode:o} is out of range"
        )));
    }
    if mode & 0o002 != 0 {
        return Err(Error::InvalidInput(format!(
            "refusing world-writable permission mode {mode:o}"
        )));
    }
    Ok(())
}

/// Reject any symlink (including dangling symlinks) in an absolute or relative
/// path. Relative paths are resolved against the current directory for the
/// check only; no filesystem changes are made. Missing trailing components are
/// allowed because they do not exist yet.
pub fn ensure_no_symlink_components(path: &Path) -> Result<()> {
    let absolute: PathBuf = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let mut current = PathBuf::new();
    for component in absolute.components() {
        match component {
            Component::Prefix(_) | Component::RootDir => {
                current.push(component.as_os_str());
            }
            Component::CurDir => {}
            Component::ParentDir => {
                current.push(component.as_os_str());
            }
            Component::Normal(part) => {
                current.push(part);
                match fs::symlink_metadata(&current) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        return Err(Error::InvalidInput(format!(
                            "refusing symlinked path component {}",
                            current.display()
                        )));
                    }
                    Ok(_) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
                    Err(e) => return Err(e.into()),
                }
            }
        }
    }
    Ok(())
}

/// Reject symlink components in `relative` below `root` (both must be safe:
/// `root` itself is checked component by component and `relative` must be a
/// plain relative path). Existing components are inspected with
/// `symlink_metadata` so dangling symlinks are rejected as well.
pub fn ensure_no_symlink_below(root: &Path, relative: &str) -> Result<()> {
    if relative.is_empty() || relative.starts_with('/') {
        return Err(Error::InvalidInput(format!(
            "path must be relative: {relative:?}"
        )));
    }
    ensure_no_symlink_components(root)?;
    let mut current = root.to_path_buf();
    for part in relative.split('/') {
        if part.is_empty() || part == "." || part == ".." {
            return Err(Error::InvalidInput(format!(
                "path contains an unsafe component: {relative:?}"
            )));
        }
        current.push(part);
        match fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(Error::InvalidInput(format!(
                    "refusing symlinked path component {}",
                    current.display()
                )));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}
