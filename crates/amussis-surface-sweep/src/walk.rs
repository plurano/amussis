// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@proton.me>
// SPDX-License-Identifier: EUPL-1.2

//! Bounded walk over the Rust sources of one tree.

use std::io;
use std::path::{Path, PathBuf};

use crate::SweepError;

/// Maximum directories, entries per directory and Rust files per tree.
const WALK_BOUND: usize = 64;

/// Builds the error for a path the walk cannot read.
fn path_error(path: &Path, error: io::Error) -> SweepError {
    SweepError::Unreadable(path.to_path_buf(), error)
}

/// Joins literal relative components, refusing to alias non-UTF-8 names.
fn relative_name(root: &Path, path: &Path) -> Result<String, SweepError> {
    let relative = path
        .strip_prefix(root)
        .map_err(|error| path_error(path, io::Error::other(error)))?;
    let components = relative
        .components()
        .map(|component| {
            component.as_os_str().to_str().ok_or_else(|| {
                path_error(
                    path,
                    io::Error::new(io::ErrorKind::InvalidData, "path name is not UTF-8"),
                )
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(components.join("/"))
}

/// Returns the entries of `directory`, refusing to drop any.
///
/// Reads at most [`WALK_BOUND`] entries and then checks that nothing remains
/// unread, so a directory that outgrows the bound fails instead of being
/// silently truncated.
///
/// # Errors
///
/// Names `directory` when it cannot be read, when an entry cannot be read,
/// or when it holds more than [`WALK_BOUND`] entries.
fn directory_entries(directory: &Path) -> Result<Vec<PathBuf>, SweepError> {
    let mut entries = std::fs::read_dir(directory).map_err(|error| path_error(directory, error))?;
    let mut paths = Vec::new();
    for _ in 0..WALK_BOUND {
        let Some(entry) = entries.next() else {
            return Ok(paths);
        };
        paths.push(entry.map_err(|error| path_error(directory, error))?.path());
    }
    if let Some(entry) = entries.next() {
        entry.map_err(|error| path_error(directory, error))?;
        return Err(SweepError::BoundExceeded(
            directory.to_path_buf(),
            "entries",
            WALK_BOUND,
        ));
    }
    Ok(paths)
}

/// Returns sorted `.rs` files as (relative path, body) pairs.
///
/// Names are literal path components joined by `/`.
///
/// Visits at most [`WALK_BOUND`] directories, each with at most that many entries.
/// The same bound applies to the total number of Rust files under this root.
///
/// # Errors
///
/// Names the failing path on directory, entry, metadata or UTF-8 read errors.
/// A non-UTF-8 path name is an error.
/// Also fails if a bound is exceeded or no Rust source was read under `root`.
pub(super) fn rust_sources(root: &Path) -> Result<Vec<(String, String)>, SweepError> {
    let mut out = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    for _ in 0..WALK_BOUND {
        let Some(directory) = pending.pop() else {
            break;
        };
        visit_directory(root, &directory, &mut pending, &mut out)?;
    }
    if !pending.is_empty() {
        return Err(SweepError::BoundExceeded(
            root.to_path_buf(),
            "directories",
            WALK_BOUND,
        ));
    }
    if out.is_empty() {
        return Err(SweepError::NoSource(root.to_path_buf()));
    }
    out.sort_unstable_by(|left, right| left.0.cmp(&right.0));
    Ok(out)
}

/// Visits one directory without changing the walk's directory or entry bounds.
fn visit_directory(
    root: &Path,
    directory: &Path,
    pending: &mut Vec<PathBuf>,
    out: &mut Vec<(String, String)>,
) -> Result<(), SweepError> {
    for path in directory_entries(directory)? {
        let metadata = path.metadata().map_err(|error| path_error(&path, error))?;
        if metadata.is_dir() {
            pending.push(path);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            if out.len() >= WALK_BOUND {
                return Err(SweepError::BoundExceeded(
                    root.to_path_buf(),
                    "Rust files",
                    WALK_BOUND,
                ));
            }
            let name = relative_name(root, &path)?;
            let body = std::fs::read_to_string(&path).map_err(|error| path_error(&path, error))?;
            out.push((name, body));
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "../tests/walk/mod.rs"]
mod tests;
