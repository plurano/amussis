// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@pm.me>
// SPDX-License-Identifier: EUPL-1.2

//! Compare public declarations in a crate's `src/` with whole identifiers in
//! its integration tests. A reference says nothing about behavioural coverage.
//! The source is parsed with `syn`. The check does not resolve paths, expand
//! macros or distinguish namesakes.

mod scan;
mod walk;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::{fmt, io};

/// A sweep could not read its inputs completely.
#[derive(Debug)]
pub enum SweepError {
    /// A directory, entry, path name or file could not be read.
    Unreadable(PathBuf, io::Error),
    /// A path exceeded the stated limit on entries, directories, files or lines.
    BoundExceeded(PathBuf, &'static str, usize),
    /// A file is no Rust source the parser reads, or declares an item it does
    /// not name.
    Unsupported(PathBuf, String),
    /// No Rust source remained in this tree after exclusions.
    NoSource(PathBuf),
}

impl fmt::Display for SweepError {
    /// Names the path and what went wrong with it.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unreadable(path, error) => write!(f, "{}: {error}", path.display()),
            Self::BoundExceeded(path, unit, limit) => {
                write!(f, "{}: more than {limit} {unit}", path.display())
            }
            Self::Unsupported(path, reason) => write!(f, "{}: {reason}", path.display()),
            Self::NoSource(path) => write!(f, "no Rust source was read under {}", path.display()),
        }
    }
}

impl std::error::Error for SweepError {
    /// Returns the I/O error behind an unreadable file.
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Unreadable(_, error) => Some(error),
            _ => None,
        }
    }
}

/// Public names and integration-test references from one crate.
#[derive(Debug)]
pub struct Surface {
    names: Vec<String>,
    references: BTreeSet<String>,
}

impl Surface {
    /// Reads `src/` and `tests/` under `manifest_dir`. Give `sweep_file` relative
    /// to `tests/`, with slash separators, to exclude the sweep's own assertions.
    ///
    /// # Errors
    ///
    /// Returns a path-bearing [`SweepError`] for unreadable input, missing
    /// sources, a `sweep_file` that is not there, source the parser does not read, or more than 64 directories per
    /// tree, 64 entries per directory, 64 Rust files per tree, or 4096 lines,
    /// 256 inline modules or 262144 tokens or 128 nested brackets per file.
    pub fn read(manifest_dir: &Path, sweep_file: &str) -> Result<Self, SweepError> {
        let src = manifest_dir.join("src");
        let mut names = BTreeSet::new();
        for (name, body) in walk::rust_sources(&src)? {
            scan::declarations(&src.join(name), &body, &mut names)?;
        }

        let tests = manifest_dir.join("tests");
        let mut references = BTreeSet::new();
        let mut excluded = false;
        for (name, body) in walk::rust_sources(&tests)? {
            if name == sweep_file {
                excluded = true;
            } else {
                scan::identifiers(&tests.join(name), &body, &mut references)?;
            }
        }
        if !excluded {
            return Err(SweepError::NoSource(tests.join(sweep_file)));
        }
        if references.is_empty() {
            return Err(SweepError::NoSource(tests));
        }
        Ok(Self {
            names: names.into_iter().collect(),
            references,
        })
    }

    /// Returns the sorted, distinct public names found in the crate.
    #[must_use]
    pub fn names(&self) -> &[String] {
        &self.names
    }

    /// Returns names that are no identifier in any test. A name that stands only in
    /// a comment or a literal is absent.
    #[must_use]
    pub fn unreferenced(&self) -> Vec<&str> {
        self.names
            .iter()
            .map(String::as_str)
            .filter(|name| !self.references.contains(*name))
            .collect()
    }
}
