// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@proton.me>
// SPDX-License-Identifier: EUPL-1.2

//! Regression cases for the source walk.

#[path = "../common/mod.rs"]
mod common;

use super::{WALK_BOUND, rust_sources};
use common::{Fallible, fixture};
use std::path::Path;

/// `rust_sources` reads crate sources.
#[test]
fn rust_sources_reads_crate_sources() -> Fallible {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let sources = rust_sources(&root)?;
    assert!(
        sources
            .iter()
            .any(|(name, body)| name == "lib.rs" && body.contains("pub fn read("))
    );
    assert!(
        sources
            .iter()
            .all(|(name, _)| !Path::new(name).is_absolute() && !name.contains('\\'))
    );
    assert!(
        sources
            .windows(2)
            .all(|pair| matches!(pair, [left, right] if left.0 < right.0))
    );
    Ok(())
}

/// `rust_sources` rejects a missing directory.
#[test]
fn rust_sources_rejects_missing_directory() -> Fallible {
    let error = fixture(|root| Ok(rust_sources(&root.join("missing"))))?
        .err()
        .ok_or("missing directory must fail")?;
    assert!(error.to_string().contains("missing"));
    Ok(())
}

/// `rust_sources` rejects a directory without Rust files.
#[test]
fn rust_sources_rejects_directory_without_rust() -> Fallible {
    let (result, name) = fixture(|root| {
        std::fs::write(root.join("note.txt"), "not Rust")?;
        Ok((rust_sources(root), root.display().to_string()))
    })?;
    let error = result.err().ok_or("no Rust source must fail")?;
    assert!(error.to_string().contains(&name));
    Ok(())
}

/// Fills one directory with a scalar number of readable sources.
fn fill(root: &Path, count: usize) -> Fallible {
    for index in 0..count {
        std::fs::write(root.join(format!("{index:03}.rs")), "// source")?;
    }
    Ok(())
}

/// `rust_sources` rejects one entry past the bound.
#[test]
fn rust_sources_rejects_entry_overflow() -> Fallible {
    let (result, name) = fixture(|root| {
        fill(root, WALK_BOUND.saturating_add(1))?;
        Ok((rust_sources(root), root.display().to_string()))
    })?;
    let error = result.err().ok_or("entry overflow must fail")?;
    assert!(error.to_string().contains(&name));
    Ok(())
}

/// `rust_sources` accepts exactly the entry bound.
#[test]
fn rust_sources_accepts_exact_entry_bound() -> Fallible {
    let sources = fixture(|root| {
        fill(root, WALK_BOUND)?;
        Ok(rust_sources(root)?)
    })?;
    assert_eq!(sources.len(), WALK_BOUND);
    Ok(())
}

/// `rust_sources` preserves nested paths and sorts.
#[test]
fn rust_sources_preserves_nested_paths_and_sorts() -> Fallible {
    let sources = fixture(|root| {
        std::fs::create_dir(root.join("sub"))?;
        std::fs::write(root.join("sub/x.rs"), "nested")?;
        std::fs::write(root.join("z.rs"), "last")?;
        std::fs::write(root.join("x.rs"), "top")?;
        std::fs::write(root.join("ignored.txt"), "ignored")?;
        Ok(rust_sources(root)?)
    })?;
    assert_eq!(
        sources,
        [
            ("sub/x.rs".into(), "nested".into()),
            ("x.rs".into(), "top".into()),
            ("z.rs".into(), "last".into())
        ]
    );
    Ok(())
}

/// Unix only: other platforms may treat a backslash as a path separator.
#[cfg(unix)]
#[test]
fn rust_sources_keeps_literal_backslash() -> Fallible {
    let sources = fixture(|root| {
        std::fs::create_dir(root.join("guest"))?;
        std::fs::write(root.join("guest/boot.rs"), "nested")?;
        std::fs::write(root.join("guest\\boot.rs"), "literal")?;
        Ok(rust_sources(root)?)
    })?;
    assert_eq!(
        sources,
        [
            ("guest/boot.rs".into(), "nested".into()),
            ("guest\\boot.rs".into(), "literal".into())
        ]
    );
    Ok(())
}

/// Linux only: other platforms may reject non-UTF-8 file names at creation.
#[cfg(target_os = "linux")]
#[test]
fn rust_sources_rejects_non_utf8_name() -> Fallible {
    use std::os::unix::ffi::OsStrExt;

    let (result, name) = fixture(|root| {
        let path = root.join(std::ffi::OsStr::from_bytes(b"bad\xff.rs"));
        std::fs::write(&path, "// source")?;
        Ok((rust_sources(root), path.display().to_string()))
    })?;
    let error = result.err().ok_or("non-UTF-8 file name must fail")?;
    assert!(error.to_string().contains(&name));
    assert!(error.to_string().contains("not UTF-8"));
    Ok(())
}

/// Builds `count` subdirectories, each with one Rust source.
fn directories(root: &Path, count: usize) -> Fallible {
    for index in 0..count {
        let directory = root.join(format!("{index:03}"));
        std::fs::create_dir(&directory)?;
        std::fs::write(directory.join("lib.rs"), "// nested")?;
    }
    Ok(())
}

/// `rust_sources` accepts exactly the directory bound.
#[test]
fn rust_sources_accepts_exact_directory_bound() -> Fallible {
    let sources = fixture(|root| {
        directories(root, WALK_BOUND.saturating_sub(1))?;
        Ok(rust_sources(root)?)
    })?;
    assert_eq!(sources.len(), WALK_BOUND.saturating_sub(1));
    Ok(())
}

/// `rust_sources` rejects one directory past the bound.
#[test]
fn rust_sources_rejects_directory_overflow() -> Fallible {
    let (result, name) = fixture(|root| {
        directories(root, WALK_BOUND)?;
        Ok((rust_sources(root), root.display().to_string()))
    })?;
    let error = result.err().ok_or("directory overflow must fail")?;
    assert!(error.to_string().contains(&name));
    Ok(())
}

/// A dangling symbolic link has no metadata, so the walk must stop on it
/// rather than skip it. Unix only: creating a symbolic link on Windows
/// needs a privilege that test runners usually lack.
#[cfg(unix)]
#[test]
fn rust_sources_rejects_dangling_link() -> Fallible {
    let error = fixture(|root| {
        std::fs::write(root.join("lib.rs"), "// source")?;
        std::os::unix::fs::symlink(root.join("absent"), root.join("dangling.rs"))?;
        Ok(rust_sources(root))
    })?
    .err()
    .ok_or("a dangling link must fail")?;
    assert!(error.to_string().contains("dangling.rs"));
    Ok(())
}

/// `rust_sources` rejects a source that is not UTF-8.
#[test]
fn rust_sources_rejects_non_utf8_source() -> Fallible {
    let error = fixture(|root| {
        std::fs::write(root.join("invalid.rs"), [0xff])?;
        Ok(rust_sources(root))
    })?
    .err()
    .ok_or("unreadable Rust source must fail")?;
    assert!(error.to_string().contains("invalid.rs"));
    Ok(())
}

/// `rust_sources` rejects one file past the bound, counted across directories.
#[test]
fn rust_sources_rejects_file_overflow_across_directories() -> Fallible {
    let (result, tree) = fixture(|root| {
        let sub = root.join("sub");
        std::fs::create_dir(&sub)?;
        fill(&sub, WALK_BOUND)?;
        std::fs::write(root.join("extra.rs"), "// one more")?;
        Ok((rust_sources(root), root.to_path_buf()))
    })?;
    assert!(matches!(
        result, Err(crate::SweepError::BoundExceeded(path, "Rust files", WALK_BOUND)) if path == tree
    ));
    Ok(())
}
