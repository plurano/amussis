// SPDX-FileCopyrightText: 2026 Lusoris <lusoris@proton.me>
// SPDX-License-Identifier: EUPL-1.2

use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Fixture failures include both filesystem and sweep errors.
pub(crate) type Fallible = Outcome<()>;

/// A fixture result that carries any filesystem or sweep error.
pub(crate) type Outcome<T> = Result<T, Box<dyn std::error::Error>>;

/// Cargo sets `CARGO_TARGET_TMPDIR` for integration tests only; the `walk` unit
/// tests use `OUT_DIR` under the same target directory.
const SCRATCH_DIR: &str = match option_env!("CARGO_TARGET_TMPDIR") {
    Some(dir) => dir,
    None => env!("OUT_DIR"),
};

/// Distinguishes fixtures that parallel test threads create in the same
/// nanosecond.
static FIXTURES: AtomicUsize = AtomicUsize::new(0);

/// Runs a fixture under Cargo's target scratch directory and removes it even
/// when the operation returns an error.
pub(crate) fn fixture<T>(run: impl FnOnce(&Path) -> Outcome<T>) -> Outcome<T> {
    let stamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let serial = FIXTURES.fetch_add(1, Ordering::Relaxed);
    let root = Path::new(SCRATCH_DIR).join(format!(
        "amussis-sources-{}-{stamp}-{serial}",
        std::process::id()
    ));
    std::fs::create_dir(&root)?;
    let result = run(&root);
    std::fs::remove_dir_all(&root)?;
    result
}
